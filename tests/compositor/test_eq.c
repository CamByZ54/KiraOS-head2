/*
 * KiraOS v1.5.0 5-Band Fixed-Point Audio Equalizer DSP Self-Contained Test Suite
 * Pure C11, zero external dependencies (zero -lm).
 */

#include "kira_eq.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_PI     3.14159265358979323846
#define TEST_TWO_PI 6.28318530717958647692
#define TEST_HPI    1.57079632679489661923

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

/* Self-contained sine generator (zero -lm) */
static double test_sin(double x) {
    if (x > TEST_PI || x < -TEST_PI) {
        int64_t k = (int64_t)(x / TEST_TWO_PI);
        x -= (double)k * TEST_TWO_PI;
        while (x > TEST_PI) {
            x -= TEST_TWO_PI;
        }
        while (x < -TEST_PI) {
            x += TEST_TWO_PI;
        }
    }
    if (x > TEST_HPI) {
        x = TEST_PI - x;
    } else if (x < -TEST_HPI) {
        x = -TEST_PI - x;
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

static double test_sqrt(double x) {
    if (x <= 0.0) {
        return 0.0;
    }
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

/* Measure steady-state RMS gain ratio (out_rms / in_rms) at a given frequency */
static double measure_freq_gain_ratio(kira_eq_ctx_t *ctx,
                                      double freq_hz,
                                      double amplitude) {
    const size_t total_frames  = 4096U;
    const size_t settle_frames = 1024U;
    int16_t      in_buf[4096];
    int16_t      out_buf[4096];

    for (size_t i = 0; i < total_frames; i++) {
        double phase = TEST_TWO_PI * freq_hz * (double)i / (double)ctx->sample_rate;
        double val   = amplitude * test_sin(phase);
        in_buf[i]    = (int16_t)(val >= 0.0 ? (val + 0.5) : (val - 0.5));
    }

    kira_eq_reset_state(ctx);
    size_t processed = kira_eq_process_mono(ctx, in_buf, out_buf, total_frames);
    if (processed != total_frames) {
        return -1.0;
    }

    double sum_in_sq  = 0.0;
    double sum_out_sq = 0.0;
    for (size_t i = settle_frames; i < total_frames; i++) {
        double s_in  = (double)in_buf[i];
        double s_out = (double)out_buf[i];
        sum_in_sq  += s_in * s_in;
        sum_out_sq += s_out * s_out;
    }

    double rms_in  = test_sqrt(sum_in_sq / (double)(total_frames - settle_frames));
    double rms_out = test_sqrt(sum_out_sq / (double)(total_frames - settle_frames));
    return (rms_in > 0.0) ? (rms_out / rms_in) : 0.0;
}

/* Verify Jury stability criterion for discrete biquad: |a2| < 1 and |a1| < 1 + a2 */
static int is_biquad_stable(const kira_eq_biquad_coeffs_t *c) {
    double a1 = (double)c->a1 / (double)KIRA_EQ_COEFF_ONE;
    double a2 = (double)c->a2 / (double)KIRA_EQ_COEFF_ONE;
    double abs_a1 = a1 < 0.0 ? -a1 : a1;
    double abs_a2 = a2 < 0.0 ? -a2 : a2;
    return (abs_a2 < 1.0) && (abs_a1 < (1.0 + a2));
}

/* -------------------------------------------------------------------------
 * Test 1: Initialization, defaults, and argument validation
 * ------------------------------------------------------------------------- */
static void test_init_and_validation(void) {
    kira_eq_ctx_t ctx;

    check_cond("init NULL ctx fails", kira_eq_init(NULL, 48000U, 2U) == KIRA_EQ_ERR_ARGS);
    check_cond("init low sample rate fails", kira_eq_init(&ctx, 4000U, 2U) == KIRA_EQ_ERR_RANGE);
    check_cond("init high sample rate fails", kira_eq_init(&ctx, 384000U, 2U) == KIRA_EQ_ERR_RANGE);
    check_cond("init 0 channels fails", kira_eq_init(&ctx, 48000U, 0U) == KIRA_EQ_ERR_RANGE);
    check_cond("init 3 channels fails", kira_eq_init(&ctx, 48000U, 3U) == KIRA_EQ_ERR_RANGE);

    check_cond("init valid stereo 48kHz succeeds", kira_eq_init(&ctx, 48000U, 2U) == KIRA_EQ_OK);
    check_cond("default enabled is true", kira_eq_is_enabled(&ctx) == true);
    check_cond("default preset is FLAT", kira_eq_get_preset(&ctx) == KIRA_EQ_PRESET_FLAT);
    check_cond("preset name FLAT", strcmp(kira_eq_preset_name(KIRA_EQ_PRESET_FLAT), "FLAT") == 0);
    check_cond("preset name BASS_BOOST", strcmp(kira_eq_preset_name(KIRA_EQ_PRESET_BASS_BOOST), "BASS_BOOST") == 0);
    check_cond("preset name GAMING_FOOTSTEPS", strcmp(kira_eq_preset_name(KIRA_EQ_PRESET_GAMING_FOOTSTEPS), "GAMING_FOOTSTEPS") == 0);
    check_cond("preset name VOCAL_CLEAR", strcmp(kira_eq_preset_name(KIRA_EQ_PRESET_VOCAL_CLEAR), "VOCAL_CLEAR") == 0);

    int all_zero = 1;
    for (size_t i = 0; i < KIRA_EQ_NUM_BANDS; i++) {
        if (kira_eq_get_band_gain_db(&ctx, i) != 0) {
            all_zero = 0;
        }
    }
    check_cond("all 5 bands default to 0 dB", all_zero);

    check_cond("invalid band index gain set fails", kira_eq_set_band_gain_db(&ctx, 5U, 3) == KIRA_EQ_ERR_RANGE);
    check_cond("invalid preset fails", kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_CUSTOM) == KIRA_EQ_ERR_RANGE);
    check_cond("process NULL buffer returns 0", kira_eq_process_pcm16(&ctx, NULL, NULL, 16U) == 0U);
    check_cond("process mono on stereo ctx returns 0", kira_eq_process_mono(&ctx, (const int16_t *)&ctx, (int16_t *)&ctx, 1U) == 0U);
}

/* -------------------------------------------------------------------------
 * Test 2: Bit-exact FLAT passthrough (mono & stereo, extreme PCM values)
 * ------------------------------------------------------------------------- */
static void test_flat_bit_exact(void) {
    kira_eq_ctx_t ctx;
    check_cond("flat stereo init", kira_eq_init(&ctx, 48000U, KIRA_EQ_CHANNELS_STEREO) == KIRA_EQ_OK);

    int16_t in_stereo[16] = {
        0, 0,
        1, -1,
        1234, -5678,
        INT16_MAX, INT16_MIN,
        INT16_MIN, INT16_MAX,
        32766, -32767,
        16384, -16384,
        42, -42
    };
    int16_t out_stereo[16];
    memset(out_stereo, 0x55, sizeof(out_stereo));

    size_t n = kira_eq_process_stereo(&ctx, in_stereo, out_stereo, 8U);
    check_cond("flat stereo returns 8 frames", n == 8U);
    check_cond("flat stereo output is bit-exact", memcmp(in_stereo, out_stereo, sizeof(in_stereo)) == 0);

    kira_eq_stats_t stats;
    check_cond("get stats succeeds", kira_eq_get_stats(&ctx, &stats) == KIRA_EQ_OK);
    check_cond("flat stereo stats frames=8 samples=16 clipped=0",
               stats.frames_processed == 8U &&
               stats.samples_processed == 16U &&
               stats.clipped_samples == 0U);
}

/* -------------------------------------------------------------------------
 * Test 3: Per-band frequency response (boost & cut across all 5 bands)
 * ------------------------------------------------------------------------- */
static void test_band_frequency_response(void) {
    kira_eq_ctx_t ctx;
    check_cond("freq test mono init", kira_eq_init(&ctx, 48000U, KIRA_EQ_CHANNELS_MONO) == KIRA_EQ_OK);

    /* Band 0: 60 Hz Low-Shelf (+12 dB -> ~3.98x at 30 Hz, -12 dB -> ~0.25x at 30 Hz) */
    check_cond("band 0 +12 dB", kira_eq_set_band_gain_db(&ctx, 0U, 12) == KIRA_EQ_OK);
    double g_low_boost = measure_freq_gain_ratio(&ctx, 30.0, 2000.0);
    double g_hi_ref    = measure_freq_gain_ratio(&ctx, 4000.0, 2000.0);
    check_cond("band 0 +12 dB boosts 30 Hz (3.1x..4.2x)", g_low_boost > 3.1 && g_low_boost < 4.2);
    check_cond("band 0 +12 dB leaves 4 kHz near unity (0.95..1.05)", g_hi_ref > 0.95 && g_hi_ref < 1.05);

    check_cond("band 0 -12 dB", kira_eq_set_band_gain_db(&ctx, 0U, -12) == KIRA_EQ_OK);
    double g_low_cut = measure_freq_gain_ratio(&ctx, 30.0, 4000.0);
    check_cond("band 0 -12 dB cuts 30 Hz (0.22..0.33)", g_low_cut > 0.22 && g_low_cut < 0.33);

    /* Band 1: 230 Hz Peaking (+6 dB -> ~2.0x at 230 Hz) */
    kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_FLAT);
    check_cond("band 1 +6 dB", kira_eq_set_band_gain_db(&ctx, 1U, 6) == KIRA_EQ_OK);
    double g_b1_boost = measure_freq_gain_ratio(&ctx, 230.0, 4000.0);
    check_cond("band 1 +6 dB boosts 230 Hz (1.85..2.15)", g_b1_boost > 1.85 && g_b1_boost < 2.15);

    /* Band 2: 910 Hz Peaking (-6 dB -> ~0.5x at 910 Hz) */
    kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_FLAT);
    check_cond("band 2 -6 dB", kira_eq_set_band_gain_db(&ctx, 2U, -6) == KIRA_EQ_OK);
    double g_b2_cut = measure_freq_gain_ratio(&ctx, 910.0, 6000.0);
    check_cond("band 2 -6 dB cuts 910 Hz (0.45..0.55)", g_b2_cut > 0.45 && g_b2_cut < 0.55);

    /* Band 3: 3600 Hz Peaking (+6 dB -> ~2.0x at 3600 Hz) */
    kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_FLAT);
    check_cond("band 3 +6 dB", kira_eq_set_band_gain_db(&ctx, 3U, 6) == KIRA_EQ_OK);
    double g_b3_boost = measure_freq_gain_ratio(&ctx, 3600.0, 4000.0);
    check_cond("band 3 +6 dB boosts 3600 Hz (1.85..2.15)", g_b3_boost > 1.85 && g_b3_boost < 2.15);

    /* Band 4: 14000 Hz High-Shelf (+12 dB boosts 18 kHz, -12 dB cuts 18 kHz) */
    kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_FLAT);
    check_cond("band 4 +12 dB", kira_eq_set_band_gain_db(&ctx, 4U, 12) == KIRA_EQ_OK);
    double g_b4_boost = measure_freq_gain_ratio(&ctx, 18000.0, 2000.0);
    double g_b4_low   = measure_freq_gain_ratio(&ctx, 200.0, 2000.0);
    check_cond("band 4 +12 dB boosts 18 kHz (2.8..4.2)", g_b4_boost > 2.8 && g_b4_boost < 4.2);
    check_cond("band 4 +12 dB leaves 200 Hz near unity (0.95..1.05)", g_b4_low > 0.95 && g_b4_low < 1.05);

    check_cond("band 4 -12 dB", kira_eq_set_band_gain_db(&ctx, 4U, -12) == KIRA_EQ_OK);
    double g_b4_cut = measure_freq_gain_ratio(&ctx, 18000.0, 4000.0);
    check_cond("band 4 -12 dB cuts 18 kHz (0.22..0.38)", g_b4_cut > 0.22 && g_b4_cut < 0.38);
}

/* -------------------------------------------------------------------------
 * Test 4: Built-in presets (FLAT, BASS_BOOST, GAMING_FOOTSTEPS, VOCAL_CLEAR)
 * ------------------------------------------------------------------------- */
static void test_presets(void) {
    kira_eq_ctx_t ctx;
    kira_eq_init(&ctx, 48000U, KIRA_EQ_CHANNELS_MONO);

    /* BASS_BOOST */
    check_cond("apply BASS_BOOST", kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_BASS_BOOST) == KIRA_EQ_OK);
    check_cond("preset is BASS_BOOST", kira_eq_get_preset(&ctx) == KIRA_EQ_PRESET_BASS_BOOST);
    double bb_bass = measure_freq_gain_ratio(&ctx, 50.0, 2000.0);
    double bb_mid  = measure_freq_gain_ratio(&ctx, 910.0, 2000.0);
    check_cond("BASS_BOOST lifts 50 Hz strongly above 910 Hz", bb_bass > 1.8 && bb_bass > bb_mid * 1.5);

    /* GAMING_FOOTSTEPS */
    check_cond("apply GAMING_FOOTSTEPS", kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_GAMING_FOOTSTEPS) == KIRA_EQ_OK);
    check_cond("preset is GAMING_FOOTSTEPS", kira_eq_get_preset(&ctx) == KIRA_EQ_PRESET_GAMING_FOOTSTEPS);
    double gf_rumble    = measure_freq_gain_ratio(&ctx, 50.0, 2000.0);
    double gf_footsteps = measure_freq_gain_ratio(&ctx, 3600.0, 2000.0);
    check_cond("GAMING_FOOTSTEPS cuts 50 Hz rumble (< 0.85)", gf_rumble < 0.85);
    check_cond("GAMING_FOOTSTEPS boosts 3.6 kHz footsteps (> 1.8)", gf_footsteps > 1.8);

    /* VOCAL_CLEAR */
    check_cond("apply VOCAL_CLEAR", kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_VOCAL_CLEAR) == KIRA_EQ_OK);
    check_cond("preset is VOCAL_CLEAR", kira_eq_get_preset(&ctx) == KIRA_EQ_PRESET_VOCAL_CLEAR);
    double vc_rumble = measure_freq_gain_ratio(&ctx, 50.0, 2000.0);
    double vc_vocal  = measure_freq_gain_ratio(&ctx, 910.0, 2000.0);
    check_cond("VOCAL_CLEAR cuts 50 Hz rumble (< 0.85)", vc_rumble < 0.85);
    check_cond("VOCAL_CLEAR boosts 910 Hz vocals (> 1.5)", vc_vocal > 1.5);

    /* FLAT */
    check_cond("apply FLAT", kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_FLAT) == KIRA_EQ_OK);
    double fl_mid = measure_freq_gain_ratio(&ctx, 910.0, 4000.0);
    check_cond("FLAT restores unity gain", fl_mid > 0.999 && fl_mid < 1.001);
}

/* -------------------------------------------------------------------------
 * Test 5: Gain clamping (-12..+12 dB) and CUSTOM preset transition
 * ------------------------------------------------------------------------- */
static void test_gain_clamping(void) {
    kira_eq_ctx_t ctx;
    kira_eq_init(&ctx, 48000U, KIRA_EQ_CHANNELS_STEREO);

    check_cond("set +25 dB clamps to +12 dB",
               kira_eq_set_band_gain_db(&ctx, 0U, 25) == KIRA_EQ_OK &&
               kira_eq_get_band_gain_db(&ctx, 0U) == 12);
    check_cond("manual band edit switches preset to CUSTOM",
               kira_eq_get_preset(&ctx) == KIRA_EQ_PRESET_CUSTOM);
    check_cond("set -99 dB clamps to -12 dB",
               kira_eq_set_band_gain_db(&ctx, 1U, -99) == KIRA_EQ_OK &&
               kira_eq_get_band_gain_db(&ctx, 1U) == -12);
    check_cond("set tenth dB +155 clamps to +120",
               kira_eq_set_band_gain_tenth_db(&ctx, 2U, 155) == KIRA_EQ_OK &&
               kira_eq_get_band_gain_tenth_db(&ctx, 2U) == 120);
    check_cond("set tenth dB -35 stores -35",
               kira_eq_set_band_gain_tenth_db(&ctx, 3U, -35) == KIRA_EQ_OK &&
               kira_eq_get_band_gain_tenth_db(&ctx, 3U) == -35);

    const int custom_gains[KIRA_EQ_NUM_BANDS] = { -20, -6, 0, 6, 20 };
    check_cond("set_all_gains_db succeeds", kira_eq_set_all_gains_db(&ctx, custom_gains) == KIRA_EQ_OK);
    check_cond("set_all_gains_db clamped properly",
               kira_eq_get_band_gain_db(&ctx, 0U) == -12 &&
               kira_eq_get_band_gain_db(&ctx, 1U) == -6 &&
               kira_eq_get_band_gain_db(&ctx, 2U) == 0 &&
               kira_eq_get_band_gain_db(&ctx, 3U) == 6 &&
               kira_eq_get_band_gain_db(&ctx, 4U) == 12);
}

/* -------------------------------------------------------------------------
 * Test 6: Saturation clamping (no int16_t wraparound on +12 dB hot signal)
 * ------------------------------------------------------------------------- */
static void test_saturation_clamping(void) {
    kira_eq_ctx_t ctx;
    kira_eq_init(&ctx, 48000U, KIRA_EQ_CHANNELS_MONO);

    /* +12 dB (~4x) on 910 Hz band with full-scale 910 Hz sine -> heavy clipping */
    kira_eq_set_band_gain_db(&ctx, 2U, 12);

    const size_t N = 2048U;
    int16_t in_buf[2048];
    int16_t out_buf[2048];
    for (size_t i = 0; i < N; i++) {
        double phase = TEST_TWO_PI * 910.0 * (double)i / 48000.0;
        in_buf[i] = (int16_t)(30000.0 * test_sin(phase));
    }

    size_t n = kira_eq_process_mono(&ctx, in_buf, out_buf, N);
    check_cond("saturation test processed 2048 frames", n == N);

    int hit_pos_max = 0;
    int hit_neg_min = 0;
    int sign_ok     = 1;
    for (size_t i = 256U; i < N; i++) {
        if (out_buf[i] == INT16_MAX) {
            hit_pos_max = 1;
        }
        if (out_buf[i] == INT16_MIN) {
            hit_neg_min = 1;
        }
        /* Check no wraparound: when input is strongly positive (>20000), output must be >0 */
        if (in_buf[i] > 20000 && out_buf[i] < 0) {
            sign_ok = 0;
        }
        if (in_buf[i] < -20000 && out_buf[i] > 0) {
            sign_ok = 0;
        }
    }

    kira_eq_stats_t stats;
    kira_eq_get_stats(&ctx, &stats);
    check_cond("saturation reached INT16_MAX", hit_pos_max);
    check_cond("saturation reached INT16_MIN", hit_neg_min);
    check_cond("saturation preserved polarity (zero wraparound)", sign_ok);
    check_cond("clipped_samples counter > 0", stats.clipped_samples > 0U);

    kira_eq_reset_stats(&ctx);
    kira_eq_get_stats(&ctx, &stats);
    check_cond("reset_stats zeroes counters", stats.clipped_samples == 0U && stats.frames_processed == 0U);
}

/* -------------------------------------------------------------------------
 * Test 7: Stereo channel independence, in-place, chunking, and bypass
 * ------------------------------------------------------------------------- */
static void test_stereo_inplace_streaming_bypass(void) {
    kira_eq_ctx_t ctx_a;
    kira_eq_ctx_t ctx_b;
    kira_eq_init(&ctx_a, 48000U, KIRA_EQ_CHANNELS_STEREO);
    kira_eq_init(&ctx_b, 48000U, KIRA_EQ_CHANNELS_STEREO);

    kira_eq_apply_preset(&ctx_a, KIRA_EQ_PRESET_BASS_BOOST);
    kira_eq_apply_preset(&ctx_b, KIRA_EQ_PRESET_BASS_BOOST);

    const size_t frames = 512U;
    int16_t in_stereo[512 * 2];
    int16_t out_oneshot[512 * 2];
    int16_t out_chunked[512 * 2];

    /* Left channel = 100 Hz sine, Right channel = exact silence (0) */
    for (size_t i = 0; i < frames; i++) {
        double phase = TEST_TWO_PI * 100.0 * (double)i / 48000.0;
        in_stereo[i * 2U]      = (int16_t)(8000.0 * test_sin(phase));
        in_stereo[i * 2U + 1U] = 0;
    }

    /* Out-of-place one-shot */
    kira_eq_process_stereo(&ctx_a, in_stereo, out_oneshot, frames);

    /* Verify right channel has zero crosstalk */
    int right_silent = 1;
    int left_active  = 0;
    for (size_t i = 0; i < frames; i++) {
        if (out_oneshot[i * 2U + 1U] != 0) {
            right_silent = 0;
        }
        if (out_oneshot[i * 2U] != 0) {
            left_active = 1;
        }
    }
    check_cond("stereo right channel has zero crosstalk from left", right_silent && left_active);

    /* In-place + irregular chunked streaming equivalence */
    memcpy(out_chunked, in_stereo, sizeof(in_stereo));
    const size_t chunks[] = { 1U, 7U, 13U, 64U, 127U, 300U };
    size_t offset = 0U;
    for (size_t c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
        size_t n = kira_eq_process_stereo(&ctx_b,
                                          out_chunked + offset * 2U,
                                          out_chunked + offset * 2U,
                                          chunks[c]);
        offset += n;
    }
    check_cond("chunked in-place processed all 512 frames", offset == frames);
    check_cond("chunked in-place matches one-shot bit-for-bit",
               memcmp(out_oneshot, out_chunked, sizeof(out_oneshot)) == 0);

    /* Bypass mode */
    int16_t out_bypass[512 * 2];
    check_cond("disable EQ (bypass)", kira_eq_set_enabled(&ctx_a, false) == KIRA_EQ_OK);
    check_cond("is_enabled returns false", kira_eq_is_enabled(&ctx_a) == false);
    kira_eq_process_stereo(&ctx_a, in_stereo, out_bypass, frames);
    check_cond("bypass mode copies input bit-for-bit",
               memcmp(in_stereo, out_bypass, sizeof(in_stereo)) == 0);
}

/* -------------------------------------------------------------------------
 * Test 8: Pole stability across sample rates, presets, custom config & status
 * ------------------------------------------------------------------------- */
static void test_stability_and_status(void) {
    const uint32_t rates[] = { 8000U, 16000U, 44100U, 48000U, 96000U, 192000U };
    int all_stable = 1;

    for (size_t r = 0; r < sizeof(rates) / sizeof(rates[0]); r++) {
        kira_eq_ctx_t ctx;
        if (kira_eq_init(&ctx, rates[r], KIRA_EQ_CHANNELS_STEREO) != KIRA_EQ_OK) {
            all_stable = 0;
            continue;
        }
        for (int p = KIRA_EQ_PRESET_FLAT; p <= KIRA_EQ_PRESET_VOCAL_CLEAR; p++) {
            kira_eq_apply_preset(&ctx, (kira_eq_preset_t)p);
            for (size_t b = 0; b < KIRA_EQ_NUM_BANDS; b++) {
                kira_eq_biquad_coeffs_t c;
                kira_eq_get_band_coeffs(&ctx, b, &c);
                if (!is_biquad_stable(&c)) {
                    all_stable = 0;
                }
            }
        }
        /* Extreme +/-12 dB on all bands */
        const int max_gains[KIRA_EQ_NUM_BANDS] = { 12, -12, 12, -12, 12 };
        kira_eq_set_all_gains_db(&ctx, max_gains);
        for (size_t b = 0; b < KIRA_EQ_NUM_BANDS; b++) {
            kira_eq_biquad_coeffs_t c;
            kira_eq_get_band_coeffs(&ctx, b, &c);
            if (!is_biquad_stable(&c)) {
                all_stable = 0;
            }
        }
    }
    check_cond("all biquads satisfy Jury pole stability across 8k..192kHz", all_stable);

    /* Band custom config & status string formatting */
    kira_eq_ctx_t ctx;
    kira_eq_init(&ctx, 48000U, KIRA_EQ_CHANNELS_STEREO);
    check_cond("custom band config valid",
               kira_eq_set_band_config(&ctx, 2U, 1000U, 1414U, KIRA_EQ_FILTER_PEAKING) == KIRA_EQ_OK);
    check_cond("custom band config rejects Nyquist freq",
               kira_eq_set_band_config(&ctx, 2U, 24000U, 1000U, KIRA_EQ_FILTER_PEAKING) == KIRA_EQ_ERR_RANGE);

    kira_eq_apply_preset(&ctx, KIRA_EQ_PRESET_VOCAL_CLEAR);
    char status[160];
    int len = kira_eq_format_status(&ctx, status, sizeof(status));
    check_cond("format_status succeeds", len > 0);
    check_cond("format_status contains preset=VOCAL_CLEAR", strstr(status, "preset=VOCAL_CLEAR") != NULL);
    check_cond("format_status contains rate=48000", strstr(status, "rate=48000") != NULL);
}

int main(void) {
    printf("=== KiraOS v1.5.0 5-Band Fixed-Point Audio Equalizer DSP Tests ===\n");

    test_init_and_validation();
    test_flat_bit_exact();
    test_band_frequency_response();
    test_presets();
    test_gain_clamping();
    test_saturation_clamping();
    test_stereo_inplace_streaming_bypass();
    test_stability_and_status();

    printf("=== Summary: %d/%d passed ===\n", g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
