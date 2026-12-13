#include "kira_wav.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v0.9.0 Pure-C11 WAV/PCM Decoder & Linear Resampler Verification Suite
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

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static int abs_i32(int32_t x)
{
    return (x < 0) ? -x : x;
}

static int test_roundtrip_mono_and_stereo(void)
{
    /* Mono 16-bit PCM round-trip */
    const int16_t mono_src[8] = { 0, 1000, -1000, 32767, -32768, 12345, -23456, 42 };
    size_t wav_size = kira_wav_calc_buffer_size(8U, 1U);
    CHECK(wav_size == 44U + 16U, "mono WAV size should be 60 bytes");

    uint8_t wav_buf[128];
    size_t written = 0U;
    int rc = kira_wav_write_pcm16(wav_buf, sizeof(wav_buf),
                                  mono_src, 8U, 44100U, 1U, &written);
    CHECK(rc == KIRA_WAV_OK, "write mono WAV succeeds");
    CHECK(written == wav_size, "written byte count matches expected mono size");
    CHECK(memcmp(wav_buf, "RIFF", 4U) == 0, "RIFF signature present");
    CHECK(memcmp(wav_buf + 8U, "WAVE", 4U) == 0, "WAVE tag present");
    CHECK(memcmp(wav_buf + 12U, "fmt ", 4U) == 0, "fmt chunk present");
    CHECK(memcmp(wav_buf + 36U, "data", 4U) == 0, "data chunk present");

    kira_wav_info_t info;
    int16_t mono_dst[8];
    size_t decoded_samples = 0U;
    rc = kira_wav_decode_pcm16(wav_buf, written, &info,
                               mono_dst, 8U, &decoded_samples);
    CHECK(rc == KIRA_WAV_OK, "decode mono WAV succeeds");
    CHECK(info.audio_format == 1U, "audio_format == 1 (PCM)");
    CHECK(info.channels == 1U, "channels == 1");
    CHECK(info.sample_rate == 44100U, "sample_rate == 44100");
    CHECK(info.bits_per_sample == 16U, "bits_per_sample == 16");
    CHECK(info.block_align == 2U, "block_align == 2");
    CHECK(info.byte_rate == 88200U, "byte_rate == 88200");
    CHECK(info.frame_count == 8U, "frame_count == 8");
    CHECK(decoded_samples == 8U, "decoded_samples == 8");
    CHECK(memcmp(mono_src, mono_dst, sizeof(mono_src)) == 0,
          "mono decoded samples are bit-exact");

    /* Stereo 16-bit PCM round-trip */
    const int16_t stereo_src[8] = {
        -32768, 32767, -16384, 16384, -1, 1, 0, -5000
    };
    wav_size = kira_wav_calc_buffer_size(4U, 2U);
    CHECK(wav_size == 44U + 16U, "stereo WAV size should be 60 bytes");

    rc = kira_wav_write_pcm16(wav_buf, sizeof(wav_buf),
                              stereo_src, 4U, 48000U, 2U, &written);
    CHECK(rc == KIRA_WAV_OK, "write stereo WAV succeeds");
    CHECK(written == wav_size, "written byte count matches expected stereo size");

    int16_t stereo_dst[8];
    rc = kira_wav_decode_pcm16(wav_buf, written, &info,
                               stereo_dst, 8U, &decoded_samples);
    CHECK(rc == KIRA_WAV_OK, "decode stereo WAV succeeds");
    CHECK(info.channels == 2U, "stereo channels == 2");
    CHECK(info.sample_rate == 48000U, "stereo sample_rate == 48000");
    CHECK(info.block_align == 4U, "stereo block_align == 4");
    CHECK(info.byte_rate == 192000U, "stereo byte_rate == 192000");
    CHECK(info.frame_count == 4U, "stereo frame_count == 4");
    CHECK(decoded_samples == 8U, "stereo decoded_samples == 8");
    CHECK(memcmp(stereo_src, stereo_dst, sizeof(stereo_src)) == 0,
          "stereo decoded samples are bit-exact");

    return 1;
}

static int test_skip_unknown_chunks_and_odd_padding(void)
{
    /*
     * Construct a RIFF/WAVE buffer containing:
     *   - JUNK chunk (odd size 5 + 1 pad byte)
     *   - fmt  chunk (18 bytes, with extra cbSize field)
     *   - LIST chunk (12 bytes)
     *   - data chunk (3 mono frames = 6 bytes)
     *   - INFO trailing chunk (odd size 3 + 1 pad byte)
     */
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    size_t pos = 0U;

    memcpy(buf + pos, "RIFF", 4U); pos += 4U;
    size_t riff_size_pos = pos;    pos += 4U;
    memcpy(buf + pos, "WAVE", 4U); pos += 4U;

    /* JUNK chunk with odd length 5 (+ 1 alignment pad byte) */
    memcpy(buf + pos, "JUNK", 4U); pos += 4U;
    put_le32(buf + pos, 5U);       pos += 4U;
    memcpy(buf + pos, "hello", 5U); pos += 5U;
    buf[pos++] = 0x00U; /* RIFF pad byte */

    /* Extended 18-byte fmt  chunk */
    memcpy(buf + pos, "fmt ", 4U); pos += 4U;
    put_le32(buf + pos, 18U);      pos += 4U;
    put_le16(buf + pos, 1U);       pos += 2U; /* PCM */
    put_le16(buf + pos, 1U);       pos += 2U; /* mono */
    put_le32(buf + pos, 22050U);   pos += 4U; /* sample rate */
    put_le32(buf + pos, 44100U);   pos += 4U; /* byte rate */
    put_le16(buf + pos, 2U);       pos += 2U; /* block align */
    put_le16(buf + pos, 16U);      pos += 2U; /* bits per sample */
    put_le16(buf + pos, 0U);       pos += 2U; /* cbSize */

    /* LIST chunk (12 bytes) */
    memcpy(buf + pos, "LIST", 4U); pos += 4U;
    put_le32(buf + pos, 12U);      pos += 4U;
    memcpy(buf + pos, "INFOINAM\x04\x00\x00\x00", 12U); pos += 12U;

    /* data chunk (3 mono samples: 1111, -2222, 3333) */
    memcpy(buf + pos, "data", 4U); pos += 4U;
    put_le32(buf + pos, 6U);       pos += 4U;
    put_le16(buf + pos, (uint16_t)1111);   pos += 2U;
    put_le16(buf + pos, (uint16_t)-2222);  pos += 2U;
    put_le16(buf + pos, (uint16_t)3333);   pos += 2U;

    /* Trailing unknown chunk with odd size 3 */
    memcpy(buf + pos, "KIRA", 4U); pos += 4U;
    put_le32(buf + pos, 3U);       pos += 4U;
    memcpy(buf + pos, "v09", 3U);  pos += 3U;
    buf[pos++] = 0x00U;

    put_le32(buf + riff_size_pos, (uint32_t)(pos - 8U));

    kira_wav_info_t info;
    int16_t pcm[8];
    size_t samples = 0U;
    int rc = kira_wav_decode_pcm16(buf, pos, &info, pcm, 8U, &samples);
    CHECK(rc == KIRA_WAV_OK, "decode WAV with unknown/odd chunks succeeds");
    CHECK(info.sample_rate == 22050U, "parsed sample_rate == 22050");
    CHECK(info.frame_count == 3U, "parsed frame_count == 3");
    CHECK(samples == 3U, "decoded 3 samples");
    CHECK(pcm[0] == 1111 && pcm[1] == -2222 && pcm[2] == 3333,
          "decoded samples match after skipping JUNK/LIST/KIRA chunks");

    return 1;
}

static int test_error_handling(void)
{
    kira_wav_info_t info;
    uint8_t bad[64];
    memset(bad, 0, sizeof(bad));

    CHECK(kira_wav_parse(NULL, 44U, &info) == KIRA_WAV_ERR_ARGS,
          "NULL buffer returns ERR_ARGS");
    CHECK(kira_wav_parse(bad, 8U, &info) == KIRA_WAV_ERR_TRUNCATED,
          "short buffer returns ERR_TRUNCATED");
    CHECK(kira_wav_parse(bad, 44U, &info) == KIRA_WAV_ERR_FORMAT,
          "invalid RIFF magic returns ERR_FORMAT");

    /* Valid WAV but truncated payload */
    int16_t sample[4] = { 10, 20, 30, 40 };
    uint8_t wav[64];
    size_t written = 0U;
    CHECK(kira_wav_write_pcm16(wav, sizeof(wav), sample, 4U, 44100U, 1U, &written)
          == KIRA_WAV_OK, "write valid WAV for error tests");
    CHECK(kira_wav_parse(wav, written - 2U, &info) == KIRA_WAV_ERR_TRUNCATED,
          "truncated data chunk returns ERR_TRUNCATED");

    /* Unsupported audio format (IEEE float = 3) */
    uint8_t bad_fmt[64];
    memcpy(bad_fmt, wav, written);
    put_le16(bad_fmt + 20U, 3U);
    CHECK(kira_wav_parse(bad_fmt, written, &info) == KIRA_WAV_ERR_UNSUPPORTED,
          "non-PCM format returns ERR_UNSUPPORTED");

    /* Unsupported bit depth (24-bit) */
    memcpy(bad_fmt, wav, written);
    put_le16(bad_fmt + 34U, 24U);
    CHECK(kira_wav_parse(bad_fmt, written, &info) == KIRA_WAV_ERR_UNSUPPORTED,
          "24-bit PCM returns ERR_UNSUPPORTED");

    /* Buffer too small on decode and write */
    int16_t small_pcm[2];
    CHECK(kira_wav_decode_pcm16(wav, written, &info, small_pcm, 2U, NULL)
          == KIRA_WAV_ERR_BUFFER_SMALL,
          "decode into too-small buffer returns ERR_BUFFER_SMALL");
    CHECK(kira_wav_write_pcm16(wav, 30U, sample, 4U, 44100U, 1U, NULL)
          == KIRA_WAV_ERR_BUFFER_SMALL,
          "write into too-small buffer returns ERR_BUFFER_SMALL");

    return 1;
}

static int test_resampler_44100_to_48000_and_back(void)
{
    /*
     * Test mono linear ramp: f(t) = -20000 + 40000 * t for t in [0, 1].
     * Linear interpolation of a linear ramp should be accurate within +/- 1 LSB
     * across 44100 -> 48000 Hz!
     */
    const size_t in_frames = 4410U; /* 100 ms at 44100 Hz */
    const size_t expected_out = kira_wav_resample_calc_frames(in_frames, 44100U, 48000U);
    CHECK(expected_out == 4800U, "4410 frames @ 44100 Hz -> 4800 frames @ 48000 Hz");

    int16_t *in_mono = (int16_t *)malloc(in_frames * sizeof(int16_t));
    int16_t *out_mono = (int16_t *)malloc(expected_out * sizeof(int16_t));
    CHECK(in_mono != NULL && out_mono != NULL, "allocate mono resample buffers");

    for (size_t i = 0U; i < in_frames; ++i) {
        int64_t val = -20000LL + (40000LL * (int64_t)i) / (int64_t)(in_frames - 1U);
        in_mono[i] = (int16_t)val;
    }

    size_t got_frames = 0U;
    int rc = kira_wav_resample_linear(in_mono, in_frames, 44100U,
                                      out_mono, expected_out, 48000U, 1U,
                                      &got_frames);
    CHECK(rc == KIRA_WAV_OK, "mono resample 44100 -> 48000 succeeds");
    CHECK(got_frames == 4800U, "mono resampled frame count == 4800");
    CHECK(out_mono[0] == in_mono[0], "first resampled sample matches input start");

    int max_err = 0;
    for (size_t i = 0U; i < got_frames; ++i) {
        /* Exact source index is i * 44100 / 48000, clamped to in_frames - 1 */
        uint64_t src_num = (uint64_t)i * 44100ULL;
        uint64_t max_num = (uint64_t)(in_frames - 1U) * 48000ULL;
        if (src_num > max_num) {
            src_num = max_num;
        }
        int64_t expected = -20000LL +
            (40000LL * (int64_t)src_num) / (int64_t)max_num;
        int err = abs_i32((int32_t)out_mono[i] - (int32_t)expected);
        if (err > max_err) {
            max_err = err;
        }
    }
    CHECK(max_err <= 2, "linear ramp interpolation error <= 2 LSB");

    /* Downsample 48000 -> 44100 back to 4410 frames */
    size_t back_expected = kira_wav_resample_calc_frames(got_frames, 48000U, 44100U);
    CHECK(back_expected == 4410U, "4800 frames @ 48000 Hz -> 4410 frames @ 44100 Hz");

    int16_t *back_mono = (int16_t *)malloc(back_expected * sizeof(int16_t));
    CHECK(back_mono != NULL, "allocate downsample buffer");

    size_t back_got = 0U;
    rc = kira_wav_resample_linear(out_mono, got_frames, 48000U,
                                  back_mono, back_expected, 44100U, 1U,
                                  &back_got);
    CHECK(rc == KIRA_WAV_OK, "mono downsample 48000 -> 44100 succeeds");
    CHECK(back_got == 4410U, "downsampled frame count == 4410");

    int max_rt_err = 0;
    for (size_t i = 0U; i < back_got; ++i) {
        int err = abs_i32((int32_t)back_mono[i] - (int32_t)in_mono[i]);
        if (err > max_rt_err) {
            max_rt_err = err;
        }
    }
    CHECK(max_rt_err <= 4, "round-trip 44100->48000->44100 ramp error <= 4 LSB");

    free(in_mono);
    free(out_mono);
    free(back_mono);

    /* Stereo resample: Left = constant +12000, Right = constant -12000 */
    const size_t st_in_frames = 441U;
    const size_t st_out_frames = kira_wav_resample_calc_frames(st_in_frames, 44100U, 48000U);
    CHECK(st_out_frames == 480U, "stereo 441 frames @ 44100 -> 480 frames @ 48000");

    int16_t *st_in = (int16_t *)malloc(st_in_frames * 2U * sizeof(int16_t));
    int16_t *st_out = (int16_t *)malloc(st_out_frames * 2U * sizeof(int16_t));
    CHECK(st_in != NULL && st_out != NULL, "allocate stereo resample buffers");

    for (size_t i = 0U; i < st_in_frames; ++i) {
        st_in[i * 2U + 0U] = 12000;
        st_in[i * 2U + 1U] = -12000;
    }

    size_t st_got = 0U;
    rc = kira_wav_resample_linear(st_in, st_in_frames, 44100U,
                                  st_out, st_out_frames, 48000U, 2U, &st_got);
    CHECK(rc == KIRA_WAV_OK, "stereo resample 44100 -> 48000 succeeds");
    CHECK(st_got == 480U, "stereo resampled frame count == 480");

    int stereo_exact = 1;
    for (size_t i = 0U; i < st_got; ++i) {
        if (st_out[i * 2U + 0U] != 12000 || st_out[i * 2U + 1U] != -12000) {
            stereo_exact = 0;
            break;
        }
    }
    CHECK(stereo_exact, "stereo channel separation preserved exactly during resample");

    /* Identity rate copy check */
    int16_t st_same[882];
    size_t same_got = 0U;
    rc = kira_wav_resample_linear(st_in, st_in_frames, 44100U,
                                  st_same, st_in_frames, 44100U, 2U, &same_got);
    CHECK(rc == KIRA_WAV_OK && same_got == st_in_frames,
          "identity resample succeeds with exact frame count");
    CHECK(memcmp(st_in, st_same, st_in_frames * 2U * sizeof(int16_t)) == 0,
          "identity resample is bit-exact");

    free(st_in);
    free(st_out);
    return 1;
}

static int test_waveforms_and_ui_chime(void)
{
    /*
     * 1) Square wave frequency & amplitude check:
     *    440 Hz @ 44000 Hz sample rate -> 100 samples/cycle -> 200 zero-crossings
     *    in 100 cycles (10000 frames), peak == +/-16000.
     */
    const size_t n_frames = 4400U; /* 100 ms @ 44000 Hz = 44 cycles of 440 Hz */
    int16_t *pcm = (int16_t *)malloc(n_frames * 2U * sizeof(int16_t));
    CHECK(pcm != NULL, "allocate waveform test buffer");

    int rc = kira_wav_gen_tone(pcm, n_frames, 44000U, 1U,
                               KIRA_WAV_WAVE_SQUARE, 440U, 16000U, 0U, 0U);
    CHECK(rc == KIRA_WAV_OK, "generate square wave tone succeeds");

    int16_t min_v = INT16_MAX;
    int16_t max_v = INT16_MIN;
    int crossings = 0;
    for (size_t i = 0U; i < n_frames; ++i) {
        if (pcm[i] < min_v) min_v = pcm[i];
        if (pcm[i] > max_v) max_v = pcm[i];
        if (i > 0U && ((pcm[i - 1U] >= 0 && pcm[i] < 0) ||
                       (pcm[i - 1U] < 0 && pcm[i] >= 0))) {
            ++crossings;
        }
    }
    CHECK(min_v == -16000 && max_v == 16000, "square wave peaks hit +/-16000");
    CHECK(crossings >= 86 && crossings <= 89,
          "square wave zero crossings match ~44 cycles (88 crossings)");

    /*
     * 2) Triangle wave frequency, peak & continuity check:
     *    440 Hz @ 44000 Hz, peak 20000, no large sample-to-sample jumps.
     */
    rc = kira_wav_gen_tone(pcm, n_frames, 44000U, 1U,
                           KIRA_WAV_WAVE_TRIANGLE, 440U, 20000U, 0U, 0U);
    CHECK(rc == KIRA_WAV_OK, "generate triangle wave tone succeeds");

    min_v = INT16_MAX;
    max_v = INT16_MIN;
    int max_step = 0;
    crossings = 0;
    for (size_t i = 0U; i < n_frames; ++i) {
        if (pcm[i] < min_v) min_v = pcm[i];
        if (pcm[i] > max_v) max_v = pcm[i];
        if (i > 0U) {
            int step = abs_i32((int32_t)pcm[i] - (int32_t)pcm[i - 1U]);
            if (step > max_step) max_step = step;
            if ((pcm[i - 1U] >= 0 && pcm[i] < 0) ||
                (pcm[i - 1U] < 0 && pcm[i] >= 0)) {
                ++crossings;
            }
        }
    }
    /* Expected slope: 4 * 20000 / 100 = 800 per sample */
    CHECK(max_v >= 19000 && min_v <= -19000, "triangle wave reaches expected peak");
    CHECK(max_step <= 900, "triangle wave slope is smooth and continuous");
    CHECK(crossings >= 86 && crossings <= 89,
          "triangle wave zero crossings match ~44 cycles");

    /*
     * 3) Stereo UI chime (triangle & square) + resample 44100 -> 48000 + WAV encode/decode
     */
    const size_t chime_frames_44k = 8820U; /* 200 ms @ 44100 Hz */
    int16_t *chime_44k = (int16_t *)malloc(chime_frames_44k * 2U * sizeof(int16_t));
    CHECK(chime_44k != NULL, "allocate chime buffer");

    rc = kira_wav_gen_ui_chime(chime_44k, chime_frames_44k, 44100U, 2U,
                               KIRA_WAV_WAVE_TRIANGLE, 24000U);
    CHECK(rc == KIRA_WAV_OK, "generate stereo triangle UI chime succeeds");
    CHECK(chime_44k[0] == 0 && chime_44k[1] == 0,
          "UI chime starts at 0 (click-free attack)");
    CHECK(chime_44k[(chime_frames_44k - 1U) * 2U] == 0 &&
          chime_44k[(chime_frames_44k - 1U) * 2U + 1U] == 0,
          "UI chime ends at 0 (click-free release)");

    /* Resample stereo UI chime 44100 -> 48000 Hz */
    size_t chime_frames_48k = kira_wav_resample_calc_frames(chime_frames_44k, 44100U, 48000U);
    CHECK(chime_frames_48k == 9600U, "200ms chime resamples 8820 -> 9600 frames");

    int16_t *chime_48k = (int16_t *)malloc(chime_frames_48k * 2U * sizeof(int16_t));
    CHECK(chime_48k != NULL, "allocate 48kHz chime buffer");

    size_t resampled_frames = 0U;
    rc = kira_wav_resample_linear(chime_44k, chime_frames_44k, 44100U,
                                  chime_48k, chime_frames_48k, 48000U, 2U,
                                  &resampled_frames);
    CHECK(rc == KIRA_WAV_OK && resampled_frames == 9600U,
          "resample UI chime 44100 -> 48000 succeeds");

    /* Encode resampled 48 kHz stereo chime to WAV and decode back */
    size_t wav_len = kira_wav_calc_buffer_size(resampled_frames, 2U);
    uint8_t *wav_buf = (uint8_t *)malloc(wav_len);
    int16_t *decoded = (int16_t *)malloc(resampled_frames * 2U * sizeof(int16_t));
    CHECK(wav_buf != NULL && decoded != NULL, "allocate WAV roundtrip buffers");

    size_t written = 0U;
    rc = kira_wav_write_pcm16(wav_buf, wav_len, chime_48k, resampled_frames,
                              48000U, 2U, &written);
    CHECK(rc == KIRA_WAV_OK && written == wav_len,
          "encode resampled UI chime to WAV succeeds");

    kira_wav_info_t info;
    size_t decoded_samples = 0U;
    rc = kira_wav_decode_pcm16(wav_buf, written, &info,
                               decoded, resampled_frames * 2U, &decoded_samples);
    CHECK(rc == KIRA_WAV_OK, "decode resampled UI chime WAV succeeds");
    CHECK(info.sample_rate == 48000U && info.channels == 2U && info.frame_count == 9600U,
          "decoded chime metadata matches 48kHz stereo 9600 frames");
    CHECK(decoded_samples == 19200U, "decoded 19200 interleaved stereo samples");
    CHECK(memcmp(chime_48k, decoded, resampled_frames * 2U * sizeof(int16_t)) == 0,
          "decoded chime samples are bit-exact");

    /* Also verify square-wave UI chime */
    rc = kira_wav_gen_ui_chime(chime_44k, chime_frames_44k, 44100U, 1U,
                               KIRA_WAV_WAVE_SQUARE, 18000U);
    CHECK(rc == KIRA_WAV_OK, "generate mono square UI chime succeeds");

    free(pcm);
    free(chime_44k);
    free(chime_48k);
    free(wav_buf);
    free(decoded);
    return 1;
}

int main(void)
{
    int ok = 1;
    ok &= test_roundtrip_mono_and_stereo();
    ok &= test_skip_unknown_chunks_and_odd_padding();
    ok &= test_error_handling();
    ok &= test_resampler_44100_to_48000_and_back();
    ok &= test_waveforms_and_ui_chime();

    if (ok && g_tests_failed == 0) {
        printf("KiraOS WAV/PCM Audio Decoder & Resampler: ALL %d CHECKS PASSED\n",
               g_tests_run);
        return 0;
    }

    fprintf(stderr, "KiraOS WAV/PCM Tests: %d/%d FAILED\n",
            g_tests_failed, g_tests_run);
    return 1;
}
