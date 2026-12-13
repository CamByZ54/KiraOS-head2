#ifndef KIRA_WAV_H
#define KIRA_WAV_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.9.0 Native Pure-C11 WAV/PCM Audio Decoder & Linear Resampler
 * 100% self-contained, zero external libraries, zero -lm dependency.
 *
 * Capabilities:
 *   - RIFF/WAVE header & chunk parser (fmt + data, skipping unknown chunks
 *     with RIFF word-alignment padding)
 *   - Canonical 16-bit signed PCM WAV buffer encoder & decoder (mono/stereo)
 *   - Exact-rational linear interpolation resampler (e.g. 44100 <-> 48000 Hz)
 *   - Pure-integer triangle & square waveform / UI chime synthesizer
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_WAV_OK                0
#define KIRA_WAV_ERR_ARGS         -1
#define KIRA_WAV_ERR_FORMAT       -2
#define KIRA_WAV_ERR_UNSUPPORTED  -3
#define KIRA_WAV_ERR_TRUNCATED    -4
#define KIRA_WAV_ERR_BUFFER_SMALL -5
#define KIRA_WAV_ERR_OVERFLOW     -6

/* RIFF/WAVE specification constants */
#define KIRA_WAV_HEADER_SIZE       44U
#define KIRA_WAV_FORMAT_PCM        1U
#define KIRA_WAV_MIN_CHANNELS      1U
#define KIRA_WAV_MAX_CHANNELS      2U
#define KIRA_WAV_MAX_SAMPLE_RATE   384000U

/* Parsed WAV stream metadata */
typedef struct {
    uint16_t audio_format;    /* 1 = uncompressed PCM */
    uint16_t channels;        /* 1 = mono, 2 = stereo */
    uint32_t sample_rate;     /* Hz (e.g. 44100, 48000) */
    uint32_t byte_rate;       /* sample_rate * block_align */
    uint16_t block_align;     /* channels * (bits_per_sample / 8) */
    uint16_t bits_per_sample; /* 16 for PCM16 */
    size_t   data_offset;     /* byte offset of PCM payload in WAV buffer */
    uint32_t data_size;       /* byte length of PCM payload */
    size_t   frame_count;     /* total sample frames (data_size / block_align) */
} kira_wav_info_t;

/* Waveform types for UI chime / tone synthesis */
typedef enum {
    KIRA_WAV_WAVE_TRIANGLE = 0,
    KIRA_WAV_WAVE_SQUARE   = 1
} kira_wav_wave_t;

/*
 * Parse a RIFF/WAVE buffer, locating both the `fmt ` and `data` chunks
 * while skipping any unknown/ancillary chunks (LIST, JUNK, INFO, fact, etc.)
 * with proper 2-byte RIFF chunk alignment.
 *
 * Validates PCM format (audio_format == 1), 16-bit depth, 1 or 2 channels,
 * non-zero sample rate, consistent block_align, and payload bounds.
 *
 * Returns KIRA_WAV_OK (0) on success, or a negative KIRA_WAV_ERR_* code.
 */
int kira_wav_parse(const uint8_t *wav_buf, size_t wav_len,
                   kira_wav_info_t *out_info);

/*
 * Parse and decode a 16-bit PCM WAV buffer into interleaved native int16_t
 * samples. `max_samples` is the capacity of `out_pcm` in int16_t elements
 * (i.e. frame_count * channels).
 *
 * `out_info` and `out_samples` are optional (may be NULL).
 * Returns KIRA_WAV_OK (0) on success, or a negative KIRA_WAV_ERR_* code.
 */
int kira_wav_decode_pcm16(const uint8_t *wav_buf, size_t wav_len,
                          kira_wav_info_t *out_info,
                          int16_t *out_pcm, size_t max_samples,
                          size_t *out_samples);

/*
 * Compute the exact byte size required to encode `frame_count` frames of
 * 16-bit PCM with `channels` channels into a canonical 44-byte-header WAV
 * buffer. Returns 0 on invalid arguments or integer overflow.
 */
size_t kira_wav_calc_buffer_size(size_t frame_count, uint16_t channels);

/*
 * Encode interleaved 16-bit signed PCM frames into a valid RIFF/WAVE buffer.
 * `pcm` may be NULL only when `frame_count == 0`.
 * `out_written` is optional (may be NULL) and receives total bytes written.
 *
 * Returns KIRA_WAV_OK (0) on success, or a negative KIRA_WAV_ERR_* code.
 */
int kira_wav_write_pcm16(uint8_t *out_buf, size_t out_cap,
                         const int16_t *pcm, size_t frame_count,
                         uint32_t sample_rate, uint16_t channels,
                         size_t *out_written);

/*
 * Compute the output frame count produced when resampling `in_frames` from
 * `src_rate` Hz to `dst_rate` Hz. Returns 0 if `in_frames == 0` or on
 * invalid rates / overflow.
 */
size_t kira_wav_resample_calc_frames(size_t in_frames,
                                     uint32_t src_rate,
                                     uint32_t dst_rate);

/*
 * Resample mono or stereo 16-bit interleaved PCM from `src_rate` Hz to
 * `dst_rate` Hz using exact-rational linear interpolation (zero -lm).
 *
 * `out_cap_frames` is the capacity of `out_pcm` in frames (not samples).
 * `out_frames` is optional (may be NULL) and receives frames written.
 * `in_pcm` and `out_pcm` must not overlap.
 *
 * Returns KIRA_WAV_OK (0) on success, or a negative KIRA_WAV_ERR_* code.
 */
int kira_wav_resample_linear(const int16_t *in_pcm, size_t in_frames,
                             uint32_t src_rate,
                             int16_t *out_pcm, size_t out_cap_frames,
                             uint32_t dst_rate, uint16_t channels,
                             size_t *out_frames);

/*
 * Synthesize a single-frequency triangle or square waveform with optional
 * linear fade-in / fade-out envelope (in frames) into interleaved 16-bit PCM.
 * `amplitude` is peak sample magnitude in [0, 32767].
 *
 * Returns KIRA_WAV_OK (0) on success, or a negative KIRA_WAV_ERR_* code.
 */
int kira_wav_gen_tone(int16_t *out_pcm, size_t frame_count,
                      uint32_t sample_rate, uint16_t channels,
                      kira_wav_wave_t wave, uint32_t freq_hz,
                      uint16_t amplitude,
                      size_t attack_frames, size_t release_frames);

/*
 * Synthesize a two-note KiraOS UI notification chime (C6 1046 Hz -> E6 1318 Hz)
 * using either a triangle or square waveform with smooth linear attack/release
 * envelopes to avoid clicks.
 *
 * `amplitude` is peak sample magnitude in [0, 32767].
 * Returns KIRA_WAV_OK (0) on success, or a negative KIRA_WAV_ERR_* code.
 */
int kira_wav_gen_ui_chime(int16_t *out_pcm, size_t frame_count,
                          uint32_t sample_rate, uint16_t channels,
                          kira_wav_wave_t wave, uint16_t amplitude);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAV_H */
