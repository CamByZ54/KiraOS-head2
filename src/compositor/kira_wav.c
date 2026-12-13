#include "kira_wav.h"

#include <limits.h>
#include <string.h>

/*
 * KiraOS v0.9.0 Native Pure-C11 WAV/PCM Audio Decoder & Linear Resampler
 * 100% self-contained, zero external libraries, zero -lm dependency.
 */

static uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint32_t read_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static void write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static int16_t clamp_i16(int64_t v)
{
    if (v > (int64_t)INT16_MAX) {
        return INT16_MAX;
    }
    if (v < (int64_t)INT16_MIN) {
        return INT16_MIN;
    }
    return (int16_t)v;
}

static int valid_channels(uint16_t channels)
{
    return (channels >= KIRA_WAV_MIN_CHANNELS && channels <= KIRA_WAV_MAX_CHANNELS);
}

static int valid_sample_rate(uint32_t sample_rate)
{
    return (sample_rate > 0U && sample_rate <= KIRA_WAV_MAX_SAMPLE_RATE);
}

int kira_wav_parse(const uint8_t *wav_buf, size_t wav_len,
                   kira_wav_info_t *out_info)
{
    if (wav_buf == NULL || out_info == NULL) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (wav_len < 12U) {
        return KIRA_WAV_ERR_TRUNCATED;
    }

    if (memcmp(wav_buf, "RIFF", 4U) != 0 ||
        memcmp(wav_buf + 8U, "WAVE", 4U) != 0) {
        return KIRA_WAV_ERR_FORMAT;
    }

    uint32_t riff_size = read_le32(wav_buf + 4U);
    if (riff_size < 4U) {
        return KIRA_WAV_ERR_FORMAT;
    }

    /* Limit scan to min(wav_len, 8 + riff_size) without overflow */
    size_t scan_end = wav_len;
    if ((uint64_t)riff_size + 8ULL < (uint64_t)wav_len) {
        scan_end = (size_t)riff_size + 8U;
    }

    kira_wav_info_t info;
    memset(&info, 0, sizeof(info));

    int seen_fmt = 0;
    int seen_data = 0;
    size_t pos = 12U;

    while (pos + 8U <= scan_end) {
        const uint8_t *chunk_id = wav_buf + pos;
        uint32_t chunk_size = read_le32(wav_buf + pos + 4U);
        size_t payload_pos = pos + 8U;

        if ((size_t)chunk_size > scan_end - payload_pos) {
            return KIRA_WAV_ERR_TRUNCATED;
        }

        if (memcmp(chunk_id, "fmt ", 4U) == 0) {
            if (chunk_size < 16U) {
                return KIRA_WAV_ERR_FORMAT;
            }
            const uint8_t *f = wav_buf + payload_pos;
            info.audio_format    = read_le16(f + 0U);
            info.channels        = read_le16(f + 2U);
            info.sample_rate     = read_le32(f + 4U);
            info.byte_rate       = read_le32(f + 8U);
            info.block_align     = read_le16(f + 12U);
            info.bits_per_sample = read_le16(f + 14U);
            seen_fmt = 1;
        } else if (memcmp(chunk_id, "data", 4U) == 0) {
            info.data_offset = payload_pos;
            info.data_size   = chunk_size;
            seen_data = 1;
        }

        /* Advance past chunk payload plus RIFF 2-byte word-alignment pad byte */
        size_t padded = (size_t)chunk_size + ((size_t)chunk_size & 1U);
        if (padded > scan_end - payload_pos) {
            /* Trailing pad byte may be omitted at exact end of file */
            pos = payload_pos + (size_t)chunk_size;
            break;
        }
        pos = payload_pos + padded;
    }

    if (!seen_fmt || !seen_data) {
        return KIRA_WAV_ERR_FORMAT;
    }

    if (info.audio_format != KIRA_WAV_FORMAT_PCM ||
        info.bits_per_sample != 16U ||
        !valid_channels(info.channels)) {
        return KIRA_WAV_ERR_UNSUPPORTED;
    }

    if (!valid_sample_rate(info.sample_rate)) {
        return KIRA_WAV_ERR_FORMAT;
    }

    uint16_t expected_align = (uint16_t)(info.channels * 2U);
    if (info.block_align != expected_align) {
        return KIRA_WAV_ERR_FORMAT;
    }

    if ((info.data_size % (uint32_t)info.block_align) != 0U) {
        return KIRA_WAV_ERR_TRUNCATED;
    }

    info.frame_count = (size_t)(info.data_size / (uint32_t)info.block_align);
    *out_info = info;
    return KIRA_WAV_OK;
}

int kira_wav_decode_pcm16(const uint8_t *wav_buf, size_t wav_len,
                          kira_wav_info_t *out_info,
                          int16_t *out_pcm, size_t max_samples,
                          size_t *out_samples)
{
    if (wav_buf == NULL) {
        return KIRA_WAV_ERR_ARGS;
    }

    kira_wav_info_t info;
    int rc = kira_wav_parse(wav_buf, wav_len, &info);
    if (rc != KIRA_WAV_OK) {
        return rc;
    }

    if (info.frame_count > SIZE_MAX / (size_t)info.channels) {
        return KIRA_WAV_ERR_OVERFLOW;
    }
    size_t total_samples = info.frame_count * (size_t)info.channels;

    if (total_samples > 0U && out_pcm == NULL) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (total_samples > max_samples) {
        return KIRA_WAV_ERR_BUFFER_SMALL;
    }

    const uint8_t *src = wav_buf + info.data_offset;
    for (size_t i = 0U; i < total_samples; ++i) {
        uint16_t raw = read_le16(src + (i * 2U));
        out_pcm[i] = (int16_t)raw;
    }

    if (out_info != NULL) {
        *out_info = info;
    }
    if (out_samples != NULL) {
        *out_samples = total_samples;
    }
    return KIRA_WAV_OK;
}

size_t kira_wav_calc_buffer_size(size_t frame_count, uint16_t channels)
{
    if (!valid_channels(channels)) {
        return 0U;
    }
    uint64_t bytes_per_frame = (uint64_t)channels * 2ULL;
    if ((uint64_t)frame_count > ((uint64_t)UINT32_MAX - 36ULL) / bytes_per_frame) {
        return 0U;
    }
    uint64_t total = (uint64_t)KIRA_WAV_HEADER_SIZE +
                     ((uint64_t)frame_count * bytes_per_frame);
    if (total > (uint64_t)SIZE_MAX) {
        return 0U;
    }
    return (size_t)total;
}

int kira_wav_write_pcm16(uint8_t *out_buf, size_t out_cap,
                         const int16_t *pcm, size_t frame_count,
                         uint32_t sample_rate, uint16_t channels,
                         size_t *out_written)
{
    if (out_buf == NULL || !valid_channels(channels) ||
        !valid_sample_rate(sample_rate)) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (frame_count > 0U && pcm == NULL) {
        return KIRA_WAV_ERR_ARGS;
    }

    size_t needed = kira_wav_calc_buffer_size(frame_count, channels);
    if (needed == 0U) {
        return KIRA_WAV_ERR_OVERFLOW;
    }
    if (out_cap < needed) {
        return KIRA_WAV_ERR_BUFFER_SMALL;
    }

    uint16_t block_align = (uint16_t)(channels * 2U);
    uint32_t byte_rate   = sample_rate * (uint32_t)block_align;
    uint32_t data_size   = (uint32_t)(needed - (size_t)KIRA_WAV_HEADER_SIZE);
    uint32_t riff_size   = 36U + data_size;

    /* RIFF header */
    memcpy(out_buf + 0U, "RIFF", 4U);
    write_le32(out_buf + 4U, riff_size);
    memcpy(out_buf + 8U, "WAVE", 4U);

    /* fmt  chunk (16 bytes for PCM) */
    memcpy(out_buf + 12U, "fmt ", 4U);
    write_le32(out_buf + 16U, 16U);
    write_le16(out_buf + 20U, (uint16_t)KIRA_WAV_FORMAT_PCM);
    write_le16(out_buf + 22U, channels);
    write_le32(out_buf + 24U, sample_rate);
    write_le32(out_buf + 28U, byte_rate);
    write_le16(out_buf + 32U, block_align);
    write_le16(out_buf + 34U, 16U);

    /* data chunk */
    memcpy(out_buf + 36U, "data", 4U);
    write_le32(out_buf + 40U, data_size);

    size_t total_samples = frame_count * (size_t)channels;
    uint8_t *dst = out_buf + KIRA_WAV_HEADER_SIZE;
    for (size_t i = 0U; i < total_samples; ++i) {
        write_le16(dst + (i * 2U), (uint16_t)pcm[i]);
    }

    if (out_written != NULL) {
        *out_written = needed;
    }
    return KIRA_WAV_OK;
}

size_t kira_wav_resample_calc_frames(size_t in_frames,
                                     uint32_t src_rate,
                                     uint32_t dst_rate)
{
    if (in_frames == 0U || !valid_sample_rate(src_rate) ||
        !valid_sample_rate(dst_rate)) {
        return 0U;
    }
    if (src_rate == dst_rate) {
        return in_frames;
    }

    uint64_t in64 = (uint64_t)in_frames;
    uint64_t dst64 = (uint64_t)dst_rate;
    uint64_t src64 = (uint64_t)src_rate;
    uint64_t half  = src64 / 2ULL;

    if (in64 > (UINT64_MAX - half) / dst64) {
        return 0U;
    }

    uint64_t out64 = (in64 * dst64 + half) / src64;
    if (out64 == 0ULL) {
        out64 = 1ULL;
    }
    if (out64 > (uint64_t)SIZE_MAX) {
        return 0U;
    }
    return (size_t)out64;
}

int kira_wav_resample_linear(const int16_t *in_pcm, size_t in_frames,
                             uint32_t src_rate,
                             int16_t *out_pcm, size_t out_cap_frames,
                             uint32_t dst_rate, uint16_t channels,
                             size_t *out_frames)
{
    if (!valid_channels(channels) ||
        !valid_sample_rate(src_rate) ||
        !valid_sample_rate(dst_rate)) {
        return KIRA_WAV_ERR_ARGS;
    }

    if (in_frames == 0U) {
        if (out_frames != NULL) {
            *out_frames = 0U;
        }
        return KIRA_WAV_OK;
    }

    if (in_pcm == NULL || out_pcm == NULL) {
        return KIRA_WAV_ERR_ARGS;
    }

    size_t target_frames = kira_wav_resample_calc_frames(in_frames, src_rate, dst_rate);
    if (target_frames == 0U) {
        return KIRA_WAV_ERR_OVERFLOW;
    }
    if (out_cap_frames < target_frames) {
        return KIRA_WAV_ERR_BUFFER_SMALL;
    }

    if (src_rate == dst_rate) {
        memcpy(out_pcm, in_pcm, target_frames * (size_t)channels * sizeof(int16_t));
        if (out_frames != NULL) {
            *out_frames = target_frames;
        }
        return KIRA_WAV_OK;
    }

    uint64_t src64 = (uint64_t)src_rate;
    uint64_t dst64 = (uint64_t)dst_rate;
    int64_t  half  = (int64_t)(dst64 / 2ULL);
    size_t   last_in = in_frames - 1U;

    for (size_t i = 0U; i < target_frames; ++i) {
        uint64_t num = (uint64_t)i * src64;
        uint64_t idx = num / dst64;
        uint64_t rem = num % dst64;

        if (idx >= (uint64_t)last_in) {
            for (uint16_t ch = 0U; ch < channels; ++ch) {
                out_pcm[i * (size_t)channels + (size_t)ch] =
                    in_pcm[last_in * (size_t)channels + (size_t)ch];
            }
        } else {
            size_t i0 = (size_t)idx;
            size_t i1 = i0 + 1U;
            for (uint16_t ch = 0U; ch < channels; ++ch) {
                int64_t s0   = (int64_t)in_pcm[i0 * (size_t)channels + (size_t)ch];
                int64_t s1   = (int64_t)in_pcm[i1 * (size_t)channels + (size_t)ch];
                int64_t diff = s1 - s0;
                int64_t prod = diff * (int64_t)rem;
                int64_t delta = (prod >= 0) ? ((prod + half) / (int64_t)dst64)
                                            : ((prod - half) / (int64_t)dst64);
                out_pcm[i * (size_t)channels + (size_t)ch] = clamp_i16(s0 + delta);
            }
        }
    }

    if (out_frames != NULL) {
        *out_frames = target_frames;
    }
    return KIRA_WAV_OK;
}

static int64_t eval_wave_sample(kira_wav_wave_t wave, uint32_t phase, int64_t amp)
{
    if (wave == KIRA_WAV_WAVE_SQUARE) {
        return (phase < 0x80000000U) ? amp : -amp;
    }

    /* Triangle wave: 0 -> +amp -> 0 -> -amp -> 0 over [0, 2^32) */
    if (phase < 0x40000000U) {
        return (amp * (int64_t)phase) / 0x40000000LL;
    }
    if (phase < 0xC0000000U) {
        return amp - (amp * (int64_t)(phase - 0x40000000U)) / 0x40000000LL;
    }
    return -amp + (amp * (int64_t)(phase - 0xC0000000U)) / 0x40000000LL;
}

int kira_wav_gen_tone(int16_t *out_pcm, size_t frame_count,
                      uint32_t sample_rate, uint16_t channels,
                      kira_wav_wave_t wave, uint32_t freq_hz,
                      uint16_t amplitude,
                      size_t attack_frames, size_t release_frames)
{
    if (!valid_channels(channels) || !valid_sample_rate(sample_rate)) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (wave != KIRA_WAV_WAVE_TRIANGLE && wave != KIRA_WAV_WAVE_SQUARE) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (amplitude > (uint16_t)INT16_MAX) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (frame_count == 0U) {
        return KIRA_WAV_OK;
    }
    if (out_pcm == NULL) {
        return KIRA_WAV_ERR_ARGS;
    }

    /* Clamp attack/release so they don't exceed total length */
    if (attack_frames > frame_count) {
        attack_frames = frame_count;
    }
    if (release_frames > frame_count) {
        release_frames = frame_count;
    }

    /* 32-bit phase increment: round((freq_hz * 2^32) / sample_rate) */
    uint64_t phase_inc64 = (((uint64_t)freq_hz << 32U) + (uint64_t)(sample_rate / 2U)) /
                           (uint64_t)sample_rate;
    uint32_t phase_inc = (uint32_t)phase_inc64;
    uint32_t phase = 0U;

    for (size_t i = 0U; i < frame_count; ++i) {
        int64_t raw = (freq_hz == 0U)
                          ? 0LL
                          : eval_wave_sample(wave, phase, (int64_t)amplitude);

        /* Apply linear attack and release envelopes (pure integer) */
        if (attack_frames > 0U && i < attack_frames) {
            raw = (raw * (int64_t)i) / (int64_t)attack_frames;
        }
        if (release_frames > 0U && i >= frame_count - release_frames) {
            size_t rem = frame_count - 1U - i;
            raw = (raw * (int64_t)rem) / (int64_t)release_frames;
        }

        int16_t sample = clamp_i16(raw);
        for (uint16_t ch = 0U; ch < channels; ++ch) {
            out_pcm[i * (size_t)channels + (size_t)ch] = sample;
        }

        phase += phase_inc;
    }

    return KIRA_WAV_OK;
}

int kira_wav_gen_ui_chime(int16_t *out_pcm, size_t frame_count,
                          uint32_t sample_rate, uint16_t channels,
                          kira_wav_wave_t wave, uint16_t amplitude)
{
    if (!valid_channels(channels) || !valid_sample_rate(sample_rate)) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (wave != KIRA_WAV_WAVE_TRIANGLE && wave != KIRA_WAV_WAVE_SQUARE) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (amplitude > (uint16_t)INT16_MAX) {
        return KIRA_WAV_ERR_ARGS;
    }
    if (frame_count == 0U) {
        return KIRA_WAV_OK;
    }
    if (out_pcm == NULL) {
        return KIRA_WAV_ERR_ARGS;
    }

    /*
     * Two-note ascending UI chime:
     *   Note 1 (first 40%):  C6 (1046 Hz)
     *   Note 2 (last  60%):  E6 (1318 Hz)
     * Each note gets a short 5% attack and 20% release envelope.
     */
    size_t note1_frames = (frame_count * 2U) / 5U;
    size_t note2_frames = frame_count - note1_frames;

    if (note1_frames > 0U) {
        size_t atk1 = note1_frames / 10U;
        size_t rel1 = note1_frames / 4U;
        int rc = kira_wav_gen_tone(out_pcm, note1_frames, sample_rate, channels,
                                   wave, 1046U, amplitude, atk1, rel1);
        if (rc != KIRA_WAV_OK) {
            return rc;
        }
    }

    if (note2_frames > 0U) {
        size_t atk2 = note2_frames / 12U;
        size_t rel2 = note2_frames / 3U;
        int rc = kira_wav_gen_tone(out_pcm + (note1_frames * (size_t)channels),
                                   note2_frames, sample_rate, channels,
                                   wave, 1318U, amplitude, atk2, rel2);
        if (rc != KIRA_WAV_OK) {
            return rc;
        }
    }

    return KIRA_WAV_OK;
}
