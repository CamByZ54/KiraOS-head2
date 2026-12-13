#include "kira_aac_adts.h"

#include <string.h>

/* ISO/IEC 13818-7 / 14496-3 Table 1.18 sampling frequency table (Hz) */
static const uint32_t k_adts_sample_rates[KIRA_ADTS_SAMPLE_RATE_COUNT] = {
    96000u, /* 0 */
    88200u, /* 1 */
    64000u, /* 2 */
    48000u, /* 3 */
    44100u, /* 4 */
    32000u, /* 5 */
    24000u, /* 6 */
    22050u, /* 7 */
    16000u, /* 8 */
    12000u, /* 9 */
    11025u, /* 10 */
    8000u,  /* 11 */
    7350u   /* 12 */
};

/* ISO/IEC 14496-3 channel_configuration (1..7) -> channel count */
static const uint8_t k_adts_channel_counts[8] = {
    0u, /* 0: PCE / invalid for standalone ADTS */
    1u, /* 1: 1.0 mono */
    2u, /* 2: 2.0 stereo */
    3u, /* 3: 3.0 */
    4u, /* 4: 4.0 */
    5u, /* 5: 5.0 */
    6u, /* 6: 5.1 */
    8u  /* 7: 7.1 */
};

uint32_t kira_adts_sample_rate_from_idx(uint8_t sampling_freq_idx) {
    if (sampling_freq_idx >= KIRA_ADTS_SAMPLE_RATE_COUNT) {
        return 0u;
    }
    return k_adts_sample_rates[sampling_freq_idx];
}

int kira_adts_idx_from_sample_rate(uint32_t sample_rate) {
    for (uint8_t i = 0u; i < KIRA_ADTS_SAMPLE_RATE_COUNT; ++i) {
        if (k_adts_sample_rates[i] == sample_rate) {
            return (int)i;
        }
    }
    return -1;
}

uint8_t kira_adts_channels_from_config(uint8_t channel_config) {
    if (channel_config < KIRA_ADTS_MIN_CHANNEL_CONFIG ||
        channel_config > KIRA_ADTS_MAX_CHANNEL_CONFIG) {
        return 0u;
    }
    return k_adts_channel_counts[channel_config];
}

const char *kira_adts_profile_name(uint8_t profile) {
    switch (profile) {
        case KIRA_ADTS_PROFILE_MAIN: return "Main";
        case KIRA_ADTS_PROFILE_LC:   return "LC";
        case KIRA_ADTS_PROFILE_SSR:  return "SSR";
        case KIRA_ADTS_PROFILE_LTP:  return "LTP";
        default:                     return "Unknown";
    }
}

size_t kira_adts_header_size(bool protection_absent) {
    return protection_absent ? KIRA_ADTS_HDR_SIZE_NO_CRC
                             : KIRA_ADTS_HDR_SIZE_WITH_CRC;
}

uint64_t kira_adts_duration_ms(uint64_t frame_count, uint32_t sample_rate) {
    if (sample_rate == 0u || frame_count == 0u) {
        return 0u;
    }
    return (frame_count * (uint64_t)KIRA_ADTS_SAMPLES_PER_BLOCK * 1000ULL) /
           (uint64_t)sample_rate;
}

const char *kira_adts_status_str(kira_adts_status_t status) {
    switch (status) {
        case KIRA_ADTS_OK:                   return "OK";
        case KIRA_ADTS_ERR_INVALID_ARG:      return "INVALID_ARG";
        case KIRA_ADTS_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
        case KIRA_ADTS_ERR_BAD_SYNC:         return "BAD_SYNC";
        case KIRA_ADTS_ERR_BAD_LAYER:        return "BAD_LAYER";
        case KIRA_ADTS_ERR_BAD_SAMPLE_RATE:  return "BAD_SAMPLE_RATE";
        case KIRA_ADTS_ERR_BAD_CHANNEL_CFG:  return "BAD_CHANNEL_CFG";
        case KIRA_ADTS_ERR_BAD_FRAME_LEN:    return "BAD_FRAME_LEN";
        case KIRA_ADTS_ERR_BAD_PROFILE:      return "BAD_PROFILE";
        case KIRA_ADTS_ERR_BAD_RAW_BLOCKS:   return "BAD_RAW_BLOCKS";
        case KIRA_ADTS_ERR_TRUNCATED:        return "TRUNCATED";
        case KIRA_ADTS_ERR_NO_FRAMES:        return "NO_FRAMES";
        default:                             return "UNKNOWN";
    }
}

kira_adts_status_t kira_adts_build_header(
    const kira_adts_header_t *hdr,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written)
{
    if (hdr == NULL || out_buf == NULL) {
        return KIRA_ADTS_ERR_INVALID_ARG;
    }

    if (hdr->mpeg_id > KIRA_ADTS_MPEG2) {
        return KIRA_ADTS_ERR_INVALID_ARG;
    }
    if (hdr->profile > KIRA_ADTS_PROFILE_LTP) {
        return KIRA_ADTS_ERR_BAD_PROFILE;
    }
    if (hdr->sampling_freq_idx >= KIRA_ADTS_SAMPLE_RATE_COUNT) {
        return KIRA_ADTS_ERR_BAD_SAMPLE_RATE;
    }
    if (hdr->channel_config < KIRA_ADTS_MIN_CHANNEL_CONFIG ||
        hdr->channel_config > KIRA_ADTS_MAX_CHANNEL_CONFIG) {
        return KIRA_ADTS_ERR_BAD_CHANNEL_CFG;
    }
    if (hdr->num_raw_blocks > KIRA_ADTS_MAX_RAW_BLOCKS_FIELD) {
        return KIRA_ADTS_ERR_BAD_RAW_BLOCKS;
    }
    if (hdr->buffer_fullness > KIRA_ADTS_MAX_BUFFER_FULLNESS) {
        return KIRA_ADTS_ERR_INVALID_ARG;
    }

    const size_t hdr_size = kira_adts_header_size(hdr->protection_absent);
    if (hdr->frame_length < hdr_size ||
        hdr->frame_length > KIRA_ADTS_MAX_FRAME_LEN) {
        return KIRA_ADTS_ERR_BAD_FRAME_LEN;
    }
    if (out_cap < hdr_size) {
        return KIRA_ADTS_ERR_BUFFER_TOO_SMALL;
    }

    /* Byte 0: syncword[11..4] = 0xFF */
    out_buf[0] = 0xFFu;

    /* Byte 1: syncword[3..0]=0xF | ID(1) | layer(2)=00 | protection_absent(1) */
    out_buf[1] = (uint8_t)(0xF0u |
                           ((hdr->mpeg_id & 0x01u) << 3) |
                           (hdr->protection_absent ? 0x01u : 0x00u));

    /* Byte 2: profile(2) | sampling_freq_idx(4) | private_bit(1) | ch_cfg[2] */
    out_buf[2] = (uint8_t)(((hdr->profile & 0x03u) << 6) |
                           ((hdr->sampling_freq_idx & 0x0Fu) << 2) |
                           (hdr->private_bit ? 0x02u : 0x00u) |
                           ((hdr->channel_config >> 2) & 0x01u));

    /* Byte 3: ch_cfg[1..0] | orig(1) | home(1) | cpy_bit(1) | cpy_start(1) |
     *         frame_length[12..11] */
    out_buf[3] = (uint8_t)(((hdr->channel_config & 0x03u) << 6) |
                           (hdr->original_copy ? 0x20u : 0x00u) |
                           (hdr->home ? 0x10u : 0x00u) |
                           (hdr->copyright_id_bit ? 0x08u : 0x00u) |
                           (hdr->copyright_id_start ? 0x04u : 0x00u) |
                           ((hdr->frame_length >> 11) & 0x03u));

    /* Byte 4: frame_length[10..3] */
    out_buf[4] = (uint8_t)((hdr->frame_length >> 3) & 0xFFu);

    /* Byte 5: frame_length[2..0] | buffer_fullness[10..6] */
    out_buf[5] = (uint8_t)(((hdr->frame_length & 0x07u) << 5) |
                           ((hdr->buffer_fullness >> 6) & 0x1Fu));

    /* Byte 6: buffer_fullness[5..0] | num_raw_blocks(2) */
    out_buf[6] = (uint8_t)(((hdr->buffer_fullness & 0x3Fu) << 2) |
                           (hdr->num_raw_blocks & 0x03u));

    /* Bytes 7..8: optional 16-bit big-endian CRC when protection_absent == 0 */
    if (!hdr->protection_absent) {
        out_buf[7] = (uint8_t)((hdr->crc_check >> 8) & 0xFFu);
        out_buf[8] = (uint8_t)(hdr->crc_check & 0xFFu);
    }

    if (out_written != NULL) {
        *out_written = hdr_size;
    }
    return KIRA_ADTS_OK;
}

kira_adts_status_t kira_adts_parse_header(
    const uint8_t *buf,
    size_t len,
    kira_adts_header_t *out_hdr)
{
    if (buf == NULL || out_hdr == NULL) {
        return KIRA_ADTS_ERR_INVALID_ARG;
    }
    if (len < KIRA_ADTS_HDR_SIZE_NO_CRC) {
        return KIRA_ADTS_ERR_TRUNCATED;
    }

    /* Validate 12-bit syncword 0xFFF */
    const uint16_t syncword = (uint16_t)(((uint16_t)buf[0] << 4) |
                                         ((uint16_t)(buf[1] >> 4) & 0x0Fu));
    if (syncword != KIRA_ADTS_SYNCWORD) {
        return KIRA_ADTS_ERR_BAD_SYNC;
    }

    /* Validate layer == 0 */
    const uint8_t layer = (uint8_t)((buf[1] >> 1) & 0x03u);
    if (layer != 0u) {
        return KIRA_ADTS_ERR_BAD_LAYER;
    }

    const bool protection_absent = (buf[1] & 0x01u) != 0u;
    const uint8_t hdr_size = (uint8_t)kira_adts_header_size(protection_absent);
    if (len < hdr_size) {
        return KIRA_ADTS_ERR_TRUNCATED;
    }

    const uint8_t mpeg_id           = (uint8_t)((buf[1] >> 3) & 0x01u);
    const uint8_t profile           = (uint8_t)((buf[2] >> 6) & 0x03u);
    const uint8_t sampling_freq_idx = (uint8_t)((buf[2] >> 2) & 0x0Fu);
    const bool    private_bit       = (buf[2] & 0x02u) != 0u;
    const uint8_t channel_config    = (uint8_t)(((buf[2] & 0x01u) << 2) |
                                                ((buf[3] >> 6) & 0x03u));
    const bool    original_copy     = (buf[3] & 0x20u) != 0u;
    const bool    home              = (buf[3] & 0x10u) != 0u;
    const bool    copyright_id_bit  = (buf[3] & 0x08u) != 0u;
    const bool    copyright_id_start = (buf[3] & 0x04u) != 0u;

    const uint16_t frame_length =
        (uint16_t)(((uint16_t)(buf[3] & 0x03u) << 11) |
                   ((uint16_t)buf[4] << 3) |
                   ((uint16_t)(buf[5] >> 5) & 0x07u));

    const uint16_t buffer_fullness =
        (uint16_t)(((uint16_t)(buf[5] & 0x1Fu) << 6) |
                   ((uint16_t)(buf[6] >> 2) & 0x3Fu));

    const uint8_t num_raw_blocks = (uint8_t)(buf[6] & 0x03u);

    const uint32_t sample_rate = kira_adts_sample_rate_from_idx(sampling_freq_idx);
    if (sample_rate == 0u) {
        return KIRA_ADTS_ERR_BAD_SAMPLE_RATE;
    }

    const uint8_t channels = kira_adts_channels_from_config(channel_config);
    if (channels == 0u) {
        return KIRA_ADTS_ERR_BAD_CHANNEL_CFG;
    }

    if (frame_length < hdr_size) {
        return KIRA_ADTS_ERR_BAD_FRAME_LEN;
    }

    uint16_t crc_check = 0u;
    if (!protection_absent) {
        crc_check = (uint16_t)(((uint16_t)buf[7] << 8) | (uint16_t)buf[8]);
    }

    out_hdr->mpeg_id            = mpeg_id;
    out_hdr->protection_absent  = protection_absent;
    out_hdr->profile            = profile;
    out_hdr->sampling_freq_idx  = sampling_freq_idx;
    out_hdr->private_bit        = private_bit;
    out_hdr->channel_config     = channel_config;
    out_hdr->original_copy      = original_copy;
    out_hdr->home               = home;
    out_hdr->copyright_id_bit   = copyright_id_bit;
    out_hdr->copyright_id_start = copyright_id_start;
    out_hdr->frame_length       = frame_length;
    out_hdr->buffer_fullness    = buffer_fullness;
    out_hdr->num_raw_blocks     = num_raw_blocks;
    out_hdr->crc_check          = crc_check;
    out_hdr->sample_rate        = sample_rate;
    out_hdr->channels           = channels;
    out_hdr->header_size        = hdr_size;
    out_hdr->payload_size       = (uint16_t)(frame_length - hdr_size);

    return KIRA_ADTS_OK;
}

kira_adts_status_t kira_adts_find_sync(
    const uint8_t *buf,
    size_t len,
    size_t *out_offset,
    kira_adts_header_t *out_hdr)
{
    if (buf == NULL || out_offset == NULL) {
        return KIRA_ADTS_ERR_INVALID_ARG;
    }
    if (len < KIRA_ADTS_HDR_SIZE_NO_CRC) {
        return KIRA_ADTS_ERR_NO_FRAMES;
    }

    kira_adts_header_t candidate;
    for (size_t pos = 0u; pos + KIRA_ADTS_HDR_SIZE_NO_CRC <= len; ++pos) {
        if (buf[pos] != 0xFFu || (buf[pos + 1u] & 0xF0u) != 0xF0u) {
            continue;
        }
        if (kira_adts_parse_header(buf + pos, len - pos, &candidate) != KIRA_ADTS_OK) {
            continue;
        }
        /* Reject candidate if its frame extends past buffer AND another
         * valid frame cannot be confirmed. If it fits exactly or chains
         * to a valid next header, accept immediately. */
        if (pos + candidate.frame_length > len) {
            continue;
        }
        if (pos + candidate.frame_length < len &&
            (len - (pos + candidate.frame_length)) >= KIRA_ADTS_HDR_SIZE_NO_CRC) {
            kira_adts_header_t next_hdr;
            if (kira_adts_parse_header(buf + pos + candidate.frame_length,
                                       len - (pos + candidate.frame_length),
                                       &next_hdr) == KIRA_ADTS_OK) {
                *out_offset = pos;
                if (out_hdr != NULL) {
                    *out_hdr = candidate;
                }
                return KIRA_ADTS_OK;
            }
            /* Only skip false sync if this wasn't at offset 0 or if a later
             * chained sync exists; keep scanning if we're in junk. */
            if (pos > 0u) {
                continue;
            }
        }
        *out_offset = pos;
        if (out_hdr != NULL) {
            *out_hdr = candidate;
        }
        return KIRA_ADTS_OK;
    }

    return KIRA_ADTS_ERR_NO_FRAMES;
}

kira_adts_status_t kira_adts_scan_stream(
    const uint8_t *buf,
    size_t len,
    kira_adts_stream_info_t *out_info)
{
    if (buf == NULL || out_info == NULL) {
        return KIRA_ADTS_ERR_INVALID_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));

    if (len < KIRA_ADTS_HDR_SIZE_NO_CRC) {
        return KIRA_ADTS_ERR_NO_FRAMES;
    }

    size_t pos = 0u;
    uint16_t min_len = UINT16_MAX;
    uint16_t max_len = 0u;
    uint16_t first_len = 0u;

    while (pos < len) {
        if (len - pos < KIRA_ADTS_HDR_SIZE_NO_CRC) {
            /* Trailing bytes too small for a header */
            if (out_info->frame_count > 0u) {
                out_info->skipped_bytes += (len - pos);
                out_info->truncated_tail = true;
            }
            break;
        }

        kira_adts_header_t hdr;
        kira_adts_status_t st = kira_adts_parse_header(buf + pos, len - pos, &hdr);
        if (st != KIRA_ADTS_OK) {
            /* Advance 1 byte to resync */
            ++pos;
            ++out_info->skipped_bytes;
            continue;
        }

        /* Check if frame payload is truncated at end of buffer */
        if (pos + hdr.frame_length > len) {
            if (out_info->frame_count > 0u) {
                out_info->truncated_tail = true;
                break;
            }
            /* Could be a false sync in leading junk; keep searching */
            ++pos;
            ++out_info->skipped_bytes;
            continue;
        }

        /* When resyncing (skipped_bytes > 0 and no frames yet), verify that
         * either this frame reaches EOF or the next bytes also form a valid
         * ADTS header so random 0xFFF bytes in junk don't cause false locks. */
        if (out_info->frame_count == 0u && pos > 0u &&
            pos + hdr.frame_length + KIRA_ADTS_HDR_SIZE_NO_CRC <= len) {
            kira_adts_header_t peek;
            if (kira_adts_parse_header(buf + pos + hdr.frame_length,
                                       len - (pos + hdr.frame_length),
                                       &peek) != KIRA_ADTS_OK) {
                ++pos;
                ++out_info->skipped_bytes;
                continue;
            }
        }

        if (out_info->frame_count == 0u) {
            out_info->first_frame_offset = pos;
            out_info->first_header       = hdr;
            out_info->sample_rate        = hdr.sample_rate;
            out_info->channels           = hdr.channels;
            out_info->profile            = hdr.profile;
            out_info->mpeg_id            = hdr.mpeg_id;
            first_len                    = hdr.frame_length;
        } else if (hdr.frame_length != first_len) {
            out_info->is_vbr = true;
        }

        if (hdr.buffer_fullness == KIRA_ADTS_VBR_FULLNESS) {
            out_info->is_vbr = true;
        }
        if (!hdr.protection_absent) {
            out_info->has_crc_frames = true;
        }
        if (hdr.frame_length < min_len) {
            min_len = hdr.frame_length;
        }
        if (hdr.frame_length > max_len) {
            max_len = hdr.frame_length;
        }

        out_info->frame_count += 1u;
        out_info->total_raw_blocks += (uint64_t)(hdr.num_raw_blocks + 1u);
        out_info->total_frame_bytes += (uint64_t)hdr.frame_length;
        pos += (size_t)hdr.frame_length;
    }

    if (out_info->frame_count == 0u) {
        return KIRA_ADTS_ERR_NO_FRAMES;
    }

    out_info->min_frame_length = min_len;
    out_info->max_frame_length = max_len;
    out_info->total_samples    = out_info->total_raw_blocks *
                                 (uint64_t)KIRA_ADTS_SAMPLES_PER_BLOCK;

    /* Exact audio duration in milliseconds:
     *   For standard 1-block frames: frames * 1024 * 1000 / sample_rate
     *   In general: total_samples * 1000 / sample_rate */
    out_info->duration_ms = (out_info->total_samples * 1000ULL) /
                            (uint64_t)out_info->sample_rate;

    /* Exact average bitrate: (total_bytes * 8 * sample_rate) / total_samples */
    const uint64_t total_bits = out_info->total_frame_bytes * 8ULL;
    const uint64_t bps = (total_bits * (uint64_t)out_info->sample_rate) /
                         out_info->total_samples;
    out_info->avg_bitrate_bps  = (uint32_t)bps;
    out_info->avg_bitrate_kbps = (uint32_t)((bps + 500ULL) / 1000ULL);

    return KIRA_ADTS_OK;
}
