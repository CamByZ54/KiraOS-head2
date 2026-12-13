#ifndef KIRA_AAC_ADTS_H
#define KIRA_AAC_ADTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v3.2.0 — ISO/IEC 13818-7 / 14496-3 AAC ADTS Audio Frame Header
 * (0xFFF Syncword) Scanner, Builder & Stream Duration Calculator
 * All public symbols are prefixed with kira_adts_ / KIRA_ADTS_.
 * ========================================================================= */

#define KIRA_ADTS_SYNCWORD             0x0FFFu
#define KIRA_ADTS_HDR_SIZE_NO_CRC      7u
#define KIRA_ADTS_HDR_SIZE_WITH_CRC    9u
#define KIRA_ADTS_MAX_FRAME_LEN        8191u   /* 13-bit aac_frame_length */
#define KIRA_ADTS_MAX_BUFFER_FULLNESS  0x07FFu /* 11-bit (0x7FF = VBR)    */
#define KIRA_ADTS_VBR_FULLNESS         0x07FFu
#define KIRA_ADTS_SAMPLES_PER_BLOCK    1024u
#define KIRA_ADTS_MAX_RAW_BLOCKS_FIELD 3u      /* 2-bit (0..3 => 1..4)    */
#define KIRA_ADTS_SAMPLE_RATE_COUNT    13u     /* Indices 0..12 valid     */
#define KIRA_ADTS_MIN_CHANNEL_CONFIG   1u
#define KIRA_ADTS_MAX_CHANNEL_CONFIG   7u

typedef enum kira_adts_status {
    KIRA_ADTS_OK                    =  0,
    KIRA_ADTS_ERR_INVALID_ARG       = -1,
    KIRA_ADTS_ERR_BUFFER_TOO_SMALL  = -2,
    KIRA_ADTS_ERR_BAD_SYNC          = -3,
    KIRA_ADTS_ERR_BAD_LAYER         = -4,
    KIRA_ADTS_ERR_BAD_SAMPLE_RATE   = -5,
    KIRA_ADTS_ERR_BAD_CHANNEL_CFG   = -6,
    KIRA_ADTS_ERR_BAD_FRAME_LEN     = -7,
    KIRA_ADTS_ERR_BAD_PROFILE       = -8,
    KIRA_ADTS_ERR_BAD_RAW_BLOCKS    = -9,
    KIRA_ADTS_ERR_TRUNCATED         = -10,
    KIRA_ADTS_ERR_NO_FRAMES         = -11
} kira_adts_status_t;

typedef enum kira_adts_mpeg_id {
    KIRA_ADTS_MPEG4 = 0,
    KIRA_ADTS_MPEG2 = 1
} kira_adts_mpeg_id_t;

/* 2-bit ADTS profile field (ISO/IEC 14496-3 AudioObjectType - 1) */
typedef enum kira_adts_profile {
    KIRA_ADTS_PROFILE_MAIN = 0,
    KIRA_ADTS_PROFILE_LC   = 1,
    KIRA_ADTS_PROFILE_SSR  = 2,
    KIRA_ADTS_PROFILE_LTP  = 3
} kira_adts_profile_t;

/* Decoded / buildable ADTS frame header (7 bytes without CRC, 9 with CRC) */
typedef struct kira_adts_header {
    uint8_t  mpeg_id;            /* 0 = MPEG-4, 1 = MPEG-2                  */
    bool     protection_absent;  /* true = 7B (no CRC), false = 9B (CRC)    */
    uint8_t  profile;            /* 0=Main, 1=LC, 2=SSR, 3=LTP              */
    uint8_t  sampling_freq_idx;  /* 0..12 (96000 Hz .. 7350 Hz)             */
    bool     private_bit;        /* 1-bit private flag                      */
    uint8_t  channel_config;     /* 1..7 (7 maps to 8 channels / 7.1)       */
    bool     original_copy;      /* 1-bit original/copy flag                */
    bool     home;               /* 1-bit home flag                         */
    bool     copyright_id_bit;   /* 1-bit copyright identification bit      */
    bool     copyright_id_start; /* 1-bit copyright identification start    */
    uint16_t frame_length;       /* 13-bit total frame length incl. header  */
    uint16_t buffer_fullness;    /* 11-bit fullness (0x7FF = VBR)           */
    uint8_t  num_raw_blocks;     /* 2-bit (0..3 => 1..4 raw data blocks)    */
    uint16_t crc_check;          /* 16-bit big-endian CRC if !prot_absent   */

    /* Derived convenience fields populated by kira_adts_parse_header() */
    uint32_t sample_rate;        /* Exact sample rate in Hz (96000..7350)   */
    uint8_t  channels;           /* Exact channel count (1..6, or 8)        */
    uint8_t  header_size;        /* 7 (no CRC) or 9 (CRC present)           */
    uint16_t payload_size;       /* frame_length - header_size              */
} kira_adts_header_t;

/* Aggregate statistics returned by kira_adts_scan_stream() */
typedef struct kira_adts_stream_info {
    uint32_t           frame_count;       /* Total complete ADTS frames     */
    uint64_t           total_raw_blocks;  /* Sum of (num_raw_blocks + 1)    */
    uint64_t           total_samples;     /* total_raw_blocks * 1024        */
    uint64_t           total_frame_bytes; /* Sum of valid frame lengths     */
    uint64_t           duration_ms;       /* Exact floor(samples*1000/rate) */
    uint32_t           avg_bitrate_bps;   /* Exact average bitrate in bps   */
    uint32_t           avg_bitrate_kbps;  /* Rounded average bitrate (kbps) */
    uint32_t           sample_rate;       /* Stream sample rate (Hz)        */
    uint8_t            channels;          /* Stream channel count           */
    uint8_t            profile;           /* First frame profile            */
    uint8_t            mpeg_id;           /* First frame MPEG ID            */
    uint16_t           min_frame_length;  /* Shortest frame in stream       */
    uint16_t           max_frame_length;  /* Longest frame in stream        */
    size_t             first_frame_offset;/* Byte offset of first frame     */
    size_t             skipped_bytes;     /* Non-ADTS / resynced bytes      */
    bool               has_crc_frames;    /* Any frame has 9-byte CRC hdr   */
    bool               is_vbr;            /* Varying frame len or 0x7FF     */
    bool               truncated_tail;    /* Trailing incomplete frame seen */
    kira_adts_header_t first_header;      /* Parsed first valid header      */
} kira_adts_stream_info_t;

/* Lookup and helper utilities */
uint32_t    kira_adts_sample_rate_from_idx(uint8_t sampling_freq_idx);
int         kira_adts_idx_from_sample_rate(uint32_t sample_rate);
uint8_t     kira_adts_channels_from_config(uint8_t channel_config);
const char *kira_adts_profile_name(uint8_t profile);
size_t      kira_adts_header_size(bool protection_absent);
uint64_t    kira_adts_duration_ms(uint64_t frame_count, uint32_t sample_rate);
const char *kira_adts_status_str(kira_adts_status_t status);

/* Bit-packed 7-byte (no CRC) and 9-byte (CRC present) header builder */
kira_adts_status_t kira_adts_build_header(
    const kira_adts_header_t *hdr,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written);

/* Bit-packed 7-byte / 9-byte header parser and validator */
kira_adts_status_t kira_adts_parse_header(
    const uint8_t *buf,
    size_t len,
    kira_adts_header_t *out_hdr);

/* Locate the next valid ADTS frame header in an arbitrary byte stream */
kira_adts_status_t kira_adts_find_sync(
    const uint8_t *buf,
    size_t len,
    size_t *out_offset,
    kira_adts_header_t *out_hdr);

/* Scan a multi-frame ADTS stream for frame count, bitrate, and duration */
kira_adts_status_t kira_adts_scan_stream(
    const uint8_t *buf,
    size_t len,
    kira_adts_stream_info_t *out_info);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_AAC_ADTS_H */
