#ifndef KIRA_OPUS_OGG_H
#define KIRA_OPUS_OGG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v2.5.0 — RFC 3533 Ogg Page Framing & RFC 7845 Opus Container Codec
 * All public symbols are prefixed with kira_ogg_ / KIRA_OGG_.
 * ========================================================================= */

#define KIRA_OGG_CRC32_POLY         0x04C11DB7u
#define KIRA_OGG_PAGE_HEADER_SIZE   27u
#define KIRA_OGG_MAX_SEGMENTS       255u
#define KIRA_OGG_MAX_PAGE_PAYLOAD   (255u * 255u)
#define KIRA_OGG_MAX_PAGE_SIZE      (KIRA_OGG_PAGE_HEADER_SIZE + KIRA_OGG_MAX_SEGMENTS + KIRA_OGG_MAX_PAGE_PAYLOAD)

/* Ogg page header_type flags (RFC 3533 Section 6) */
#define KIRA_OGG_FLAG_NONE          0x00u
#define KIRA_OGG_FLAG_CONT          0x01u /* Fresh packet is continued from previous page */
#define KIRA_OGG_FLAG_BOS           0x02u /* Beginning of logical bitstream */
#define KIRA_OGG_FLAG_EOS           0x04u /* End of logical bitstream */
#define KIRA_OGG_FLAG_VALID_MASK    0x07u

/* RFC 7845 OpusHead / OpusTags constants */
#define KIRA_OGG_OPUS_HEAD_MIN_SIZE 19u
#define KIRA_OGG_OPUS_HEAD_VERSION  1u
#define KIRA_OGG_OPUS_MAX_CHANNELS  255u
#define KIRA_OGG_OPUS_SAMPLE_RATE   48000u
#define KIRA_OGG_MAX_COMMENTS       64u

typedef enum kira_ogg_status {
    KIRA_OGG_OK                  =  0,
    KIRA_OGG_ERR_INVALID_ARG     = -1,
    KIRA_OGG_ERR_BUFFER_TOO_SMALL = -2,
    KIRA_OGG_ERR_BAD_MAGIC       = -3,
    KIRA_OGG_ERR_BAD_VERSION     = -4,
    KIRA_OGG_ERR_BAD_CRC         = -5,
    KIRA_OGG_ERR_TRUNCATED       = -6,
    KIRA_OGG_ERR_BAD_HEADER      = -7,
    KIRA_OGG_ERR_TOO_LARGE       = -8,
    KIRA_OGG_ERR_NOT_FOUND       = -9
} kira_ogg_status_t;

/* Parsed or constructed RFC 3533 Ogg page */
typedef struct kira_ogg_page {
    uint8_t        version;                           /* Must be 0 */
    uint8_t        header_type;                       /* KIRA_OGG_FLAG_* bitmask */
    int64_t        granule_position;                  /* -1 if no packet ends on page */
    uint32_t       serial_number;                     /* Logical bitstream serial */
    uint32_t       page_sequence;                     /* Monotonic page counter */
    uint32_t       crc_checksum;                      /* Stored/computed Ogg CRC32 */
    uint8_t        segment_count;                     /* Number of lacing entries (0..255) */
    uint8_t        segment_table[KIRA_OGG_MAX_SEGMENTS];
    const uint8_t *payload;                           /* Points into caller's buffer */
    size_t         payload_len;                       /* Sum of segment_table[0..segment_count-1] */
    size_t         page_size;                         /* 27 + segment_count + payload_len */
} kira_ogg_page_t;

/* Parsed or constructed RFC 7845 OpusHead identification header */
typedef struct kira_ogg_opus_head {
    uint8_t  version;                                 /* Must be 1 */
    uint8_t  channel_count;                           /* 1..255 */
    uint16_t pre_skip;                                /* Samples at 48 kHz to discard */
    uint32_t input_sample_rate;                       /* Original input Hz (0 = unspecified) */
    int16_t  output_gain_q78;                         /* Signed Q7.8 dB gain */
    uint8_t  mapping_family;                          /* 0 = mono/stereo RTP, >0 = channel map */
    uint8_t  stream_count;                            /* Valid when mapping_family != 0 */
    uint8_t  coupled_count;                           /* Valid when mapping_family != 0 */
    uint8_t  channel_mapping[KIRA_OGG_OPUS_MAX_CHANNELS];
} kira_ogg_opus_head_t;

/* Single RFC 7845 OpusTags user comment view (non-owning pointers into packet buffer) */
typedef struct kira_ogg_opus_comment {
    const char *raw;                                  /* Full "KEY=VALUE" string (not NUL-terminated) */
    size_t      raw_len;
    const char *key;                                  /* Slice before '=' (NULL if no '=') */
    size_t      key_len;
    const char *value;                                /* Slice after '=' (NULL if no '=') */
    size_t      value_len;
} kira_ogg_opus_comment_t;

/* Parsed RFC 7845 OpusTags comment header (zero-allocation view into packet buffer) */
typedef struct kira_ogg_opus_tags {
    const char              *vendor;                  /* UTF-8 vendor string (not NUL-terminated) */
    size_t                   vendor_len;
    uint32_t                 total_comment_count;     /* Total comments declared in packet */
    uint32_t                 parsed_comment_count;    /* Number populated in comments[] */
    kira_ogg_opus_comment_t  comments[KIRA_OGG_MAX_COMMENTS];
} kira_ogg_opus_tags_t;

/* -------------------------------------------------------------------------
 * Error Strings
 * ------------------------------------------------------------------------- */
const char *kira_ogg_strerror(kira_ogg_status_t status);

/* -------------------------------------------------------------------------
 * RFC 3533 Ogg CRC32 (poly 0x04C11DB7, MSB-first, init 0, final XOR 0)
 * ------------------------------------------------------------------------- */
uint32_t kira_ogg_crc32_update(uint32_t crc, const uint8_t *data, size_t len);
uint32_t kira_ogg_crc32(const uint8_t *data, size_t len);

/* -------------------------------------------------------------------------
 * RFC 3533 Ogg Page Builder & Parser
 * ------------------------------------------------------------------------- */

/* Build lacing table for a single packet of length packet_len. */
kira_ogg_status_t kira_ogg_lace_packet(size_t packet_len,
                                       uint8_t *seg_table,
                                       size_t seg_cap,
                                       uint8_t *out_seg_count);

/* Build an Ogg page containing a single packet (auto-laced) with computed CRC32. */
kira_ogg_status_t kira_ogg_page_build(uint8_t header_type,
                                      int64_t granule_position,
                                      uint32_t serial_number,
                                      uint32_t page_sequence,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      uint8_t *out_buf,
                                      size_t out_cap,
                                      size_t *out_written);

/* Build an Ogg page with an explicit segment lacing table (supports multi-packet pages). */
kira_ogg_status_t kira_ogg_page_build_raw(uint8_t header_type,
                                          int64_t granule_position,
                                          uint32_t serial_number,
                                          uint32_t page_sequence,
                                          const uint8_t *segment_table,
                                          uint8_t segment_count,
                                          const uint8_t *payload,
                                          size_t payload_len,
                                          uint8_t *out_buf,
                                          size_t out_cap,
                                          size_t *out_written);

/* Parse and CRC-verify a single Ogg page starting at buf[0]. */
kira_ogg_status_t kira_ogg_page_parse(const uint8_t *buf,
                                      size_t buf_len,
                                      kira_ogg_page_t *out_page,
                                      size_t *out_consumed);

/* Find the first "OggS" capture pattern in buf[0..buf_len). */
kira_ogg_status_t kira_ogg_page_find_sync(const uint8_t *buf,
                                          size_t buf_len,
                                          size_t *out_offset);

/* Count the number of packet spans (completed or trailing-continued) in a page. */
size_t kira_ogg_page_packet_count(const kira_ogg_page_t *page);

/* Extract the packet_idx-th packet span from a parsed Ogg page. */
kira_ogg_status_t kira_ogg_page_get_packet(const kira_ogg_page_t *page,
                                           size_t packet_idx,
                                           const uint8_t **out_data,
                                           size_t *out_len,
                                           bool *out_continues_next);

/* -------------------------------------------------------------------------
 * RFC 7845 OpusHead Identification Header Parser & Builder
 * ------------------------------------------------------------------------- */
kira_ogg_status_t kira_ogg_opus_head_parse(const uint8_t *data,
                                           size_t len,
                                           kira_ogg_opus_head_t *out_head);

kira_ogg_status_t kira_ogg_opus_head_build(const kira_ogg_opus_head_t *head,
                                           uint8_t *out_buf,
                                           size_t out_cap,
                                           size_t *out_written);

/* Convert signed Q7.8 output_gain to decibels. */
double kira_ogg_opus_gain_db(int16_t output_gain_q78);

/* -------------------------------------------------------------------------
 * RFC 7845 OpusTags Comment Header Parser & Builder
 * ------------------------------------------------------------------------- */
kira_ogg_status_t kira_ogg_opus_tags_parse(const uint8_t *data,
                                           size_t len,
                                           kira_ogg_opus_tags_t *out_tags);

/* Case-insensitive ASCII key lookup (e.g. "TITLE", "ARTIST"). */
kira_ogg_status_t kira_ogg_opus_tags_find(const kira_ogg_opus_tags_t *tags,
                                          const char *key,
                                          const char **out_value,
                                          size_t *out_value_len);

/* Build an RFC 7845 OpusTags packet from a NUL-terminated vendor & comment array. */
kira_ogg_status_t kira_ogg_opus_tags_build(const char *vendor,
                                           const char *const *comments,
                                           uint32_t comment_count,
                                           uint8_t *out_buf,
                                           size_t out_cap,
                                           size_t *out_written);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_OPUS_OGG_H */
