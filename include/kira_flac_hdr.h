#ifndef KIRA_FLAC_HDR_H
#define KIRA_FLAC_HDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v2.8.0 — RFC 9639 Lossless FLAC (fLaC) STREAMINFO &
 * VORBIS_COMMENT Metadata Block Inspector / Builder
 * All public symbols are prefixed with kira_flac_ / KIRA_FLAC_.
 * ========================================================================= */

#define KIRA_FLAC_MAGIC               "fLaC"
#define KIRA_FLAC_MAGIC_SIZE          4u
#define KIRA_FLAC_BLOCK_HDR_SIZE      4u
#define KIRA_FLAC_STREAMINFO_SIZE     34u
#define KIRA_FLAC_MD5_SIZE            16u
#define KIRA_FLAC_MAX_BLOCK_LEN       0x00FFFFFFu

#define KIRA_FLAC_MIN_BLOCKSIZE       16u
#define KIRA_FLAC_MAX_BLOCKSIZE       65535u
#define KIRA_FLAC_MAX_FRAMESIZE       0x00FFFFFFu
#define KIRA_FLAC_MAX_SAMPLE_RATE     655350u
#define KIRA_FLAC_MIN_CHANNELS        1u
#define KIRA_FLAC_MAX_CHANNELS        8u
#define KIRA_FLAC_MIN_BPS             4u
#define KIRA_FLAC_MAX_BPS             32u
#define KIRA_FLAC_MAX_TOTAL_SAMPLES   0x0000000FFFFFFFFFULL

#define KIRA_FLAC_MAX_VENDOR_LEN      256u
#define KIRA_FLAC_MAX_TAG_LEN         256u

typedef enum kira_flac_status {
    KIRA_FLAC_OK                     =  0,
    KIRA_FLAC_ERR_INVALID_ARG        = -1,
    KIRA_FLAC_ERR_BUFFER_TOO_SMALL   = -2,
    KIRA_FLAC_ERR_BAD_MAGIC          = -3,
    KIRA_FLAC_ERR_TRUNCATED          = -4,
    KIRA_FLAC_ERR_BAD_BLOCK_TYPE     = -5,
    KIRA_FLAC_ERR_BAD_STREAMINFO     = -6,
    KIRA_FLAC_ERR_BAD_VORBIS_COMMENT = -7,
    KIRA_FLAC_ERR_NOT_FOUND          = -8,
    KIRA_FLAC_ERR_TOO_LARGE          = -9,
    KIRA_FLAC_ERR_NO_STREAMINFO      = -10
} kira_flac_status_t;

typedef enum kira_flac_block_type {
    KIRA_FLAC_BLOCK_STREAMINFO     = 0,
    KIRA_FLAC_BLOCK_PADDING        = 1,
    KIRA_FLAC_BLOCK_APPLICATION    = 2,
    KIRA_FLAC_BLOCK_SEEKTABLE      = 3,
    KIRA_FLAC_BLOCK_VORBIS_COMMENT = 4,
    KIRA_FLAC_BLOCK_CUESHEET       = 5,
    KIRA_FLAC_BLOCK_PICTURE        = 6,
    KIRA_FLAC_BLOCK_INVALID        = 127
} kira_flac_block_type_t;

/* 4-byte FLAC metadata block header:
 *   bit 7:       last_block
 *   bits 6..0:   block_type (0..126; 127 is invalid)
 *   bytes 1..3:  24-bit big-endian payload length
 */
typedef struct kira_flac_block_hdr {
    bool     last_block;
    uint8_t  block_type;
    uint32_t length;
} kira_flac_block_hdr_t;

/* A metadata block yielded by the header walker */
typedef struct kira_flac_block {
    kira_flac_block_hdr_t hdr;
    size_t                offset; /* Byte offset of the 4-byte block header */
    const uint8_t        *data;   /* Pointer to block payload inside stream */
} kira_flac_block_t;

/* Streaming walker over FLAC metadata blocks after the 4-byte "fLaC" magic */
typedef struct kira_flac_walker {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
    bool           done;
    uint32_t       block_index;
} kira_flac_walker_t;

/* Exact 34-byte FLAC STREAMINFO (metadata block type 0) */
typedef struct kira_flac_streaminfo {
    uint16_t min_blocksize;
    uint16_t max_blocksize;
    uint32_t min_framesize;   /* 24-bit unsigned (0 = unknown) */
    uint32_t max_framesize;   /* 24-bit unsigned (0 = unknown) */
    uint32_t sample_rate;     /* 20-bit unsigned Hz (1..655350) */
    uint8_t  channels;        /* 1..8 (stored as channels - 1 in 3 bits) */
    uint8_t  bits_per_sample; /* 4..32 (stored as bps - 1 in 5 bits) */
    uint64_t total_samples;   /* 36-bit unsigned (0 = unknown) */
    uint64_t duration_ms;     /* Exact floor(total_samples * 1000 / sample_rate) */
    uint8_t  md5[KIRA_FLAC_MD5_SIZE];
} kira_flac_streaminfo_t;

/* Decoded VORBIS_COMMENT (metadata block type 4, little-endian lengths) */
typedef struct kira_flac_vorbis_comment {
    char     vendor[KIRA_FLAC_MAX_VENDOR_LEN];
    uint32_t vendor_len;    /* Original wire length of vendor string */
    uint32_t comment_count; /* Total user comment entries in block */
    char     title[KIRA_FLAC_MAX_TAG_LEN];
    char     artist[KIRA_FLAC_MAX_TAG_LEN];
    char     album[KIRA_FLAC_MAX_TAG_LEN];
    bool     has_title;
    bool     has_artist;
    bool     has_album;
} kira_flac_vorbis_comment_t;

/* Key/value pair used when building a VORBIS_COMMENT block */
typedef struct kira_flac_tag_kv {
    const char *key;
    const char *value;
} kira_flac_tag_kv_t;

/* Combined inspection summary of a FLAC stream header */
typedef struct kira_flac_metadata {
    kira_flac_streaminfo_t     streaminfo;
    bool                       has_streaminfo;
    kira_flac_vorbis_comment_t vorbis_comment;
    bool                       has_vorbis_comment;
    uint32_t                   block_count;
    size_t                     audio_frames_offset;
} kira_flac_metadata_t;

/* Diagnostics */
const char *kira_flac_status_str(kira_flac_status_t status);
const char *kira_flac_block_type_str(uint8_t block_type);

/* Magic & 4-byte metadata block header */
bool kira_flac_check_magic(const uint8_t *buf, size_t len);
kira_flac_status_t kira_flac_parse_block_hdr(const uint8_t *buf, size_t len,
                                             kira_flac_block_hdr_t *out);
kira_flac_status_t kira_flac_encode_block_hdr(const kira_flac_block_hdr_t *hdr,
                                              uint8_t out[KIRA_FLAC_BLOCK_HDR_SIZE]);

/* Metadata block walker */
kira_flac_status_t kira_flac_walker_init(kira_flac_walker_t *walker,
                                         const uint8_t *buf, size_t len);
/* Returns KIRA_FLAC_OK for each block, or KIRA_FLAC_ERR_NOT_FOUND after last_block. */
kira_flac_status_t kira_flac_walker_next(kira_flac_walker_t *walker,
                                         kira_flac_block_t *out_block);

/* STREAMINFO (block type 0) */
uint64_t kira_flac_compute_duration_ms(uint64_t total_samples, uint32_t sample_rate);
kira_flac_status_t kira_flac_decode_streaminfo(const uint8_t *buf, size_t len,
                                               kira_flac_streaminfo_t *out);
kira_flac_status_t kira_flac_encode_streaminfo(const kira_flac_streaminfo_t *info,
                                               uint8_t out[KIRA_FLAC_STREAMINFO_SIZE]);

/* VORBIS_COMMENT (block type 4) */
kira_flac_status_t kira_flac_decode_vorbis_comment(const uint8_t *buf, size_t len,
                                                   kira_flac_vorbis_comment_t *out);
kira_flac_status_t kira_flac_vorbis_find_tag(const uint8_t *buf, size_t len,
                                             const char *key,
                                             char *out_val, size_t out_val_cap,
                                             size_t *out_val_len);
kira_flac_status_t kira_flac_encode_vorbis_comment(const char *vendor,
                                                   const kira_flac_tag_kv_t *tags,
                                                   size_t tag_count,
                                                   uint8_t *out, size_t out_cap,
                                                   size_t *out_len);

/* Full FLAC header builder & inspector */
kira_flac_status_t kira_flac_build_header(const kira_flac_streaminfo_t *info,
                                          const char *vendor,
                                          const kira_flac_tag_kv_t *tags,
                                          size_t tag_count,
                                          uint32_t padding_len,
                                          uint8_t *out, size_t out_cap,
                                          size_t *out_len);
kira_flac_status_t kira_flac_inspect_stream(const uint8_t *buf, size_t len,
                                            kira_flac_metadata_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FLAC_HDR_H */
