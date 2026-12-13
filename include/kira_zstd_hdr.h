#ifndef KIRA_ZSTD_HDR_H
#define KIRA_ZSTD_HDR_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.3.0 RFC 8878 Zstandard (.zst) Frame Header, Window-Size,
 * Content-Size & Skippable-Frame Inspector and Synthetic Frame Builder.
 *
 * Pure C11, 100% self-contained, zero external libraries.
 * All public symbols are prefixed with kira_zstd_ / KIRA_ZSTD_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_ZSTD_OK                0
#define KIRA_ZSTD_ERR_ARGS         -1
#define KIRA_ZSTD_ERR_TRUNCATED    -2
#define KIRA_ZSTD_ERR_BAD_MAGIC    -3
#define KIRA_ZSTD_ERR_RESERVED     -4
#define KIRA_ZSTD_ERR_CORRUPT_BLK  -5
#define KIRA_ZSTD_ERR_OVERFLOW     -6
#define KIRA_ZSTD_ERR_DST_SMALL    -7
#define KIRA_ZSTD_ERR_WINDOW_LIMIT -8
#define KIRA_ZSTD_ERR_BLOCK_LIMIT  -9
#define KIRA_ZSTD_ERR_RLE_BOMB     -10

/* RFC 8878 frame magic numbers (little-endian on wire) */
#define KIRA_ZSTD_MAGIC                0xFD2FB528U
#define KIRA_ZSTD_SKIPPABLE_MAGIC_BASE 0x184D2A50U
#define KIRA_ZSTD_SKIPPABLE_MAGIC_MASK 0xFFFFFFF0U
#define KIRA_ZSTD_SKIPPABLE_MAGIC_MAX  0x184D2A5FU

/* RFC 8878 structural limits & bomb-hardening defaults */
#define KIRA_ZSTD_MIN_HEADER_SIZE         6U      /* 4 magic + 1 FHD + 1 WD/FCS */
#define KIRA_ZSTD_MAX_HEADER_SIZE         18U     /* 4 magic + 1 FHD + 1 WD + 4 DID + 8 FCS */
#define KIRA_ZSTD_SKIPPABLE_HDR_SZ        8U      /* 4 magic + 4 frame_size */
#define KIRA_ZSTD_BLOCK_HDR_SIZE          3U      /* 24-bit LE block header */
#define KIRA_ZSTD_CHECKSUM_SIZE           4U      /* 32-bit LE XXH64 low bits */
#define KIRA_ZSTD_MAX_BLOCK_SIZE          131072U /* 128 KiB per RFC 8878 Section 3.1.1.2.3 */
#define KIRA_ZSTD_FCS_2BYTE_OFFSET        256ULL  /* RFC 8878 Section 3.1.1.1.4 */
#define KIRA_ZSTD_DEFAULT_MAX_WINDOW_SIZE (128ULL * 1024ULL * 1024ULL) /* 128 MiB hard cap */
#define KIRA_ZSTD_DEFAULT_MAX_RLE_RATIO   1024U   /* Default max RLE expanded:wire ratio */

typedef enum {
    KIRA_ZSTD_FRAME_STANDARD  = 0,
    KIRA_ZSTD_FRAME_SKIPPABLE = 1
} kira_zstd_frame_kind_t;

typedef enum {
    KIRA_ZSTD_BLOCK_RAW        = 0,
    KIRA_ZSTD_BLOCK_RLE        = 1,
    KIRA_ZSTD_BLOCK_COMPRESSED = 2,
    KIRA_ZSTD_BLOCK_RESERVED   = 3
} kira_zstd_block_type_t;

/* Parsed RFC 8878 standard Zstandard frame header */
typedef struct {
    uint32_t magic;
    uint8_t  fhd;                   /* Raw Frame_Header_Descriptor byte */
    uint8_t  fcs_flag;              /* Bits 7..6: Frame_Content_Size_Flag (0..3) */
    uint8_t  single_segment;        /* Bit 5: Single_Segment_Flag (0..1) */
    uint8_t  unused_bit;            /* Bit 4: Unused_bit (0..1) */
    uint8_t  content_checksum;      /* Bit 2: Content_Checksum_Flag (0..1) */
    uint8_t  dict_id_flag;          /* Bits 1..0: Dictionary_ID_Flag (0..3) */
    uint8_t  has_window_descriptor; /* 1 when single_segment == 0 */
    uint8_t  window_descriptor;     /* Raw Window_Descriptor byte (0 if omitted) */
    uint8_t  window_exponent;       /* Bits 7..3 of Window_Descriptor (0..31) */
    uint8_t  window_mantissa;       /* Bits 2..0 of Window_Descriptor (0..7) */
    uint64_t window_size;           /* Decoded window size (or content_size if single_segment) */
    uint8_t  dict_id_size;          /* 0, 1, 2, or 4 bytes */
    uint32_t dict_id;               /* Decoded Dictionary_ID (0 if absent) */
    uint8_t  fcs_field_size;        /* 0, 1, 2, 4, or 8 bytes */
    uint8_t  has_content_size;      /* 1 if Frame_Content_Size is present */
    uint64_t content_size;          /* Decoded Frame_Content_Size (0 if unknown) */
    size_t   header_size;           /* Total bytes including 4-byte magic (6..18) */
} kira_zstd_header_t;

/* Parsed RFC 8878 skippable frame header */
typedef struct {
    uint32_t magic;            /* 0x184D2A50..0x184D2A5F */
    uint8_t  variant;          /* Low nibble 0..15 */
    uint32_t payload_size;     /* Frame_Size (User_Data length) */
    size_t   total_frame_size; /* 8 + payload_size */
} kira_zstd_skippable_t;

/* Parsed RFC 8878 3-byte data block header */
typedef struct {
    uint8_t                last_block;
    kira_zstd_block_type_t block_type;
    uint32_t               block_size;        /* 21-bit Block_Size field */
    size_t                 wire_payload_size; /* 1 for RLE, block_size for Raw/Compressed */
} kira_zstd_block_header_t;

/* Per-frame inspection record produced by stream/frame scanning */
typedef struct {
    kira_zstd_frame_kind_t kind;
    size_t                 offset;      /* Byte offset from start of stream */
    size_t                 frame_size;  /* Total bytes of this frame on wire */
    size_t                 block_count; /* Number of data blocks (standard frames only) */
    kira_zstd_header_t     header;      /* Valid when kind == KIRA_ZSTD_FRAME_STANDARD */
    kira_zstd_skippable_t  skippable;   /* Valid when kind == KIRA_ZSTD_FRAME_SKIPPABLE */
} kira_zstd_frame_info_t;

/* Aggregate summary produced by kira_zstd_scan_stream() */
typedef struct {
    size_t   total_frames;
    size_t   zstd_frames;
    size_t   skippable_frames;
    size_t   total_blocks;
    size_t   checksummed_frames;
    size_t   dict_frames;
    size_t   total_compressed_bytes;
    uint64_t total_skippable_payload_bytes;
    uint64_t total_content_size;
    uint8_t  all_content_sizes_known; /* 1 if every standard frame declared FCS */
    uint64_t max_window_size;
} kira_zstd_stream_summary_t;

/* Safety bounds for kira_zstd_scan_stream_bounded() */
typedef struct {
    uint64_t max_window_size;  /* Configurable cap <= 128 MiB (0 or >128 MiB => 128 MiB) */
    uint32_t max_rle_ratio;    /* Max RLE expanded_bytes / zstd_wire_bytes (0 => default 1024) */
    uint64_t max_rle_bytes;    /* Optional hard cap on total RLE expanded bytes (0 => unlimited) */
    uint64_t max_content_size; /* Optional hard cap on declared total_content_size (0 => unlimited) */
} kira_zstd_scan_limits_t;

/* Options for synthetic RFC 8878 standard Zstandard frame / header builder */
typedef struct {
    uint8_t  single_segment;           /* 0 or 1 */
    uint8_t  content_checksum;         /* 0 or 1 */
    uint8_t  has_content_size;         /* 0 or 1 (always treated as 1 if single_segment) */
    uint64_t content_size;             /* Uncompressed content size */
    uint8_t  use_explicit_window_desc; /* 1: use window_descriptor verbatim; 0: encode window_size */
    uint8_t  window_descriptor;        /* Raw Window_Descriptor byte */
    uint64_t window_size;              /* Desired window size (0 defaults to 128 KiB) */
    uint8_t  dict_id_size;             /* 0 (auto if dict_id!=0), 1, 2, or 4 */
    uint32_t dict_id;                  /* Dictionary ID */
    uint32_t checksum_value;           /* 32-bit LE checksum written if content_checksum == 1 */
} kira_zstd_build_opts_t;

/* Magic classification helpers */
int kira_zstd_is_standard_magic(uint32_t magic);
int kira_zstd_is_skippable_magic(uint32_t magic);

/* Exact RFC 8878 Window_Descriptor codec */
uint64_t kira_zstd_decode_window_descriptor(uint8_t wd);
uint8_t  kira_zstd_encode_window_descriptor(uint64_t target_window_size);

/* Header & block parsers */
int kira_zstd_parse_header(const uint8_t *buf, size_t len, kira_zstd_header_t *out);
int kira_zstd_parse_skippable(const uint8_t *buf, size_t len, kira_zstd_skippable_t *out);
int kira_zstd_parse_block_header(const uint8_t *buf, size_t len, kira_zstd_block_header_t *out);

/* Single-frame and multi-frame concatenated stream scanners */
int kira_zstd_scan_frame(const uint8_t *buf, size_t len, kira_zstd_frame_info_t *out);
int kira_zstd_scan_stream(const uint8_t *buf, size_t len,
                          kira_zstd_stream_summary_t *summary,
                          kira_zstd_frame_info_t *frames_out,
                          size_t max_frames);

/*
 * Bounded multi-frame stream scanner with RFC 8878 & RLE bomb hardening.
 *
 * Enforces:
 *   - Frame window_size <= min(limits->max_window_size, 128 MiB)
 *     (returns KIRA_ZSTD_ERR_WINDOW_LIMIT).
 *   - Block block_size <= min(frame.window_size, 128 KiB)
 *     (returns KIRA_ZSTD_ERR_BLOCK_LIMIT).
 *   - RLE expansion ratio <= max_rle_ratio (and optional max_rle_bytes /
 *     max_content_size caps; returns KIRA_ZSTD_ERR_RLE_BOMB).
 *
 * Passing `limits == NULL` applies KIRA_ZSTD_DEFAULT_MAX_WINDOW_SIZE (128 MiB)
 * and KIRA_ZSTD_DEFAULT_MAX_RLE_RATIO (1024).
 */
int kira_zstd_scan_stream_bounded(const uint8_t *buf, size_t len,
                                  const kira_zstd_scan_limits_t *limits,
                                  kira_zstd_stream_summary_t *summary,
                                  kira_zstd_frame_info_t *frames_out,
                                  size_t max_frames);

/* Synthetic RFC 8878 frame & header builders */
int kira_zstd_build_header(const kira_zstd_build_opts_t *opts,
                           uint8_t *dst, size_t dst_cap, size_t *out_len);
int kira_zstd_build_raw_frame(const kira_zstd_build_opts_t *opts,
                              const uint8_t *payload, size_t payload_len,
                              uint8_t *dst, size_t dst_cap, size_t *out_len);
int kira_zstd_build_rle_frame(const kira_zstd_build_opts_t *opts,
                              uint8_t byte_val, size_t repeat_len,
                              uint8_t *dst, size_t dst_cap, size_t *out_len);
int kira_zstd_build_skippable_frame(uint8_t variant,
                                    const uint8_t *payload, uint32_t payload_len,
                                    uint8_t *dst, size_t dst_cap, size_t *out_len);

/* Human-readable error string */
const char *kira_zstd_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ZSTD_HDR_H */
