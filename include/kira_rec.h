#ifndef KIRA_REC_H
#define KIRA_REC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.0.0 Delta-RLE Screen Recorder & Frame Streamer
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements lossless XOR-delta + RLE compression and decoding for consecutive
 * 32-bit ARGB (0xAARRGGBB) desktop frames, dirty-bounding-box detection,
 * CRC-32 packet integrity verification, and per-frame / session compression
 * ratio statistics.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_REC_OK                 0
#define KIRA_REC_ERR_ARGS          -1
#define KIRA_REC_ERR_DST_TOO_SMALL -2
#define KIRA_REC_ERR_CORRUPT       -3
#define KIRA_REC_ERR_OVERFLOW      -4
#define KIRA_REC_ERR_DIM_MISMATCH  -5
#define KIRA_REC_ERR_NOMEM         -6

/* Packet format constants */
#define KIRA_REC_MAGIC             0x4B524543U /* "KREC" */
#define KIRA_REC_VERSION           1U
#define KIRA_REC_HEADER_SIZE       40U
#define KIRA_REC_MAX_DIM           16384U
#define KIRA_REC_MAX_PIXELS        (64U * 1024U * 1024U)

/* Packet flags */
#define KIRA_REC_FLAG_KEYFRAME     0x0001U
#define KIRA_REC_FLAG_NO_CHANGE    0x0002U

/* Dirty bounding rectangle in pixel coordinates */
typedef struct {
    uint32_t x;
    uint32_t y;
    uint32_t w;
    uint32_t h;
} kira_rec_rect_t;

/* Decoded packet header metadata */
typedef struct {
    uint32_t        magic;
    uint16_t        version;
    uint16_t        flags;
    uint32_t        width;
    uint32_t        height;
    kira_rec_rect_t dirty_rect;
    uint32_t        payload_bytes;
    uint32_t        crc32;
} kira_rec_header_t;

/* Per-frame compression statistics */
typedef struct {
    uint32_t        width;
    uint32_t        height;
    kira_rec_rect_t dirty_rect;
    uint32_t        changed_pixels;
    size_t          raw_bytes;
    size_t          encoded_bytes;
    double          compression_ratio;
    double          space_savings_pct;
    bool            is_keyframe;
    bool            is_no_change;
} kira_rec_frame_stats_t;

/* Cumulative streaming session statistics */
typedef struct {
    uint64_t total_frames;
    uint64_t keyframes;
    uint64_t delta_frames;
    uint64_t static_frames;
    uint64_t total_raw_bytes;
    uint64_t total_encoded_bytes;
    double   overall_compression_ratio;
    double   avg_dirty_coverage_pct;
} kira_rec_stream_stats_t;

/* Stateful frame streamer / screen recorder session */
typedef struct {
    uint32_t  width;
    uint32_t  height;
    uint32_t  keyframe_interval;
    uint64_t  frame_index;
    uint32_t *prev_frame;
    bool      has_prev;
    uint64_t  total_frames;
    uint64_t  keyframes;
    uint64_t  delta_frames;
    uint64_t  static_frames;
    uint64_t  total_raw_bytes;
    uint64_t  total_encoded_bytes;
    double    dirty_coverage_sum;
} kira_rec_streamer_t;

/*
 * Return the worst-case encoded packet size in bytes for a frame of
 * dimensions (width x height), or 0 if dimensions are invalid or overflow.
 */
size_t kira_rec_max_encoded_size(uint32_t width, uint32_t height);

/*
 * Detect the minimal axis-aligned dirty bounding box between two consecutive
 * ARGB32 frames of dimensions (width x height).
 *
 * If `prev` is NULL, the entire frame is treated as dirty (keyframe).
 * Returns KIRA_REC_OK on success. Sets `*out_has_changes` to true if at least
 * one pixel differs (or `prev == NULL`), and optionally stores the exact count
 * of differing pixels in `*out_changed_pixels` if non-NULL.
 */
int kira_rec_detect_dirty_rect(const uint32_t *prev,
                               const uint32_t *curr,
                               uint32_t width,
                               uint32_t height,
                               kira_rec_rect_t *out_rect,
                               bool *out_has_changes,
                               uint32_t *out_changed_pixels);

/*
 * Encode a consecutive ARGB32 frame using lossless XOR-delta + RLE compression
 * restricted to the detected dirty bounding box.
 *
 * Parameters:
 *   prev      - Previous ARGB32 frame (width * height pixels), or NULL to
 *               encode a standalone keyframe (XOR against 0x00000000).
 *   curr      - Current ARGB32 frame (width * height pixels, non-NULL).
 *   width     - Frame width in pixels (1..KIRA_REC_MAX_DIM).
 *   height    - Frame height in pixels (1..KIRA_REC_MAX_DIM).
 *   dst       - Destination buffer for the encoded packet (non-NULL).
 *   dst_cap   - Capacity of `dst` in bytes.
 *   out_len   - Receives the encoded packet length in bytes (non-NULL).
 *   out_stats - Optional pointer to receive per-frame compression stats.
 *
 * Returns KIRA_REC_OK (0) on success, or a negative KIRA_REC_ERR_* code.
 */
int kira_rec_encode_delta(const uint32_t *prev,
                          const uint32_t *curr,
                          uint32_t width,
                          uint32_t height,
                          uint8_t *dst,
                          size_t dst_cap,
                          size_t *out_len,
                          kira_rec_frame_stats_t *out_stats);

/*
 * Decode an encoded XOR-delta + RLE packet back into an ARGB32 frame.
 * Supports both out-of-place (`out != prev`) and in-place (`out == prev`)
 * reconstruction.
 *
 * Parameters:
 *   prev    - Previous ARGB32 frame (required for delta packets; may be NULL
 *             when decoding a keyframe packet).
 *   src     - Encoded packet buffer (non-NULL).
 *   src_len - Encoded packet length in bytes.
 *   out     - Destination ARGB32 frame buffer (width * height pixels, non-NULL).
 *   width   - Expected frame width in pixels.
 *   height  - Expected frame height in pixels.
 *   out_hdr - Optional pointer to receive the parsed packet header.
 *
 * Returns KIRA_REC_OK (0) on success, or a negative KIRA_REC_ERR_* code.
 */
int kira_rec_decode_delta(const uint32_t *prev,
                          const uint8_t *src,
                          size_t src_len,
                          uint32_t *out,
                          uint32_t width,
                          uint32_t height,
                          kira_rec_header_t *out_hdr);

/*
 * Parse and validate the 40-byte packet header without decoding the payload.
 */
int kira_rec_inspect_header(const uint8_t *src,
                            size_t src_len,
                            kira_rec_header_t *out_hdr);

/*
 * Initialize a stateful frame streamer / screen recorder session.
 * `keyframe_interval` controls periodic keyframes (0 = only first frame is a
 * keyframe; N > 0 = emit a keyframe every N frames).
 */
int kira_rec_streamer_init(kira_rec_streamer_t *s,
                           uint32_t width,
                           uint32_t height,
                           uint32_t keyframe_interval);

/*
 * Release internal buffers owned by a frame streamer session.
 */
void kira_rec_streamer_destroy(kira_rec_streamer_t *s);

/*
 * Push the next ARGB32 desktop frame into the streamer, producing a compressed
 * packet in `dst` and updating internal reference state and session stats.
 */
int kira_rec_streamer_push_frame(kira_rec_streamer_t *s,
                                 const uint32_t *frame,
                                 bool force_keyframe,
                                 uint8_t *dst,
                                 size_t dst_cap,
                                 size_t *out_len,
                                 kira_rec_frame_stats_t *out_stats);

/*
 * Retrieve cumulative session compression statistics.
 */
int kira_rec_streamer_get_stats(const kira_rec_streamer_t *s,
                                kira_rec_stream_stats_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_REC_H */
