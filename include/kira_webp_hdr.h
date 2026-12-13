#ifndef KIRA_WEBP_HDR_H
#define KIRA_WEBP_HDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.6.0 Native Pure-C11 RIFF WebP (VP8, VP8L, VP8X)
 * Image Header & Feature Inspector / Synthetic Builder.
 *
 * Implements RFC 9649 (WebP Container & Lossless Bitstream) and
 * RFC 6386 (VP8 Keyframe Header) validation and inspection with
 * zero external dependencies.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Container & bitstream specification constants */
#define KIRA_WEBP_RIFF_HDR_LEN     12U
#define KIRA_WEBP_CHUNK_HDR_LEN    8U
#define KIRA_WEBP_MIN_FILE_LEN     (KIRA_WEBP_RIFF_HDR_LEN + KIRA_WEBP_CHUNK_HDR_LEN)

#define KIRA_WEBP_VP8_HDR_LEN      10U
#define KIRA_WEBP_VP8_MAX_DIM      16383U      /* 14-bit width / height (1..16383) */
#define KIRA_WEBP_VP8_MAX_PART0    0x7FFFFU    /* 19-bit first partition size */

#define KIRA_WEBP_VP8L_HDR_LEN     5U
#define KIRA_WEBP_VP8L_SIG         0x2FU
#define KIRA_WEBP_VP8L_MAX_DIM     16384U      /* 14-bit (dim - 1) => 1..16384 */

#define KIRA_WEBP_VP8X_HDR_LEN     10U
#define KIRA_WEBP_VP8X_MAX_DIM     16777216U   /* 24-bit (dim - 1) => 1..16777216 */

/* VP8X feature flag bits (wire byte 0 of VP8X payload) */
#define KIRA_WEBP_FLAG_ICC         0x20U
#define KIRA_WEBP_FLAG_ALPHA       0x10U
#define KIRA_WEBP_FLAG_EXIF        0x08U
#define KIRA_WEBP_FLAG_XMP         0x04U
#define KIRA_WEBP_FLAG_ANIM        0x02U
#define KIRA_WEBP_FLAG_VALID_MASK  0x3EU

typedef enum kira_webp_status {
    KIRA_WEBP_OK                   =  0,
    KIRA_WEBP_ERR_ARGS             = -1,
    KIRA_WEBP_ERR_TRUNCATED        = -2,
    KIRA_WEBP_ERR_BAD_RIFF         = -3,
    KIRA_WEBP_ERR_BAD_CHUNK        = -4,
    KIRA_WEBP_ERR_BAD_VP8          = -5,
    KIRA_WEBP_ERR_BAD_VP8L         = -6,
    KIRA_WEBP_ERR_BAD_VP8X         = -7,
    KIRA_WEBP_ERR_BUFFER_TOO_SMALL = -8,
    KIRA_WEBP_ERR_INVALID_DIMS     = -9
} kira_webp_status_t;

typedef enum kira_webp_format {
    KIRA_WEBP_FMT_UNKNOWN = 0,
    KIRA_WEBP_FMT_VP8     = 1,
    KIRA_WEBP_FMT_VP8L    = 2,
    KIRA_WEBP_FMT_VP8X    = 3
} kira_webp_format_t;

typedef struct kira_webp_info {
    kira_webp_format_t format;
    uint32_t riff_size;           /* Declared RIFF payload size (total - 8) */
    uint32_t first_chunk_size;    /* Declared payload size of first chunk */
    uint32_t width;               /* Pixel width (or canvas width for VP8X) */
    uint32_t height;              /* Pixel height (or canvas height for VP8X) */
    uint32_t flags;               /* Feature flag bitmask (KIRA_WEBP_FLAG_*) */

    bool has_alpha;
    bool has_icc;
    bool has_exif;
    bool has_xmp;
    bool has_anim;

    /* VP8 / VP8L bitstream metadata */
    uint8_t  vp8_version;         /* VP8 profile (0..7) or VP8L version (0) */
    bool     vp8_show_frame;      /* VP8 show_frame flag */
    uint32_t vp8_first_part_size; /* VP8 19-bit first partition size */
    uint8_t  vp8_h_scale;         /* VP8 2-bit horizontal scale */
    uint8_t  vp8_v_scale;         /* VP8 2-bit vertical scale */

    uint32_t chunk_count;         /* Validated RIFF chunks in container */
} kira_webp_info_t;

/*
 * Validate the 12-byte RIFF/WEBP container header and bounds against `len`.
 * On success, stores the declared LE RIFF payload size into `*out_riff_size`
 * (if non-NULL) and returns KIRA_WEBP_OK.
 */
kira_webp_status_t kira_webp_validate_riff(const uint8_t *data, size_t len,
                                           uint32_t *out_riff_size);

/*
 * Decode a raw `VP8 ` lossy keyframe header payload (min 10 bytes).
 */
kira_webp_status_t kira_webp_decode_vp8_header(const uint8_t *payload,
                                               size_t len,
                                               kira_webp_info_t *out);

/*
 * Decode a raw `VP8L` lossless header payload (min 5 bytes).
 */
kira_webp_status_t kira_webp_decode_vp8l_header(const uint8_t *payload,
                                                size_t len,
                                                kira_webp_info_t *out);

/*
 * Decode a raw `VP8X` extended header payload (exact 10 bytes).
 */
kira_webp_status_t kira_webp_decode_vp8x_header(const uint8_t *payload,
                                                size_t len,
                                                kira_webp_info_t *out);

/*
 * Inspect a complete RIFF WebP container buffer (`VP8 `, `VP8L`, or `VP8X`),
 * validating the RIFF header, chunk framing, and variant header fields.
 */
kira_webp_status_t kira_webp_inspect(const uint8_t *data, size_t len,
                                     kira_webp_info_t *out);

/*
 * Build a minimal valid RIFF WebP (`VP8 `) lossy keyframe container in `out_buf`.
 */
kira_webp_status_t kira_webp_build_vp8(uint32_t width, uint32_t height,
                                       uint8_t version, bool show_frame,
                                       uint8_t h_scale, uint8_t v_scale,
                                       uint32_t first_part_size,
                                       uint8_t *out_buf, size_t buf_cap,
                                       size_t *out_len);

/*
 * Build a minimal valid RIFF WebP (`VP8L`) lossless container in `out_buf`.
 */
kira_webp_status_t kira_webp_build_vp8l(uint32_t width, uint32_t height,
                                        bool alpha_is_used,
                                        uint8_t *out_buf, size_t buf_cap,
                                        size_t *out_len);

/*
 * Build a minimal valid RIFF WebP (`VP8X`) extended container in `out_buf`.
 */
kira_webp_status_t kira_webp_build_vp8x(uint32_t canvas_width,
                                        uint32_t canvas_height,
                                        uint32_t flags,
                                        uint8_t *out_buf, size_t buf_cap,
                                        size_t *out_len);

/* Human-readable helpers */
const char *kira_webp_format_name(kira_webp_format_t fmt);
const char *kira_webp_status_str(kira_webp_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WEBP_HDR_H */
