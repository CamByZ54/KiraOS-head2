#ifndef KIRA_MP4_BOX_H
#define KIRA_MP4_BOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v2.7.0 — ISO/IEC 14496-12 (ISO BMFF / MP4) Box Tree Inspector
 *                 & Synthetic MP4 Builder
 * All public symbols are prefixed with kira_mp4_ / KIRA_MP4_.
 * ========================================================================= */

#define KIRA_MP4_FOURCC(a, b, c, d) \
    (((uint32_t)(uint8_t)(a) << 24) | \
     ((uint32_t)(uint8_t)(b) << 16) | \
     ((uint32_t)(uint8_t)(c) << 8)  | \
     ((uint32_t)(uint8_t)(d)))

/* Standard ISO BMFF Box FourCCs */
#define KIRA_MP4_BOX_FTYP  KIRA_MP4_FOURCC('f', 't', 'y', 'p')
#define KIRA_MP4_BOX_MOOV  KIRA_MP4_FOURCC('m', 'o', 'o', 'v')
#define KIRA_MP4_BOX_MVHD  KIRA_MP4_FOURCC('m', 'v', 'h', 'd')
#define KIRA_MP4_BOX_TRAK  KIRA_MP4_FOURCC('t', 'r', 'a', 'k')
#define KIRA_MP4_BOX_TKHD  KIRA_MP4_FOURCC('t', 'k', 'h', 'd')
#define KIRA_MP4_BOX_MDAT  KIRA_MP4_FOURCC('m', 'd', 'a', 't')
#define KIRA_MP4_BOX_MDIA  KIRA_MP4_FOURCC('m', 'd', 'i', 'a')
#define KIRA_MP4_BOX_MINF  KIRA_MP4_FOURCC('m', 'i', 'n', 'f')
#define KIRA_MP4_BOX_STBL  KIRA_MP4_FOURCC('s', 't', 'b', 'l')
#define KIRA_MP4_BOX_EDTS  KIRA_MP4_FOURCC('e', 'd', 't', 's')
#define KIRA_MP4_BOX_DINF  KIRA_MP4_FOURCC('d', 'i', 'n', 'f')
#define KIRA_MP4_BOX_UDTA  KIRA_MP4_FOURCC('u', 'd', 't', 'a')
#define KIRA_MP4_BOX_MOOF  KIRA_MP4_FOURCC('m', 'o', 'o', 'f')
#define KIRA_MP4_BOX_TRAF  KIRA_MP4_FOURCC('t', 'r', 'a', 'f')
#define KIRA_MP4_BOX_MVEX  KIRA_MP4_FOURCC('m', 'v', 'e', 'x')
#define KIRA_MP4_BOX_FREE  KIRA_MP4_FOURCC('f', 'r', 'e', 'e')
#define KIRA_MP4_BOX_SKIP  KIRA_MP4_FOURCC('s', 'k', 'i', 'p')
#define KIRA_MP4_BOX_UUID  KIRA_MP4_FOURCC('u', 'u', 'i', 'd')

/* Structural & safety limits */
#define KIRA_MP4_HEADER_SIZE_32      8u
#define KIRA_MP4_HEADER_SIZE_64      16u
#define KIRA_MP4_UUID_SIZE           16u
#define KIRA_MP4_MAX_DEPTH           16u
#define KIRA_MP4_MAX_COMPAT_BRANDS   16u
#define KIRA_MP4_MAX_TRACKS          16u

/* Minimum payload sizes for decoded boxes */
#define KIRA_MP4_FTYP_MIN_PAYLOAD    8u
#define KIRA_MP4_MVHD_V0_PAYLOAD     100u
#define KIRA_MP4_MVHD_V1_PAYLOAD     112u
#define KIRA_MP4_TKHD_V0_PAYLOAD     84u
#define KIRA_MP4_TKHD_V1_PAYLOAD     96u

/* Common tkhd flags (ISO 14496-12 Section 8.3.2) */
#define KIRA_MP4_TKHD_FLAG_ENABLED     0x000001u
#define KIRA_MP4_TKHD_FLAG_IN_MOVIE    0x000002u
#define KIRA_MP4_TKHD_FLAG_IN_PREVIEW  0x000004u

typedef enum kira_mp4_status {
    KIRA_MP4_OK                   =  0,
    KIRA_MP4_ERR_INVALID_ARG      = -1,
    KIRA_MP4_ERR_TRUNCATED        = -2,
    KIRA_MP4_ERR_CORRUPT_BOX      = -3,
    KIRA_MP4_ERR_MAX_DEPTH        = -4,
    KIRA_MP4_ERR_UNSUPPORTED_VER  = -5,
    KIRA_MP4_ERR_BUFFER_TOO_SMALL = -6,
    KIRA_MP4_ERR_CALLBACK_STOP    = -7
} kira_mp4_status_t;

typedef enum kira_mp4_size_mode {
    KIRA_MP4_SIZE_STANDARD_32 = 0, /* 32-bit size field */
    KIRA_MP4_SIZE_LARGE_64    = 1, /* size == 1 + 64-bit largesize */
    KIRA_MP4_SIZE_TO_EOF      = 2  /* size == 0 (extends to end of buffer/parent) */
} kira_mp4_size_mode_t;

typedef struct kira_mp4_box_view {
    uint32_t       type;
    size_t         offset;        /* Byte offset from start of top-level buffer */
    uint64_t       size;          /* Resolved total box size in bytes */
    size_t         header_size;   /* 8, 16 (largesize), +16 if uuid */
    const uint8_t *payload;       /* Pointer to box payload (after header) */
    size_t         payload_size;  /* Total box size minus header_size */
    uint32_t       depth;         /* 0 for top-level boxes */
    bool           is_largesize;  /* True when 32-bit size field == 1 */
    bool           is_to_eof;     /* True when 32-bit size field == 0 */
    bool           is_container;  /* True when box is walked recursively */
    bool           has_uuid;      /* True when type == 'uuid' */
    uint8_t        uuid[KIRA_MP4_UUID_SIZE];
} kira_mp4_box_view_t;

/* Callback invoked for each box in pre-order traversal.
 * Return KIRA_MP4_OK to continue, or a non-zero status to abort traversal. */
typedef kira_mp4_status_t (*kira_mp4_box_cb)(const kira_mp4_box_view_t *box,
                                             void *user_ctx);

typedef struct kira_mp4_ftyp {
    bool     present;
    uint32_t major_brand;
    uint32_t minor_version;
    uint32_t compat_brands[KIRA_MP4_MAX_COMPAT_BRANDS];
    size_t   compat_brand_count;       /* Total compatible brands in box */
    size_t   compat_brand_stored;      /* Number stored in compat_brands[] */
} kira_mp4_ftyp_t;

typedef struct kira_mp4_mvhd {
    bool     present;
    uint8_t  version;
    uint32_t flags;
    uint64_t creation_time;
    uint64_t modification_time;
    uint32_t timescale;
    uint64_t duration;
    uint64_t duration_ms;
    uint32_t next_track_id;
} kira_mp4_mvhd_t;

typedef struct kira_mp4_tkhd {
    uint8_t  version;
    uint32_t flags;
    uint64_t creation_time;
    uint64_t modification_time;
    uint32_t track_id;
    uint64_t duration;
    uint32_t width_fp16;   /* Raw 16.16 fixed-point width */
    uint32_t height_fp16;  /* Raw 16.16 fixed-point height */
    uint16_t width;        /* Integer pixel width  (width_fp16  >> 16) */
    uint16_t height;       /* Integer pixel height (height_fp16 >> 16) */
} kira_mp4_tkhd_t;

typedef struct kira_mp4_info {
    kira_mp4_ftyp_t ftyp;
    kira_mp4_mvhd_t mvhd;
    kira_mp4_tkhd_t tracks[KIRA_MP4_MAX_TRACKS];
    size_t          tkhd_count;        /* Total tkhd boxes decoded */
    size_t          tkhd_stored;       /* Number stored in tracks[] */
    size_t          moov_count;
    size_t          trak_count;
    size_t          mdat_count;
    uint64_t        mdat_total_bytes;  /* Sum of mdat payload sizes */
    size_t          total_boxes;
    uint32_t        max_depth_seen;
} kira_mp4_info_t;

typedef struct kira_mp4_track_spec {
    uint8_t  tkhd_version;             /* 0 or 1 */
    uint32_t tkhd_flags;
    uint32_t track_id;
    uint64_t duration;
    uint32_t width_fp16;               /* 16.16 fixed-point */
    uint32_t height_fp16;              /* 16.16 fixed-point */
} kira_mp4_track_spec_t;

typedef struct kira_mp4_build_spec {
    uint32_t                    major_brand;
    uint32_t                    minor_version;
    const uint32_t             *compat_brands;
    size_t                      compat_brand_count;
    uint8_t                     mvhd_version;       /* 0 or 1 */
    uint32_t                    timescale;
    uint64_t                    movie_duration;
    uint32_t                    next_track_id;
    const kira_mp4_track_spec_t *tracks;
    size_t                      track_count;
    const uint8_t              *mdat_payload;
    size_t                      mdat_payload_size;
    size_t                      mdat_box_count;     /* Number of mdat boxes to emit */
    kira_mp4_size_mode_t        moov_size_mode;     /* Standard 32-bit or 64-bit largesize */
    kira_mp4_size_mode_t        last_mdat_size_mode;/* 32-bit, 64-bit largesize, or 0 (to EOF) */
} kira_mp4_build_spec_t;

/* Utilities */
void        kira_mp4_fourcc_to_str(uint32_t fourcc, char out[5]);
const char *kira_mp4_strerror(kira_mp4_status_t status);
bool        kira_mp4_is_container(uint32_t type);

/* Low-level box header parser & recursive walker */
kira_mp4_status_t kira_mp4_parse_box_header(const uint8_t *buf,
                                            size_t len,
                                            size_t base_offset,
                                            uint32_t depth,
                                            kira_mp4_box_view_t *out_view);

kira_mp4_status_t kira_mp4_walk(const uint8_t *buf,
                                size_t len,
                                kira_mp4_box_cb cb,
                                void *user_ctx);

/* Individual box decoders */
kira_mp4_status_t kira_mp4_decode_ftyp(const uint8_t *payload,
                                       size_t payload_size,
                                       kira_mp4_ftyp_t *out_ftyp);

kira_mp4_status_t kira_mp4_decode_mvhd(const uint8_t *payload,
                                       size_t payload_size,
                                       kira_mp4_mvhd_t *out_mvhd);

kira_mp4_status_t kira_mp4_decode_tkhd(const uint8_t *payload,
                                       size_t payload_size,
                                       kira_mp4_tkhd_t *out_tkhd);

/* High-level MP4 inspector */
kira_mp4_status_t kira_mp4_inspect(const uint8_t *buf,
                                   size_t len,
                                   kira_mp4_info_t *out_info);

/* Synthetic minimal MP4 builder */
kira_mp4_status_t kira_mp4_build_synthetic(const kira_mp4_build_spec_t *spec,
                                           uint8_t *out_buf,
                                           size_t out_cap,
                                           size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MP4_BOX_H */
