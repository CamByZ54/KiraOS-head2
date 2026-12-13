#ifndef KIRA_AV1_OBU_H
#define KIRA_AV1_OBU_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v2.9.0 — AOMedia AV1 Open Bitstream Unit (OBU) &
 *                 Sequence Header OBU Inspector / Synthetic Builder
 *
 * Implements AOMedia AV1 Bitstream Specification v1.0.0 (with Errata 1):
 *   - Unsigned LEB128 codec (up to 8 bytes, <= UINT32_MAX overflow checks)
 *   - Bit-level MSB-first reader & writer
 *   - OBU header, optional extension header, and size-delimited framing
 *   - Full bit-level OBU_SEQUENCE_HEADER parser & synthetic builder
 *
 * All public symbols are prefixed with kira_av1_ / KIRA_AV1_.
 * ========================================================================= */

#define KIRA_AV1_LEB128_MAX_BYTES        8u
#define KIRA_AV1_LEB128_MAX_VALUE        0xFFFFFFFFULL
#define KIRA_AV1_MAX_OPERATING_POINTS    32u
#define KIRA_AV1_MAX_FRAME_DIM           65536u

/* AV1 Color Description Constants (ISO/IEC 23091-4 / CICP) */
#define KIRA_AV1_CP_BT_709               1u
#define KIRA_AV1_CP_UNSPECIFIED          2u
#define KIRA_AV1_CP_BT_2020              9u

#define KIRA_AV1_TC_BT_709               1u
#define KIRA_AV1_TC_UNSPECIFIED          2u
#define KIRA_AV1_TC_SRGB                 13u
#define KIRA_AV1_TC_SMPTE_2084           16u
#define KIRA_AV1_TC_HLG                  18u

#define KIRA_AV1_MC_IDENTITY             0u
#define KIRA_AV1_MC_BT_709               1u
#define KIRA_AV1_MC_UNSPECIFIED          2u
#define KIRA_AV1_MC_BT_2020_NCL          9u

/* Status / error codes */
typedef enum {
    KIRA_AV1_OK = 0,
    KIRA_AV1_ERR_INVALID_ARG = -1,
    KIRA_AV1_ERR_TRUNCATED = -2,
    KIRA_AV1_ERR_OVERFLOW = -3,
    KIRA_AV1_ERR_FORBIDDEN_BIT = -4,
    KIRA_AV1_ERR_INVALID_PROFILE = -5,
    KIRA_AV1_ERR_INVALID_BIT_DEPTH = -6,
    KIRA_AV1_ERR_INVALID_HEADER = -7,
    KIRA_AV1_ERR_BUFFER_TOO_SMALL = -8,
    KIRA_AV1_ERR_NOT_SEQ_HEADER = -9
} kira_av1_status_t;

/* AV1 OBU Types (4-bit field in obu_header) */
typedef enum {
    KIRA_AV1_OBU_SEQUENCE_HEADER        = 1,
    KIRA_AV1_OBU_TEMPORAL_DELIMITER     = 2,
    KIRA_AV1_OBU_FRAME_HEADER           = 3,
    KIRA_AV1_OBU_TILE_GROUP             = 4,
    KIRA_AV1_OBU_METADATA               = 5,
    KIRA_AV1_OBU_FRAME                  = 6,
    KIRA_AV1_OBU_REDUNDANT_FRAME_HEADER = 7,
    KIRA_AV1_OBU_TILE_LIST              = 8,
    KIRA_AV1_OBU_PADDING                = 15
} kira_av1_obu_type_t;

/* AV1 Sequence Profiles (3-bit seq_profile) */
typedef enum {
    KIRA_AV1_PROFILE_MAIN         = 0,
    KIRA_AV1_PROFILE_HIGH         = 1,
    KIRA_AV1_PROFILE_PROFESSIONAL = 2
} kira_av1_profile_t;

/* MSB-first Bitstream Reader */
typedef struct {
    const uint8_t *data;
    size_t         size_bytes;
    size_t         bit_pos;
} kira_av1_bitreader_t;

/* MSB-first Bitstream Writer */
typedef struct {
    uint8_t *data;
    size_t   cap_bytes;
    size_t   bit_pos;
} kira_av1_bitwriter_t;

/* Parsed OBU Header (1-byte base + optional 1-byte extension + optional LEB128 size) */
typedef struct {
    uint8_t             obu_forbidden_bit;
    kira_av1_obu_type_t obu_type;
    bool                obu_extension_flag;
    bool                obu_has_size_field;
    uint8_t             obu_reserved_1bit;

    /* Valid when obu_extension_flag == true */
    uint8_t             temporal_id;
    uint8_t             spatial_id;
    uint8_t             extension_reserved_3bits;

    /* Byte sizes */
    size_t              header_size;   /* 1 or 2 bytes + LEB128 size field bytes */
    uint64_t            payload_size;  /* Decoded obu_size (or remaining bytes if no size field) */
    size_t              total_size;    /* header_size + payload_size */
} kira_av1_obu_header_t;

/* Parsed OBU Unit view (non-owning pointer into source buffer) */
typedef struct {
    kira_av1_obu_header_t header;
    const uint8_t        *payload;
    size_t                payload_len;
} kira_av1_obu_unit_t;

/* Parsed / Buildable OBU_SEQUENCE_HEADER */
typedef struct {
    kira_av1_profile_t seq_profile;
    bool               still_picture;
    bool               reduced_still_picture_header;

    /* Timing & operating point metadata */
    bool               timing_info_present_flag;
    uint32_t           num_units_in_display_tick;
    uint32_t           time_scale;
    bool               equal_picture_interval;
    uint32_t           num_ticks_per_picture_minus_1;

    bool               decoder_model_info_present_flag;
    uint8_t            buffer_delay_length_minus_1;
    uint32_t           num_units_in_decoding_tick;
    uint8_t            buffer_removal_time_length_minus_1;
    uint8_t            frame_presentation_time_length_minus_1;

    bool               initial_display_delay_present_flag;
    uint8_t            operating_points_cnt_minus_1;
    uint16_t           operating_point_idc[KIRA_AV1_MAX_OPERATING_POINTS];
    uint8_t            seq_level_idx[KIRA_AV1_MAX_OPERATING_POINTS];
    uint8_t            seq_tier[KIRA_AV1_MAX_OPERATING_POINTS];

    /* Frame dimensions */
    uint8_t            frame_width_bits_minus_1;
    uint8_t            frame_height_bits_minus_1;
    uint32_t           max_frame_width;   /* max_frame_width_minus_1 + 1 */
    uint32_t           max_frame_height;  /* max_frame_height_minus_1 + 1 */

    /* Frame ID numbers */
    bool               frame_id_numbers_present_flag;
    uint8_t            delta_frame_id_length_minus_2;
    uint8_t            additional_frame_id_length_minus_1;

    /* Coding tool flags */
    bool               use_128x128_superblock;
    bool               enable_filter_intra;
    bool               enable_intra_edge_filter;
    bool               enable_interintra_compound;
    bool               enable_masked_compound;
    bool               enable_warped_motion;
    bool               enable_dual_filter;
    bool               enable_order_hint;
    bool               enable_jnt_comp;
    bool               enable_ref_frame_mvs;
    uint8_t            seq_force_screen_content_tools; /* 0, 1, or 2 (SELECT) */
    uint8_t            seq_force_integer_mv;           /* 0, 1, or 2 (SELECT) */
    uint8_t            order_hint_bits;                /* 0 when disabled, else 1..8 */
    bool               enable_superres;
    bool               enable_cdef;
    bool               enable_restoration;

    /* Color configuration */
    uint8_t            bit_depth;                      /* 8, 10, or 12 */
    bool               mono_chrome;
    uint8_t            num_planes;                     /* 1 or 3 */
    bool               color_description_present_flag;
    uint8_t            color_primaries;
    uint8_t            transfer_characteristics;
    uint8_t            matrix_coefficients;
    bool               color_range;                    /* 0=studio, 1=full */
    uint8_t            subsampling_x;                  /* 0 or 1 */
    uint8_t            subsampling_y;                  /* 0 or 1 */
    uint8_t            chroma_sample_position;         /* 0..3 */
    bool               separate_uv_delta_q;

    /* Film grain */
    bool               film_grain_params_present;
} kira_av1_seq_header_t;

/* =========================================================================
 * Unsigned LEB128 Codec (AV1 Spec Section 4.10.5)
 * ========================================================================= */

/* Returns minimal encoded byte length (1..5), or 0 if value > UINT32_MAX. */
size_t kira_av1_leb128_size(uint64_t value);

/* Encodes an unsigned LEB128 integer (must be <= UINT32_MAX). */
kira_av1_status_t kira_av1_leb128_encode(uint64_t value,
                                         uint8_t *dst,
                                         size_t dst_cap,
                                         size_t *out_written);

/* Decodes an unsigned LEB128 integer (up to 8 bytes, value <= UINT32_MAX). */
kira_av1_status_t kira_av1_leb128_decode(const uint8_t *src,
                                         size_t src_len,
                                         uint64_t *out_value,
                                         size_t *out_consumed);

/* =========================================================================
 * Bitstream Reader & Writer
 * ========================================================================= */

void   kira_av1_br_init(kira_av1_bitreader_t *br, const uint8_t *data, size_t size_bytes);
size_t kira_av1_br_bits_left(const kira_av1_bitreader_t *br);
kira_av1_status_t kira_av1_br_read_bit(kira_av1_bitreader_t *br, uint8_t *out_bit);
kira_av1_status_t kira_av1_br_read_bits(kira_av1_bitreader_t *br, unsigned int nbits, uint32_t *out_val);
kira_av1_status_t kira_av1_br_read_uvlc(kira_av1_bitreader_t *br, uint32_t *out_val);

void   kira_av1_bw_init(kira_av1_bitwriter_t *bw, uint8_t *data, size_t cap_bytes);
size_t kira_av1_bw_bytes_written(const kira_av1_bitwriter_t *bw);
kira_av1_status_t kira_av1_bw_write_bit(kira_av1_bitwriter_t *bw, uint8_t bit);
kira_av1_status_t kira_av1_bw_write_bits(kira_av1_bitwriter_t *bw, unsigned int nbits, uint32_t val);
kira_av1_status_t kira_av1_bw_write_trailing_bits(kira_av1_bitwriter_t *bw);

/* =========================================================================
 * OBU Header Parser, Unit Walker & Builder (AV1 Spec Section 5.3)
 * ========================================================================= */

kira_av1_status_t kira_av1_obu_parse_header(const uint8_t *buf,
                                            size_t len,
                                            kira_av1_obu_header_t *out_hdr);

kira_av1_status_t kira_av1_obu_parse_unit(const uint8_t *buf,
                                          size_t len,
                                          kira_av1_obu_unit_t *out_unit);

kira_av1_status_t kira_av1_obu_build(const kira_av1_obu_header_t *hdr,
                                     const uint8_t *payload,
                                     size_t payload_len,
                                     uint8_t *dst,
                                     size_t dst_cap,
                                     size_t *out_written);

/* =========================================================================
 * Sequence Header OBU Parser & Synthetic Builder (AV1 Spec Section 5.5)
 * ========================================================================= */

/* Initializes a valid default Sequence Header configuration. */
kira_av1_status_t kira_av1_seq_header_init_defaults(kira_av1_seq_header_t *seq,
                                                    uint32_t width,
                                                    uint32_t height,
                                                    uint8_t bit_depth,
                                                    kira_av1_profile_t profile);

/* Parses raw OBU_SEQUENCE_HEADER payload bytes (excluding OBU header). */
kira_av1_status_t kira_av1_seq_header_parse(const uint8_t *payload,
                                            size_t payload_len,
                                            kira_av1_seq_header_t *out_seq);

/* Parses a complete OBU_SEQUENCE_HEADER (including OBU header + optional size). */
kira_av1_status_t kira_av1_seq_header_parse_obu(const uint8_t *obu_buf,
                                                size_t obu_len,
                                                kira_av1_obu_header_t *out_hdr,
                                                kira_av1_seq_header_t *out_seq);

/* Serializes a Sequence Header into raw payload bytes (with trailing bits). */
kira_av1_status_t kira_av1_seq_header_build_payload(const kira_av1_seq_header_t *seq,
                                                    uint8_t *dst,
                                                    size_t dst_cap,
                                                    size_t *out_written);

/* Serializes a complete OBU_SEQUENCE_HEADER (OBU header + optional LEB128 size + payload). */
kira_av1_status_t kira_av1_seq_header_build_obu(const kira_av1_seq_header_t *seq,
                                                bool include_size_field,
                                                uint8_t *dst,
                                                size_t dst_cap,
                                                size_t *out_written);

/* =========================================================================
 * Diagnostics / Name Helpers
 * ========================================================================= */

const char *kira_av1_obu_type_name(kira_av1_obu_type_t type);
const char *kira_av1_profile_name(kira_av1_profile_t profile);
const char *kira_av1_status_name(kira_av1_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_AV1_OBU_H */
