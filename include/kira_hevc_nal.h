#ifndef KIRA_HEVC_NAL_H
#define KIRA_HEVC_NAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v3.1.0 — ITU-T H.265 / HEVC Annex-B NAL Unit Scanner,
 *                 RBSP Emulation-Prevention (0x00 0x00 0x03) Remover &
 *                 Exp-Golomb (ue(v) / se(v)) Bitstream Decoder
 *
 * Implements ITU-T H.265 / ISO/IEC 23008-2:
 *   - Annex B (Section B.2): 3-byte (0x00 0x00 0x01) & 4-byte
 *     (0x00 0x00 0x00 0x01) start-code NAL unit splitter
 *   - Section 7.3.1.2: 2-byte HEVC NAL unit header parser & validator
 *     (forbidden_zero_bit == 0, 6-bit nal_unit_type, 6-bit nuh_layer_id,
 *      3-bit nuh_temporal_id_plus1 >= 1)
 *   - Section 7.3.1.1 & 7.4.1: EBSP -> RBSP emulation-prevention byte
 *     remover (strips 0x03 in 0x00 0x00 0x03 {0x00..0x03}) & RBSP -> EBSP
 *   - Section 9.2: MSB-first bitreader and unsigned/signed 0-th order
 *     Exp-Golomb decoders (ue(v), se(v)) with strict bit-length bounds
 *     and integer overflow checks.
 *
 * All public symbols are prefixed with kira_hevc_ / KIRA_HEVC_.
 * ========================================================================= */

#define KIRA_HEVC_NAL_HEADER_SIZE      2u
#define KIRA_HEVC_UE_MAX_LEADING_ZEROS 32u

/* Status / error codes */
typedef enum {
    KIRA_HEVC_OK = 0,
    KIRA_HEVC_ERR_INVALID_ARG = -1,
    KIRA_HEVC_ERR_TRUNCATED = -2,
    KIRA_HEVC_ERR_OVERFLOW = -3,
    KIRA_HEVC_ERR_FORBIDDEN_BIT = -4,
    KIRA_HEVC_ERR_INVALID_TEMPORAL_ID = -5,
    KIRA_HEVC_ERR_INVALID_EPB = -6,
    KIRA_HEVC_ERR_NO_START_CODE = -7,
    KIRA_HEVC_ERR_BUFFER_TOO_SMALL = -8
} kira_hevc_status_t;

/* HEVC NAL Unit Types (6-bit nal_unit_type, ITU-T H.265 Table 7-1) */
typedef enum {
    KIRA_HEVC_NAL_TRAIL_N        = 0,
    KIRA_HEVC_NAL_TRAIL_R        = 1,
    KIRA_HEVC_NAL_TSA_N          = 2,
    KIRA_HEVC_NAL_TSA_R          = 3,
    KIRA_HEVC_NAL_STSA_N         = 4,
    KIRA_HEVC_NAL_STSA_R         = 5,
    KIRA_HEVC_NAL_RADL_N         = 6,
    KIRA_HEVC_NAL_RADL_R         = 7,
    KIRA_HEVC_NAL_RASL_N         = 8,
    KIRA_HEVC_NAL_RASL_R         = 9,
    KIRA_HEVC_NAL_BLA_W_LP       = 16,
    KIRA_HEVC_NAL_BLA_W_RADL     = 17,
    KIRA_HEVC_NAL_BLA_N_LP       = 18,
    KIRA_HEVC_NAL_IDR_W_RADL     = 19,
    KIRA_HEVC_NAL_IDR_N_LP       = 20,
    KIRA_HEVC_NAL_CRA_NUT        = 21,
    KIRA_HEVC_NAL_VPS            = 32,
    KIRA_HEVC_NAL_SPS            = 33,
    KIRA_HEVC_NAL_PPS            = 34,
    KIRA_HEVC_NAL_AUD            = 35,
    KIRA_HEVC_NAL_EOS            = 36,
    KIRA_HEVC_NAL_EOB            = 37,
    KIRA_HEVC_NAL_FD             = 38,
    KIRA_HEVC_NAL_PREFIX_SEI     = 39,
    KIRA_HEVC_NAL_SUFFIX_SEI     = 40
} kira_hevc_nal_type_t;

/* Parsed 2-byte HEVC NAL unit header */
typedef struct {
    uint8_t              forbidden_zero_bit;    /* 1 bit, must be 0 */
    kira_hevc_nal_type_t nal_unit_type;         /* 6 bits (0..63) */
    uint8_t              nuh_layer_id;          /* 6 bits (0..63) */
    uint8_t              nuh_temporal_id_plus1; /* 3 bits (1..7), must be >= 1 */
} kira_hevc_nal_header_t;

/* Scanned NAL unit descriptor from an Annex-B byte stream */
typedef struct {
    const uint8_t         *data;              /* Pointer to NAL unit (incl. 2-byte header) */
    size_t                 size;              /* Total NAL unit size in bytes (>= 2) */
    const uint8_t         *payload;           /* Pointer to EBSP payload (data + 2) */
    size_t                 payload_size;      /* EBSP payload length (size - 2) */
    size_t                 start_code_offset; /* Byte offset of start code in Annex-B buffer */
    size_t                 offset;            /* Byte offset of NAL unit in Annex-B buffer */
    uint8_t                start_code_len;    /* 3 (00 00 01) or 4 (00 00 00 01) */
    kira_hevc_nal_header_t header;            /* Decoded 2-byte HEVC NAL header */
} kira_hevc_nal_unit_t;

/* MSB-first Bitstream Reader with strict bit-length bounds */
typedef struct {
    const uint8_t *data;
    size_t         size_bytes;
    size_t         size_bits;
    size_t         bit_pos;
} kira_hevc_bitreader_t;

/* Human-readable helpers */
const char *kira_hevc_status_str(kira_hevc_status_t status);
const char *kira_hevc_nal_type_name(kira_hevc_nal_type_t type);
bool        kira_hevc_nal_is_vcl(kira_hevc_nal_type_t type);
bool        kira_hevc_nal_is_irap(kira_hevc_nal_type_t type);

/* 2-byte HEVC NAL unit header decoder & encoder */
kira_hevc_status_t kira_hevc_parse_nal_header(const uint8_t *data,
                                              size_t len,
                                              kira_hevc_nal_header_t *out_hdr);

kira_hevc_status_t kira_hevc_encode_nal_header(const kira_hevc_nal_header_t *hdr,
                                               uint8_t out_bytes[KIRA_HEVC_NAL_HEADER_SIZE]);

/* Annex-B start-code (00 00 01 / 00 00 00 01) NAL unit splitter.
 * If out_nals == NULL and max_nals == 0, counts and validates all NAL units
 * into *out_count without storing them. */
kira_hevc_status_t kira_hevc_scan_annexb(const uint8_t *buf,
                                         size_t len,
                                         kira_hevc_nal_unit_t *out_nals,
                                         size_t max_nals,
                                         size_t *out_count);

/* RBSP emulation-prevention byte remover (EBSP -> RBSP).
 * Strips 0x03 in 0x00 0x00 0x03 {0x00..0x03} (and trailing 0x00 0x00 0x03).
 * Rejects invalid 0x00 0x00 0x03 {>=0x04} with KIRA_HEVC_ERR_INVALID_EPB.
 * Safe for in-place operation (rbsp_out == ebsp). */
kira_hevc_status_t kira_hevc_ebsp_to_rbsp(const uint8_t *ebsp,
                                         size_t ebsp_len,
                                         uint8_t *rbsp_out,
                                         size_t rbsp_cap,
                                         size_t *rbsp_len_out);

/* Inverse RBSP -> EBSP emulation-prevention inserter (inserts 0x03 before
 * {0x00..0x03} following two consecutive 0x00 bytes). */
kira_hevc_status_t kira_hevc_rbsp_to_ebsp(const uint8_t *rbsp,
                                         size_t rbsp_len,
                                         uint8_t *ebsp_out,
                                         size_t ebsp_cap,
                                         size_t *ebsp_len_out);

/* MSB-first Bitstream Reader & Exp-Golomb (ue(v) / se(v)) Decoders */
kira_hevc_status_t kira_hevc_bitreader_init(kira_hevc_bitreader_t *br,
                                            const uint8_t *data,
                                            size_t size_bytes);

size_t             kira_hevc_bitreader_bits_left(const kira_hevc_bitreader_t *br);

kira_hevc_status_t kira_hevc_read_bit(kira_hevc_bitreader_t *br, uint8_t *out_bit);

kira_hevc_status_t kira_hevc_read_bits(kira_hevc_bitreader_t *br,
                                       unsigned int n,
                                       uint32_t *out_val);

kira_hevc_status_t kira_hevc_skip_bits(kira_hevc_bitreader_t *br, size_t n);

kira_hevc_status_t kira_hevc_read_ue(kira_hevc_bitreader_t *br, uint32_t *out_val);

kira_hevc_status_t kira_hevc_read_se(kira_hevc_bitreader_t *br, int32_t *out_val);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HEVC_NAL_H */
