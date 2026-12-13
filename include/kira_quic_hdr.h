#ifndef KIRA_QUIC_HDR_H
#define KIRA_QUIC_HDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.6.0 RFC 9000 QUIC Variable-Length Integer, Long/Short Packet
 * Header & Frame Type Codec (for HTTP/3 networking).
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements:
 *   - RFC 9000 Section 16 & Appendix A.1: 1/2/4/8-byte QUIC variable-length
 *     integer (varint) encoder & decoder (range 0 .. 2^62 - 1)
 *   - RFC 9000 Section 17.2: QUIC v1 (0x00000001) Long Header builder & parser
 *     (INITIAL, 0-RTT, HANDSHAKE, RETRY; DCID/SCID up to 20 bytes; Initial
 *     Token varint+bytes; Payload Length varint; Retry Token + 16-byte Tag)
 *   - RFC 9000 Section 17.3: QUIC v1 Short Header (1-RTT) builder & parser
 *     (Header Form=0, Fixed Bit=1, Spin Bit, Reserved, Key Phase, PN Len, DCID)
 *   - RFC 9000 Section 12.4 & 19: Varint frame type decoder & classifier
 *     (PADDING, PING, ACK, CRYPTO, STREAM, CONNECTION_CLOSE, HANDSHAKE_DONE,
 *     and all remaining RFC 9000 Table 3 frame types)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol & wire constants (RFC 9000) */
#define KIRA_QUIC_VERSION_1                0x00000001U
#define KIRA_QUIC_VERSION_NEGOTIATION      0x00000000U

#define KIRA_QUIC_VARINT_MAX_1B            63ULL
#define KIRA_QUIC_VARINT_MAX_2B            16383ULL
#define KIRA_QUIC_VARINT_MAX_4B            1073741823ULL
#define KIRA_QUIC_VARINT_MAX               4611686018427387903ULL /* (1ULL << 62) - 1 */

#define KIRA_QUIC_MAX_CID_LEN              20U
#define KIRA_QUIC_RETRY_TAG_LEN            16U

/* First-byte header bitmasks (RFC 9000 Section 17) */
#define KIRA_QUIC_HDR_FORM_LONG            0x80U
#define KIRA_QUIC_HDR_FIXED_BIT            0x40U
#define KIRA_QUIC_LONG_TYPE_MASK           0x30U
#define KIRA_QUIC_LONG_TYPE_SHIFT          4U
#define KIRA_QUIC_LONG_SPECIFIC_MASK       0x0FU

#define KIRA_QUIC_SHORT_SPIN_BIT           0x20U
#define KIRA_QUIC_SHORT_RESERVED_MASK      0x18U
#define KIRA_QUIC_SHORT_RESERVED_SHIFT     3U
#define KIRA_QUIC_SHORT_KEY_PHASE_BIT      0x04U
#define KIRA_QUIC_SHORT_PN_LEN_MASK        0x03U

/* STREAM frame flag bits (RFC 9000 Section 19.8, frame types 0x08..0x0f) */
#define KIRA_QUIC_STREAM_FLAG_OFF          0x04U
#define KIRA_QUIC_STREAM_FLAG_LEN          0x02U
#define KIRA_QUIC_STREAM_FLAG_FIN          0x01U

/* Status codes */
typedef enum kira_quic_status {
    KIRA_QUIC_OK = 0,
    KIRA_QUIC_ERR_NULL_ARG = -1,
    KIRA_QUIC_ERR_BUFFER_TOO_SMALL = -2,
    KIRA_QUIC_ERR_TRUNCATED = -3,
    KIRA_QUIC_ERR_VARINT_RANGE = -4,
    KIRA_QUIC_ERR_INVALID_HEADER_FORM = -5,
    KIRA_QUIC_ERR_INVALID_FIXED_BIT = -6,
    KIRA_QUIC_ERR_UNSUPPORTED_VERSION = -7,
    KIRA_QUIC_ERR_INVALID_PKT_TYPE = -8,
    KIRA_QUIC_ERR_CID_TOO_LONG = -9,
    KIRA_QUIC_ERR_INVALID_ARG = -10
} kira_quic_status_t;

/* QUIC v1 Long Header packet types (RFC 9000 Section 17.2) */
typedef enum kira_quic_pkt_type {
    KIRA_QUIC_PKT_INITIAL = 0,
    KIRA_QUIC_PKT_0RTT = 1,
    KIRA_QUIC_PKT_HANDSHAKE = 2,
    KIRA_QUIC_PKT_RETRY = 3,
    KIRA_QUIC_PKT_1RTT = 4
} kira_quic_pkt_type_t;

/* QUIC frame type classification (RFC 9000 Section 12.4 & 19) */
typedef enum kira_quic_frame_class {
    KIRA_QUIC_FRAME_PADDING = 0,
    KIRA_QUIC_FRAME_PING,
    KIRA_QUIC_FRAME_ACK,
    KIRA_QUIC_FRAME_RESET_STREAM,
    KIRA_QUIC_FRAME_STOP_SENDING,
    KIRA_QUIC_FRAME_CRYPTO,
    KIRA_QUIC_FRAME_NEW_TOKEN,
    KIRA_QUIC_FRAME_STREAM,
    KIRA_QUIC_FRAME_MAX_DATA,
    KIRA_QUIC_FRAME_MAX_STREAM_DATA,
    KIRA_QUIC_FRAME_MAX_STREAMS,
    KIRA_QUIC_FRAME_DATA_BLOCKED,
    KIRA_QUIC_FRAME_STREAM_DATA_BLOCKED,
    KIRA_QUIC_FRAME_STREAMS_BLOCKED,
    KIRA_QUIC_FRAME_NEW_CONNECTION_ID,
    KIRA_QUIC_FRAME_RETIRE_CONNECTION_ID,
    KIRA_QUIC_FRAME_PATH_CHALLENGE,
    KIRA_QUIC_FRAME_PATH_RESPONSE,
    KIRA_QUIC_FRAME_CONNECTION_CLOSE,
    KIRA_QUIC_FRAME_HANDSHAKE_DONE,
    KIRA_QUIC_FRAME_UNKNOWN
} kira_quic_frame_class_t;

/* Parsed or to-be-built QUIC v1 Long Header */
typedef struct kira_quic_long_hdr {
    kira_quic_pkt_type_t pkt_type;          /* INITIAL, 0RTT, HANDSHAKE, RETRY */
    uint8_t type_specific_bits;             /* Low 4 bits of first byte (0..15) */
    uint32_t version;                       /* Must be KIRA_QUIC_VERSION_1 */
    uint8_t dcid_len;                       /* 0..20 */
    uint8_t dcid[KIRA_QUIC_MAX_CID_LEN];
    uint8_t scid_len;                       /* 0..20 */
    uint8_t scid[KIRA_QUIC_MAX_CID_LEN];
    const uint8_t *token;                   /* Initial Token or Retry Token (borrowed pointer) */
    uint64_t token_len;                     /* Length of Initial Token or Retry Token */
    uint64_t payload_length;                /* Payload Length varint (Initial, 0-RTT, Handshake) */
    uint8_t retry_integrity_tag[KIRA_QUIC_RETRY_TAG_LEN]; /* 16-byte tag for RETRY */
} kira_quic_long_hdr_t;

/* Parsed or to-be-built QUIC v1 Short Header (1-RTT) */
typedef struct kira_quic_short_hdr {
    bool spin_bit;                          /* Bit 5 (0x20) */
    uint8_t reserved_bits;                  /* Bits 4..3 (0..3) */
    bool key_phase;                         /* Bit 2 (0x04) */
    uint8_t pn_len_bits;                    /* Bits 1..0 (0..3); wire PN len = pn_len_bits + 1 */
    uint8_t dcid_len;                       /* Connection-known DCID length (0..20) */
    uint8_t dcid[KIRA_QUIC_MAX_CID_LEN];
} kira_quic_short_hdr_t;

/* Decoded frame type metadata */
typedef struct kira_quic_frame_info {
    uint64_t raw_type;                      /* Raw varint frame type ID */
    kira_quic_frame_class_t frame_class;    /* Classified frame family */
    uint8_t stream_flags;                   /* For STREAM: OFF|LEN|FIN bits (0..7) */
    bool ack_has_ecn;                       /* For ACK: true if type == 0x03 */
    bool close_is_app;                      /* For CONNECTION_CLOSE: true if type == 0x1d */
} kira_quic_frame_info_t;

/* =========================================================================
 * RFC 9000 Section 16: Variable-Length Integer (varint) Codec
 * ========================================================================= */

/*
 * Returns the minimum encoded byte length (1, 2, 4, or 8) for `value`,
 * or 0 if `value > KIRA_QUIC_VARINT_MAX`.
 */
size_t kira_quic_varint_encoded_len(uint64_t value);

/*
 * Encodes `value` in minimal RFC 9000 varint form into `out_buf` (capacity `out_cap`).
 * On success, writes the encoded byte count (1, 2, 4, or 8) to `*out_written`
 * (if non-NULL) and returns KIRA_QUIC_OK.
 */
kira_quic_status_t kira_quic_varint_encode(uint64_t value,
                                           uint8_t *out_buf,
                                           size_t out_cap,
                                           size_t *out_written);

/*
 * Decodes an RFC 9000 varint from `in_buf` (`in_len` bytes), accepting both
 * minimal and non-minimal encodings per RFC 9000 Section 16.
 * On success, writes the decoded 62-bit value to `*out_value` and the number
 * of bytes consumed (1, 2, 4, or 8) to `*out_consumed` (if non-NULL).
 */
kira_quic_status_t kira_quic_varint_decode(const uint8_t *in_buf,
                                           size_t in_len,
                                           uint64_t *out_value,
                                           size_t *out_consumed);

/* =========================================================================
 * RFC 9000 Section 17.2: QUIC v1 Long Header Builder & Parser
 * ========================================================================= */

/*
 * Builds a QUIC v1 Long Header into `out_buf` (capacity `out_cap`).
 * Sets Header Form=1, Fixed Bit=1, Version=0x00000001, DCID, SCID, and
 * type-specific header fields (Initial Token + Payload Length, 0-RTT/Handshake
 * Payload Length, or Retry Token + 16-byte Retry Integrity Tag).
 * Writes total header byte length to `*out_written` (if non-NULL).
 */
kira_quic_status_t kira_quic_long_hdr_build(const kira_quic_long_hdr_t *hdr,
                                            uint8_t *out_buf,
                                            size_t out_cap,
                                            size_t *out_written);

/*
 * Parses a QUIC v1 Long Header from `in_buf` (`in_len` bytes).
 * Validates Header Form=1, Fixed Bit=1, Version==0x00000001, DCID/SCID <= 20.
 * For INITIAL and RETRY, `out_hdr->token` points directly into `in_buf`
 * (or NULL if `token_len == 0`).
 * Writes total header bytes consumed to `*out_consumed` (if non-NULL).
 */
kira_quic_status_t kira_quic_long_hdr_parse(const uint8_t *in_buf,
                                            size_t in_len,
                                            kira_quic_long_hdr_t *out_hdr,
                                            size_t *out_consumed);

/* =========================================================================
 * RFC 9000 Section 17.3: QUIC v1 Short Header (1-RTT) Builder & Parser
 * ========================================================================= */

/*
 * Builds a QUIC v1 Short Header (Header Form=0, Fixed Bit=1, Spin Bit,
 * Reserved, Key Phase, PN Length bits, DCID) into `out_buf`.
 */
kira_quic_status_t kira_quic_short_hdr_build(const kira_quic_short_hdr_t *hdr,
                                             uint8_t *out_buf,
                                             size_t out_cap,
                                             size_t *out_written);

/*
 * Parses a QUIC v1 Short Header from `in_buf` (`in_len` bytes) given the
 * connection's expected `dcid_len` (0..20).
 * Validates Header Form=0 and Fixed Bit=1.
 * Writes header bytes consumed (`1 + dcid_len`) to `*out_consumed` (if non-NULL).
 */
kira_quic_status_t kira_quic_short_hdr_parse(const uint8_t *in_buf,
                                             size_t in_len,
                                             uint8_t dcid_len,
                                             kira_quic_short_hdr_t *out_hdr,
                                             size_t *out_consumed);

/*
 * Quick packet header form inspection: returns true if `first_byte` has
 * Header Form == 1 (Long Header), false if Short Header.
 */
bool kira_quic_is_long_header(uint8_t first_byte);

/* =========================================================================
 * RFC 9000 Section 12.4 & 19: Frame Type Classifier
 * ========================================================================= */

/*
 * Classifies a decoded varint frame type ID into its RFC 9000 frame family.
 */
kira_quic_frame_class_t kira_quic_frame_classify(uint64_t raw_type);

/*
 * Decodes the leading varint frame type from `in_buf` (`in_len` bytes) and
 * populates `out_info` with the raw type, frame class, and type-encoded flags.
 */
kira_quic_status_t kira_quic_frame_decode_type(const uint8_t *in_buf,
                                               size_t in_len,
                                               kira_quic_frame_info_t *out_info,
                                               size_t *out_consumed);

/*
 * Returns true if `frame_class` is permitted in `pkt_type` per RFC 9000 Table 3.
 */
bool kira_quic_frame_allowed_in_pkt(kira_quic_frame_class_t frame_class,
                                    kira_quic_pkt_type_t pkt_type);

/* Human-readable name helpers */
const char *kira_quic_frame_class_name(kira_quic_frame_class_t frame_class);
const char *kira_quic_pkt_type_name(kira_quic_pkt_type_t pkt_type);
const char *kira_quic_status_str(kira_quic_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_QUIC_HDR_H */
