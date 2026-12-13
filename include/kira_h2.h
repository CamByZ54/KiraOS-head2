#ifndef KIRA_H2_H
#define KIRA_H2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.8.0 RFC 7540 HTTP/2 Frame Header & RFC 7541 HPACK Static Table Codec
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements:
 *   - RFC 7540 Section 3.5: Client connection preface constant & validator
 *   - RFC 7540 Section 4.1: 9-byte big-endian HTTP/2 frame header encode/decode
 *     (24-bit length, 8-bit type, 8-bit flags, 1-bit reserved, 31-bit stream ID)
 *   - RFC 7540 Section 6: Frame-level structural validation for DATA, HEADERS,
 *     PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY,
 *     WINDOW_UPDATE, and CONTINUATION frames
 *   - RFC 7540 Section 6.5: SETTINGS payload parser, encoder, defaults, and
 *     validated state application
 *   - RFC 7540 Sections 6.7–6.9: PING, GOAWAY, and WINDOW_UPDATE payload codecs
 *   - RFC 7541 Appendix A: Full 61-entry HPACK static table (1-based lookup &
 *     reverse exact/name lookup)
 *   - RFC 7541 Section 5.1: Variable-length HPACK integer prefix encoder/decoder
 *     for 1..8-bit prefixes with overflow and truncation protection
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Wire format constants */
#define KIRA_H2_FRAME_HEADER_SIZE        9U
#define KIRA_H2_SETTING_ENTRY_SIZE       6U
#define KIRA_H2_PING_PAYLOAD_SIZE        8U
#define KIRA_H2_GOAWAY_MIN_PAYLOAD_SIZE  8U
#define KIRA_H2_WINDOW_UPDATE_SIZE       4U
#define KIRA_H2_RST_STREAM_SIZE          4U
#define KIRA_H2_PRIORITY_SIZE            5U
#define KIRA_H2_PREFACE_SIZE             24U

#define KIRA_H2_MAX_LENGTH               0x00FFFFFFU /* 24-bit max: 16,777,215 */
#define KIRA_H2_MAX_STREAM_ID            0x7FFFFFFFU /* 31-bit max             */
#define KIRA_H2_DEFAULT_MAX_FRAME_SIZE   16384U      /* RFC 7540 Section 6.5.2 */
#define KIRA_H2_MIN_MAX_FRAME_SIZE       16384U
#define KIRA_H2_MAX_MAX_FRAME_SIZE       16777215U
#define KIRA_H2_DEFAULT_HEADER_TABLE_SZ  4096U
#define KIRA_H2_DEFAULT_WINDOW_SIZE      65535U
#define KIRA_H2_MAX_WINDOW_SIZE          0x7FFFFFFFU

/* RFC 7540 Section 3.5 HTTP/2 Connection Preface (24 bytes) */
#define KIRA_H2_CONNECTION_PREFACE       "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

/* RFC 7540 Section 6 Frame Types */
typedef enum {
    KIRA_H2_FRAME_DATA          = 0x00,
    KIRA_H2_FRAME_HEADERS       = 0x01,
    KIRA_H2_FRAME_PRIORITY      = 0x02,
    KIRA_H2_FRAME_RST_STREAM    = 0x03,
    KIRA_H2_FRAME_SETTINGS      = 0x04,
    KIRA_H2_FRAME_PUSH_PROMISE  = 0x05,
    KIRA_H2_FRAME_PING          = 0x06,
    KIRA_H2_FRAME_GOAWAY        = 0x07,
    KIRA_H2_FRAME_WINDOW_UPDATE = 0x08,
    KIRA_H2_FRAME_CONTINUATION  = 0x09
} kira_h2_frame_type_t;

/* RFC 7540 Frame Flags */
#define KIRA_H2_FLAG_NONE                0x00U
#define KIRA_H2_FLAG_END_STREAM          0x01U /* DATA, HEADERS               */
#define KIRA_H2_FLAG_ACK                 0x01U /* SETTINGS, PING              */
#define KIRA_H2_FLAG_END_HEADERS         0x04U /* HEADERS, PUSH_PROMISE, CONT */
#define KIRA_H2_FLAG_PADDED              0x08U /* DATA, HEADERS, PUSH_PROMISE */
#define KIRA_H2_FLAG_PRIORITY            0x20U /* HEADERS                     */

/* RFC 7540 Section 6.5.2 Defined SETTINGS Identifiers */
typedef enum {
    KIRA_H2_SETTINGS_HEADER_TABLE_SIZE      = 0x0001,
    KIRA_H2_SETTINGS_ENABLE_PUSH            = 0x0002,
    KIRA_H2_SETTINGS_MAX_CONCURRENT_STREAMS = 0x0003,
    KIRA_H2_SETTINGS_INITIAL_WINDOW_SIZE    = 0x0004,
    KIRA_H2_SETTINGS_MAX_FRAME_SIZE         = 0x0005,
    KIRA_H2_SETTINGS_MAX_HEADER_LIST_SIZE   = 0x0006
} kira_h2_setting_id_t;

/* RFC 7540 Section 7 Error Codes */
typedef enum {
    KIRA_H2_ERRCODE_NO_ERROR            = 0x00,
    KIRA_H2_ERRCODE_PROTOCOL_ERROR      = 0x01,
    KIRA_H2_ERRCODE_INTERNAL_ERROR      = 0x02,
    KIRA_H2_ERRCODE_FLOW_CONTROL_ERROR  = 0x03,
    KIRA_H2_ERRCODE_SETTINGS_TIMEOUT    = 0x04,
    KIRA_H2_ERRCODE_STREAM_CLOSED       = 0x05,
    KIRA_H2_ERRCODE_FRAME_SIZE_ERROR    = 0x06,
    KIRA_H2_ERRCODE_REFUSED_STREAM      = 0x07,
    KIRA_H2_ERRCODE_CANCEL              = 0x08,
    KIRA_H2_ERRCODE_COMPRESSION_ERROR   = 0x09,
    KIRA_H2_ERRCODE_CONNECT_ERROR       = 0x0A,
    KIRA_H2_ERRCODE_ENHANCE_YOUR_CALM   = 0x0B,
    KIRA_H2_ERRCODE_INADEQUATE_SECURITY = 0x0C,
    KIRA_H2_ERRCODE_HTTP_1_1_REQUIRED   = 0x0D
} kira_h2_error_code_t;

/* RFC 7541 Appendix A Static Table Size */
#define KIRA_HPACK_STATIC_TABLE_SIZE     61U

/* API Status Codes */
#define KIRA_H2_OK                        0
#define KIRA_H2_ERR_ARGS                 -1
#define KIRA_H2_ERR_BUF_TOO_SMALL        -2
#define KIRA_H2_ERR_INCOMPLETE           -3
#define KIRA_H2_ERR_FRAME_SIZE           -4
#define KIRA_H2_ERR_PROTOCOL             -5
#define KIRA_H2_ERR_FLOW_CONTROL         -6
#define KIRA_H2_ERR_OUT_OF_RANGE         -7
#define KIRA_H2_ERR_OVERFLOW             -8
#define KIRA_H2_ERR_INVALID_PREFIX       -9

/* RFC 7540 Section 4.1 9-byte Frame Header */
typedef struct {
    uint32_t length;    /* 24-bit payload length (0..16777215)        */
    uint8_t  type;      /* 8-bit frame type (kira_h2_frame_type_t)    */
    uint8_t  flags;     /* 8-bit frame-type-specific flags            */
    uint32_t stream_id; /* 31-bit stream identifier (R bit cleared)   */
} kira_h2_frame_header_t;

/* Single RFC 7540 Section 6.5.1 SETTINGS key/value pair */
typedef struct {
    uint16_t id;
    uint32_t value;
} kira_h2_setting_t;

/* Resolved HTTP/2 connection settings state */
typedef struct {
    uint32_t header_table_size;
    uint32_t enable_push;
    uint32_t max_concurrent_streams;
    uint32_t initial_window_size;
    uint32_t max_frame_size;
    uint32_t max_header_list_size;
    bool     has_max_concurrent_streams;
    bool     has_max_header_list_size;
} kira_h2_settings_t;

/* Decoded GOAWAY payload (RFC 7540 Section 6.8) */
typedef struct {
    uint32_t       last_stream_id; /* 31-bit last processed stream ID */
    uint32_t       error_code;     /* 32-bit RFC 7540 error code      */
    const uint8_t *debug_data;     /* Zero-copy pointer (may be NULL) */
    size_t         debug_len;      /* Length of opaque debug data     */
} kira_h2_goaway_t;

/* RFC 7541 HPACK static table entry */
typedef struct {
    const char *name;
    const char *value;
} kira_hpack_header_t;

/* -------------------------------------------------------------------------
 * Diagnostics & Utilities
 * ------------------------------------------------------------------------- */

/* Return human-readable description for a KIRA_H2_* status code. */
const char *kira_h2_strerror(int status);

/* Return human-readable name for a known HTTP/2 frame type (or "UNKNOWN"). */
const char *kira_h2_frame_type_name(uint8_t type);

/* Return human-readable name for a known SETTINGS ID (or "UNKNOWN"). */
const char *kira_h2_setting_name(uint16_t id);

/* Return true if buf[0..23] matches the RFC 7540 client connection preface. */
bool kira_h2_check_preface(const uint8_t *buf, size_t buf_len);

/* -------------------------------------------------------------------------
 * HTTP/2 Frame Header Codec (RFC 7540 Section 4.1 & Section 6)
 * ------------------------------------------------------------------------- */

/*
 * Encode a 9-byte HTTP/2 frame header into big-endian wire format.
 * Rejects length > KIRA_H2_MAX_LENGTH (24-bit) or stream_id > KIRA_H2_MAX_STREAM_ID (31-bit).
 * Always clears the reserved (R) bit on the wire.
 */
int kira_h2_frame_header_encode(const kira_h2_frame_header_t *hdr,
                                uint8_t *out, size_t out_cap);

/*
 * Decode a 9-byte HTTP/2 frame header from big-endian wire format.
 * Ignores (masks off) the reserved (R) bit per RFC 7540 Section 4.1.
 */
int kira_h2_frame_header_decode(const uint8_t *buf, size_t buf_len,
                                kira_h2_frame_header_t *out);

/*
 * Validate frame header structural rules per RFC 7540 Section 6
 * (stream ID zero/non-zero constraints, fixed/multiple payload lengths,
 * and max_frame_size limit when max_frame_size > 0).
 */
int kira_h2_frame_header_validate(const kira_h2_frame_header_t *hdr,
                                  uint32_t max_frame_size);

/* -------------------------------------------------------------------------
 * SETTINGS, PING, GOAWAY & WINDOW_UPDATE Payload Codecs
 * ------------------------------------------------------------------------- */

/* Initialize settings struct to RFC 7540 Section 6.5.2 defaults. */
void kira_h2_settings_init_defaults(kira_h2_settings_t *settings);

/*
 * Parse a SETTINGS frame payload (must be a multiple of 6 bytes) into out_pairs.
 * Sets *out_count to the number of pairs parsed.
 */
int kira_h2_settings_parse(const uint8_t *payload, size_t payload_len,
                           kira_h2_setting_t *out_pairs, size_t max_pairs,
                           size_t *out_count);

/*
 * Encode an array of SETTINGS key/value pairs into 6-byte big-endian entries.
 * Sets *out_len to count * 6 on success.
 */
int kira_h2_settings_encode(const kira_h2_setting_t *pairs, size_t count,
                            uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Apply parsed SETTINGS pairs to a kira_h2_settings_t state, validating
 * RFC 7540 Section 6.5.2 bounds. Unknown setting IDs are ignored per spec.
 * Application is atomic: on validation error, *settings is left unchanged.
 */
int kira_h2_settings_apply(kira_h2_settings_t *settings,
                           const kira_h2_setting_t *pairs, size_t count);

/* Encode/decode 4-byte WINDOW_UPDATE payload (31-bit increment, must be > 0). */
int kira_h2_window_update_encode(uint32_t increment, uint8_t *out, size_t out_cap);
int kira_h2_window_update_decode(const uint8_t *payload, size_t payload_len,
                                 uint32_t *out_increment);

/* Encode/decode GOAWAY payload (8-byte header + optional opaque debug data). */
int kira_h2_goaway_encode(const kira_h2_goaway_t *goaway,
                          uint8_t *out, size_t out_cap, size_t *out_len);
int kira_h2_goaway_decode(const uint8_t *payload, size_t payload_len,
                          kira_h2_goaway_t *out);

/* Encode/decode 8-byte PING opaque data payload. */
int kira_h2_ping_encode(const uint8_t opaque[KIRA_H2_PING_PAYLOAD_SIZE],
                        uint8_t *out, size_t out_cap);
int kira_h2_ping_decode(const uint8_t *payload, size_t payload_len,
                        uint8_t out_opaque[KIRA_H2_PING_PAYLOAD_SIZE]);

/* -------------------------------------------------------------------------
 * RFC 7541 HPACK Static Table & Integer Prefix Codec
 * ------------------------------------------------------------------------- */

/*
 * Look up an entry in the RFC 7541 Appendix A static table by 1-based index (1..61).
 */
int kira_hpack_static_get(size_t index, kira_hpack_header_t *out);

/*
 * Find a header in the HPACK static table.
 * Returns 1-based index (1..61) if found, or 0 if not present.
 * If an exact (name, value) match is found, sets *exact_match = true (if non-NULL).
 * Otherwise, if a name-only match is found, returns its first 1-based index and
 * sets *exact_match = false.
 */
size_t kira_hpack_static_find(const char *name, const char *value,
                              bool *exact_match);

/*
 * Encode an unsigned integer using RFC 7541 Section 5.1 N-bit prefix encoding
 * (1 <= prefix_bits <= 8). Upper (8 - prefix_bits) bits of byte 0 are taken
 * from prefix_flags.
 */
int kira_hpack_int_encode(uint64_t value, uint8_t prefix_bits,
                          uint8_t prefix_flags, uint8_t *out, size_t out_cap,
                          size_t *out_len);

/*
 * Decode an unsigned integer using RFC 7541 Section 5.1 N-bit prefix encoding
 * (1 <= prefix_bits <= 8). Sets *out_value and (if non-NULL) *out_consumed.
 */
int kira_hpack_int_decode(const uint8_t *buf, size_t buf_len,
                          uint8_t prefix_bits, uint64_t *out_value,
                          size_t *out_consumed);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_H2_H */
