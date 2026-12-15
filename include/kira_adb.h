#ifndef KIRA_ADB_H
#define KIRA_ADB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.7.0 Android ADB Wire Protocol Framing Codec
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements the standard Android Debug Bridge (ADB) binary wire protocol:
 *   - 24-byte little-endian message header (command, arg0, arg1, data_length,
 *     data_check, magic)
 *   - All 7 standard commands: CNXN, AUTH, OPEN, OKAY, WRTE, CLSE, SYNC
 *   - Strict magic validation: magic == (command ^ 0xFFFFFFFFU)
 *   - Unsigned 32-bit byte-sum payload checksum computation & verification
 *   - Zero-copy frame decoder, frame encoder, command-specific builders,
 *     and incremental byte-stream decoder for USB/TCP/Unix transports
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Wire format constants */
#define KIRA_ADB_HEADER_SIZE          24U
#define KIRA_ADB_MAGIC_MASK           0xFFFFFFFFU

/* Protocol versions and standard payload limits */
#define KIRA_ADB_VERSION              0x01000000U
#define KIRA_ADB_VERSION_SKIP_CHKSUM  0x01000001U
#define KIRA_ADB_MAXDATA_V1           4096U
#define KIRA_ADB_MAXDATA_DEFAULT      (256U * 1024U)
#define KIRA_ADB_MAXDATA_MAX          (1024U * 1024U)

/* Standard ADB 4-byte ASCII little-endian command identifiers */
#define KIRA_ADB_CMD_SYNC             0x434E5953U /* "SYNC" */
#define KIRA_ADB_CMD_CNXN             0x4E584E43U /* "CNXN" */
#define KIRA_ADB_CMD_AUTH             0x48545541U /* "AUTH" */
#define KIRA_ADB_CMD_OPEN             0x4E45504FU /* "OPEN" */
#define KIRA_ADB_CMD_OKAY             0x59414B4FU /* "OKAY" */
#define KIRA_ADB_CMD_CLSE             0x45534C43U /* "CLSE" */
#define KIRA_ADB_CMD_WRTE             0x45545257U /* "WRTE" */

/* AUTH arg0 subtypes */
#define KIRA_ADB_AUTH_TOKEN           1U
#define KIRA_ADB_AUTH_SIGNATURE       2U
#define KIRA_ADB_AUTH_RSAPUBLICKEY    3U

/* Status / error codes */
#define KIRA_ADB_OK                    0
#define KIRA_ADB_ERR_ARGS             -1
#define KIRA_ADB_ERR_BUF_TOO_SMALL    -2
#define KIRA_ADB_ERR_INCOMPLETE       -3
#define KIRA_ADB_ERR_BAD_COMMAND      -4
#define KIRA_ADB_ERR_BAD_MAGIC        -5
#define KIRA_ADB_ERR_BAD_CHECKSUM     -6
#define KIRA_ADB_ERR_PAYLOAD_TOO_LARGE -7
#define KIRA_ADB_ERR_OVERFLOW         -8
#define KIRA_ADB_ERR_PROTOCOL         -9

/* Standard 24-byte ADB message header (host byte order representation) */
typedef struct {
    uint32_t command;     /* Command identifier (CNXN, AUTH, OPEN, ...) */
    uint32_t arg0;        /* First command-specific argument            */
    uint32_t arg1;        /* Second command-specific argument           */
    uint32_t data_length; /* Payload length in bytes (0 allowed)        */
    uint32_t data_check;  /* Unsigned 32-bit byte sum of payload        */
    uint32_t magic;       /* command ^ 0xFFFFFFFFU                      */
} kira_adb_header_t;

/* Decoded ADB message with zero-copy payload pointer */
typedef struct {
    kira_adb_header_t header;
    const uint8_t    *payload; /* NULL when header.data_length == 0 */
} kira_adb_message_t;

/* Incremental stream decoder state */
typedef enum {
    KIRA_ADB_STREAM_HEADER  = 0,
    KIRA_ADB_STREAM_PAYLOAD = 1
} kira_adb_stream_state_t;

/* Incremental byte-stream framer for fragmented transports */
typedef struct {
    kira_adb_stream_state_t state;
    uint8_t                 hdr_buf[KIRA_ADB_HEADER_SIZE];
    size_t                  hdr_pos;
    kira_adb_header_t       cur_hdr;
    uint8_t                *payload_buf;
    size_t                  payload_cap;
    size_t                  payload_pos;
} kira_adb_stream_decoder_t;

/* -------------------------------------------------------------------------
 * Utility & Validation Functions
 * ------------------------------------------------------------------------- */

/*
 * Return human-readable string for a KIRA_ADB_* status code.
 * requires:   none.
 * ensures:    returns non-NULL static string literal.
 * terminates: O(1).
 * effects:    none (pure).
 */
const char *kira_adb_strerror(int err);

/*
 * Return true if command is one of the 7 standard ADB commands.
 * requires:   none.
 * ensures:    returns true iff command is SYNC/CNXN/AUTH/OPEN/OKAY/CLSE/WRTE.
 * terminates: O(1).
 * effects:    none (pure).
 */
bool kira_adb_command_is_valid(uint32_t command);

/*
 * Return 4-char ASCII name ("CNXN", "AUTH", ...) or "UNKNOWN".
 * requires:   none.
 * ensures:    returns non-NULL static string literal.
 * terminates: O(1).
 * effects:    none (pure).
 */
const char *kira_adb_command_name(uint32_t command);

/*
 * Compute the expected magic field: command ^ 0xFFFFFFFFU.
 * requires:   none.
 * ensures:    returns command ^ KIRA_ADB_MAGIC_MASK.
 * terminates: O(1).
 * effects:    none (pure).
 */
uint32_t kira_adb_command_magic(uint32_t command);

/*
 * Compute the ADB unsigned 32-bit byte-sum checksum over payload bytes.
 * requires:   data != NULL when len > 0 (NULL/0 returns 0).
 * ensures:    returns wrapping 32-bit sum of data[0..len).
 * terminates: O(len).
 * effects:    none (pure).
 */
uint32_t kira_adb_checksum(const uint8_t *data, size_t len);

/*
 * Initialize a header struct with computed data_check and magic.
 * requires:   hdr != NULL, (payload != NULL || payload_len == 0),
 *             valid command, payload_len <= KIRA_ADB_MAXDATA_MAX.
 * ensures:    populates *hdr and returns KIRA_ADB_OK on valid input.
 * terminates: O(payload_len).
 * effects:    writes *hdr only.
 */
int kira_adb_header_init(kira_adb_header_t *hdr,
                         uint32_t command,
                         uint32_t arg0,
                         uint32_t arg1,
                         const uint8_t *payload,
                         size_t payload_len);

/*
 * Validate header command, magic == (command ^ 0xFFFFFFFFU), and data_length bound.
 * requires:   hdr != NULL.
 * ensures:    returns KIRA_ADB_OK iff command, magic, and data_length <= KIRA_ADB_MAXDATA_MAX are valid.
 * terminates: O(1).
 * effects:    none (pure).
 */
int kira_adb_header_validate(const kira_adb_header_t *hdr);

/*
 * Verify payload length and unsigned byte-sum checksum against header.
 * requires:   hdr != NULL, (payload != NULL || payload_len == 0).
 * ensures:    returns KIRA_ADB_OK iff payload_len == hdr->data_length and checksum matches.
 * terminates: O(payload_len).
 * effects:    none (pure).
 */
int kira_adb_verify_payload(const kira_adb_header_t *hdr,
                            const uint8_t *payload,
                            size_t payload_len);

/* -------------------------------------------------------------------------
 * Header & Frame Codec
 * ------------------------------------------------------------------------- */

/*
 * Encode a validated 24-byte ADB header in little-endian wire order.
 * requires:   hdr != NULL, out_buf != NULL (at least 24 writable bytes).
 * ensures:    validates *hdr and writes 24 little-endian bytes to out_buf on KIRA_ADB_OK.
 * terminates: O(1).
 * effects:    writes out_buf[0..23].
 */
int kira_adb_encode_header(const kira_adb_header_t *hdr,
                           uint8_t out_buf[KIRA_ADB_HEADER_SIZE]);

/*
 * Decode and validate a 24-byte little-endian ADB header from raw bytes.
 * requires:   in_buf != NULL, out_hdr != NULL, in_len >= KIRA_ADB_HEADER_SIZE.
 * ensures:    decodes and validates header; writes *out_hdr iff KIRA_ADB_OK.
 * terminates: O(1).
 * effects:    writes *out_hdr on KIRA_ADB_OK.
 */
int kira_adb_decode_header(const uint8_t *in_buf,
                           size_t in_len,
                           kira_adb_header_t *out_hdr);

/*
 * Encode a complete ADB frame (24-byte header + payload) into out_buf.
 * requires:   out_buf != NULL, (payload != NULL || payload_len == 0),
 *             payload_len <= KIRA_ADB_MAXDATA_MAX, out_cap >= 24 + payload_len.
 * ensures:    writes header + payload to out_buf and *out_written when non-NULL.
 * terminates: O(payload_len).
 * effects:    writes out_buf[0..24+payload_len) and *out_written.
 */
int kira_adb_encode_frame(uint32_t command,
                          uint32_t arg0,
                          uint32_t arg1,
                          const uint8_t *payload,
                          size_t payload_len,
                          uint8_t *out_buf,
                          size_t out_cap,
                          size_t *out_written);

/*
 * Decode and verify a complete ADB frame from in_buf (zero-copy payload view).
 * requires:   in_buf != NULL, out_msg != NULL.
 * ensures:    validates header, effective payload limit, and checksum without wrap;
 *             returns KIRA_ADB_ERR_INCOMPLETE if truncated.
 * terminates: O(data_length).
 * effects:    writes *out_msg and *out_consumed (if non-NULL) on KIRA_ADB_OK.
 */
int kira_adb_decode_frame(const uint8_t *in_buf,
                          size_t in_len,
                          size_t max_payload,
                          kira_adb_message_t *out_msg,
                          size_t *out_consumed);

/* -------------------------------------------------------------------------
 * Standard ADB Command Frame Builders
 * ------------------------------------------------------------------------- */

/*
 * Build CNXN(version, maxdata, system-identity-string) frame.
 * requires:   system_identity != NULL, out_buf != NULL, 0 < maxdata <= KIRA_ADB_MAXDATA_MAX.
 * ensures:    rejects control chars/shell metacharacters and encodes valid CNXN frame.
 * terminates: O(strlen(system_identity)).
 * effects:    writes out_buf and *out_written (if non-NULL).
 */
int kira_adb_build_cnxn(uint32_t version,
                        uint32_t maxdata,
                        const char *system_identity,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/*
 * Build AUTH(type, 0, data) frame.
 * requires:   auth_type in {TOKEN, SIGNATURE, RSAPUBLICKEY}, out_buf != NULL.
 * ensures:    encodes AUTH frame on valid auth_type and payload bounds.
 * terminates: O(data_len).
 * effects:    writes out_buf and *out_written (if non-NULL).
 */
int kira_adb_build_auth(uint32_t auth_type,
                        const uint8_t *data,
                        size_t data_len,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/*
 * Build OPEN(local_id, 0, destination\0) frame.
 * requires:   local_id != 0, destination != NULL, out_buf != NULL.
 * ensures:    rejects control/metacharacters and encodes NUL-terminated OPEN frame.
 * terminates: O(strlen(destination)).
 * effects:    writes out_buf and *out_written (if non-NULL).
 */
int kira_adb_build_open(uint32_t local_id,
                        const char *destination,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/*
 * Build OKAY(local_id, remote_id) zero-payload frame.
 * requires:   local_id != 0, remote_id != 0, out_buf != NULL.
 * ensures:    encodes 24-byte OKAY frame.
 * terminates: O(1).
 * effects:    writes out_buf and *out_written (if non-NULL).
 */
int kira_adb_build_okay(uint32_t local_id,
                        uint32_t remote_id,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/*
 * Build WRTE(local_id, remote_id, data) frame.
 * requires:   local_id != 0, remote_id != 0, out_buf != NULL.
 * ensures:    encodes WRTE frame with verified payload checksum.
 * terminates: O(data_len).
 * effects:    writes out_buf and *out_written (if non-NULL).
 */
int kira_adb_build_wrte(uint32_t local_id,
                        uint32_t remote_id,
                        const uint8_t *data,
                        size_t data_len,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/*
 * Build CLSE(local_id, remote_id) zero-payload frame.
 * requires:   remote_id != 0, out_buf != NULL.
 * ensures:    encodes 24-byte CLSE frame.
 * terminates: O(1).
 * effects:    writes out_buf and *out_written (if non-NULL).
 */
int kira_adb_build_clse(uint32_t local_id,
                        uint32_t remote_id,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/*
 * Build SYNC(online, sequence) zero-payload frame.
 * requires:   out_buf != NULL.
 * ensures:    encodes 24-byte SYNC frame.
 * terminates: O(1).
 * effects:    writes out_buf and *out_written (if non-NULL).
 */
int kira_adb_build_sync(uint32_t online,
                        uint32_t sequence,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/* -------------------------------------------------------------------------
 * Incremental Byte-Stream Decoder
 * ------------------------------------------------------------------------- */

/*
 * Initialize incremental decoder with caller-owned payload assembly buffer.
 * requires:   dec != NULL, (payload_buf != NULL || payload_cap == 0).
 * ensures:    resets *dec to KIRA_ADB_STREAM_HEADER and binds payload buffer.
 * terminates: O(1).
 * effects:    initializes *dec.
 */
int kira_adb_stream_init(kira_adb_stream_decoder_t *dec,
                         uint8_t *payload_buf,
                         size_t payload_cap);

/*
 * Reset stream decoder state to await the next 24-byte header.
 * requires:   dec may be NULL (no-op).
 * ensures:    resets hdr_pos, payload_pos, cur_hdr, and state to HEADER.
 * terminates: O(1).
 * effects:    mutates *dec when non-NULL.
 */
void kira_adb_stream_reset(kira_adb_stream_decoder_t *dec);

/*
 * Feed arbitrary bytes from a transport into the stream decoder.
 * requires:   dec != NULL, out_msg != NULL, (data != NULL || len == 0).
 * ensures:    advances *consumed (if non-NULL); validates state invariants, header,
 *             payload capacity, and checksum; resets *dec on completion or error.
 * terminates: O(len).
 * effects:    mutates *dec, dec->payload_buf, *out_msg, and *consumed.
 */
int kira_adb_stream_feed(kira_adb_stream_decoder_t *dec,
                         const uint8_t *data,
                         size_t len,
                         size_t *consumed,
                         kira_adb_message_t *out_msg);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ADB_H */
