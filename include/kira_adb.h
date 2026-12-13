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

/* Return human-readable string for a KIRA_ADB_* status code. */
const char *kira_adb_strerror(int err);

/* Return true if command is one of the 7 standard ADB commands. */
bool kira_adb_command_is_valid(uint32_t command);

/* Return 4-char ASCII name ("CNXN", "AUTH", ...) or "UNKNOWN". */
const char *kira_adb_command_name(uint32_t command);

/* Compute the expected magic field: command ^ 0xFFFFFFFFU. */
uint32_t kira_adb_command_magic(uint32_t command);

/* Compute the ADB unsigned 32-bit byte-sum checksum over payload bytes. */
uint32_t kira_adb_checksum(const uint8_t *data, size_t len);

/* Initialize a header struct with computed data_check and magic. */
int kira_adb_header_init(kira_adb_header_t *hdr,
                         uint32_t command,
                         uint32_t arg0,
                         uint32_t arg1,
                         const uint8_t *payload,
                         size_t payload_len);

/* Validate header command and magic == (command ^ 0xFFFFFFFFU). */
int kira_adb_header_validate(const kira_adb_header_t *hdr);

/* Verify payload length and unsigned byte-sum checksum against header. */
int kira_adb_verify_payload(const kira_adb_header_t *hdr,
                            const uint8_t *payload,
                            size_t payload_len);

/* -------------------------------------------------------------------------
 * Header & Frame Codec
 * ------------------------------------------------------------------------- */

/* Encode a validated 24-byte ADB header in little-endian wire order. */
int kira_adb_encode_header(const kira_adb_header_t *hdr,
                           uint8_t out_buf[KIRA_ADB_HEADER_SIZE]);

/* Decode and validate a 24-byte little-endian ADB header from raw bytes. */
int kira_adb_decode_header(const uint8_t *in_buf,
                           size_t in_len,
                           kira_adb_header_t *out_hdr);

/*
 * Encode a complete ADB frame (24-byte header + payload) into out_buf.
 * Automatically computes data_check (byte sum) and magic (command ^ 0xFFFFFFFFU).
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
 * If max_payload > 0, rejects frames with data_length > max_payload.
 * Returns KIRA_ADB_ERR_INCOMPLETE if fewer than (24 + data_length) bytes exist.
 */
int kira_adb_decode_frame(const uint8_t *in_buf,
                          size_t in_len,
                          size_t max_payload,
                          kira_adb_message_t *out_msg,
                          size_t *out_consumed);

/* -------------------------------------------------------------------------
 * Standard ADB Command Frame Builders
 * ------------------------------------------------------------------------- */

/* CNXN(version, maxdata, system-identity-string) */
int kira_adb_build_cnxn(uint32_t version,
                        uint32_t maxdata,
                        const char *system_identity,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/* AUTH(type, 0, data) where type is KIRA_ADB_AUTH_{TOKEN,SIGNATURE,RSAPUBLICKEY} */
int kira_adb_build_auth(uint32_t auth_type,
                        const uint8_t *data,
                        size_t data_len,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/* OPEN(local_id, 0, destination\0) - includes trailing NUL per ADB spec */
int kira_adb_build_open(uint32_t local_id,
                        const char *destination,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/* OKAY(local_id, remote_id) - zero payload */
int kira_adb_build_okay(uint32_t local_id,
                        uint32_t remote_id,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/* WRTE(local_id, remote_id, data) */
int kira_adb_build_wrte(uint32_t local_id,
                        uint32_t remote_id,
                        const uint8_t *data,
                        size_t data_len,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/* CLSE(local_id, remote_id) - zero payload */
int kira_adb_build_clse(uint32_t local_id,
                        uint32_t remote_id,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/* SYNC(online, sequence) - zero payload */
int kira_adb_build_sync(uint32_t online,
                        uint32_t sequence,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written);

/* -------------------------------------------------------------------------
 * Incremental Byte-Stream Decoder
 * ------------------------------------------------------------------------- */

/* Initialize incremental decoder with caller-owned payload assembly buffer. */
int kira_adb_stream_init(kira_adb_stream_decoder_t *dec,
                         uint8_t *payload_buf,
                         size_t payload_cap);

/* Reset stream decoder state to await the next 24-byte header. */
void kira_adb_stream_reset(kira_adb_stream_decoder_t *dec);

/*
 * Feed arbitrary bytes from a transport into the stream decoder.
 * Advances *consumed by the number of input bytes consumed.
 * Returns:
 *   KIRA_ADB_OK             - Complete, verified message populated in out_msg
 *                             (dec is automatically reset for the next frame;
 *                              out_msg->payload points into dec->payload_buf).
 *   KIRA_ADB_ERR_INCOMPLETE - More bytes required to finish current frame.
 *   Other KIRA_ADB_ERR_*    - Protocol, magic, checksum, or capacity error
 *                             (dec is reset on error).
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
