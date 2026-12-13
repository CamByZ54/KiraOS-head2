#ifndef KIRA_DROP_H
#define KIRA_DROP_H

/*
 * KiraOS v1.3.0 — KiraDrop P2P LAN File Transfer Protocol Engine
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 * Provides:
 *   - AirDrop-style transfer state machine:
 *       IDLE -> OFFER -> ACCEPTED/REJECTED -> TRANSFERRING -> COMPLETED/FAILED
 *   - Big-endian binary frame encoder/decoder with per-chunk IEEE 802.3 CRC32
 *   - Resume offset tracking and automatic re-sync / retransmission requests
 *   - Strict filename sanitization blocking path traversal and unsafe characters
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_DROP_VERSION            "1.3.0"
#define KIRA_DROP_PROTO_VERSION      1U
#define KIRA_DROP_MAGIC              0x4B445250U /* "KDRP" */
#define KIRA_DROP_HEADER_SIZE        28U

#define KIRA_DROP_MAX_CHUNK_SIZE     65536U
#define KIRA_DROP_DEFAULT_CHUNK_SIZE 16384U
#define KIRA_DROP_MAX_FILENAME       255U
#define KIRA_DROP_MAX_PEER_NAME      64U
#define KIRA_DROP_MAX_REASON_LEN     127U
#define KIRA_DROP_DEFAULT_MAX_RETRY  5U

/* Frame flags (bitmask) */
#define KIRA_DROP_FLAG_NONE          0x0000U
#define KIRA_DROP_FLAG_LAST_CHUNK    0x0001U
#define KIRA_DROP_FLAG_RESUME        0x0002U
#define KIRA_DROP_FLAG_HAS_FILE_CRC  0x0004U

typedef enum {
    KIRA_DROP_OK = 0,
    KIRA_DROP_ERR_INVALID_ARG = -1,
    KIRA_DROP_ERR_INVALID_STATE = -2,
    KIRA_DROP_ERR_BAD_MAGIC = -3,
    KIRA_DROP_ERR_BAD_VERSION = -4,
    KIRA_DROP_ERR_BAD_TYPE = -5,
    KIRA_DROP_ERR_CRC_MISMATCH = -6,
    KIRA_DROP_ERR_BUFFER_TOO_SMALL = -7,
    KIRA_DROP_ERR_TRUNCATED = -8,
    KIRA_DROP_ERR_CHUNK_TOO_LARGE = -9,
    KIRA_DROP_ERR_OFFSET_MISMATCH = -10,
    KIRA_DROP_ERR_TRANSFER_ID_MISMATCH = -11,
    KIRA_DROP_ERR_UNSAFE_FILENAME = -12,
    KIRA_DROP_ERR_SIZE_OVERFLOW = -13,
    KIRA_DROP_ERR_REJECTED = -14,
    KIRA_DROP_ERR_ABORTED = -15
} kira_drop_err_t;

typedef enum {
    KIRA_DROP_ROLE_SENDER = 0,
    KIRA_DROP_ROLE_RECEIVER = 1
} kira_drop_role_t;

typedef enum {
    KIRA_DROP_STATE_IDLE = 0,
    KIRA_DROP_STATE_OFFER,
    KIRA_DROP_STATE_ACCEPTED,
    KIRA_DROP_STATE_REJECTED,
    KIRA_DROP_STATE_TRANSFERRING,
    KIRA_DROP_STATE_COMPLETED,
    KIRA_DROP_STATE_FAILED
} kira_drop_state_t;

typedef enum {
    KIRA_DROP_FRAME_OFFER = 1,
    KIRA_DROP_FRAME_ACCEPT = 2,
    KIRA_DROP_FRAME_REJECT = 3,
    KIRA_DROP_FRAME_DATA = 4,
    KIRA_DROP_FRAME_ACK = 5,
    KIRA_DROP_FRAME_RESUME = 6,
    KIRA_DROP_FRAME_COMPLETE = 7,
    KIRA_DROP_FRAME_ABORT = 8
} kira_drop_frame_type_t;

typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  type;
    uint16_t flags;
    uint32_t transfer_id;
    uint64_t offset;
    uint32_t payload_len;
    uint32_t payload_crc32;
} kira_drop_frame_header_t;

typedef struct {
    uint32_t          transfer_id;
    kira_drop_role_t  role;
    kira_drop_state_t state;
    char              peer_name[KIRA_DROP_MAX_PEER_NAME + 1];
    char              filename[KIRA_DROP_MAX_FILENAME + 1];
    uint64_t          total_size;
    uint64_t          resume_offset;
    uint64_t          bytes_transferred;
    uint64_t          bytes_acked;
    uint32_t          chunk_size;
    uint32_t          chunks_processed;
    uint32_t          crc_errors;
    uint32_t          retries;
    uint32_t          max_retries;
    bool              has_expected_file_crc;
    uint32_t          expected_file_crc32;
    uint32_t          running_crc_state;
    kira_drop_err_t   last_error;
    char              fail_reason[KIRA_DROP_MAX_REASON_LEN + 1];
} kira_drop_session_t;

/* -------------------------------------------------------------------------
 * CRC-32 (IEEE 802.3 / ISO 3309, polynomial 0xEDB88320)
 * ------------------------------------------------------------------------- */
uint32_t kira_drop_crc32_init(void);
uint32_t kira_drop_crc32_update(uint32_t crc, const uint8_t *data, size_t len);
uint32_t kira_drop_crc32_final(uint32_t crc);
uint32_t kira_drop_crc32(const uint8_t *data, size_t len);

/* -------------------------------------------------------------------------
 * Filename Sanitization & Validation (blocks path traversal)
 * ------------------------------------------------------------------------- */

/* Returns true iff name is a safe single-component filename (no '/', '\',
 * "..", drive prefixes, control characters, or reserved "." / ".."). */
bool kira_drop_is_filename_safe(const char *name);

/* Sanitizes raw_name into out_buf (capacity out_cap).
 * Explicitly rejects path traversal ("..", "/", "\", drive letters like "C:"),
 * leading '.' dotfiles, UTF-8 Bidi override sequences, empty/whitespace-only
 * names, and "." / ".." with KIRA_DROP_ERR_UNSAFE_FILENAME.
 * Replaces unsafe punctuation (:*?"<>|) and control chars with '_'.
 * Returns KIRA_DROP_OK on success, or a negative kira_drop_err_t on error. */
int kira_drop_sanitize_filename(const char *raw_name,
                                char *out_buf,
                                size_t out_cap);

/* Opens a new receive file safely inside dirfd after verifying
 * kira_drop_is_filename_safe(filename). Uses
 * openat(dirfd, filename, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)
 * to block symlink traversal and overwriting existing files.
 * Writes the opened file descriptor to *out_fd and returns KIRA_DROP_OK on success. */
int kira_drop_open_recv_file(int dirfd, const char *filename, int *out_fd);

/* -------------------------------------------------------------------------
 * State Machine & Diagnostics Helpers
 * ------------------------------------------------------------------------- */
bool kira_drop_state_can_transition(kira_drop_state_t from, kira_drop_state_t to);
const char *kira_drop_state_name(kira_drop_state_t state);
const char *kira_drop_frame_type_name(kira_drop_frame_type_t type);
const char *kira_drop_err_name(kira_drop_err_t err);

/* -------------------------------------------------------------------------
 * Binary Wire Frame Encoder / Decoder (Big-Endian, CRC32 per chunk)
 * ------------------------------------------------------------------------- */

/* Encodes a binary KiraDrop frame into out_buf.
 * Populates magic, version, and payload_crc32 automatically on the wire.
 * Returns KIRA_DROP_OK on success and writes total bytes to *out_written. */
int kira_drop_frame_encode(const kira_drop_frame_header_t *hdr,
                           const uint8_t *payload,
                           uint8_t *out_buf,
                           size_t out_cap,
                           size_t *out_written);

/* Decodes and validates a binary KiraDrop frame from wire_buf.
 * Verifies magic, version, frame type, length bounds, and payload CRC32.
 * On success, *out_payload points into wire_buf (or NULL if payload_len == 0)
 * and *out_consumed receives KIRA_DROP_HEADER_SIZE + payload_len. */
int kira_drop_frame_decode(const uint8_t *wire_buf,
                           size_t wire_len,
                           kira_drop_frame_header_t *out_hdr,
                           const uint8_t **out_payload,
                           size_t *out_consumed);

/* -------------------------------------------------------------------------
 * Session Lifecycle & AirDrop-Style Protocol Engine
 * ------------------------------------------------------------------------- */
int kira_drop_session_init(kira_drop_session_t *sess,
                           kira_drop_role_t role,
                           uint32_t transfer_id,
                           const char *peer_name);

/* Sender: validates & sanitizes filename, transitions IDLE -> OFFER,
 * and encodes an OFFER frame. */
int kira_drop_sender_create_offer(kira_drop_session_t *sess,
                                  const char *filename,
                                  uint64_t total_size,
                                  uint32_t chunk_size,
                                  bool has_file_crc,
                                  uint32_t file_crc32,
                                  uint8_t *out_frame,
                                  size_t out_cap,
                                  size_t *out_len);

/* Sender: processes an incoming control frame (ACCEPT, REJECT, ACK, RESUME,
 * COMPLETE, ABORT) from the receiver and updates state/offsets accordingly. */
int kira_drop_sender_handle_frame(kira_drop_session_t *sess,
                                  const uint8_t *wire_buf,
                                  size_t wire_len,
                                  size_t *out_consumed);

/* Sender: encodes the next DATA chunk at sess->bytes_transferred.
 * Auto-transitions ACCEPTED -> TRANSFERRING on the first chunk.
 * Advances sess->bytes_transferred by chunk_len. */
int kira_drop_sender_next_chunk(kira_drop_session_t *sess,
                                const uint8_t *chunk_data,
                                size_t chunk_len,
                                uint8_t *out_frame,
                                size_t out_cap,
                                size_t *out_len);

/* Receiver: decodes an OFFER frame, sanitizes filename (blocking path
 * traversal), initializes session metadata, and transitions IDLE -> OFFER. */
int kira_drop_receiver_handle_offer(kira_drop_session_t *sess,
                                    const uint8_t *wire_buf,
                                    size_t wire_len,
                                    size_t *out_consumed);

/* Receiver: accepts a pending OFFER (with optional resume_offset <= total_size),
 * transitions OFFER -> ACCEPTED, and encodes an ACCEPT frame. */
int kira_drop_receiver_accept(kira_drop_session_t *sess,
                              uint64_t resume_offset,
                              uint8_t *out_frame,
                              size_t out_cap,
                              size_t *out_len);

/* Receiver: rejects a pending OFFER, transitions OFFER -> REJECTED,
 * and encodes a REJECT frame. */
int kira_drop_receiver_reject(kira_drop_session_t *sess,
                              const char *reason,
                              uint8_t *out_frame,
                              size_t out_cap,
                              size_t *out_len);

/* Receiver: processes an incoming DATA (or ABORT) frame.
 * Verifies CRC32, transfer_id, and contiguous offset.
 * - On valid chunk: copies payload to out_chunk_buf (if non-NULL), advances
 *   bytes_transferred/bytes_acked, and encodes an ACK or COMPLETE reply frame.
 * - On CRC mismatch or offset mismatch: encodes a RESUME frame (or ABORT if
 *   max_retries exceeded) into out_reply_frame (if provided) and returns the
 *   corresponding error code. */
int kira_drop_receiver_handle_data(kira_drop_session_t *sess,
                                   const uint8_t *wire_buf,
                                   size_t wire_len,
                                   uint8_t *out_chunk_buf,
                                   size_t out_chunk_cap,
                                   uint64_t *out_offset,
                                   size_t *out_chunk_len,
                                   uint8_t *out_reply_frame,
                                   size_t out_reply_cap,
                                   size_t *out_reply_len);

/* Requests a resume from resume_offset (<= total_size) during ACCEPTED or
 * TRANSFERRING and encodes a RESUME control frame. */
int kira_drop_session_request_resume(kira_drop_session_t *sess,
                                     uint64_t resume_offset,
                                     uint8_t *out_frame,
                                     size_t out_cap,
                                     size_t *out_len);

/* Aborts any non-terminal session (-> FAILED) and encodes an ABORT frame. */
int kira_drop_session_abort(kira_drop_session_t *sess,
                            const char *reason,
                            uint8_t *out_frame,
                            size_t out_cap,
                            size_t *out_len);

/* Returns transfer completion percentage in [0.0, 100.0]. */
double kira_drop_session_progress(const kira_drop_session_t *sess);

/* Formats a single-line human-readable status string for KiraOS UI/logs.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_drop_format_status(const kira_drop_session_t *sess,
                            char *buf,
                            size_t buf_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DROP_H */
