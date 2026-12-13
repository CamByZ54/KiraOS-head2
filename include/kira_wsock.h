#ifndef KIRA_WSOCK_H
#define KIRA_WSOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.4.0 RFC 6455 WebSocket Handshake & Frame Codec
 * Pure C11, 100% self-contained (embedded SHA-1 + Base64), zero external libraries.
 *
 * Implements RFC 6455:
 *   - Opening handshake Sec-WebSocket-Accept derivation (SHA-1 + Base64)
 *   - Client & server HTTP/1.1 Upgrade handshake builder and strict parser/verifier
 *   - Frame encoder & decoder (copying and zero-copy in-place) for:
 *       * CONTINUATION (0x0), TEXT (0x1), BINARY (0x2)
 *       * CLOSE (0x8), PING (0x9), PONG (0xA)
 *       * Masked & unmasked frames
 *       * 7-bit, 16-bit extended, and 64-bit extended payload lengths
 *   - RFC 6455 Section 5 validation (RSV bits, control frame fragmentation & size,
 *     canonical length encoding, 64-bit MSB=0, UTF-8 & close status code checks)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 6455 constants */
#define KIRA_WSOCK_GUID                 "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define KIRA_WSOCK_ACCEPT_LEN           28U
#define KIRA_WSOCK_ACCEPT_BUF_SIZE      29U
#define KIRA_WSOCK_KEY_LEN              24U
#define KIRA_WSOCK_KEY_BUF_SIZE         25U
#define KIRA_WSOCK_MAX_CTRL_PAYLOAD     125U
#define KIRA_WSOCK_MAX_HEADER_SIZE      14U
#define KIRA_WSOCK_MAX_URI              256U
#define KIRA_WSOCK_MAX_HOST             128U
#define KIRA_WSOCK_MAX_PROTO            64U
#define KIRA_WSOCK_MAX_HANDSHAKE_BYTES  8192U

/* Status / error codes */
#define KIRA_WSOCK_OK                 0
#define KIRA_WSOCK_ERR_ARGS          -1
#define KIRA_WSOCK_ERR_BUF_TOO_SMALL -2
#define KIRA_WSOCK_ERR_INCOMPLETE    -3
#define KIRA_WSOCK_ERR_PROTOCOL      -4
#define KIRA_WSOCK_ERR_HANDSHAKE     -5
#define KIRA_WSOCK_ERR_BAD_KEY       -6
#define KIRA_WSOCK_ERR_UTF8          -7
#define KIRA_WSOCK_ERR_CLOSE_CODE    -8
#define KIRA_WSOCK_ERR_OVERFLOW      -9

/* RFC 6455 Section 5.2 opcodes */
typedef enum {
    KIRA_WSOCK_OP_CONT   = 0x0,
    KIRA_WSOCK_OP_TEXT   = 0x1,
    KIRA_WSOCK_OP_BINARY = 0x2,
    KIRA_WSOCK_OP_CLOSE  = 0x8,
    KIRA_WSOCK_OP_PING   = 0x9,
    KIRA_WSOCK_OP_PONG   = 0xA
} kira_wsock_opcode_t;

/* RFC 6455 Section 7.4.1 defined close status codes */
typedef enum {
    KIRA_WSOCK_CLOSE_NORMAL        = 1000,
    KIRA_WSOCK_CLOSE_GOING_AWAY    = 1001,
    KIRA_WSOCK_CLOSE_PROTOCOL_ERR  = 1002,
    KIRA_WSOCK_CLOSE_UNSUPPORTED   = 1003,
    KIRA_WSOCK_CLOSE_NO_STATUS     = 1005, /* Reserved; MUST NOT be sent on wire */
    KIRA_WSOCK_CLOSE_ABNORMAL      = 1006, /* Reserved; MUST NOT be sent on wire */
    KIRA_WSOCK_CLOSE_INVALID_DATA  = 1007,
    KIRA_WSOCK_CLOSE_POLICY        = 1008,
    KIRA_WSOCK_CLOSE_TOO_BIG       = 1009,
    KIRA_WSOCK_CLOSE_EXT_REQUIRED  = 1010,
    KIRA_WSOCK_CLOSE_INTERNAL_ERR  = 1011,
    KIRA_WSOCK_CLOSE_TLS_HANDSHAKE = 1015  /* Reserved; MUST NOT be sent on wire */
} kira_wsock_close_code_t;

/* Parsed client HTTP/1.1 Upgrade request */
typedef struct {
    char uri[KIRA_WSOCK_MAX_URI];
    char host[KIRA_WSOCK_MAX_HOST];
    char key[64];
    char protocol[KIRA_WSOCK_MAX_PROTO];
    int  version;
    bool has_upgrade_ws;
    bool has_conn_upgrade;
} kira_wsock_handshake_req_t;

/* Parsed server HTTP/1.1 101 Upgrade response */
typedef struct {
    int  status_code;
    char accept[64];
    char protocol[KIRA_WSOCK_MAX_PROTO];
    bool has_upgrade_ws;
    bool has_conn_upgrade;
} kira_wsock_handshake_resp_t;

/* Decoded or to-be-encoded WebSocket frame */
typedef struct {
    bool                fin;
    bool                rsv1;
    bool                rsv2;
    bool                rsv3;
    kira_wsock_opcode_t opcode;
    bool                masked;
    uint8_t             mask_key[4];
    uint64_t            payload_len;
    const uint8_t      *payload;
} kira_wsock_frame_t;

/* --- Diagnostics & Validation Helpers --- */

const char *kira_wsock_strerror(int err);
bool        kira_wsock_opcode_is_control(kira_wsock_opcode_t op);
bool        kira_wsock_opcode_is_valid(uint8_t op);
bool        kira_wsock_close_code_is_valid(uint16_t code);
bool        kira_wsock_validate_utf8(const uint8_t *data, size_t len);

/* --- Opening Handshake (RFC 6455 Section 4) --- */

/*
 * Compute RFC 6455 Section 1.3 Sec-WebSocket-Accept header value:
 *   Base64(SHA-1(client_key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
 * out_cap must be at least KIRA_WSOCK_ACCEPT_BUF_SIZE (29 bytes).
 */
int kira_wsock_compute_accept(const char *client_key,
                              char *out_accept, size_t out_cap);

/* Build a client HTTP/1.1 WebSocket Upgrade request. subprotocol may be NULL. */
int kira_wsock_build_handshake_req(const char *host, const char *uri,
                                   const char *client_key,
                                   const char *subprotocol,
                                   char *out_buf, size_t out_cap,
                                   size_t *out_len);

/* Parse and validate a client HTTP/1.1 WebSocket Upgrade request. */
int kira_wsock_parse_handshake_req(const char *http_req, size_t req_len,
                                   kira_wsock_handshake_req_t *out);

/* Build a server HTTP/1.1 101 Switching Protocols response. subprotocol may be NULL. */
int kira_wsock_build_handshake_resp(const char *client_key,
                                    const char *subprotocol,
                                    char *out_buf, size_t out_cap,
                                    size_t *out_len);

/* Parse and verify a server HTTP/1.1 101 response against expected client_key. */
int kira_wsock_verify_handshake_resp(const char *http_resp, size_t resp_len,
                                     const char *client_key,
                                     kira_wsock_handshake_resp_t *out);

/* --- Frame Sizing, Masking & Codec (RFC 6455 Section 5) --- */

/* Return wire header size in bytes (2, 4, or 10; +4 if masked). */
size_t kira_wsock_header_size(uint64_t payload_len, bool masked);

/* Compute total wire frame size (header + payload) with overflow checking. */
int kira_wsock_frame_size(uint64_t payload_len, bool masked, size_t *out_total);

/* XOR-mask or unmask buffer in place using 4-byte RFC 6455 masking key. */
void kira_wsock_apply_mask(uint8_t *buf, size_t len, const uint8_t mask_key[4]);

/* Encode a WebSocket frame into out_buf. */
int kira_wsock_encode_frame(const kira_wsock_frame_t *frame,
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len);

/*
 * Decode and validate only the wire header (without reading the payload).
 * Useful for streaming or inspecting frames with large 64-bit extended lengths.
 */
int kira_wsock_decode_header(const uint8_t *in_buf, size_t in_len,
                             kira_wsock_frame_t *out_frame,
                             size_t *out_header_len);

/*
 * Decode a complete WebSocket frame from in_buf into out_frame and payload_out.
 * Automatically unmasks payload into payload_out when masked == true.
 * Sets *out_consumed to total wire bytes consumed.
 */
int kira_wsock_decode_frame(const uint8_t *in_buf, size_t in_len,
                            kira_wsock_frame_t *out_frame,
                            uint8_t *payload_out, size_t payload_cap,
                            size_t *out_consumed);

/*
 * Decode a complete WebSocket frame with strict RFC 6455 Section 5.1 masking
 * role enforcement and fast-fail payload size capping.
 * Enforces out_frame->masked == require_masked and fails fast with
 * KIRA_WSOCK_ERR_BUF_TOO_SMALL when payload_len > max_payload or
 * payload_len > payload_cap BEFORE returning KIRA_WSOCK_ERR_INCOMPLETE.
 */
int kira_wsock_decode_frame_ex(const uint8_t *in_buf, size_t in_len,
                               bool require_masked, size_t max_payload,
                               kira_wsock_frame_t *out_frame,
                               uint8_t *payload_out, size_t payload_cap,
                               size_t *out_consumed);

/*
 * Decode a complete WebSocket frame in place (zero-copy).
 * If masked == true, unmasks payload directly inside buf.
 * out_frame->payload points into buf (or NULL if payload_len == 0).
 */
int kira_wsock_decode_frame_inplace(uint8_t *buf, size_t len,
                                    kira_wsock_frame_t *out_frame,
                                    size_t *out_consumed);

/* --- Control Frame Helpers (CLOSE / PONG) --- */

/* Encode a CLOSE frame with big-endian 16-bit status code and optional UTF-8 reason. */
int kira_wsock_encode_close(uint16_t status_code, const char *reason,
                            bool masked, const uint8_t mask_key[4],
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len);

/* Parse a CLOSE frame's payload into status code and NUL-terminated UTF-8 reason. */
int kira_wsock_parse_close_payload(const uint8_t *payload, size_t payload_len,
                                   uint16_t *out_code,
                                   char *out_reason, size_t reason_cap);

/* Build a PONG response frame echoing the given PING frame's payload. */
int kira_wsock_encode_pong_for_ping(const kira_wsock_frame_t *ping,
                                    bool masked, const uint8_t mask_key[4],
                                    uint8_t *out_buf, size_t out_cap,
                                    size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WSOCK_H */
