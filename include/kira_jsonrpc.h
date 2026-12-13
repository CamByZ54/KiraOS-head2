#ifndef KIRA_JSONRPC_H
#define KIRA_JSONRPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.3.0 JSON-RPC 2.0 & KiraMCP v2 Wire Codec
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Capabilities:
 *   - Strict RFC 8259 JSON value validation, string escaping, and unescaping
 *     (including \uXXXX BMP and UTF-16 surrogate pairs to UTF-8)
 *   - Full JSON-RPC 2.0 serialization & parsing for:
 *       * Requests      (jsonrpc: "2.0", id, method, optional params)
 *       * Notifications (jsonrpc: "2.0", method, optional params, no id)
 *       * Results       (jsonrpc: "2.0", id, result)
 *       * Errors        (jsonrpc: "2.0", id, error: { code, message, [data] })
 *   - KiraMCP v2 IPC helpers for kira-ai:
 *       * Content-Length wire framing encode/decode (stream-safe)
 *       * tools/call request/result builders & parsers
 *       * Top-level JSON object field extractors (string, int64, bool, raw)
 */

#define KIRA_RPC_VERSION            "2.0"
#define KIRA_MCP_PROTOCOL_VERSION   "2.0"

/* Limits */
#define KIRA_RPC_ID_STR_MAX         128U
#define KIRA_RPC_METHOD_MAX         128U
#define KIRA_RPC_ERR_MSG_MAX        512U
#define KIRA_RPC_PAYLOAD_MAX        4096U
#define KIRA_RPC_MAX_DEPTH          32U
#define KIRA_MCP_MAX_HEADER_BYTES   4096U
#define KIRA_JSONRPC_MAX_DEPTH         32
#define KIRA_JSONRPC_MAX_PAYLOAD_BYTES (1024U * 1024U)

/* Standard JSON-RPC 2.0 error codes */
#define KIRA_RPC_ERR_PARSE             (-32700)
#define KIRA_RPC_ERR_INVALID_REQUEST   (-32600)
#define KIRA_RPC_ERR_METHOD_NOT_FOUND  (-32601)
#define KIRA_RPC_ERR_INVALID_PARAMS    (-32602)
#define KIRA_RPC_ERR_INTERNAL          (-32603)

/* KiraMCP v2 server error codes (-32000 to -32099) */
#define KIRA_MCP_ERR_TOOL_FAILED       (-32001)
#define KIRA_MCP_ERR_UNAUTHORIZED      (-32002)
#define KIRA_MCP_ERR_TIMEOUT           (-32003)
#define KIRA_MCP_ERR_SANDBOX_DENIED    (-32004)

/* Standard KiraMCP v2 method names */
#define KIRA_MCP_METHOD_INITIALIZE     "initialize"
#define KIRA_MCP_METHOD_TOOLS_LIST     "tools/list"
#define KIRA_MCP_METHOD_TOOLS_CALL     "tools/call"
#define KIRA_MCP_METHOD_SEARCH         "kira/search"
#define KIRA_MCP_METHOD_EXECUTE        "kira/execute"
#define KIRA_MCP_METHOD_PING           "kira/ping"

/* Codec return status codes */
#define KIRA_RPC_OK                    0
#define KIRA_RPC_STATUS_ARGS          (-1)
#define KIRA_RPC_STATUS_OVERFLOW      (-2)
#define KIRA_RPC_STATUS_SYNTAX        (-3)
#define KIRA_RPC_STATUS_SCHEMA        (-4)
#define KIRA_RPC_STATUS_VERSION       (-5)
#define KIRA_RPC_STATUS_TYPE          (-6)
#define KIRA_RPC_STATUS_ESCAPE        (-7)
#define KIRA_RPC_STATUS_NOT_FOUND     (-8)
#define KIRA_RPC_STATUS_INCOMPLETE    (-9)

typedef enum {
    KIRA_RPC_ID_NONE = 0,   /* Omitted (JSON-RPC 2.0 notification) */
    KIRA_RPC_ID_INT,        /* Signed 64-bit integer ID */
    KIRA_RPC_ID_STRING,     /* Unescaped UTF-8 string ID */
    KIRA_RPC_ID_NULL        /* Explicit JSON null ID */
} kira_rpc_id_type_t;

typedef struct {
    kira_rpc_id_type_t type;
    int64_t            num;
    char               str[KIRA_RPC_ID_STR_MAX];
} kira_rpc_id_t;

typedef enum {
    KIRA_RPC_MSG_INVALID = 0,
    KIRA_RPC_MSG_REQUEST,
    KIRA_RPC_MSG_NOTIFICATION,
    KIRA_RPC_MSG_RESPONSE_RESULT,
    KIRA_RPC_MSG_RESPONSE_ERROR
} kira_rpc_msg_type_t;

typedef struct {
    int32_t code;
    char    message[KIRA_RPC_ERR_MSG_MAX];
    bool    has_data;
    char    data_json[KIRA_RPC_PAYLOAD_MAX];
} kira_rpc_error_t;

typedef struct {
    kira_rpc_msg_type_t type;
    kira_rpc_id_t       id;
    char                method[KIRA_RPC_METHOD_MAX];
    bool                has_params;
    char                params_json[KIRA_RPC_PAYLOAD_MAX];
    char                result_json[KIRA_RPC_PAYLOAD_MAX];
    kira_rpc_error_t    error;
} kira_rpc_msg_t;

/* ------------------------------------------------------------------------- */
/* ID Construction Helpers                                                   */
/* ------------------------------------------------------------------------- */

kira_rpc_id_t kira_rpc_id_none(void);
kira_rpc_id_t kira_rpc_id_null(void);
kira_rpc_id_t kira_rpc_id_int(int64_t value);
kira_rpc_id_t kira_rpc_id_str(const char *value);
bool          kira_rpc_id_equals(const kira_rpc_id_t *a, const kira_rpc_id_t *b);

/* ------------------------------------------------------------------------- */
/* RFC 8259 JSON Escaping, Validation & Field Extraction                     */
/* ------------------------------------------------------------------------- */

/* Escape raw UTF-8 string into JSON string body (without surrounding quotes). */
int kira_json_escape_str(const char *src, char *dst, size_t dst_cap,
                         size_t *out_len);

/* Unescape JSON string body (without surrounding quotes) into raw UTF-8. */
int kira_json_unescape_str(const char *src, size_t src_len, char *dst,
                           size_t dst_cap, size_t *out_len);

/* Validate that [json, json + len) is a single complete RFC 8259 JSON value. */
int kira_json_validate_value(const char *json, size_t len);

/* Extract top-level members from a JSON object string (e.g. params/result). */
int kira_json_get_raw_field(const char *obj_json, const char *key,
                            char *out, size_t out_cap);
int kira_json_get_string_field(const char *obj_json, const char *key,
                               char *out, size_t out_cap);
int kira_json_get_int_field(const char *obj_json, const char *key,
                            int64_t *out_val);
int kira_json_get_bool_field(const char *obj_json, const char *key,
                             bool *out_val);

/* ------------------------------------------------------------------------- */
/* JSON-RPC 2.0 Serialization & Parsing                                      */
/* ------------------------------------------------------------------------- */

/* Return canonical human-readable message for standard JSON-RPC / KiraMCP codes. */
const char *kira_rpc_error_default_message(int32_t code);

/* Serialize any populated kira_rpc_msg_t into compact JSON-RPC 2.0 text. */
int kira_rpc_serialize(const kira_rpc_msg_t *msg, char *out, size_t out_cap,
                       size_t *out_len);

/* Convenience serializers (params_json / data_json may be NULL if omitted). */
int kira_rpc_format_request(kira_rpc_id_t id, const char *method,
                            const char *params_json, char *out, size_t out_cap,
                            size_t *out_len);

int kira_rpc_format_notification(const char *method, const char *params_json,
                                 char *out, size_t out_cap, size_t *out_len);

int kira_rpc_format_result(kira_rpc_id_t id, const char *result_json,
                           char *out, size_t out_cap, size_t *out_len);

int kira_rpc_format_error(kira_rpc_id_t id, int32_t code, const char *message,
                          const char *data_json, char *out, size_t out_cap,
                          size_t *out_len);

/*
 * Parse a JSON-RPC 2.0 message from [json, json + json_len).
 * On failure, if out_rpc_err is non-NULL, it is populated with the appropriate
 * JSON-RPC 2.0 error code (e.g. KIRA_RPC_ERR_PARSE or KIRA_RPC_ERR_INVALID_REQUEST).
 */
int kira_rpc_parse(const char *json, size_t json_len, kira_rpc_msg_t *out_msg,
                   int32_t *out_rpc_err);

/* ------------------------------------------------------------------------- */
/* KiraMCP v2 Wire Framing & Tool Call Helpers                               */
/* ------------------------------------------------------------------------- */

/* Encode payload with "Content-Length: <len>\r\n\r\n<payload>" framing. */
int kira_mcp_frame_encode(const char *json_payload, size_t payload_len,
                          char *out, size_t out_cap, size_t *out_len);

/*
 * Decode one Content-Length framed message from a byte stream.
 * Returns KIRA_RPC_OK on complete frame (setting out_payload, out_payload_len,
 * and out_consumed), KIRA_RPC_STATUS_INCOMPLETE if more bytes are needed, or
 * a negative error code on malformed headers.
 */
int kira_mcp_frame_decode(const char *wire, size_t wire_len,
                          const char **out_payload, size_t *out_payload_len,
                          size_t *out_consumed);

/* Build a KiraMCP v2 "tools/call" request (args_json may be NULL -> "{}"). */
int kira_mcp_build_tool_call(kira_rpc_id_t id, const char *tool_name,
                             const char *args_json, char *out, size_t out_cap,
                             size_t *out_len);

/* Extract tool name and arguments JSON from a parsed "tools/call" request. */
int kira_mcp_parse_tool_call(const kira_rpc_msg_t *msg,
                             char *tool_name_out, size_t tool_name_cap,
                             char *args_json_out, size_t args_json_cap);

/* Build a KiraMCP v2 tool result response with escaped text content. */
int kira_mcp_build_tool_result(kira_rpc_id_t id, const char *text_content,
                               bool is_error, char *out, size_t out_cap,
                               size_t *out_len);

/* ------------------------------------------------------------------------- */
/* KiraMCP v2 Nesting Depth, Payload Cap & Tool-Name Hardening               */
/* ------------------------------------------------------------------------- */

/*
 * String-aware JSON bracket/brace nesting depth checker.
 * Ignores '{', '}', '[', ']' inside quoted strings (handling \" and \\).
 * Enforces KIRA_JSONRPC_MAX_PAYLOAD_BYTES and balanced brackets/quotes.
 * Returns 0 if valid and nesting depth <= max_depth, else -1.
 */
int kira_jsonrpc_check_depth(const char *json, size_t len, size_t max_depth);

/*
 * Validate a KiraMCP v2 tool name.
 * Strictly allows [a-z][a-z0-9_.-]{0,63} with no "..", spaces, or control
 * characters. Returns 0 if valid, else -1.
 */
int kira_jsonrpc_validate_tool_name(const char *name);

/* ------------------------------------------------------------------------- */
/* Strict JSON-RPC 2.0 Request Envelope Validator                            */
/* ------------------------------------------------------------------------- */

#define KIRA_JSONRPC_MAX_DEPTH_STRICT 16U
#define KIRA_JSONRPC_MAX_BYTES_STRICT 65536U

/*
 * Strictly validate a JSON-RPC 2.0 request envelope in [json, json + len).
 * Rejects NULL/empty (-EINVAL), len > KIRA_JSONRPC_MAX_BYTES_STRICT (-EMSGSIZE),
 * embedded NUL bytes (-EINVAL), nesting depth > KIRA_JSONRPC_MAX_DEPTH_STRICT
 * (-E2BIG), unbalanced/mismatched brackets or unclosed/malformed strings and
 * escapes (-EINVAL), control characters in "method"/"id" (-EINVAL), non-structured
 * "params" or invalid "id" types (-EINVAL), response fields ("result"/"error")
 * in a request (-EINVAL), and envelopes missing required "jsonrpc" ("2.0") or
 * "method" keys (-EINVAL).
 * Returns 0 on a valid JSON-RPC 2.0 request envelope.
 */
int kira_jsonrpc_validate_request_strict(const char *json, size_t len);

/* Self-test for strict JSON-RPC 2.0 request validation and hardening. */
int kira_jsonrpc_w31_selftest(void);

/* ------------------------------------------------------------------------- */
/* KiraMCP v2 Request Validation & Dispatch Hardening                        */
/* ------------------------------------------------------------------------- */

/*
 * Validate KiraMCP v2 JSON-RPC request parameters before dispatch:
 *   - jsonrpc_ver must be non-NULL and equal to "2.0"
 *   - method must be non-NULL, length 1..128, printable ASCII [a-zA-Z0-9_./-],
 *     with no control characters, whitespace, or path-traversal sequences
 *   - payload_len <= 1048576 (1 MiB)
 *   - nest_depth  <= 32
 * Returns 0 if valid, or a negative errno (-EINVAL, -EMSGSIZE, -E2BIG).
 */
int kira_mcp_v2_validate_request(const char *jsonrpc_ver, const char *method,
                                 size_t payload_len, uint32_t nest_depth);

/* Self-test for KiraMCP v2 request validation and dispatch hardening. */
int kira_mcp_v2_dispatch_selftest(void);

#endif /* KIRA_JSONRPC_H */
