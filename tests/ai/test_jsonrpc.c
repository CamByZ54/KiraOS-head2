/*
 * KiraOS v1.3.0 JSON-RPC 2.0 & KiraMCP v2 Wire Codec Test Suite
 * Pure C11, 100% self-contained.
 */

#include "kira_jsonrpc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT(cond, msg)                                                      \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void test_json_escape_unescape(void) {
    char esc[256];
    char unesc[256];
    size_t elen = 0, ulen = 0;

    const char *raw = "Hello \"KiraOS\"\nPath: C:\\bin\\kira\t\b\f\r\x01\x1f!";
    int rc = kira_json_escape_str(raw, esc, sizeof(esc), &elen);
    EXPECT(rc == KIRA_RPC_OK, "escape_str succeeds");
    EXPECT(strcmp(esc,
                  "Hello \\\"KiraOS\\\"\\nPath: C:\\\\bin\\\\kira\\t\\b\\f\\r\\u0001\\u001f!") == 0,
           "escape_str matches expected RFC 8259 output");

    rc = kira_json_unescape_str(esc, elen, unesc, sizeof(unesc), &ulen);
    EXPECT(rc == KIRA_RPC_OK, "unescape_str round-trip succeeds");
    EXPECT(ulen == strlen(raw) && strcmp(unesc, raw) == 0,
           "unescape_str restores original string verbatim");

    /* Unicode BMP (\u00e9 -> UTF-8 é) + surrogate pair (\uD83D\uDE80 -> 🚀) */
    const char *uni_esc = "caf\\u00e9 \\/ \\uD83D\\uDE80";
    rc = kira_json_unescape_str(uni_esc, strlen(uni_esc), unesc, sizeof(unesc), &ulen);
    EXPECT(rc == KIRA_RPC_OK, "unescape BMP and surrogate pair succeeds");
    EXPECT(strcmp(unesc, "caf\xc3\xa9 / \xf0\x9f\x9a\x80") == 0,
           "unescaped UTF-8 bytes match expected");

    /* Invalid escapes */
    EXPECT(kira_json_unescape_str("bad\\xescape", 11, unesc, sizeof(unesc), NULL) ==
               KIRA_RPC_STATUS_ESCAPE,
           "reject unknown escape \\x");
    EXPECT(kira_json_unescape_str("lone\\uD83Dhi", 12, unesc, sizeof(unesc), NULL) ==
               KIRA_RPC_STATUS_ESCAPE,
           "reject lone high surrogate");
    EXPECT(kira_json_unescape_str("lone\\uDE80lo", 12, unesc, sizeof(unesc), NULL) ==
               KIRA_RPC_STATUS_ESCAPE,
           "reject lone low surrogate");
    EXPECT(kira_json_unescape_str("nul\\u0000byte", 13, unesc, sizeof(unesc), NULL) ==
               KIRA_RPC_STATUS_ESCAPE,
           "reject embedded NUL escape");

    /* Overflow check */
    char tiny[4];
    EXPECT(kira_json_escape_str("abcdef", tiny, sizeof(tiny), NULL) ==
               KIRA_RPC_STATUS_OVERFLOW,
           "escape_str detects small buffer overflow");
}

static void test_json_validation_and_fields(void) {
    const char *good_obj =
        "{\"name\":\"kira_execute\",\"count\":-42,\"ok\":true,\"nested\":{\"a\":[1,2.5e-3,null,false]}}";
    EXPECT(kira_json_validate_value(good_obj, strlen(good_obj)) == KIRA_RPC_OK,
           "validate complex JSON object");

    /* Bad JSON samples */
    const char *bad1 = "{\"a\":1,}";
    const char *bad2 = "[01]";
    const char *bad3 = "{\"a\":true} trailing";
    const char *bad4 = "{\"unterminated\":\"abc";
    EXPECT(kira_json_validate_value(bad1, strlen(bad1)) == KIRA_RPC_STATUS_SYNTAX,
           "reject trailing comma in object");
    EXPECT(kira_json_validate_value(bad2, strlen(bad2)) == KIRA_RPC_STATUS_SYNTAX,
           "reject leading zero number");
    EXPECT(kira_json_validate_value(bad3, strlen(bad3)) == KIRA_RPC_STATUS_SYNTAX,
           "reject trailing garbage");
    EXPECT(kira_json_validate_value(bad4, strlen(bad4)) == KIRA_RPC_STATUS_SYNTAX,
           "reject unterminated string");

    /* Field extraction */
    char sbuf[128];
    int64_t ival = 0;
    bool bval = false;
    EXPECT(kira_json_get_string_field(good_obj, "name", sbuf, sizeof(sbuf)) == KIRA_RPC_OK &&
               strcmp(sbuf, "kira_execute") == 0,
           "extract string field");
    EXPECT(kira_json_get_int_field(good_obj, "count", &ival) == KIRA_RPC_OK && ival == -42,
           "extract negative int64 field");
    EXPECT(kira_json_get_bool_field(good_obj, "ok", &bval) == KIRA_RPC_OK && bval == true,
           "extract bool field");
    EXPECT(kira_json_get_raw_field(good_obj, "nested", sbuf, sizeof(sbuf)) == KIRA_RPC_OK &&
               strcmp(sbuf, "{\"a\":[1,2.5e-3,null,false]}") == 0,
           "extract nested raw object field");
    EXPECT(kira_json_get_string_field(good_obj, "count", sbuf, sizeof(sbuf)) ==
               KIRA_RPC_STATUS_TYPE,
           "type mismatch on int read as string");
    EXPECT(kira_json_get_string_field(good_obj, "missing", sbuf, sizeof(sbuf)) ==
               KIRA_RPC_STATUS_NOT_FOUND,
           "missing field returns NOT_FOUND");
}

static void test_rpc_request_and_notification(void) {
    char wire[1024];
    size_t wlen = 0;
    kira_rpc_msg_t parsed;
    int32_t rpc_err = 0;

    /* Integer ID request with object params */
    kira_rpc_id_t id1 = kira_rpc_id_int(7);
    int rc = kira_rpc_format_request(id1, KIRA_MCP_METHOD_SEARCH,
                                     "{\"query\":\"system status\",\"limit\":5}",
                                     wire, sizeof(wire), &wlen);
    EXPECT(rc == KIRA_RPC_OK, "format integer-ID request");
    EXPECT(strcmp(wire,
                  "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"kira/search\","
                  "\"params\":{\"query\":\"system status\",\"limit\":5}}") == 0,
           "serialized request matches JSON-RPC 2.0 wire format");

    rc = kira_rpc_parse(wire, wlen, &parsed, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK && rpc_err == 0, "parse integer-ID request");
    EXPECT(parsed.type == KIRA_RPC_MSG_REQUEST, "parsed type is REQUEST");
    EXPECT(kira_rpc_id_equals(&parsed.id, &id1), "parsed int ID matches");
    EXPECT(strcmp(parsed.method, KIRA_MCP_METHOD_SEARCH) == 0, "parsed method matches");
    EXPECT(parsed.has_params &&
               strcmp(parsed.params_json, "{\"query\":\"system status\",\"limit\":5}") == 0,
           "parsed params match");

    /* String ID with quotes/escapes and array params */
    kira_rpc_id_t id2 = kira_rpc_id_str("req-\"alpha\"\\01");
    rc = kira_rpc_format_request(id2, KIRA_MCP_METHOD_EXECUTE,
                                 "[\"kira-run\",\"gta.exe\"]",
                                 wire, sizeof(wire), &wlen);
    EXPECT(rc == KIRA_RPC_OK, "format string-ID request with array params");

    rc = kira_rpc_parse(wire, wlen, &parsed, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK, "parse string-ID request");
    EXPECT(parsed.type == KIRA_RPC_MSG_REQUEST, "parsed string-ID type is REQUEST");
    EXPECT(kira_rpc_id_equals(&parsed.id, &id2), "parsed escaped string ID matches");
    EXPECT(parsed.has_params &&
               strcmp(parsed.params_json, "[\"kira-run\",\"gta.exe\"]") == 0,
           "parsed array params match");

    /* Notification (no id, no params) */
    rc = kira_rpc_format_notification(KIRA_MCP_METHOD_PING, NULL,
                                      wire, sizeof(wire), &wlen);
    EXPECT(rc == KIRA_RPC_OK, "format notification without params");
    EXPECT(strcmp(wire, "{\"jsonrpc\":\"2.0\",\"method\":\"kira/ping\"}") == 0,
           "serialized notification omits id and params");

    rc = kira_rpc_parse(wire, wlen, &parsed, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK, "parse notification");
    EXPECT(parsed.type == KIRA_RPC_MSG_NOTIFICATION, "parsed type is NOTIFICATION");
    EXPECT(parsed.id.type == KIRA_RPC_ID_NONE, "notification id is NONE");
    EXPECT(!parsed.has_params, "notification has_params is false");

    /* Arbitrary member order and pretty whitespace */
    const char *pretty =
        "{\n  \"params\" : { \"mode\" : \"proton_vk\" } ,\n"
        "  \"method\" : \"kira/execute\" ,\n"
        "  \"id\" : 9007199254740991 ,\n"
        "  \"jsonrpc\" : \"2.0\"\n}";
    rc = kira_rpc_parse(pretty, strlen(pretty), &parsed, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK, "parse out-of-order pretty JSON-RPC request");
    EXPECT(parsed.type == KIRA_RPC_MSG_REQUEST &&
               parsed.id.type == KIRA_RPC_ID_INT &&
               parsed.id.num == 9007199254740991LL,
           "parse 64-bit integer ID");
}

static void test_rpc_responses_and_errors(void) {
    char wire[1024];
    size_t wlen = 0;
    kira_rpc_msg_t parsed;
    int32_t rpc_err = 0;

    /* Success result response */
    kira_rpc_id_t id = kira_rpc_id_int(42);
    int rc = kira_rpc_format_result(id, "{\"status\":\"ready\",\"ram_mb\":16384}",
                                    wire, sizeof(wire), &wlen);
    EXPECT(rc == KIRA_RPC_OK, "format result response");
    EXPECT(strcmp(wire,
                  "{\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{\"status\":\"ready\",\"ram_mb\":16384}}") == 0,
           "serialized result response matches");

    rc = kira_rpc_parse(wire, wlen, &parsed, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK && parsed.type == KIRA_RPC_MSG_RESPONSE_RESULT,
           "parse result response");
    EXPECT(kira_rpc_id_equals(&parsed.id, &id), "result ID matches");
    EXPECT(strcmp(parsed.result_json, "{\"status\":\"ready\",\"ram_mb\":16384}") == 0,
           "result JSON matches");

    /* Primitive null result is valid per JSON-RPC 2.0 */
    rc = kira_rpc_format_result(id, "null", wire, sizeof(wire), &wlen);
    EXPECT(rc == KIRA_RPC_OK, "format null result response");
    rc = kira_rpc_parse(wire, wlen, &parsed, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK && parsed.type == KIRA_RPC_MSG_RESPONSE_RESULT &&
               strcmp(parsed.result_json, "null") == 0,
           "parse null result response");

    /* Error response with special characters in message + data payload */
    const char *err_msg = "Invalid \"target\"\nline 2\t\\sandbox";
    rc = kira_rpc_format_error(kira_rpc_id_null(), KIRA_RPC_ERR_INVALID_PARAMS,
                               err_msg, "{\"field\":\"target\"}",
                               wire, sizeof(wire), &wlen);
    EXPECT(rc == KIRA_RPC_OK, "format error response with escaped message & data");
    EXPECT(strstr(wire, "\"id\":null") != NULL, "error response has null id");
    EXPECT(strstr(wire, "\"code\":-32602") != NULL, "error response has -32602 code");
    EXPECT(strstr(wire, "Invalid \\\"target\\\"\\nline 2\\t\\\\sandbox") != NULL,
           "error message is properly JSON-escaped");

    rc = kira_rpc_parse(wire, wlen, &parsed, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK && parsed.type == KIRA_RPC_MSG_RESPONSE_ERROR,
           "parse error response");
    EXPECT(parsed.id.type == KIRA_RPC_ID_NULL, "parsed error ID is NULL");
    EXPECT(parsed.error.code == KIRA_RPC_ERR_INVALID_PARAMS, "parsed error code matches");
    EXPECT(strcmp(parsed.error.message, err_msg) == 0,
           "parsed error message unescaped verbatim");
    EXPECT(parsed.error.has_data &&
               strcmp(parsed.error.data_json, "{\"field\":\"target\"}") == 0,
           "parsed error data matches");

    /* Default message fallback when NULL passed */
    rc = kira_rpc_format_error(kira_rpc_id_int(9), KIRA_RPC_ERR_METHOD_NOT_FOUND,
                               NULL, NULL, wire, sizeof(wire), &wlen);
    EXPECT(rc == KIRA_RPC_OK, "format default-message error response");
    rc = kira_rpc_parse(wire, wlen, &parsed, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK &&
               parsed.error.code == KIRA_RPC_ERR_METHOD_NOT_FOUND &&
               strcmp(parsed.error.message, "Method not found") == 0 &&
               !parsed.error.has_data,
           "default error message populated cleanly");
}

static void test_rpc_negative_cases(void) {
    kira_rpc_msg_t parsed;
    int32_t rpc_err = 0;

    const char *bad_syntax = "{\"jsonrpc\":\"2.0\", \"method\":";
    EXPECT(kira_rpc_parse(bad_syntax, strlen(bad_syntax), &parsed, &rpc_err) != KIRA_RPC_OK &&
               rpc_err == KIRA_RPC_ERR_PARSE,
           "malformed JSON yields -32700 Parse error");

    const char *wrong_ver = "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"ping\"}";
    EXPECT(kira_rpc_parse(wrong_ver, strlen(wrong_ver), &parsed, &rpc_err) ==
               KIRA_RPC_STATUS_VERSION &&
               rpc_err == KIRA_RPC_ERR_INVALID_REQUEST,
           "wrong jsonrpc version yields -32600");

    const char *both_res_err =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1,\"error\":{\"code\":-32603,\"message\":\"x\"}}";
    EXPECT(kira_rpc_parse(both_res_err, strlen(both_res_err), &parsed, &rpc_err) ==
               KIRA_RPC_STATUS_SCHEMA &&
               rpc_err == KIRA_RPC_ERR_INVALID_REQUEST,
           "both result and error yields -32600");

    const char *bad_params =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":\"not_structured\"}";
    EXPECT(kira_rpc_parse(bad_params, strlen(bad_params), &parsed, &rpc_err) ==
               KIRA_RPC_STATUS_SCHEMA &&
               rpc_err == KIRA_RPC_ERR_INVALID_PARAMS,
           "primitive params yields -32602");

    const char *float_id =
        "{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"m\"}";
    EXPECT(kira_rpc_parse(float_id, strlen(float_id), &parsed, &rpc_err) != KIRA_RPC_OK &&
               rpc_err == KIRA_RPC_ERR_INVALID_REQUEST,
           "fractional id rejected");

    const char *dup_key =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"method\":\"m\"}";
    EXPECT(kira_rpc_parse(dup_key, strlen(dup_key), &parsed, &rpc_err) ==
               KIRA_RPC_STATUS_SCHEMA &&
               rpc_err == KIRA_RPC_ERR_INVALID_REQUEST,
           "duplicate top-level key rejected");

    const char *bad_err_obj =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600}}";
    EXPECT(kira_rpc_parse(bad_err_obj, strlen(bad_err_obj), &parsed, &rpc_err) ==
               KIRA_RPC_STATUS_SCHEMA &&
               rpc_err == KIRA_RPC_ERR_INVALID_REQUEST,
           "error object missing message rejected");
}

static void test_kiramcp_framing_and_tools(void) {
    char req1[1024], req2[1024];
    size_t len1 = 0, len2 = 0;

    /* Build KiraMCP v2 tools/call request */
    kira_rpc_id_t cid = kira_rpc_id_str("mcp-call-01");
    int rc = kira_mcp_build_tool_call(
        cid, "kira_execute",
        "{\"daemon\":\"kira-run\",\"mode\":\"proton_vk\",\"target\":\"gta.exe\"}",
        req1, sizeof(req1), &len1);
    EXPECT(rc == KIRA_RPC_OK, "build KiraMCP v2 tools/call request");

    /* Build KiraMCP v2 tool result response */
    rc = kira_mcp_build_tool_result(
        cid, "Launched \"gta.exe\" via proton_vk\nPID=4120", false,
        req2, sizeof(req2), &len2);
    EXPECT(rc == KIRA_RPC_OK, "build KiraMCP v2 tool result");

    /* Frame both messages back-to-back into one stream buffer */
    char stream[4096];
    size_t f1 = 0, f2 = 0;
    rc = kira_mcp_frame_encode(req1, len1, stream, sizeof(stream), &f1);
    EXPECT(rc == KIRA_RPC_OK, "encode frame 1");
    rc = kira_mcp_frame_encode(req2, len2, stream + f1, sizeof(stream) - f1, &f2);
    EXPECT(rc == KIRA_RPC_OK, "encode frame 2");
    size_t total = f1 + f2;

    /* Partial stream check */
    const char *pl = NULL;
    size_t pl_len = 0, consumed = 0;
    EXPECT(kira_mcp_frame_decode(stream, 10, &pl, &pl_len, &consumed) ==
               KIRA_RPC_STATUS_INCOMPLETE,
           "partial header returns INCOMPLETE");
    EXPECT(kira_mcp_frame_decode(stream, f1 - 3, &pl, &pl_len, &consumed) ==
               KIRA_RPC_STATUS_INCOMPLETE,
           "partial body returns INCOMPLETE");

    /* Decode frame 1 and parse KiraMCP tool call */
    rc = kira_mcp_frame_decode(stream, total, &pl, &pl_len, &consumed);
    EXPECT(rc == KIRA_RPC_OK && consumed == f1 && pl_len == len1,
           "decode frame 1 from concatenated stream");

    kira_rpc_msg_t m1;
    int32_t rpc_err = 0;
    rc = kira_rpc_parse(pl, pl_len, &m1, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK && m1.type == KIRA_RPC_MSG_REQUEST,
           "parse framed KiraMCP tools/call");

    char tool_name[64], args_json[512], target[64];
    rc = kira_mcp_parse_tool_call(&m1, tool_name, sizeof(tool_name),
                                  args_json, sizeof(args_json));
    EXPECT(rc == KIRA_RPC_OK && strcmp(tool_name, "kira_execute") == 0,
           "extract tool name kira_execute");
    EXPECT(kira_json_get_string_field(args_json, "target", target, sizeof(target)) ==
               KIRA_RPC_OK &&
               strcmp(target, "gta.exe") == 0,
           "extract nested argument target=gta.exe");

    /* Decode frame 2 and verify tool result */
    rc = kira_mcp_frame_decode(stream + consumed, total - consumed,
                               &pl, &pl_len, &consumed);
    EXPECT(rc == KIRA_RPC_OK && consumed == f2 && pl_len == len2,
           "decode frame 2 from concatenated stream");

    kira_rpc_msg_t m2;
    rc = kira_rpc_parse(pl, pl_len, &m2, &rpc_err);
    EXPECT(rc == KIRA_RPC_OK && m2.type == KIRA_RPC_MSG_RESPONSE_RESULT,
           "parse framed KiraMCP tool result");
    bool is_err = true;
    EXPECT(kira_json_get_bool_field(m2.result_json, "isError", &is_err) == KIRA_RPC_OK &&
               is_err == false,
           "tool result isError is false");

    /* Case-insensitive Content-Length with extra Content-Type header */
    const char *extra_hdr =
        "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n"
        "content-length: 38\r\n\r\n"
        "{\"jsonrpc\":\"2.0\",\"method\":\"kira/ping\"}";
    rc = kira_mcp_frame_decode(extra_hdr, strlen(extra_hdr), &pl, &pl_len, &consumed);
    EXPECT(rc == KIRA_RPC_OK && pl_len == 38,
           "decode case-insensitive Content-Length with extra headers");
}

static void test_adversarial_security_hardening(void) {
    char unesc[128];
    char sbuf[128];
    kira_rpc_msg_t parsed;
    int32_t rpc_err = 0;

    /* 1. Reject unescaped ASCII control chars (< 0x20) inside JSON strings (RFC 8259 §7) */
    const char ctrl_lf[]  = "{\"k\":\"line1\nline2\"}";
    const char ctrl_tab[] = "{\"k\":\"col1\tcol2\"}";
    const char ctrl_cr[]  = "{\"k\":\"a\rb\"}";
    const char ctrl_01[]  = "{\"k\":\"a\x01""b\"}";
    const char ctrl_1f[]  = "{\"k\":\"a\x1f""b\"}";
    const char ctrl_nul[] = "{\"k\":\"a\0b\"}"; /* length = sizeof(ctrl_nul) - 1 */

    EXPECT(kira_json_validate_value(ctrl_lf, strlen(ctrl_lf)) == KIRA_RPC_STATUS_SYNTAX,
           "reject unescaped LF (0x0A) in JSON string");
    EXPECT(kira_json_validate_value(ctrl_tab, strlen(ctrl_tab)) == KIRA_RPC_STATUS_SYNTAX,
           "reject unescaped TAB (0x09) in JSON string");
    EXPECT(kira_json_validate_value(ctrl_cr, strlen(ctrl_cr)) == KIRA_RPC_STATUS_SYNTAX,
           "reject unescaped CR (0x0D) in JSON string");
    EXPECT(kira_json_validate_value(ctrl_01, strlen(ctrl_01)) == KIRA_RPC_STATUS_SYNTAX,
           "reject unescaped 0x01 control char in JSON string");
    EXPECT(kira_json_validate_value(ctrl_1f, strlen(ctrl_1f)) == KIRA_RPC_STATUS_SYNTAX,
           "reject unescaped 0x1F control char in JSON string");
    EXPECT(kira_json_validate_value(ctrl_nul, sizeof(ctrl_nul) - 1) == KIRA_RPC_STATUS_SYNTAX,
           "reject embedded NUL (0x00) in JSON string");

    EXPECT(kira_json_unescape_str("a\nb", 3, unesc, sizeof(unesc), NULL) == KIRA_RPC_STATUS_ESCAPE,
           "unescape rejects unescaped LF");
    EXPECT(kira_json_unescape_str("a\x1f""b", 3, unesc, sizeof(unesc), NULL) == KIRA_RPC_STATUS_ESCAPE,
           "unescape rejects unescaped 0x1F");
    EXPECT(kira_json_unescape_str("a\0b", 3, unesc, sizeof(unesc), NULL) == KIRA_RPC_STATUS_ESCAPE,
           "unescape rejects embedded NUL");
    EXPECT(kira_json_unescape_str("a\"b", 3, unesc, sizeof(unesc), NULL) == KIRA_RPC_STATUS_ESCAPE,
           "unescape rejects unescaped quote");

    const char *rpc_ctrl = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\x07\"}";
    EXPECT(kira_rpc_parse(rpc_ctrl, strlen(rpc_ctrl), &parsed, &rpc_err) == KIRA_RPC_STATUS_SYNTAX &&
               rpc_err == KIRA_RPC_ERR_PARSE,
           "kira_rpc_parse rejects unescaped BEL control char with -32700");

    /* 2. Enforce strict maximum nesting depth (KIRA_RPC_MAX_DEPTH == 32) */
    char deep_arr[256];
    /* Depth 32: 32 '[' + '0' + 32 ']' -> must PASS */
    memset(deep_arr, '[', KIRA_RPC_MAX_DEPTH);
    deep_arr[KIRA_RPC_MAX_DEPTH] = '0';
    memset(deep_arr + KIRA_RPC_MAX_DEPTH + 1, ']', KIRA_RPC_MAX_DEPTH);
    deep_arr[2 * KIRA_RPC_MAX_DEPTH + 1] = '\0';
    EXPECT(kira_json_validate_value(deep_arr, strlen(deep_arr)) == KIRA_RPC_OK,
           "accept array nesting at exact max depth 32");

    /* Depth 33: 33 '[' + '0' + 33 ']' -> must FAIL */
    memset(deep_arr, '[', KIRA_RPC_MAX_DEPTH + 1);
    deep_arr[KIRA_RPC_MAX_DEPTH + 1] = '0';
    memset(deep_arr + KIRA_RPC_MAX_DEPTH + 2, ']', KIRA_RPC_MAX_DEPTH + 1);
    deep_arr[2 * (KIRA_RPC_MAX_DEPTH + 1) + 1] = '\0';
    EXPECT(kira_json_validate_value(deep_arr, strlen(deep_arr)) == KIRA_RPC_STATUS_SYNTAX,
           "reject array nesting exceeding max depth (>32)");

    /* Deep nested objects (depth 33) -> must FAIL */
    char deep_obj[512];
    size_t pos = 0;
    for (unsigned d = 0; d < KIRA_RPC_MAX_DEPTH + 1; d++) {
        memcpy(deep_obj + pos, "{\"a\":", 5);
        pos += 5;
    }
    deep_obj[pos++] = '1';
    for (unsigned d = 0; d < KIRA_RPC_MAX_DEPTH + 1; d++) {
        deep_obj[pos++] = '}';
    }
    deep_obj[pos] = '\0';
    EXPECT(kira_json_validate_value(deep_obj, pos) == KIRA_RPC_STATUS_SYNTAX,
           "reject object nesting exceeding max depth (>32)");
    EXPECT(kira_json_get_raw_field(deep_obj, "a", sbuf, sizeof(sbuf)) == KIRA_RPC_STATUS_SYNTAX,
           "get_raw_field rejects object nesting exceeding max depth (>32)");

    /* Deep nesting inside JSON-RPC params (>32) -> must FAIL with -32700 */
    char rpc_deep[512];
    int rn = snprintf(rpc_deep, sizeof(rpc_deep),
                      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":%s}",
                      deep_arr);
    EXPECT(rn > 0 && (size_t)rn < sizeof(rpc_deep), "build deep JSON-RPC test payload");
    EXPECT(kira_rpc_parse(rpc_deep, (size_t)rn, &parsed, &rpc_err) == KIRA_RPC_STATUS_SYNTAX &&
               rpc_err == KIRA_RPC_ERR_PARSE,
           "kira_rpc_parse rejects deep nesting (>32) with -32700");

    /* 3. Reject malformed \uXXXX hex escapes (non-hex, truncated, lone surrogates) */
    const char *bad_u_nonhex1 = "\"\\u00GG\"";
    const char *bad_u_nonhex2 = "\"\\u123z\"";
    const char *bad_u_trunc0  = "\"\\u\"";
    const char *bad_u_trunc2  = "\"\\u00\"";
    const char *bad_u_trunc3  = "\"\\u00a\"";
    const char *bad_u_lone_hi = "\"\\uD83D\"";
    const char *bad_u_lone_lo = "\"\\uDE80\"";
    const char *bad_u_bad_lo  = "\"\\uD83D\\u0041\"";

    EXPECT(kira_json_validate_value(bad_u_nonhex1, strlen(bad_u_nonhex1)) == KIRA_RPC_STATUS_SYNTAX,
           "validate rejects non-hex \\u00GG");
    EXPECT(kira_json_validate_value(bad_u_nonhex2, strlen(bad_u_nonhex2)) == KIRA_RPC_STATUS_SYNTAX,
           "validate rejects non-hex \\u123z");
    EXPECT(kira_json_validate_value(bad_u_trunc0, strlen(bad_u_trunc0)) == KIRA_RPC_STATUS_SYNTAX,
           "validate rejects truncated \\u");
    EXPECT(kira_json_validate_value(bad_u_trunc2, strlen(bad_u_trunc2)) == KIRA_RPC_STATUS_SYNTAX,
           "validate rejects truncated \\u00");
    EXPECT(kira_json_validate_value(bad_u_trunc3, strlen(bad_u_trunc3)) == KIRA_RPC_STATUS_SYNTAX,
           "validate rejects truncated \\u00a");
    EXPECT(kira_json_validate_value(bad_u_lone_hi, strlen(bad_u_lone_hi)) == KIRA_RPC_STATUS_SYNTAX,
           "validate rejects lone high surrogate \\uD83D");
    EXPECT(kira_json_validate_value(bad_u_lone_lo, strlen(bad_u_lone_lo)) == KIRA_RPC_STATUS_SYNTAX,
           "validate rejects lone low surrogate \\uDE80");
    EXPECT(kira_json_validate_value(bad_u_bad_lo, strlen(bad_u_bad_lo)) == KIRA_RPC_STATUS_SYNTAX,
           "validate rejects high surrogate paired with non-low surrogate");

    EXPECT(kira_json_unescape_str("\\u00GG", 6, unesc, sizeof(unesc), NULL) == KIRA_RPC_STATUS_ESCAPE,
           "unescape rejects non-hex \\u00GG");
    EXPECT(kira_json_unescape_str("\\u00a", 5, unesc, sizeof(unesc), NULL) == KIRA_RPC_STATUS_ESCAPE,
           "unescape rejects truncated \\u00a");
    EXPECT(kira_json_unescape_str("\\u", 2, unesc, sizeof(unesc), NULL) == KIRA_RPC_STATUS_ESCAPE,
           "unescape rejects truncated \\u");

    const char *rpc_bad_u = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\\u00ZZ\"}";
    EXPECT(kira_rpc_parse(rpc_bad_u, strlen(rpc_bad_u), &parsed, &rpc_err) == KIRA_RPC_STATUS_SYNTAX &&
               rpc_err == KIRA_RPC_ERR_PARSE,
           "kira_rpc_parse rejects malformed \\uXXXX with -32700");

    /* 4. Trailing garbage on empty object and framing smuggling checks */
    EXPECT(kira_json_get_raw_field("{} trailing", "a", sbuf, sizeof(sbuf)) == KIRA_RPC_STATUS_SYNTAX,
           "get_raw_field rejects trailing garbage after empty object");

    const char *dup_cl =
        "Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
    const char *pl = NULL;
    size_t pl_len = 0, consumed = 0;
    EXPECT(kira_mcp_frame_decode(dup_cl, strlen(dup_cl), &pl, &pl_len, &consumed) ==
               KIRA_RPC_STATUS_SCHEMA,
           "frame_decode rejects duplicate Content-Length headers");

    const char *bare_lf_hdr =
        "X-Evil: a\nb\r\nContent-Length: 2\r\n\r\n{}";
    EXPECT(kira_mcp_frame_decode(bare_lf_hdr, strlen(bare_lf_hdr), &pl, &pl_len, &consumed) ==
               KIRA_RPC_STATUS_SYNTAX,
           "frame_decode rejects bare LF inside header line");
}

static void test_rfc_w19_t4_a_hardening(void) {
    char sbuf[128];
    char tool_name[64];
    char args_json[256];
    kira_rpc_msg_t parsed;
    int32_t rpc_err = 0;

    /* 1. Reject \u0000 escape and invalid UTF-8 sequences in jcur_scan_string */
    const char *nul_esc_str = "\"abc\\u0000def\"";
    EXPECT(kira_json_validate_value(nul_esc_str, strlen(nul_esc_str)) ==
               KIRA_RPC_STATUS_SYNTAX,
           "validate rejects \\u0000 escape in string");

    const char *rpc_nul_esc =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"kira/ping\",\"params\":{\"k\":\"a\\u0000b\"}}";
    EXPECT(kira_rpc_parse(rpc_nul_esc, strlen(rpc_nul_esc), &parsed, &rpc_err) ==
               KIRA_RPC_STATUS_SYNTAX &&
               rpc_err == KIRA_RPC_ERR_PARSE,
           "kira_rpc_parse rejects \\u0000 escape with -32700");

    const char utf8_lone_cont[] = "\"a\x80""b\"";
    const char utf8_overlong[]  = "\"\xC0\xAF\"";
    const char utf8_trunc[]     = "\"\xC3\"";
    const char utf8_surrogate[] = "\"\xED\xA0\x80\"";
    const char utf8_above_max[] = "\"\xF4\x90\x80\x80\"";
    const char utf8_valid[]     = "\"caf\xC3\xA9 \xE2\x9C\x93 \xF0\x9F\x9A\x80\"";

    EXPECT(kira_json_validate_value(utf8_lone_cont, sizeof(utf8_lone_cont) - 1) ==
               KIRA_RPC_STATUS_SYNTAX,
           "validate rejects lone UTF-8 continuation byte 0x80");
    EXPECT(kira_json_validate_value(utf8_overlong, sizeof(utf8_overlong) - 1) ==
               KIRA_RPC_STATUS_SYNTAX,
           "validate rejects overlong UTF-8 sequence 0xC0 0xAF");
    EXPECT(kira_json_validate_value(utf8_trunc, sizeof(utf8_trunc) - 1) ==
               KIRA_RPC_STATUS_SYNTAX,
           "validate rejects truncated 2-byte UTF-8 sequence");
    EXPECT(kira_json_validate_value(utf8_surrogate, sizeof(utf8_surrogate) - 1) ==
               KIRA_RPC_STATUS_SYNTAX,
           "validate rejects UTF-8 encoded surrogate U+D800");
    EXPECT(kira_json_validate_value(utf8_above_max, sizeof(utf8_above_max) - 1) ==
               KIRA_RPC_STATUS_SYNTAX,
           "validate rejects UTF-8 code point > U+10FFFF");
    EXPECT(kira_json_validate_value(utf8_valid, sizeof(utf8_valid) - 1) ==
               KIRA_RPC_OK,
           "validate accepts valid 2-, 3-, and 4-byte UTF-8 sequences");

    /* 2. Reject duplicate keys in find_object_field_span & kira_mcp_parse_tool_call */
    const char *dup_name_obj = "{\"name\":\"safe\",\"name\":\"evil\"}";
    EXPECT(kira_json_get_string_field(dup_name_obj, "name", sbuf, sizeof(sbuf)) ==
               KIRA_RPC_STATUS_SCHEMA,
           "get_string_field rejects duplicate matching key");

    const char *dup_escaped_name_obj = "{\"name\":\"safe\",\"n\\u0061me\":\"evil\"}";
    EXPECT(kira_json_get_string_field(dup_escaped_name_obj, "name", sbuf, sizeof(sbuf)) ==
               KIRA_RPC_STATUS_SCHEMA,
           "get_string_field rejects unicode-escaped duplicate matching key");

    const char *tc_dup_name =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"safe_tool\",\"name\":\"evil_tool\",\"arguments\":{}}}";
    EXPECT(kira_rpc_parse(tc_dup_name, strlen(tc_dup_name), &parsed, &rpc_err) == KIRA_RPC_OK,
           "parse tools/call envelope with duplicate params name");
    EXPECT(kira_mcp_parse_tool_call(&parsed, tool_name, sizeof(tool_name),
                                    args_json, sizeof(args_json)) ==
               KIRA_RPC_STATUS_SCHEMA,
           "kira_mcp_parse_tool_call rejects duplicate name key");

    const char *tc_dup_args =
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"safe_tool\",\"arguments\":{},\"arguments\":{\"x\":1}}}";
    EXPECT(kira_rpc_parse(tc_dup_args, strlen(tc_dup_args), &parsed, &rpc_err) == KIRA_RPC_OK,
           "parse tools/call envelope with duplicate arguments");
    EXPECT(kira_mcp_parse_tool_call(&parsed, tool_name, sizeof(tool_name),
                                    args_json, sizeof(args_json)) ==
               KIRA_RPC_STATUS_SCHEMA,
           "kira_mcp_parse_tool_call rejects duplicate arguments key");

    const char *tc_unknown_key =
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"safe_tool\",\"arguments\":{},\"extra\":true}}";
    EXPECT(kira_rpc_parse(tc_unknown_key, strlen(tc_unknown_key), &parsed, &rpc_err) == KIRA_RPC_OK,
           "parse tools/call envelope with unknown params key");
    EXPECT(kira_mcp_parse_tool_call(&parsed, tool_name, sizeof(tool_name),
                                    args_json, sizeof(args_json)) ==
               KIRA_RPC_STATUS_SCHEMA,
           "kira_mcp_parse_tool_call rejects unknown key in params_json");

    /* 3. Guard kira_mcp_frame_encode against SIZE_MAX wraparound */
    char out_buf[128];
    size_t out_len = 0;
    EXPECT(kira_mcp_frame_encode("x", SIZE_MAX, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_RPC_STATUS_OVERFLOW,
           "frame_encode rejects SIZE_MAX payload_len wraparound");
    EXPECT(kira_mcp_frame_encode("x", SIZE_MAX - 10U, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_RPC_STATUS_OVERFLOW,
           "frame_encode rejects SIZE_MAX - 10 payload_len wraparound");

    /* 4. Reject >4 KiB headerless wire in kira_mcp_frame_decode */
    char huge_hdr[KIRA_MCP_MAX_HEADER_BYTES + 64U];
    memset(huge_hdr, 'A', sizeof(huge_hdr));
    const char *pl = NULL;
    size_t pl_len = 0, consumed = 0;
    EXPECT(kira_mcp_frame_decode(huge_hdr, sizeof(huge_hdr), &pl, &pl_len, &consumed) ==
               KIRA_RPC_STATUS_OVERFLOW,
           "frame_decode rejects >4 KiB headerless wire with OVERFLOW");
    EXPECT(kira_mcp_frame_decode(huge_hdr, KIRA_MCP_MAX_HEADER_BYTES, &pl, &pl_len, &consumed) ==
               KIRA_RPC_STATUS_OVERFLOW,
           "frame_decode rejects 4 KiB headerless wire without \\r\\n\\r\\n");
    EXPECT(kira_mcp_frame_decode(huge_hdr, KIRA_MCP_MAX_HEADER_BYTES - 1U, &pl, &pl_len, &consumed) ==
               KIRA_RPC_STATUS_INCOMPLETE,
           "frame_decode returns INCOMPLETE for <4 KiB partial header");
}


static void test_w21_depth_payload_toolname_hardening(void) {
    /* 1. Verify required macro constants */
    EXPECT(KIRA_JSONRPC_MAX_DEPTH == 32,
           "KIRA_JSONRPC_MAX_DEPTH is 32");
    EXPECT(KIRA_JSONRPC_MAX_PAYLOAD_BYTES == (1024U * 1024U),
           "KIRA_JSONRPC_MAX_PAYLOAD_BYTES is 1 MiB");

    /* 2. kira_jsonrpc_check_depth: NULL, empty, primitives, exact/exceeded depth */
    EXPECT(kira_jsonrpc_check_depth(NULL, 4, KIRA_JSONRPC_MAX_DEPTH) == -1,
           "check_depth rejects NULL input");
    EXPECT(kira_jsonrpc_check_depth("{}", 0, KIRA_JSONRPC_MAX_DEPTH) == -1,
           "check_depth rejects zero-length input");
    EXPECT(kira_jsonrpc_check_depth("42", 2, 0) == 0,
           "check_depth allows primitive at max_depth 0");
    EXPECT(kira_jsonrpc_check_depth("{}", 2, 0) == -1,
           "check_depth rejects {} at max_depth 0");
    EXPECT(kira_jsonrpc_check_depth("{\"a\":[1]}", 9, 2) == 0,
           "check_depth accepts depth 2 at max_depth 2");
    EXPECT(kira_jsonrpc_check_depth("{\"a\":[[1]]}", 11, 2) == -1,
           "check_depth rejects depth 3 at max_depth 2");

    char depth_buf[256];
    memset(depth_buf, '[', KIRA_JSONRPC_MAX_DEPTH);
    depth_buf[KIRA_JSONRPC_MAX_DEPTH] = '1';
    memset(depth_buf + KIRA_JSONRPC_MAX_DEPTH + 1, ']', KIRA_JSONRPC_MAX_DEPTH);
    depth_buf[2 * KIRA_JSONRPC_MAX_DEPTH + 1] = '\0';
    EXPECT(kira_jsonrpc_check_depth(depth_buf, strlen(depth_buf),
                                    KIRA_JSONRPC_MAX_DEPTH) == 0,
           "check_depth accepts exact depth 32");

    memset(depth_buf, '[', KIRA_JSONRPC_MAX_DEPTH + 1);
    depth_buf[KIRA_JSONRPC_MAX_DEPTH + 1] = '1';
    memset(depth_buf + KIRA_JSONRPC_MAX_DEPTH + 2, ']', KIRA_JSONRPC_MAX_DEPTH + 1);
    depth_buf[2 * (KIRA_JSONRPC_MAX_DEPTH + 1) + 1] = '\0';
    EXPECT(kira_jsonrpc_check_depth(depth_buf, strlen(depth_buf),
                                    KIRA_JSONRPC_MAX_DEPTH) == -1,
           "check_depth rejects depth 33 (>32)");

    /* 3. String-aware bracket ignoring with \" and \\ escapes */
    const char *quoted_braces =
        "{\"msg\":\"\\\"{{{{{{{{{{{{{{{{{{{{[[[[[[[[[[[[[[[[[[[[\\\"\",\"ok\":true}";
    EXPECT(kira_jsonrpc_check_depth(quoted_braces, strlen(quoted_braces), 1) == 0,
           "check_depth ignores braces/brackets inside quoted strings with \" escapes");

    const char *escaped_bslash = "{\"path\":\"C:\\\\dir\\\\\",\"arr\":[1,2]}";
    EXPECT(kira_jsonrpc_check_depth(escaped_bslash, strlen(escaped_bslash), 2) == 0,
           "check_depth handles escaped trailing backslash before closing quote");

    /* 4. Unbalanced, mismatched, unterminated, and control-char rejection */
    EXPECT(kira_jsonrpc_check_depth("{]", 2, 8) == -1,
           "check_depth rejects mismatched {]");
    EXPECT(kira_jsonrpc_check_depth("[}", 2, 8) == -1,
           "check_depth rejects mismatched [}");
    EXPECT(kira_jsonrpc_check_depth("{}}", 3, 8) == -1,
           "check_depth rejects extra closing brace");
    EXPECT(kira_jsonrpc_check_depth("{\"a\":[1]", 8, 8) == -1,
           "check_depth rejects unclosed brace");
    EXPECT(kira_jsonrpc_check_depth("{\"a\":\"unterminated", 18, 8) == -1,
           "check_depth rejects unterminated string");
    EXPECT(kira_jsonrpc_check_depth("{\"a\":\"x\ny\"}", 12, 8) == -1,
           "check_depth rejects raw control char inside string");

    /* 5. Payload cap (KIRA_JSONRPC_MAX_PAYLOAD_BYTES) enforcement */
    EXPECT(kira_jsonrpc_check_depth("{}", KIRA_JSONRPC_MAX_PAYLOAD_BYTES + 1U,
                                    KIRA_JSONRPC_MAX_DEPTH) == -1,
           "check_depth rejects payload exceeding 1 MiB cap");
    EXPECT(kira_json_validate_value("{}", KIRA_JSONRPC_MAX_PAYLOAD_BYTES + 1U) ==
               KIRA_RPC_STATUS_OVERFLOW,
           "validate_value rejects payload exceeding 1 MiB cap");
    kira_rpc_msg_t parsed;
    int32_t rpc_err = 0;
    EXPECT(kira_rpc_parse("{}", KIRA_JSONRPC_MAX_PAYLOAD_BYTES + 1U,
                          &parsed, &rpc_err) == KIRA_RPC_STATUS_OVERFLOW &&
               rpc_err == KIRA_RPC_ERR_INVALID_REQUEST,
           "kira_rpc_parse rejects payload exceeding 1 MiB cap");

    /* 6. kira_jsonrpc_validate_tool_name: valid and invalid cases */
    EXPECT(kira_jsonrpc_validate_tool_name("a") == 0,
           "validate_tool_name accepts single lowercase char");
    EXPECT(kira_jsonrpc_validate_tool_name("kira_execute") == 0,
           "validate_tool_name accepts underscore");
    EXPECT(kira_jsonrpc_validate_tool_name("fs.read-file.v2") == 0,
           "validate_tool_name accepts digits, single dots, and hyphens");

    char max_name[65];
    max_name[0] = 'a';
    memset(max_name + 1, 'z', 63);
    max_name[64] = '\0';
    EXPECT(kira_jsonrpc_validate_tool_name(max_name) == 0,
           "validate_tool_name accepts exact 64-char name");

    char over_name[66];
    over_name[0] = 'a';
    memset(over_name + 1, 'z', 64);
    over_name[65] = '\0';
    EXPECT(kira_jsonrpc_validate_tool_name(over_name) == -1,
           "validate_tool_name rejects 65-char name");

    EXPECT(kira_jsonrpc_validate_tool_name(NULL) == -1,
           "validate_tool_name rejects NULL");
    EXPECT(kira_jsonrpc_validate_tool_name("") == -1,
           "validate_tool_name rejects empty string");
    EXPECT(kira_jsonrpc_validate_tool_name("0tool") == -1,
           "validate_tool_name rejects leading digit");
    EXPECT(kira_jsonrpc_validate_tool_name("_tool") == -1,
           "validate_tool_name rejects leading underscore");
    EXPECT(kira_jsonrpc_validate_tool_name(".tool") == -1,
           "validate_tool_name rejects leading dot");
    EXPECT(kira_jsonrpc_validate_tool_name("-tool") == -1,
           "validate_tool_name rejects leading hyphen");
    EXPECT(kira_jsonrpc_validate_tool_name("KiraTool") == -1,
           "validate_tool_name rejects uppercase letters");
    EXPECT(kira_jsonrpc_validate_tool_name("fs..read") == -1,
           "validate_tool_name rejects double-dot traversal");
    EXPECT(kira_jsonrpc_validate_tool_name("a..") == -1,
           "validate_tool_name rejects trailing double-dot");
    EXPECT(kira_jsonrpc_validate_tool_name("bad tool") == -1,
           "validate_tool_name rejects spaces");
    EXPECT(kira_jsonrpc_validate_tool_name("bad\ttool") == -1,
           "validate_tool_name rejects tab control char");
    EXPECT(kira_jsonrpc_validate_tool_name("bad\ntool") == -1,
           "validate_tool_name rejects newline control char");
    EXPECT(kira_jsonrpc_validate_tool_name("bad\x01tool") == -1,
           "validate_tool_name rejects 0x01 control char");
    EXPECT(kira_jsonrpc_validate_tool_name("tools/call") == -1,
           "validate_tool_name rejects slash");

    /* 7. Integration with kira_mcp_build_tool_call & kira_mcp_parse_tool_call */
    char wire[256];
    size_t wlen = 0;
    EXPECT(kira_mcp_build_tool_call(kira_rpc_id_int(1), "fs..escape", "{}",
                                    wire, sizeof(wire), &wlen) ==
               KIRA_RPC_STATUS_SCHEMA,
           "kira_mcp_build_tool_call rejects invalid tool name with ..");
    EXPECT(kira_mcp_build_tool_call(kira_rpc_id_int(1), "bad tool", "{}",
                                    wire, sizeof(wire), &wlen) ==
               KIRA_RPC_STATUS_SCHEMA,
           "kira_mcp_build_tool_call rejects tool name with space");

    const char *bad_tc =
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"fs..evil\",\"arguments\":{}}}";
    EXPECT(kira_rpc_parse(bad_tc, strlen(bad_tc), &parsed, &rpc_err) == KIRA_RPC_OK,
           "parse tools/call envelope with invalid tool name");
    char tname[64], targs[64];
    EXPECT(kira_mcp_parse_tool_call(&parsed, tname, sizeof(tname),
                                    targs, sizeof(targs)) ==
               KIRA_RPC_STATUS_SCHEMA,
           "kira_mcp_parse_tool_call rejects invalid tool name with ..");
}

int main(void) {
    test_json_escape_unescape();
    test_json_validation_and_fields();
    test_rpc_request_and_notification();
    test_rpc_responses_and_errors();
    test_rpc_negative_cases();
    test_kiramcp_framing_and_tools();
    test_adversarial_security_hardening();
    test_rfc_w19_t4_a_hardening();
    test_w21_depth_payload_toolname_hardening();

    printf("[test_jsonrpc] %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
