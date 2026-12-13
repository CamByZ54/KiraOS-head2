#include "kira_http.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_url_parser_valid(void) {
    kira_http_url_t u;

    assert(kira_http_parse_url("http://example.com", &u) == KIRA_HTTP_OK);
    assert(strcmp(u.scheme, "http") == 0);
    assert(strcmp(u.host, "example.com") == 0);
    assert(u.port == 80U);
    assert(!u.port_explicit);
    assert(!u.is_ipv6);
    assert(strcmp(u.path, "/") == 0);
    assert(strcmp(u.query, "") == 0);

    assert(kira_http_parse_url("HTTPS://API.KiraOS.dev:8443/v1/models?arch=x86_64&limit=10#top", &u) == KIRA_HTTP_OK);
    assert(strcmp(u.scheme, "https") == 0);
    assert(strcmp(u.host, "API.KiraOS.dev") == 0);
    assert(u.port == 8443U);
    assert(u.port_explicit);
    assert(!u.is_ipv6);
    assert(strcmp(u.path, "/v1/models") == 0);
    assert(strcmp(u.query, "arch=x86_64&limit=10") == 0);

    assert(kira_http_parse_url("https://kira.local?ping=1#frag", &u) == KIRA_HTTP_OK);
    assert(strcmp(u.scheme, "https") == 0);
    assert(strcmp(u.host, "kira.local") == 0);
    assert(u.port == 443U);
    assert(strcmp(u.path, "/") == 0);
    assert(strcmp(u.query, "ping=1") == 0);

    assert(kira_http_parse_url("http://[::1]:8080/health?verbose=true", &u) == KIRA_HTTP_OK);
    assert(u.is_ipv6);
    assert(strcmp(u.host, "::1") == 0);
    assert(u.port == 8080U);
    assert(u.port_explicit);
    assert(strcmp(u.path, "/health") == 0);
    assert(strcmp(u.query, "verbose=true") == 0);

    assert(kira_http_parse_url("https://[2001:db8::1]/status", &u) == KIRA_HTTP_OK);
    assert(u.is_ipv6);
    assert(strcmp(u.host, "2001:db8::1") == 0);
    assert(u.port == 443U);
    assert(!u.port_explicit);
    assert(strcmp(u.path, "/status") == 0);

    printf("[PASS] URL parser (HTTP/HTTPS, IPv4/IPv6, ports, paths, queries, fragments)\n");
}

static void test_url_parser_errors(void) {
    kira_http_url_t u;

    assert(kira_http_parse_url(NULL, &u) == KIRA_HTTP_ERR_INVAL);
    assert(kira_http_parse_url("http://example.com", NULL) == KIRA_HTTP_ERR_INVAL);
    assert(kira_http_parse_url("", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("example.com/path", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("ftp://example.com/file", &u) == KIRA_HTTP_ERR_UNSUPPORTED);
    assert(kira_http_parse_url("http:///nohost", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("http://example.com:0/", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("http://example.com:65536/", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("http://example.com:abc/", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("http://example.com:/", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("http://[::1/", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("http://[]/", &u) == KIRA_HTTP_ERR_SYNTAX);
    assert(kira_http_parse_url("http://example.com/bad path", &u) == KIRA_HTTP_ERR_SYNTAX);

    /* Security rejections: CRLF injection & userinfo smuggling */
    assert(kira_http_parse_url("http://example.com/\r\nX-Evil: 1", &u) == KIRA_HTTP_ERR_SECURITY);
    assert(kira_http_parse_url("http://user:pass@example.com/", &u) == KIRA_HTTP_ERR_SECURITY);

    printf("[PASS] URL parser error & security validation\n");
}

static void test_request_formatting(void) {
    kira_http_url_t u;
    char buf[2048];
    size_t len = 0U;

    /* Standard GET */
    assert(kira_http_parse_url("http://example.com/api/v1/info?fmt=json", &u) == KIRA_HTTP_OK);
    kira_http_header_t hdrs[1];
    memset(hdrs, 0, sizeof(hdrs));
    strcpy(hdrs[0].name, "Accept");
    strcpy(hdrs[0].value, "application/json");

    assert(kira_http_format_get(&u, hdrs, 1U, buf, sizeof(buf), &len) == KIRA_HTTP_OK);
    const char *expected_get =
        "GET /api/v1/info?fmt=json HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "User-Agent: KiraOS/0.8.0\r\n"
        "Connection: close\r\n"
        "Accept: application/json\r\n"
        "\r\n";
    assert(len == strlen(expected_get));
    assert(memcmp(buf, expected_get, len) == 0);

    /* IPv6 + non-default port + custom User-Agent/Connection */
    assert(kira_http_parse_url("http://[::1]:8080/metrics", &u) == KIRA_HTTP_OK);
    kira_http_header_t custom_hdrs[2];
    memset(custom_hdrs, 0, sizeof(custom_hdrs));
    strcpy(custom_hdrs[0].name, "User-Agent");
    strcpy(custom_hdrs[0].value, "KiraAgent/1.0");
    strcpy(custom_hdrs[1].name, "Connection");
    strcpy(custom_hdrs[1].value, "keep-alive");

    assert(kira_http_format_get(&u, custom_hdrs, 2U, buf, sizeof(buf), &len) == KIRA_HTTP_OK);
    assert(strstr(buf, "Host: [::1]:8080\r\n") != NULL);
    assert(strstr(buf, "User-Agent: KiraAgent/1.0\r\n") != NULL);
    assert(strstr(buf, "User-Agent: KiraOS/0.8.0") == NULL);
    assert(strstr(buf, "Connection: keep-alive\r\n") != NULL);
    assert(strstr(buf, "Connection: close") == NULL);

    /* POST with binary payload containing embedded NUL bytes */
    assert(kira_http_parse_url("https://api.kiraos.dev/upload", &u) == KIRA_HTTP_OK);
    const uint8_t bin_body[6] = { 'K', 'I', 0x00, 'R', 'A', 0xFF };
    assert(kira_http_format_post(&u, "application/octet-stream", bin_body, sizeof(bin_body),
                                 NULL, 0U, buf, sizeof(buf), &len) == KIRA_HTTP_OK);
    const char *expected_post_hdr =
        "POST /upload HTTP/1.1\r\n"
        "Host: api.kiraos.dev\r\n"
        "User-Agent: KiraOS/0.8.0\r\n"
        "Connection: close\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Length: 6\r\n"
        "\r\n";
    size_t hdr_len = strlen(expected_post_hdr);
    assert(len == hdr_len + sizeof(bin_body));
    assert(memcmp(buf, expected_post_hdr, hdr_len) == 0);
    assert(memcmp(buf + hdr_len, bin_body, sizeof(bin_body)) == 0);

    /* Security checks: CRLF injection & header spoofing */
    kira_http_header_t bad_hdr;
    memset(&bad_hdr, 0, sizeof(bad_hdr));
    strcpy(bad_hdr.name, "X-Test");
    strcpy(bad_hdr.value, "ok\r\nX-Injected: pwn");
    assert(kira_http_format_get(&u, &bad_hdr, 1U, buf, sizeof(buf), &len) == KIRA_HTTP_ERR_SECURITY);

    strcpy(bad_hdr.name, "Host");
    strcpy(bad_hdr.value, "evil.com");
    assert(kira_http_format_get(&u, &bad_hdr, 1U, buf, sizeof(buf), &len) == KIRA_HTTP_ERR_SECURITY);

    strcpy(bad_hdr.name, "Content-Length");
    strcpy(bad_hdr.value, "999");
    assert(kira_http_format_post(&u, "text/plain", (const uint8_t *)"hi", 2U,
                                 &bad_hdr, 1U, buf, sizeof(buf), &len) == KIRA_HTTP_ERR_SECURITY);

    strcpy(bad_hdr.name, "Transfer-Encoding");
    strcpy(bad_hdr.value, "chunked");
    assert(kira_http_format_post(&u, "text/plain", (const uint8_t *)"hi", 2U,
                                 &bad_hdr, 1U, buf, sizeof(buf), &len) == KIRA_HTTP_ERR_SECURITY);

    /* Buffer overflow check */
    assert(kira_http_format_get(&u, NULL, 0U, buf, 16U, &len) == KIRA_HTTP_ERR_OVERFLOW);

    printf("[PASS] Safe HTTP/1.1 GET/POST request formatting & injection guards\n");
}

static void test_response_parser(void) {
    kira_http_response_t resp;

    /* Standard 200 OK with mixed-case headers */
    const char *raw1 =
        "HTTP/1.1 200 OK\r\n"
        "Date: Sun, 06 Dec 2026 10:45:00 GMT\r\n"
        "cOnTeNt-TyPe:  application/json; charset=utf-8 \t\r\n"
        "cOnTeNt-LeNgTh: 15\r\n"
        "CoNnEcTiOn: keep-alive, CLOSE\r\n"
        "X-Kira-Node: alpha-01\r\n"
        "\r\n"
        "{\"status\":\"ok\"}";

    assert(kira_http_parse_response(raw1, strlen(raw1), &resp) == KIRA_HTTP_OK);
    assert(resp.http_major == 1U && resp.http_minor == 1U);
    assert(resp.status_code == 200U);
    assert(strcmp(resp.reason, "OK") == 0);
    assert(resp.header_count == 5U);
    assert(resp.has_content_length);
    assert(resp.content_length == 15U);
    assert(!resp.is_chunked);
    assert(resp.connection_close);
    assert(strcmp(kira_http_get_header(&resp, "CONTENT-TYPE"), "application/json; charset=utf-8") == 0);
    assert(strcmp(kira_http_get_header(&resp, "x-kira-node"), "alpha-01") == 0);
    assert(kira_http_get_header(&resp, "X-Missing") == NULL);
    assert(strcmp(raw1 + resp.header_bytes, "{\"status\":\"ok\"}") == 0);

    /* Chunked response with multi-coding Transfer-Encoding and empty reason */
    const char *raw2 =
        "HTTP/1.1 200\r\n"
        "tRaNsFeR-eNcOdInG: gzip, ChUnKeD\r\n"
        "\r\n";
    assert(kira_http_parse_response(raw2, strlen(raw2), &resp) == KIRA_HTTP_OK);
    assert(resp.status_code == 200U);
    assert(strcmp(resp.reason, "") == 0);
    assert(resp.is_chunked);
    assert(!resp.has_content_length);
    assert(resp.header_bytes == strlen(raw2));

    /* HTTP/1.0 response */
    const char *raw3 = "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    assert(kira_http_parse_response(raw3, strlen(raw3), &resp) == KIRA_HTTP_OK);
    assert(resp.http_major == 1U && resp.http_minor == 0U);
    assert(resp.status_code == 404U);
    assert(resp.has_content_length && resp.content_length == 0U);

    /* Incomplete response */
    const char *partial = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n";
    assert(kira_http_parse_response(partial, strlen(partial), &resp) == KIRA_HTTP_ERR_INCOMPLETE);

    /* Security: CL + TE smuggling rejected */
    const char *smuggle_cl_te =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 10\r\n"
        "\r\n";
    assert(kira_http_parse_response(smuggle_cl_te, strlen(smuggle_cl_te), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* Security: conflicting Content-Length rejected */
    const char *smuggle_dup_cl =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 10\r\n"
        "Content-Length: 20\r\n"
        "\r\n";
    assert(kira_http_parse_response(smuggle_dup_cl, strlen(smuggle_dup_cl), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* Security: chunked not final coding rejected */
    const char *smuggle_te_order =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked, gzip\r\n"
        "\r\n";
    assert(kira_http_parse_response(smuggle_te_order, strlen(smuggle_te_order), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* Security: bare LF and obs-fold rejected */
    const char *bare_lf = "HTTP/1.1 200 OK\nContent-Length: 0\n\n";
    assert(kira_http_parse_response(bare_lf, strlen(bare_lf), &resp) == KIRA_HTTP_ERR_SECURITY);

    const char *obs_fold = "HTTP/1.1 200 OK\r\nX-A: 1\r\n continued\r\n\r\n";
    assert(kira_http_parse_response(obs_fold, strlen(obs_fold), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* Syntax / unsupported version checks */
    const char *http2 = "HTTP/2.0 200 OK\r\n\r\n";
    assert(kira_http_parse_response(http2, strlen(http2), &resp) == KIRA_HTTP_ERR_UNSUPPORTED);

    const char *bad_hdr = "HTTP/1.1 200 OK\r\nHost : bad\r\n\r\n";
    assert(kira_http_parse_response(bad_hdr, strlen(bad_hdr), &resp) == KIRA_HTTP_ERR_SYNTAX);

    printf("[PASS] HTTP/1.1 response status line, case-insensitive headers & smuggling guards\n");
}

static void test_rfc9112_anti_smuggling(void) {
    kira_http_response_t resp;

    /* 1. TE (non-chunked) + CL rejected */
    const char *te_gzip_cl =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: gzip\r\n"
        "Content-Length: 10\r\n"
        "\r\n";
    assert(kira_http_parse_response(te_gzip_cl, strlen(te_gzip_cl), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* CL before TE rejected */
    const char *cl_before_te =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 10\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    assert(kira_http_parse_response(cl_before_te, strlen(cl_before_te), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* 2. Identical duplicate Content-Length headers rejected */
    const char *dup_cl_same =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 10\r\n"
        "Content-Length: 10\r\n"
        "\r\n";
    assert(kira_http_parse_response(dup_cl_same, strlen(dup_cl_same), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* 3. HTTP/1.0 with Transfer-Encoding rejected */
    const char *http10_te =
        "HTTP/1.0 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    assert(kira_http_parse_response(http10_te, strlen(http10_te), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* 4. Multi-value / split Transfer-Encoding where chunked is not final */
    const char *te_no_chunked_multi =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: gzip, deflate\r\n"
        "\r\n";
    assert(kira_http_parse_response(te_no_chunked_multi, strlen(te_no_chunked_multi), &resp) == KIRA_HTTP_ERR_SECURITY);

    const char *te_split_bad_order =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Transfer-Encoding: gzip\r\n"
        "\r\n";
    assert(kira_http_parse_response(te_split_bad_order, strlen(te_split_bad_order), &resp) == KIRA_HTTP_ERR_SECURITY);

    const char *te_dup_chunked =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked, chunked\r\n"
        "\r\n";
    assert(kira_http_parse_response(te_dup_chunked, strlen(te_dup_chunked), &resp) == KIRA_HTTP_ERR_SECURITY);

    const char *te_split_valid =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: gzip\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    assert(kira_http_parse_response(te_split_valid, strlen(te_split_valid), &resp) == KIRA_HTTP_OK);
    assert(resp.is_chunked);

    /* 5. Unknown transfer codings rejected */
    const char *te_unknown1 =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: br, chunked\r\n"
        "\r\n";
    assert(kira_http_parse_response(te_unknown1, strlen(te_unknown1), &resp) == KIRA_HTTP_ERR_UNSUPPORTED);

    const char *te_unknown2 =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: identity, chunked\r\n"
        "\r\n";
    assert(kira_http_parse_response(te_unknown2, strlen(te_unknown2), &resp) == KIRA_HTTP_ERR_UNSUPPORTED);

    /* 6. 204 and 304 responses carrying Content-Length or Transfer-Encoding rejected */
    const char *resp_204_cl =
        "HTTP/1.1 204 No Content\r\n"
        "Content-Length: 0\r\n"
        "\r\n";
    assert(kira_http_parse_response(resp_204_cl, strlen(resp_204_cl), &resp) == KIRA_HTTP_ERR_SECURITY);

    const char *resp_204_te =
        "HTTP/1.1 204 No Content\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    assert(kira_http_parse_response(resp_204_te, strlen(resp_204_te), &resp) == KIRA_HTTP_ERR_SECURITY);

    const char *resp_304_cl =
        "HTTP/1.1 304 Not Modified\r\n"
        "Content-Length: 42\r\n"
        "\r\n";
    assert(kira_http_parse_response(resp_304_cl, strlen(resp_304_cl), &resp) == KIRA_HTTP_ERR_SECURITY);

    const char *resp_304_te =
        "HTTP/1.1 304 Not Modified\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    assert(kira_http_parse_response(resp_304_te, strlen(resp_304_te), &resp) == KIRA_HTTP_ERR_SECURITY);

    /* Valid 204 and 304 without framing headers */
    const char *resp_204_ok = "HTTP/1.1 204 No Content\r\nDate: Tue, 08 Dec 2026 08:00:00 GMT\r\n\r\n";
    assert(kira_http_parse_response(resp_204_ok, strlen(resp_204_ok), &resp) == KIRA_HTTP_OK);
    assert(resp.status_code == 204U && !resp.has_content_length && !resp.is_chunked);

    const char *resp_304_ok = "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n";
    assert(kira_http_parse_response(resp_304_ok, strlen(resp_304_ok), &resp) == KIRA_HTTP_OK);
    assert(resp.status_code == 304U && !resp.has_content_length && !resp.is_chunked);

    printf("[PASS] RFC 9112 anti-smuggling guards (TE+CL, dup CL, HTTP/1.0+TE, 204/304, TE codings)\n");
}

static void test_chunked_decoder(void) {
    uint8_t out[256];
    size_t out_len = 0U;
    size_t consumed = 0U;

    /* Standard multi-chunk with uppercase/lowercase hex, extensions, and trailers */
    const char *chunked =
        "4;ext=1;foo=bar\r\n"
        "Kira\r\n"
        "a\r\n"
        "OS v0.8.0!\r\n"
        "0;final=yes\r\n"
        "X-Digest: sha256=abc\r\n"
        "X-Trailer: done\r\n"
        "\r\n"
        "EXTRA_PIPELINE_BYTES";

    assert(kira_http_decode_chunked(
        (const uint8_t *)chunked, strlen(chunked),
        out, sizeof(out), &out_len, &consumed) == KIRA_HTTP_OK);
    assert(out_len == 14U);
    assert(memcmp(out, "KiraOS v0.8.0!", 14U) == 0);
    assert(strcmp(chunked + consumed, "EXTRA_PIPELINE_BYTES") == 0);

    /* Empty chunked body */
    const char *empty_chunked = "0\r\n\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)empty_chunked, strlen(empty_chunked),
        out, sizeof(out), &out_len, &consumed) == KIRA_HTTP_OK);
    assert(out_len == 0U);
    assert(consumed == 5U);

    /* Binary payload containing NUL and CRLF inside chunk data */
    const uint8_t bin_wire[] = {
        '5', '\r', '\n',
        'A', 0x00, '\r', '\n', 'B',
        '\r', '\n',
        '0', '\r', '\n', '\r', '\n'
    };
    assert(kira_http_decode_chunked(
        bin_wire, sizeof(bin_wire), out, sizeof(out), &out_len, &consumed) == KIRA_HTTP_OK);
    assert(out_len == 5U);
    assert(consumed == sizeof(bin_wire));
    assert(out[0] == 'A' && out[1] == 0x00 && out[2] == '\r' && out[3] == '\n' && out[4] == 'B');

    /* Error & safety checks */
    const char *trunc1 = "5\r\nHel";
    assert(kira_http_decode_chunked((const uint8_t *)trunc1, strlen(trunc1),
                                    out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_INCOMPLETE);

    const char *trunc2 = "5\r\nHello\r\n";
    assert(kira_http_decode_chunked((const uint8_t *)trunc2, strlen(trunc2),
                                    out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_INCOMPLETE);

    const char *bad_term = "4\r\nKiraXX0\r\n\r\n";
    assert(kira_http_decode_chunked((const uint8_t *)bad_term, strlen(bad_term),
                                    out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SYNTAX);

    const char *bad_hex = "ZZ\r\nab\r\n0\r\n\r\n";
    assert(kira_http_decode_chunked((const uint8_t *)bad_hex, strlen(bad_hex),
                                    out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SYNTAX);

    const char *huge_hex = "FFFFFFFFFFFFFFFFF\r\n";
    assert(kira_http_decode_chunked((const uint8_t *)huge_hex, strlen(huge_hex),
                                    out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_OVERFLOW);

    const char *small_buf_wire = "6\r\nKiraOS\r\n0\r\n\r\n";
    assert(kira_http_decode_chunked((const uint8_t *)small_buf_wire, strlen(small_buf_wire),
                                    out, 4U, &out_len, NULL) == KIRA_HTTP_ERR_OVERFLOW);

    /* End-to-end response + chunked body decode */
    const char *full_resp =
        "HTTP/1.1 200 OK\r\n"
        "Server: KiraHTTP/0.8.0\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "6\r\nHello \r\n"
        "6\r\nKiraOS\r\n"
        "0\r\n\r\n";
    kira_http_response_t resp;
    assert(kira_http_parse_response(full_resp, strlen(full_resp), &resp) == KIRA_HTTP_OK);
    assert(resp.is_chunked);
    assert(kira_http_decode_chunked(
        (const uint8_t *)(full_resp + resp.header_bytes),
        strlen(full_resp) - resp.header_bytes,
        out, sizeof(out), &out_len, &consumed) == KIRA_HTTP_OK);
    assert(out_len == 12U);
    assert(memcmp(out, "Hello KiraOS", 12U) == 0);
    assert(resp.header_bytes + consumed == strlen(full_resp));

    printf("[PASS] Chunked transfer-encoding decoder (extensions, trailers, binary, overflow guards)\n");
}

static void test_chunked_smuggling_and_bounds(void) {
    uint8_t out[256];
    size_t out_len = 0U;
    size_t consumed = 0U;

    /* 1. Trailing whitespace after chunk-size without ';' extension delimiter */
    const char *trail_sp = "4 \r\nKira\r\n0\r\n\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)trail_sp, strlen(trail_sp),
        out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SECURITY);

    const char *trail_tab = "4\t\r\nKira\r\n0\r\n\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)trail_tab, strlen(trail_tab),
        out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SECURITY);

    const char *zero_trail_sp = "0 \r\n\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)zero_trail_sp, strlen(zero_trail_sp),
        out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SECURITY);

    /* BWS immediately before ';' chunk-ext delimiter remains valid per RFC 9112 §7.1.1 */
    const char *bws_ext = "4 ;ext=1\r\nKira\r\n0\r\n\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)bws_ext, strlen(bws_ext),
        out, sizeof(out), &out_len, &consumed) == KIRA_HTTP_OK);
    assert(out_len == 4U && memcmp(out, "Kira", 4U) == 0);

    /* 2. Forbidden smuggling framing headers inside chunk trailers */
    const char *trailer_cl =
        "4\r\nKira\r\n"
        "0\r\n"
        "Content-Length: 99\r\n"
        "\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)trailer_cl, strlen(trailer_cl),
        out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SECURITY);

    const char *trailer_te =
        "4\r\nKira\r\n"
        "0\r\n"
        "tRaNsFeR-eNcOdInG: chunked\r\n"
        "\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)trailer_te, strlen(trailer_te),
        out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SECURITY);

    const char *trailer_host =
        "4\r\nKira\r\n"
        "0\r\n"
        "Host: evil.example\r\n"
        "\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)trailer_host, strlen(trailer_host),
        out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SECURITY);

    const char *trailer_obs_fold =
        "4\r\nKira\r\n"
        "0\r\n"
        "X-Ok: 1\r\n"
        " folded\r\n"
        "\r\n";
    assert(kira_http_decode_chunked(
        (const uint8_t *)trailer_obs_fold, strlen(trailer_obs_fold),
        out, sizeof(out), &out_len, NULL) == KIRA_HTTP_ERR_SECURITY);

    /* 3. Bounded chunked decoding: max_decoded_bytes and max_chunks */
    const char *three_chunks =
        "4\r\nKira\r\n"
        "4\r\nOS!!\r\n"
        "4\r\nv0.1\r\n"
        "0\r\n\r\n";

    /* Exact bounds succeed */
    assert(kira_http_decode_chunked_bounded(
        (const uint8_t *)three_chunks, strlen(three_chunks),
        out, sizeof(out), 12U, 3U, &out_len, &consumed) == KIRA_HTTP_OK);
    assert(out_len == 12U);
    assert(memcmp(out, "KiraOS!!v0.1", 12U) == 0);
    assert(consumed == strlen(three_chunks));

    /* Exceeding max_decoded_bytes fails with KIRA_HTTP_ERR_OVERFLOW */
    assert(kira_http_decode_chunked_bounded(
        (const uint8_t *)three_chunks, strlen(three_chunks),
        out, sizeof(out), 10U, 10U, &out_len, NULL) == KIRA_HTTP_ERR_OVERFLOW);

    /* Exceeding max_chunks fails with KIRA_HTTP_ERR_OVERFLOW */
    assert(kira_http_decode_chunked_bounded(
        (const uint8_t *)three_chunks, strlen(three_chunks),
        out, sizeof(out), 128U, 2U, &out_len, NULL) == KIRA_HTTP_ERR_OVERFLOW);

    /* Empty body within strict bounds succeeds */
    const char *empty_body = "0\r\n\r\n";
    assert(kira_http_decode_chunked_bounded(
        (const uint8_t *)empty_body, strlen(empty_body),
        out, sizeof(out), 1U, 1U, &out_len, &consumed) == KIRA_HTTP_OK);
    assert(out_len == 0U && consumed == 5U);

    printf("[PASS] Chunked smuggling guards (trailing SP, trailer CL/TE/Host) & bounded decoder\n");
}

int main(void) {
    printf("=== KiraOS v%s HTTP/1.1 Parser Test Suite ===\n", KIRA_HTTP_VERSION);
    assert(kira_http_strcasecmp("Content-Length", "content-length") == 0);
    assert(kira_http_strcasecmp("abc", "ABD") < 0);
    assert(strcmp(kira_http_strerror(KIRA_HTTP_OK), "OK") == 0);

    test_url_parser_valid();
    test_url_parser_errors();
    test_request_formatting();
    test_response_parser();
    test_rfc9112_anti_smuggling();
    test_chunked_decoder();
    test_chunked_smuggling_and_bounds();

    printf("=== ALL HTTP/1.1 TESTS PASSED (100%%) ===\n");
    return 0;
}
