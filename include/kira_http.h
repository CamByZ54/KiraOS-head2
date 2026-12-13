#ifndef KIRA_HTTP_H
#define KIRA_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_HTTP_VERSION           "0.8.0"
#define KIRA_HTTP_USER_AGENT        "KiraOS/0.8.0"

#define KIRA_HTTP_MAX_SCHEME        16U
#define KIRA_HTTP_MAX_HOST          256U
#define KIRA_HTTP_MAX_PATH          1024U
#define KIRA_HTTP_MAX_QUERY         1024U
#define KIRA_HTTP_MAX_HEADERS       64U
#define KIRA_HTTP_MAX_HEADER_NAME   128U
#define KIRA_HTTP_MAX_HEADER_VALUE  512U
#define KIRA_HTTP_MAX_REASON        128U

typedef enum {
    KIRA_HTTP_OK              =  0,
    KIRA_HTTP_ERR_INVAL       = -1,
    KIRA_HTTP_ERR_SYNTAX      = -2,
    KIRA_HTTP_ERR_OVERFLOW    = -3,
    KIRA_HTTP_ERR_INCOMPLETE  = -4,
    KIRA_HTTP_ERR_UNSUPPORTED = -5,
    KIRA_HTTP_ERR_SECURITY    = -6
} kira_http_err_t;

typedef enum {
    KIRA_HTTP_METHOD_GET  = 0,
    KIRA_HTTP_METHOD_POST = 1
} kira_http_method_t;

typedef struct {
    char     scheme[KIRA_HTTP_MAX_SCHEME];
    char     host[KIRA_HTTP_MAX_HOST];
    uint16_t port;
    bool     port_explicit;
    bool     is_ipv6;
    char     path[KIRA_HTTP_MAX_PATH];
    char     query[KIRA_HTTP_MAX_QUERY];
} kira_http_url_t;

typedef struct {
    char name[KIRA_HTTP_MAX_HEADER_NAME];
    char value[KIRA_HTTP_MAX_HEADER_VALUE];
} kira_http_header_t;

typedef struct {
    uint8_t            http_major;
    uint8_t            http_minor;
    uint16_t           status_code;
    char               reason[KIRA_HTTP_MAX_REASON];
    kira_http_header_t headers[KIRA_HTTP_MAX_HEADERS];
    size_t             header_count;
    bool               has_content_length;
    uint64_t           content_length;
    bool               is_chunked;
    bool               connection_close;
    size_t             header_bytes;
} kira_http_response_t;

/* Returns a human-readable string for a kira_http_err_t code. */
const char *kira_http_strerror(kira_http_err_t err);

/* Pure C11 ASCII case-insensitive string comparison. */
int kira_http_strcasecmp(const char *a, const char *b);

/*
 * Parses an HTTP or HTTPS URL into scheme, host, port, path, and query.
 * - Normalizes scheme to lowercase ("http" -> port 80, "https" -> port 443).
 * - Supports IPv4, hostnames, and bracketed IPv6 literals (e.g., [::1]).
 * - Defaults empty path to "/". Strips any #fragment.
 * - Rejects control characters, whitespace, invalid ports, and userinfo.
 */
kira_http_err_t kira_http_parse_url(const char *url_str, kira_http_url_t *out);

/*
 * Formats a safe HTTP/1.1 GET or POST request into out_buf.
 * - Validates all fields against CRLF injection and invalid token characters.
 * - Emits Host (with explicit non-default port and IPv6 brackets as needed),
 *   User-Agent (defaulting to KIRA_HTTP_USER_AGENT), Connection: close (unless
 *   overridden), and for POST: Content-Type (if provided) and Content-Length.
 * - Rejects extra_headers attempting to spoof Host, Content-Length, or
 *   Transfer-Encoding.
 * - Appends binary-safe body bytes for POST and NUL-terminates out_buf if room
 *   remains (out_len reports the exact wire byte length excluding NUL).
 */
kira_http_err_t kira_http_format_request(
    kira_http_method_t        method,
    const kira_http_url_t    *url,
    const char               *content_type,
    const uint8_t            *body,
    size_t                    body_len,
    const kira_http_header_t *extra_headers,
    size_t                    extra_header_count,
    char                     *out_buf,
    size_t                    out_cap,
    size_t                   *out_len);

/* Convenience wrapper for formatting an HTTP/1.1 GET request. */
kira_http_err_t kira_http_format_get(
    const kira_http_url_t    *url,
    const kira_http_header_t *extra_headers,
    size_t                    extra_header_count,
    char                     *out_buf,
    size_t                    out_cap,
    size_t                   *out_len);

/* Convenience wrapper for formatting an HTTP/1.1 POST request. */
kira_http_err_t kira_http_format_post(
    const kira_http_url_t    *url,
    const char               *content_type,
    const uint8_t            *body,
    size_t                    body_len,
    const kira_http_header_t *extra_headers,
    size_t                    extra_header_count,
    char                     *out_buf,
    size_t                    out_cap,
    size_t                   *out_len);

/*
 * Parses an HTTP/1.1 (or HTTP/1.0) response status line and headers strictly
 * per RFC 9112.
 * - Case-insensitively parses Content-Length, Transfer-Encoding, and Connection.
 * - Rejects HTTP smuggling ambiguities: simultaneous Transfer-Encoding and
 *   Content-Length, duplicate Content-Length headers, HTTP/1.0 with
 *   Transfer-Encoding, unknown transfer codings, Transfer-Encoding where
 *   chunked is not the final coding, and 1xx/204/304 responses carrying
 *   Content-Length or Transfer-Encoding.
 * - Sets out->header_bytes to the byte offset immediately after "\r\n\r\n".
 * - Returns KIRA_HTTP_ERR_INCOMPLETE if the header terminator is not yet present.
 */
kira_http_err_t kira_http_parse_response(
    const char           *raw,
    size_t                raw_len,
    kira_http_response_t *out);

/*
 * Looks up the first header matching `name` (ASCII case-insensitive).
 * Returns NULL if not found or if arguments are NULL.
 */
const char *kira_http_get_header(
    const kira_http_response_t *resp,
    const char                 *name);

/*
 * Safely decodes an HTTP/1.1 Transfer-Encoding: chunked body.
 * - Handles hex chunk sizes, optional chunk extensions (;ext=val), and trailers.
 * - Guarded against integer overflow, truncated chunks, buffer overruns,
 *   trailing whitespace after chunk-size without ';', and smuggling framing
 *   headers (Content-Length, Transfer-Encoding, Host) inside chunk trailers.
 * - Sets *out_len to decoded payload length and (if non-NULL) *consumed to the
 *   number of wire bytes consumed from `in`.
 * - Returns KIRA_HTTP_ERR_INCOMPLETE if the chunked stream is truncated.
 */
kira_http_err_t kira_http_decode_chunked(
    const uint8_t *in,
    size_t         in_len,
    uint8_t       *out,
    size_t         out_cap,
    size_t        *out_len,
    size_t        *consumed);

/*
 * Safely decodes an HTTP/1.1 Transfer-Encoding: chunked body with explicit
 * security bounds on maximum decoded payload bytes and maximum chunk count.
 * - max_decoded_bytes: upper bound on total decoded payload bytes (0 means
 *   no additional limit beyond out_cap).
 * - max_chunks: upper bound on non-zero data chunks (0 means unlimited).
 * - Returns KIRA_HTTP_ERR_OVERFLOW if max_decoded_bytes, max_chunks, or
 *   out_cap is exceeded.
 */
kira_http_err_t kira_http_decode_chunked_bounded(
    const uint8_t *in,
    size_t         in_len,
    uint8_t       *out,
    size_t         out_cap,
    size_t         max_decoded_bytes,
    size_t         max_chunks,
    size_t        *out_len,
    size_t        *consumed);

#endif /* KIRA_HTTP_H */
