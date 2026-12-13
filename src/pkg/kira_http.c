#include "kira_http.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Internal ASCII Character Helpers (Pure C11, locale-independent)
 * ========================================================================= */

static unsigned char ascii_tolower(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static bool ascii_isalpha(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z') ||
           (c >= (unsigned char)'a' && c <= (unsigned char)'z');
}

static bool ascii_isdigit(unsigned char c) {
    return c >= (unsigned char)'0' && c <= (unsigned char)'9';
}

static bool ascii_isalnum(unsigned char c) {
    return ascii_isalpha(c) || ascii_isdigit(c);
}

static int hex_val(unsigned char c) {
    if (c >= (unsigned char)'0' && c <= (unsigned char)'9') {
        return (int)(c - (unsigned char)'0');
    }
    if (c >= (unsigned char)'a' && c <= (unsigned char)'f') {
        return 10 + (int)(c - (unsigned char)'a');
    }
    if (c >= (unsigned char)'A' && c <= (unsigned char)'F') {
        return 10 + (int)(c - (unsigned char)'A');
    }
    return -1;
}

/* RFC 9110 Section 5.6.2 token character (tchar) */
static bool is_tchar(unsigned char c) {
    if (ascii_isalnum(c)) {
        return true;
    }
    switch (c) {
        case '!': case '#': case '$': case '%': case '&':
        case '\'': case '*': case '+': case '-': case '.':
        case '^': case '_': case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

static bool is_valid_token(const char *s, size_t len) {
    if (s == NULL || len == 0U) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (!is_tchar((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

/* Valid HTTP field value characters: VCHAR (0x21..0x7E), SP (0x20), HTAB (0x09), obs-text (0x80..0xFF) */
static bool is_valid_field_value_char(unsigned char c) {
    return c == 0x09U || (c >= 0x20U && c <= 0x7EU) || c >= 0x80U;
}

static bool is_valid_field_value(const char *s, size_t len) {
    if (s == NULL) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (!is_valid_field_value_char((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

static bool is_ctl_or_space(unsigned char c) {
    return c <= 0x20U || c == 0x7FU;
}

static bool is_valid_host_char(unsigned char c) {
    return ascii_isalnum(c) || c == (unsigned char)'-' ||
           c == (unsigned char)'.' || c == (unsigned char)'_';
}

static bool is_valid_ipv6_char(unsigned char c) {
    return hex_val(c) >= 0 || c == (unsigned char)':' || c == (unsigned char)'.';
}

static int ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned char ca = ascii_tolower((unsigned char)a[i]);
        unsigned char cb = ascii_tolower((unsigned char)b[i]);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        if (ca == 0U) {
            return 0;
        }
    }
    return 0;
}

/* =========================================================================
 * Public Utilities
 * ========================================================================= */

const char *kira_http_strerror(kira_http_err_t err) {
    switch (err) {
        case KIRA_HTTP_OK:              return "OK";
        case KIRA_HTTP_ERR_INVAL:       return "Invalid argument";
        case KIRA_HTTP_ERR_SYNTAX:      return "HTTP/URL syntax error";
        case KIRA_HTTP_ERR_OVERFLOW:    return "Buffer or integer overflow";
        case KIRA_HTTP_ERR_INCOMPLETE:  return "Incomplete HTTP message";
        case KIRA_HTTP_ERR_UNSUPPORTED: return "Unsupported scheme, version, or encoding";
        case KIRA_HTTP_ERR_SECURITY:    return "Security violation (injection or smuggling)";
        default:                        return "Unknown HTTP error";
    }
}

int kira_http_strcasecmp(const char *a, const char *b) {
    if (a == b) {
        return 0;
    }
    if (a == NULL) {
        return -1;
    }
    if (b == NULL) {
        return 1;
    }
    for (;;) {
        unsigned char ca = ascii_tolower((unsigned char)*a);
        unsigned char cb = ascii_tolower((unsigned char)*b);
        if (ca != cb || ca == 0U) {
            return (int)ca - (int)cb;
        }
        ++a;
        ++b;
    }
}

/* =========================================================================
 * URL Parser
 * ========================================================================= */

kira_http_err_t kira_http_parse_url(const char *url_str, kira_http_url_t *out) {
    if (url_str == NULL || out == NULL) {
        return KIRA_HTTP_ERR_INVAL;
    }

    memset(out, 0, sizeof(*out));

    size_t total_len = strlen(url_str);
    if (total_len == 0U) {
        return KIRA_HTTP_ERR_SYNTAX;
    }

    /* Reject control characters (CR/LF/CTL) and whitespace anywhere in URL */
    for (size_t i = 0; i < total_len; ++i) {
        unsigned char c = (unsigned char)url_str[i];
        if (c < 0x20U || c == 0x7FU) {
            return KIRA_HTTP_ERR_SECURITY;
        }
        if (c == (unsigned char)' ') {
            return KIRA_HTTP_ERR_SYNTAX;
        }
    }

    /* Strip fragment (#...) */
    const char *frag = strchr(url_str, '#');
    size_t eff_len = (frag != NULL) ? (size_t)(frag - url_str) : total_len;

    /* Find "://" */
    const char *sep = strstr(url_str, "://");
    if (sep == NULL || (size_t)(sep - url_str) >= eff_len) {
        return KIRA_HTTP_ERR_SYNTAX;
    }

    size_t scheme_len = (size_t)(sep - url_str);
    if (scheme_len == 0U || !ascii_isalpha((unsigned char)url_str[0])) {
        return KIRA_HTTP_ERR_SYNTAX;
    }
    if (scheme_len >= KIRA_HTTP_MAX_SCHEME) {
        return KIRA_HTTP_ERR_OVERFLOW;
    }

    for (size_t i = 0; i < scheme_len; ++i) {
        unsigned char c = (unsigned char)url_str[i];
        if (!ascii_isalnum(c) && c != (unsigned char)'+' &&
            c != (unsigned char)'-' && c != (unsigned char)'.') {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        out->scheme[i] = (char)ascii_tolower(c);
    }
    out->scheme[scheme_len] = '\0';

    uint16_t default_port = 0U;
    if (strcmp(out->scheme, "http") == 0) {
        default_port = 80U;
    } else if (strcmp(out->scheme, "https") == 0) {
        default_port = 443U;
    } else {
        return KIRA_HTTP_ERR_UNSUPPORTED;
    }
    out->port = default_port;

    /* Parse authority: starts after "://", ends at '/', '?', or eff_len */
    const char *auth_start = sep + 3;
    const char *eff_end = url_str + eff_len;
    const char *auth_end = auth_start;
    while (auth_end < eff_end && *auth_end != '/' && *auth_end != '?') {
        if (*auth_end == '@') {
            /* Disallow userinfo@host to prevent credential leaks and host confusion */
            return KIRA_HTTP_ERR_SECURITY;
        }
        ++auth_end;
    }

    if (auth_end == auth_start) {
        return KIRA_HTTP_ERR_SYNTAX;
    }

    const char *port_start = NULL;
    if (*auth_start == '[') {
        /* Bracketed IPv6 literal */
        const char *rbracket = auth_start + 1;
        while (rbracket < auth_end && *rbracket != ']') {
            if (!is_valid_ipv6_char((unsigned char)*rbracket)) {
                return KIRA_HTTP_ERR_SYNTAX;
            }
            ++rbracket;
        }
        if (rbracket == auth_end || rbracket == auth_start + 1) {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        size_t host_len = (size_t)(rbracket - (auth_start + 1));
        if (host_len >= KIRA_HTTP_MAX_HOST) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }
        memcpy(out->host, auth_start + 1, host_len);
        out->host[host_len] = '\0';
        out->is_ipv6 = true;

        const char *after = rbracket + 1;
        if (after < auth_end) {
            if (*after != ':') {
                return KIRA_HTTP_ERR_SYNTAX;
            }
            port_start = after + 1;
        }
    } else {
        /* Hostname or IPv4 */
        const char *colon = NULL;
        for (const char *p = auth_start; p < auth_end; ++p) {
            if (*p == ':') {
                if (colon != NULL) {
                    return KIRA_HTTP_ERR_SYNTAX;
                }
                colon = p;
            } else if (colon == NULL) {
                if (!is_valid_host_char((unsigned char)*p)) {
                    return KIRA_HTTP_ERR_SYNTAX;
                }
            }
        }
        const char *host_end = (colon != NULL) ? colon : auth_end;
        size_t host_len = (size_t)(host_end - auth_start);
        if (host_len == 0U) {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        if (host_len >= KIRA_HTTP_MAX_HOST) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }
        memcpy(out->host, auth_start, host_len);
        out->host[host_len] = '\0';
        if (colon != NULL) {
            port_start = colon + 1;
        }
    }

    if (port_start != NULL) {
        size_t port_len = (size_t)(auth_end - port_start);
        if (port_len == 0U || port_len > 5U) {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        uint32_t port_val = 0U;
        for (size_t i = 0; i < port_len; ++i) {
            unsigned char c = (unsigned char)port_start[i];
            if (!ascii_isdigit(c)) {
                return KIRA_HTTP_ERR_SYNTAX;
            }
            port_val = port_val * 10U + (uint32_t)(c - (unsigned char)'0');
        }
        if (port_val == 0U || port_val > 65535U) {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        out->port = (uint16_t)port_val;
        out->port_explicit = true;
    }

    /* Parse path and query */
    const char *cursor = auth_end;
    if (cursor < eff_end && *cursor == '/') {
        const char *qmark = cursor;
        while (qmark < eff_end && *qmark != '?') {
            ++qmark;
        }
        size_t path_len = (size_t)(qmark - cursor);
        if (path_len >= KIRA_HTTP_MAX_PATH) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }
        memcpy(out->path, cursor, path_len);
        out->path[path_len] = '\0';
        cursor = qmark;
    } else {
        out->path[0] = '/';
        out->path[1] = '\0';
    }

    if (cursor < eff_end && *cursor == '?') {
        ++cursor;
        size_t query_len = (size_t)(eff_end - cursor);
        if (query_len >= KIRA_HTTP_MAX_QUERY) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }
        if (query_len > 0U) {
            memcpy(out->query, cursor, query_len);
        }
        out->query[query_len] = '\0';
    } else {
        out->query[0] = '\0';
    }

    return KIRA_HTTP_OK;
}

/* =========================================================================
 * Request Formatting Helpers
 * ========================================================================= */

typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
} kira_buf_t;

static kira_http_err_t buf_append(kira_buf_t *b, const void *data, size_t n) {
    if (n == 0U) {
        return KIRA_HTTP_OK;
    }
    if (n > b->cap - b->len) {
        return KIRA_HTTP_ERR_OVERFLOW;
    }
    memcpy(b->buf + b->len, data, n);
    b->len += n;
    return KIRA_HTTP_OK;
}

static kira_http_err_t buf_append_str(kira_buf_t *b, const char *s) {
    return buf_append(b, s, strlen(s));
}

static kira_http_err_t buf_append_u64(kira_buf_t *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return KIRA_HTTP_ERR_OVERFLOW;
    }
    return buf_append(b, tmp, (size_t)n);
}

static bool has_ctl_or_space_str(const char *s) {
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (is_ctl_or_space((unsigned char)s[i])) {
            return true;
        }
    }
    return false;
}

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
    size_t                   *out_len) {

    if (url == NULL || out_buf == NULL || out_len == NULL || out_cap == 0U) {
        return KIRA_HTTP_ERR_INVAL;
    }
    if (method != KIRA_HTTP_METHOD_GET && method != KIRA_HTTP_METHOD_POST) {
        return KIRA_HTTP_ERR_UNSUPPORTED;
    }
    if (method == KIRA_HTTP_METHOD_GET && body_len > 0U) {
        return KIRA_HTTP_ERR_INVAL;
    }
    if (body_len > 0U && body == NULL) {
        return KIRA_HTTP_ERR_INVAL;
    }
    if (extra_header_count > 0U && extra_headers == NULL) {
        return KIRA_HTTP_ERR_INVAL;
    }
    if (extra_header_count > KIRA_HTTP_MAX_HEADERS) {
        return KIRA_HTTP_ERR_OVERFLOW;
    }

    /* Validate URL fields against CRLF injection */
    if (url->host[0] == '\0' || has_ctl_or_space_str(url->host)) {
        return KIRA_HTTP_ERR_SECURITY;
    }
    const char *path = (url->path[0] != '\0') ? url->path : "/";
    if (path[0] != '/' || has_ctl_or_space_str(path)) {
        return KIRA_HTTP_ERR_SECURITY;
    }
    if (url->query[0] != '\0' && has_ctl_or_space_str(url->query)) {
        return KIRA_HTTP_ERR_SECURITY;
    }
    if (content_type != NULL && content_type[0] != '\0') {
        if (!is_valid_field_value(content_type, strlen(content_type))) {
            return KIRA_HTTP_ERR_SECURITY;
        }
    }

    /* Validate extra headers & check for protected/duplicate headers */
    bool has_ua = false;
    bool has_conn = false;
    bool has_ct = false;

    for (size_t i = 0; i < extra_header_count; ++i) {
        size_t nlen = strlen(extra_headers[i].name);
        size_t vlen = strlen(extra_headers[i].value);
        if (!is_valid_token(extra_headers[i].name, nlen)) {
            return KIRA_HTTP_ERR_SECURITY;
        }
        if (!is_valid_field_value(extra_headers[i].value, vlen)) {
            return KIRA_HTTP_ERR_SECURITY;
        }
        if (kira_http_strcasecmp(extra_headers[i].name, "Host") == 0 ||
            kira_http_strcasecmp(extra_headers[i].name, "Content-Length") == 0 ||
            kira_http_strcasecmp(extra_headers[i].name, "Transfer-Encoding") == 0) {
            return KIRA_HTTP_ERR_SECURITY;
        }
        if (kira_http_strcasecmp(extra_headers[i].name, "User-Agent") == 0) {
            has_ua = true;
        } else if (kira_http_strcasecmp(extra_headers[i].name, "Connection") == 0) {
            has_conn = true;
        } else if (kira_http_strcasecmp(extra_headers[i].name, "Content-Type") == 0) {
            has_ct = true;
        }
    }

    if (has_ct && content_type != NULL && content_type[0] != '\0') {
        return KIRA_HTTP_ERR_INVAL;
    }

    kira_buf_t b = { out_buf, out_cap, 0U };
    kira_http_err_t err = KIRA_HTTP_OK;

    /* Request-line */
    const char *method_str = (method == KIRA_HTTP_METHOD_GET) ? "GET" : "POST";
    if ((err = buf_append_str(&b, method_str)) != KIRA_HTTP_OK ||
        (err = buf_append_str(&b, " ")) != KIRA_HTTP_OK ||
        (err = buf_append_str(&b, path)) != KIRA_HTTP_OK) {
        return err;
    }
    if (url->query[0] != '\0') {
        if ((err = buf_append_str(&b, "?")) != KIRA_HTTP_OK ||
            (err = buf_append_str(&b, url->query)) != KIRA_HTTP_OK) {
            return err;
        }
    }
    if ((err = buf_append_str(&b, " HTTP/1.1\r\n")) != KIRA_HTTP_OK) {
        return err;
    }

    /* Host header */
    bool include_port = false;
    if (url->port != 0U) {
        if (strcmp(url->scheme, "http") == 0) {
            include_port = (url->port != 80U);
        } else if (strcmp(url->scheme, "https") == 0) {
            include_port = (url->port != 443U);
        } else {
            include_port = true;
        }
    }

    if ((err = buf_append_str(&b, "Host: ")) != KIRA_HTTP_OK) {
        return err;
    }
    if (url->is_ipv6) {
        if ((err = buf_append_str(&b, "[")) != KIRA_HTTP_OK ||
            (err = buf_append_str(&b, url->host)) != KIRA_HTTP_OK ||
            (err = buf_append_str(&b, "]")) != KIRA_HTTP_OK) {
            return err;
        }
    } else {
        if ((err = buf_append_str(&b, url->host)) != KIRA_HTTP_OK) {
            return err;
        }
    }
    if (include_port) {
        if ((err = buf_append_str(&b, ":")) != KIRA_HTTP_OK ||
            (err = buf_append_u64(&b, (uint64_t)url->port)) != KIRA_HTTP_OK) {
            return err;
        }
    }
    if ((err = buf_append_str(&b, "\r\n")) != KIRA_HTTP_OK) {
        return err;
    }

    /* Default User-Agent and Connection headers */
    if (!has_ua) {
        if ((err = buf_append_str(&b, "User-Agent: " KIRA_HTTP_USER_AGENT "\r\n")) != KIRA_HTTP_OK) {
            return err;
        }
    }
    if (!has_conn) {
        if ((err = buf_append_str(&b, "Connection: close\r\n")) != KIRA_HTTP_OK) {
            return err;
        }
    }

    /* POST framing headers */
    if (method == KIRA_HTTP_METHOD_POST) {
        if (content_type != NULL && content_type[0] != '\0') {
            if ((err = buf_append_str(&b, "Content-Type: ")) != KIRA_HTTP_OK ||
                (err = buf_append_str(&b, content_type)) != KIRA_HTTP_OK ||
                (err = buf_append_str(&b, "\r\n")) != KIRA_HTTP_OK) {
                return err;
            }
        }
        if ((err = buf_append_str(&b, "Content-Length: ")) != KIRA_HTTP_OK ||
            (err = buf_append_u64(&b, (uint64_t)body_len)) != KIRA_HTTP_OK ||
            (err = buf_append_str(&b, "\r\n")) != KIRA_HTTP_OK) {
            return err;
        }
    }

    /* Extra caller-provided headers */
    for (size_t i = 0; i < extra_header_count; ++i) {
        if ((err = buf_append_str(&b, extra_headers[i].name)) != KIRA_HTTP_OK ||
            (err = buf_append_str(&b, ": ")) != KIRA_HTTP_OK ||
            (err = buf_append_str(&b, extra_headers[i].value)) != KIRA_HTTP_OK ||
            (err = buf_append_str(&b, "\r\n")) != KIRA_HTTP_OK) {
            return err;
        }
    }

    /* End of headers */
    if ((err = buf_append_str(&b, "\r\n")) != KIRA_HTTP_OK) {
        return err;
    }

    /* Binary-safe POST body */
    if (method == KIRA_HTTP_METHOD_POST && body_len > 0U) {
        if ((err = buf_append(&b, body, body_len)) != KIRA_HTTP_OK) {
            return err;
        }
    }

    /* Convenience NUL terminator if space permits */
    if (b.len < b.cap) {
        b.buf[b.len] = '\0';
    }
    *out_len = b.len;
    return KIRA_HTTP_OK;
}

kira_http_err_t kira_http_format_get(
    const kira_http_url_t    *url,
    const kira_http_header_t *extra_headers,
    size_t                    extra_header_count,
    char                     *out_buf,
    size_t                    out_cap,
    size_t                   *out_len) {
    return kira_http_format_request(
        KIRA_HTTP_METHOD_GET, url, NULL, NULL, 0U,
        extra_headers, extra_header_count, out_buf, out_cap, out_len);
}

kira_http_err_t kira_http_format_post(
    const kira_http_url_t    *url,
    const char               *content_type,
    const uint8_t            *body,
    size_t                    body_len,
    const kira_http_header_t *extra_headers,
    size_t                    extra_header_count,
    char                     *out_buf,
    size_t                    out_cap,
    size_t                   *out_len) {
    return kira_http_format_request(
        KIRA_HTTP_METHOD_POST, url, content_type, body, body_len,
        extra_headers, extra_header_count, out_buf, out_cap, out_len);
}

/* =========================================================================
 * HTTP/1.1 Response Parser
 * ========================================================================= */

/* Finds "\r\n" starting at raw[start..raw_len), rejecting bare CR, bare LF, or NUL. */
static kira_http_err_t find_crlf_strict(
    const char *raw, size_t raw_len, size_t start, size_t *line_end) {
    for (size_t i = start; i < raw_len; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (c == 0x00U) {
            return KIRA_HTTP_ERR_SECURITY;
        }
        if (c == (unsigned char)'\r') {
            if (i + 1U >= raw_len) {
                return KIRA_HTTP_ERR_INCOMPLETE;
            }
            if (raw[i + 1U] != '\n') {
                return KIRA_HTTP_ERR_SECURITY;
            }
            *line_end = i;
            return KIRA_HTTP_OK;
        }
        if (c == (unsigned char)'\n') {
            return KIRA_HTTP_ERR_SECURITY;
        }
    }
    return KIRA_HTTP_ERR_INCOMPLETE;
}

static kira_http_err_t parse_u64_strict(const char *s, uint64_t *out) {
    if (s == NULL || s[0] == '\0') {
        return KIRA_HTTP_ERR_SYNTAX;
    }
    uint64_t val = 0U;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!ascii_isdigit(c)) {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        uint64_t d = (uint64_t)(c - (unsigned char)'0');
        if (val > (UINT64_MAX - d) / 10U) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }
        val = val * 10U + d;
    }
    *out = val;
    return KIRA_HTTP_OK;
}

static bool is_known_transfer_coding(const char *tok, size_t len) {
    return (len == 7U && ascii_strncasecmp(tok, "chunked", 7U) == 0) ||
           (len == 4U && ascii_strncasecmp(tok, "gzip", 4U) == 0) ||
           (len == 6U && ascii_strncasecmp(tok, "x-gzip", 6U) == 0) ||
           (len == 7U && ascii_strncasecmp(tok, "deflate", 7U) == 0) ||
           (len == 8U && ascii_strncasecmp(tok, "compress", 8U) == 0);
}

static kira_http_err_t parse_transfer_encoding(const char *val, bool *is_chunked) {
    const char *p = val;
    size_t token_count = 0U;
    bool saw_chunked = false;

    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *tok_start = p;
        while (*p != '\0' && *p != ',') {
            ++p;
        }
        const char *tok_end = p;
        while (tok_end > tok_start && (tok_end[-1] == ' ' || tok_end[-1] == '\t')) {
            --tok_end;
        }
        size_t tok_len = (size_t)(tok_end - tok_start);
        if (!is_valid_token(tok_start, tok_len)) {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        if (!is_known_transfer_coding(tok_start, tok_len)) {
            return KIRA_HTTP_ERR_UNSUPPORTED;
        }
        ++token_count;

        /* RFC 9112 §6.3: chunked may appear at most once and must be final */
        if (saw_chunked) {
            return KIRA_HTTP_ERR_SECURITY;
        }
        if (tok_len == 7U && ascii_strncasecmp(tok_start, "chunked", 7U) == 0) {
            saw_chunked = true;
        }
    }

    if (token_count == 0U) {
        return KIRA_HTTP_ERR_SYNTAX;
    }
    *is_chunked = saw_chunked;
    return KIRA_HTTP_OK;
}

static bool header_list_contains_token(const char *val, const char *needle) {
    size_t needle_len = strlen(needle);
    const char *p = val;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *tok_start = p;
        while (*p != '\0' && *p != ',') {
            ++p;
        }
        const char *tok_end = p;
        while (tok_end > tok_start && (tok_end[-1] == ' ' || tok_end[-1] == '\t')) {
            --tok_end;
        }
        size_t tok_len = (size_t)(tok_end - tok_start);
        if (tok_len == needle_len && ascii_strncasecmp(tok_start, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

kira_http_err_t kira_http_parse_response(
    const char           *raw,
    size_t                raw_len,
    kira_http_response_t *out) {

    if (raw == NULL || out == NULL) {
        return KIRA_HTTP_ERR_INVAL;
    }

    memset(out, 0, sizeof(*out));
    if (raw_len == 0U) {
        return KIRA_HTTP_ERR_INCOMPLETE;
    }

    /* 1. Parse Status-Line: HTTP-version SP status-code [ SP [ reason-phrase ] ] CRLF */
    size_t line_end = 0U;
    kira_http_err_t err = find_crlf_strict(raw, raw_len, 0U, &line_end);
    if (err != KIRA_HTTP_OK) {
        return err;
    }

    if (line_end < 12U) {
        /* Minimum: "HTTP/1.1 200" (12 chars) */
        return KIRA_HTTP_ERR_SYNTAX;
    }
    if (memcmp(raw, "HTTP/", 5U) != 0 ||
        !ascii_isdigit((unsigned char)raw[5]) ||
        raw[6] != '.' ||
        !ascii_isdigit((unsigned char)raw[7]) ||
        raw[8] != ' ') {
        return KIRA_HTTP_ERR_SYNTAX;
    }

    uint8_t major = (uint8_t)(raw[5] - '0');
    uint8_t minor = (uint8_t)(raw[7] - '0');
    if (major != 1U || (minor != 0U && minor != 1U)) {
        return KIRA_HTTP_ERR_UNSUPPORTED;
    }
    out->http_major = major;
    out->http_minor = minor;

    if (!ascii_isdigit((unsigned char)raw[9]) ||
        !ascii_isdigit((unsigned char)raw[10]) ||
        !ascii_isdigit((unsigned char)raw[11])) {
        return KIRA_HTTP_ERR_SYNTAX;
    }

    uint16_t status = (uint16_t)(
        (raw[9]  - '0') * 100 +
        (raw[10] - '0') * 10 +
        (raw[11] - '0'));
    if (status < 100U || status > 599U) {
        return KIRA_HTTP_ERR_SYNTAX;
    }
    out->status_code = status;

    if (line_end > 12U) {
        if (raw[12] != ' ') {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        const char *reason_start = raw + 13;
        size_t reason_len = line_end - 13U;
        if (reason_len >= KIRA_HTTP_MAX_REASON) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }
        if (!is_valid_field_value(reason_start, reason_len)) {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        memcpy(out->reason, reason_start, reason_len);
        out->reason[reason_len] = '\0';
    }

    /* 2. Parse Header Fields until empty line ("\r\n") */
    size_t pos = line_end + 2U;
    bool found_end = false;
    bool has_transfer_encoding = false;

    while (pos < raw_len) {
        err = find_crlf_strict(raw, raw_len, pos, &line_end);
        if (err != KIRA_HTTP_OK) {
            return err;
        }

        if (line_end == pos) {
            /* Empty line terminates headers */
            pos += 2U;
            found_end = true;
            break;
        }

        /* Reject obsolete line folding (obs-fold) */
        if (raw[pos] == ' ' || raw[pos] == '\t') {
            return KIRA_HTTP_ERR_SECURITY;
        }

        /* Locate ':' */
        const char *line = raw + pos;
        size_t line_len = line_end - pos;
        const char *colon = memchr(line, ':', line_len);
        if (colon == NULL) {
            return KIRA_HTTP_ERR_SYNTAX;
        }

        size_t name_len = (size_t)(colon - line);
        if (!is_valid_token(line, name_len)) {
            return KIRA_HTTP_ERR_SYNTAX;
        }
        if (name_len >= KIRA_HTTP_MAX_HEADER_NAME) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }

        /* Trim leading and trailing OWS (SP / HTAB) on field-value */
        const char *val_start = colon + 1;
        const char *val_end = line + line_len;
        while (val_start < val_end && (*val_start == ' ' || *val_start == '\t')) {
            ++val_start;
        }
        while (val_end > val_start && (val_end[-1] == ' ' || val_end[-1] == '\t')) {
            --val_end;
        }
        size_t val_len = (size_t)(val_end - val_start);
        if (val_len >= KIRA_HTTP_MAX_HEADER_VALUE) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }
        if (!is_valid_field_value(val_start, val_len)) {
            return KIRA_HTTP_ERR_SYNTAX;
        }

        if (out->header_count >= KIRA_HTTP_MAX_HEADERS) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }

        kira_http_header_t *hdr = &out->headers[out->header_count++];
        memcpy(hdr->name, line, name_len);
        hdr->name[name_len] = '\0';
        memcpy(hdr->value, val_start, val_len);
        hdr->value[val_len] = '\0';

        /* Case-insensitive semantic header extraction */
        if (kira_http_strcasecmp(hdr->name, "Content-Length") == 0) {
            /* RFC 9112 §6.3: reject any duplicate Content-Length header */
            if (out->has_content_length) {
                return KIRA_HTTP_ERR_SECURITY;
            }
            uint64_t cl = 0U;
            err = parse_u64_strict(hdr->value, &cl);
            if (err != KIRA_HTTP_OK) {
                return err;
            }
            out->has_content_length = true;
            out->content_length = cl;
        } else if (kira_http_strcasecmp(hdr->name, "Transfer-Encoding") == 0) {
            /* RFC 9112 §6.1: HTTP/1.0 must not carry Transfer-Encoding */
            if (out->http_major == 1U && out->http_minor == 0U) {
                return KIRA_HTTP_ERR_SECURITY;
            }
            /* RFC 9112 §6.3: no transfer coding may follow chunked */
            if (out->is_chunked) {
                return KIRA_HTTP_ERR_SECURITY;
            }
            bool chunked_flag = false;
            err = parse_transfer_encoding(hdr->value, &chunked_flag);
            if (err != KIRA_HTTP_OK) {
                return err;
            }
            has_transfer_encoding = true;
            if (chunked_flag) {
                out->is_chunked = true;
            }
        } else if (kira_http_strcasecmp(hdr->name, "Connection") == 0) {
            if (header_list_contains_token(hdr->value, "close")) {
                out->connection_close = true;
            }
        }

        pos = line_end + 2U;
    }

    if (!found_end) {
        return KIRA_HTTP_ERR_INCOMPLETE;
    }

    /* RFC 9112 §6.3: reject ANY message containing both Transfer-Encoding and Content-Length */
    if (has_transfer_encoding && out->has_content_length) {
        return KIRA_HTTP_ERR_SECURITY;
    }

    /* RFC 9112 §6.1/§6.3: reject 1xx, 204, and 304 responses carrying CL or TE */
    if ((out->status_code < 200U || out->status_code == 204U || out->status_code == 304U) &&
        (out->has_content_length || has_transfer_encoding)) {
        return KIRA_HTTP_ERR_SECURITY;
    }

    /* RFC 9112 §6.3: Transfer-Encoding must terminate with chunked as the final coding */
    if (has_transfer_encoding && !out->is_chunked) {
        return KIRA_HTTP_ERR_SECURITY;
    }

    out->header_bytes = pos;
    return KIRA_HTTP_OK;
}

const char *kira_http_get_header(
    const kira_http_response_t *resp,
    const char                 *name) {
    if (resp == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < resp->header_count; ++i) {
        if (kira_http_strcasecmp(resp->headers[i].name, name) == 0) {
            return resp->headers[i].value;
        }
    }
    return NULL;
}

/* =========================================================================
 * Chunked Transfer-Encoding Decoder
 * ========================================================================= */

static bool is_forbidden_trailer_header(const char *name, size_t len) {
    return (len == 14U && ascii_strncasecmp(name, "Content-Length", 14U) == 0) ||
           (len == 17U && ascii_strncasecmp(name, "Transfer-Encoding", 17U) == 0) ||
           (len == 4U  && ascii_strncasecmp(name, "Host", 4U) == 0);
}

kira_http_err_t kira_http_decode_chunked_bounded(
    const uint8_t *in,
    size_t         in_len,
    uint8_t       *out,
    size_t         out_cap,
    size_t         max_decoded_bytes,
    size_t         max_chunks,
    size_t        *out_len,
    size_t        *consumed) {

    if (out_len == NULL) {
        return KIRA_HTTP_ERR_INVAL;
    }
    if (in_len > 0U && in == NULL) {
        return KIRA_HTTP_ERR_INVAL;
    }
    if (out_cap > 0U && out == NULL) {
        return KIRA_HTTP_ERR_INVAL;
    }

    *out_len = 0U;
    if (consumed != NULL) {
        *consumed = 0U;
    }

    if (in_len == 0U) {
        return KIRA_HTTP_ERR_INCOMPLETE;
    }

    size_t effective_cap = out_cap;
    if (max_decoded_bytes > 0U && max_decoded_bytes < effective_cap) {
        effective_cap = max_decoded_bytes;
    }

    size_t pos = 0U;
    size_t written = 0U;
    size_t chunk_count = 0U;

    for (;;) {
        /* 1. Find chunk-size line CRLF */
        size_t line_end = 0U;
        kira_http_err_t err = find_crlf_strict((const char *)in, in_len, pos, &line_end);
        if (err != KIRA_HTTP_OK) {
            return err;
        }

        /* 2. Parse hex chunk-size */
        size_t p = pos;
        size_t chunk_size = 0U;
        size_t hex_digits = 0U;

        while (p < line_end) {
            int hv = hex_val(in[p]);
            if (hv < 0) {
                break;
            }
            if (chunk_size > (SIZE_MAX - (size_t)hv) / 16U) {
                return KIRA_HTTP_ERR_OVERFLOW;
            }
            chunk_size = chunk_size * 16U + (size_t)hv;
            ++hex_digits;
            ++p;
        }

        if (hex_digits == 0U) {
            return KIRA_HTTP_ERR_SYNTAX;
        }

        /* RFC 9112 §7.1.1: BWS is permitted only before ';' chunk-ext delimiter.
         * Reject trailing whitespace after chunk-size without ';'. */
        if (p < line_end) {
            bool saw_ws = false;
            while (p < line_end && (in[p] == (uint8_t)' ' || in[p] == (uint8_t)'\t')) {
                saw_ws = true;
                ++p;
            }
            if (p == line_end) {
                return KIRA_HTTP_ERR_SECURITY;
            }
            if (in[p] != (uint8_t)';') {
                return saw_ws ? KIRA_HTTP_ERR_SECURITY : KIRA_HTTP_ERR_SYNTAX;
            }
            /* Validate extension bytes have no control chars other than HTAB */
            for (size_t ext = p; ext < line_end; ++ext) {
                if (!is_valid_field_value_char(in[ext])) {
                    return KIRA_HTTP_ERR_SYNTAX;
                }
            }
        }

        /* Advance past chunk-size CRLF */
        pos = line_end + 2U;

        /* 3. Zero-length terminating chunk + optional trailers */
        if (chunk_size == 0U) {
            size_t trailer_count = 0U;
            for (;;) {
                size_t tr_end = 0U;
                err = find_crlf_strict((const char *)in, in_len, pos, &tr_end);
                if (err != KIRA_HTTP_OK) {
                    return err;
                }
                if (tr_end == pos) {
                    /* Terminating empty line */
                    pos += 2U;
                    *out_len = written;
                    if (consumed != NULL) {
                        *consumed = pos;
                    }
                    return KIRA_HTTP_OK;
                }
                /* Reject obs-fold in trailers */
                const char *tr_line = (const char *)(in + pos);
                size_t tr_len = tr_end - pos;
                if (tr_line[0] == ' ' || tr_line[0] == '\t') {
                    return KIRA_HTTP_ERR_SECURITY;
                }
                /* Validate trailer header line has valid token + ':' + field-value */
                const char *colon = memchr(tr_line, ':', tr_len);
                if (colon == NULL) {
                    return KIRA_HTTP_ERR_SYNTAX;
                }
                size_t name_len = (size_t)(colon - tr_line);
                if (!is_valid_token(tr_line, name_len)) {
                    return KIRA_HTTP_ERR_SYNTAX;
                }
                if (!is_valid_field_value(colon + 1, tr_len - name_len - 1U)) {
                    return KIRA_HTTP_ERR_SYNTAX;
                }
                /* RFC 9110 §6.5.1 / RFC 9112: forbid framing/routing headers in trailers */
                if (is_forbidden_trailer_header(tr_line, name_len)) {
                    return KIRA_HTTP_ERR_SECURITY;
                }
                if (++trailer_count > KIRA_HTTP_MAX_HEADERS) {
                    return KIRA_HTTP_ERR_OVERFLOW;
                }
                pos = tr_end + 2U;
            }
        }

        /* 4. Enforce max chunk count and decoded byte cap */
        ++chunk_count;
        if (max_chunks > 0U && chunk_count > max_chunks) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }
        if (chunk_size > effective_cap - written) {
            return KIRA_HTTP_ERR_OVERFLOW;
        }

        /* 5. Bounds-check chunk payload + trailing CRLF */
        if (chunk_size > in_len - pos || (in_len - pos) - chunk_size < 2U) {
            return KIRA_HTTP_ERR_INCOMPLETE;
        }
        if (in[pos + chunk_size] != (uint8_t)'\r' ||
            in[pos + chunk_size + 1U] != (uint8_t)'\n') {
            return KIRA_HTTP_ERR_SYNTAX;
        }

        memcpy(out + written, in + pos, chunk_size);
        written += chunk_size;
        pos += chunk_size + 2U;
    }
}

kira_http_err_t kira_http_decode_chunked(
    const uint8_t *in,
    size_t         in_len,
    uint8_t       *out,
    size_t         out_cap,
    size_t        *out_len,
    size_t        *consumed) {
    return kira_http_decode_chunked_bounded(
        in, in_len, out, out_cap, 0U, 0U, out_len, consumed);
}
