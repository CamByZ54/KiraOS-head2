#define _POSIX_C_SOURCE 200809L

#include "kira_pwa.h"
#include "kira_lockdown_web.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#define KIRA_PWA_DEFAULT_BROWSER  "/usr/bin/chromium"

typedef struct {
    const char *src;
    size_t      len;
    size_t      pos;
    unsigned    depth;
} json_parser_t;

static void skip_ws(json_parser_t *p) {
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static bool ascii_ieq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool ascii_istarts_with(const char *s, const char *prefix) {
    while (*prefix != '\0') {
        if (*s == '\0' || tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) {
            return false;
        }
        s++;
        prefix++;
    }
    return true;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_hex4(json_parser_t *p, uint32_t *out) {
    if (p->len - p->pos < 4U) {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    uint32_t val = 0;
    for (size_t i = 0; i < 4U; i++) {
        int d = hex_val(p->src[p->pos + i]);
        if (d < 0) {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        val = (val << 4U) | (uint32_t)d;
    }
    p->pos += 4U;
    *out = val;
    return KIRA_PWA_OK;
}

static int append_byte(char *dst, size_t cap, size_t *len, char c) {
    if (dst == NULL) {
        if (*len == SIZE_MAX) {
            return KIRA_PWA_ERR_OVERFLOW;
        }
        (*len)++;
        return KIRA_PWA_OK;
    }
    if (cap == 0U || *len >= cap - 1U) {
        return KIRA_PWA_ERR_OVERFLOW;
    }
    dst[*len] = c;
    (*len)++;
    return KIRA_PWA_OK;
}

static int append_utf8(char *dst, size_t cap, size_t *len, uint32_t cp, bool reject_nul) {
    if (cp == 0U && reject_nul) {
        return KIRA_PWA_ERR_INVALID_MANIFEST;
    }
    if (cp <= 0x7FU) {
        return append_byte(dst, cap, len, (char)cp);
    } else if (cp <= 0x7FFU) {
        int rc = append_byte(dst, cap, len, (char)(0xC0U | (cp >> 6U)));
        if (rc != KIRA_PWA_OK) return rc;
        return append_byte(dst, cap, len, (char)(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        int rc = append_byte(dst, cap, len, (char)(0xE0U | (cp >> 12U)));
        if (rc != KIRA_PWA_OK) return rc;
        rc = append_byte(dst, cap, len, (char)(0x80U | ((cp >> 6U) & 0x3FU)));
        if (rc != KIRA_PWA_OK) return rc;
        return append_byte(dst, cap, len, (char)(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        int rc = append_byte(dst, cap, len, (char)(0xF0U | (cp >> 18U)));
        if (rc != KIRA_PWA_OK) return rc;
        rc = append_byte(dst, cap, len, (char)(0x80U | ((cp >> 12U) & 0x3FU)));
        if (rc != KIRA_PWA_OK) return rc;
        rc = append_byte(dst, cap, len, (char)(0x80U | ((cp >> 6U) & 0x3FU)));
        if (rc != KIRA_PWA_OK) return rc;
        return append_byte(dst, cap, len, (char)(0x80U | (cp & 0x3FU)));
    }
    return KIRA_PWA_ERR_MALFORMED_JSON;
}

/*
 * Parses an RFC 8259 JSON string.
 * If dst != NULL, decodes into dst (up to cap - 1 bytes + NUL).
 * If dst == NULL, validates syntax and skips the string without storing.
 */
static int parse_string(json_parser_t *p, char *dst, size_t cap, bool reject_nul) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    p->pos++; /* consume opening '"' */

    size_t out_len = 0;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            if (dst != NULL) {
                if (cap == 0U || out_len >= cap) {
                    return KIRA_PWA_ERR_OVERFLOW;
                }
                dst[out_len] = '\0';
            }
            return KIRA_PWA_OK;
        }
        if (c < 0x20U) {
            /* Unescaped control characters are illegal in RFC 8259 strings. */
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        if (c == '\\') {
            if (p->pos >= p->len) {
                return KIRA_PWA_ERR_MALFORMED_JSON;
            }
            char esc = p->src[p->pos++];
            char decoded = 0;
            switch (esc) {
                case '"':  decoded = '"';  break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/';  break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'u': {
                    uint32_t u1 = 0;
                    int rc = parse_hex4(p, &u1);
                    if (rc != KIRA_PWA_OK) return rc;

                    uint32_t cp = u1;
                    if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
                        /* High surrogate: must be followed by \uXXXX low surrogate. */
                        if (p->len - p->pos < 2U ||
                            p->src[p->pos] != '\\' ||
                            p->src[p->pos + 1U] != 'u') {
                            return KIRA_PWA_ERR_MALFORMED_JSON;
                        }
                        p->pos += 2U;
                        uint32_t u2 = 0;
                        rc = parse_hex4(p, &u2);
                        if (rc != KIRA_PWA_OK) return rc;
                        if (u2 < 0xDC00U || u2 > 0xDFFFU) {
                            return KIRA_PWA_ERR_MALFORMED_JSON;
                        }
                        cp = 0x10000U + (((u1 - 0xD800U) << 10U) | (u2 - 0xDC00U));
                    } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
                        /* Lone low surrogate is invalid. */
                        return KIRA_PWA_ERR_MALFORMED_JSON;
                    }

                    rc = append_utf8(dst, cap, &out_len, cp, reject_nul);
                    if (rc != KIRA_PWA_OK) return rc;
                    continue;
                }
                default:
                    return KIRA_PWA_ERR_MALFORMED_JSON;
            }
            int rc = append_byte(dst, cap, &out_len, decoded);
            if (rc != KIRA_PWA_OK) return rc;
        } else {
            int rc = append_byte(dst, cap, &out_len, (char)c);
            if (rc != KIRA_PWA_OK) return rc;
        }
    }

    return KIRA_PWA_ERR_MALFORMED_JSON;
}

/*
 * Contract: parse_number
 *   requires:   p != NULL && p->src != NULL.
 *   ensures:    Validates RFC 8259 number syntax and advances p->pos.
 *   terminates: Always terminates in O(p->len - p->pos).
 *   effects:    Advances p->pos.
 */
static int parse_number(json_parser_t *p) {
    if (p->pos >= p->len) {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    if (p->src[p->pos] == '-') {
        p->pos++;
        if (p->pos >= p->len) {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
        /* Leading zeros like 01 are illegal in RFC 8259. */
        if (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
    } else if (p->src[p->pos] >= '1' && p->src[p->pos] <= '9') {
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            p->pos++;
        }
    } else {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }

    if (p->pos < p->len && p->src[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            p->pos++;
        }
    }

    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            p->pos++;
        }
    }

    return KIRA_PWA_OK;
}

static int parse_literal(json_parser_t *p, const char *lit, size_t lit_len) {
    if (p->len - p->pos < lit_len) {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    if (memcmp(p->src + p->pos, lit, lit_len) != 0) {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    p->pos += lit_len;
    return KIRA_PWA_OK;
}

static int skip_value(json_parser_t *p);

/*
 * Contract: skip_array
 *   requires:   p != NULL && p->src != NULL.
 *   ensures:    Validates and skips a JSON array respecting KIRA_PWA_MAX_DEPTH.
 *   terminates: Always terminates in O(p->len - p->pos).
 *   effects:    Advances p->pos.
 */
static int skip_array(json_parser_t *p) {
    if (p->depth >= KIRA_PWA_MAX_DEPTH) {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    p->depth++;
    p->pos++; /* consume '[' */
    skip_ws(p);

    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        p->depth--;
        return KIRA_PWA_OK;
    }

    for (;;) {
        int rc = skip_value(p);
        if (rc != KIRA_PWA_OK) {
            p->depth--;
            return rc;
        }
        skip_ws(p);
        if (p->pos >= p->len) {
            p->depth--;
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        if (p->src[p->pos] == ']') {
            p->pos++;
            p->depth--;
            return KIRA_PWA_OK;
        }
        if (p->src[p->pos] != ',') {
            p->depth--;
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        p->pos++;
        skip_ws(p);
    }
}

/*
 * Contract: skip_object
 *   requires:   p != NULL && p->src != NULL.
 *   ensures:    Validates and skips a JSON object respecting KIRA_PWA_MAX_DEPTH.
 *   terminates: Always terminates in O(p->len - p->pos).
 *   effects:    Advances p->pos.
 */
static int skip_object(json_parser_t *p) {
    if (p->depth >= KIRA_PWA_MAX_DEPTH) {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    p->depth++;
    p->pos++; /* consume '{' */
    skip_ws(p);

    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        p->depth--;
        return KIRA_PWA_OK;
    }

    for (;;) {
        int rc = parse_string(p, NULL, 0U, false);
        if (rc != KIRA_PWA_OK) {
            p->depth--;
            return rc;
        }
        skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            p->depth--;
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        p->pos++;
        skip_ws(p);

        rc = skip_value(p);
        if (rc != KIRA_PWA_OK) {
            p->depth--;
            return rc;
        }
        skip_ws(p);

        if (p->pos >= p->len) {
            p->depth--;
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        if (p->src[p->pos] == '}') {
            p->pos++;
            p->depth--;
            return KIRA_PWA_OK;
        }
        if (p->src[p->pos] != ',') {
            p->depth--;
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        p->pos++;
        skip_ws(p);
    }
}

/*
 * Contract: skip_value
 *   requires:   p != NULL && p->src != NULL.
 *   ensures:    Validates and skips any RFC 8259 JSON value.
 *   terminates: Always terminates in O(p->len - p->pos).
 *   effects:    Advances p->pos.
 */
static int skip_value(json_parser_t *p) {
    skip_ws(p);
    if (p->pos >= p->len) {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    char c = p->src[p->pos];
    if (c == '"') {
        return parse_string(p, NULL, 0U, false);
    }
    if (c == '{') {
        return skip_object(p);
    }
    if (c == '[') {
        return skip_array(p);
    }
    if (c == 't') {
        return parse_literal(p, "true", 4U);
    }
    if (c == 'f') {
        return parse_literal(p, "false", 5U);
    }
    if (c == 'n') {
        return parse_literal(p, "null", 4U);
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        return parse_number(p);
    }
    return KIRA_PWA_ERR_MALFORMED_JSON;
}

static bool is_shell_metachar(unsigned char c) {
    return c == ';' || c == '|' || c == '`' || c == '$' || c == '<' || c == '>';
}

static bool has_shell_or_control_chars(const char *s) {
    for (size_t i = 0U; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if ((c < 0x20U && c != '\t') || c == 0x7FU || is_shell_metachar(c)) {
            return true;
        }
    }
    return false;
}

static bool has_unsafe_url_chars(const char *s) {
    for (size_t i = 0U; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        /* Reject control chars (< 0x20), space (0x20), DEL/non-ASCII (>= 0x7F),
         * quotes/braces/caret, backslash, and shell metacharacters. */
        if (c <= 0x20U || c >= 0x7FU || c == '\\' || c == '"' ||
            c == '{' || c == '}' || c == '^' || is_shell_metachar(c)) {
            return true;
        }
        /* Validate percent-encoding and block encoded control chars, DEL, quote, and backslash. */
        if (c == '%') {
            int hi = (s[i + 1U] != '\0') ? hex_val(s[i + 1U]) : -1;
            int lo = (hi >= 0 && s[i + 2U] != '\0') ? hex_val(s[i + 2U]) : -1;
            if (hi < 0 || lo < 0) {
                return true;
            }
            unsigned int decoded = ((unsigned int)hi << 4U) | (unsigned int)lo;
            if (decoded < 0x20U || decoded == 0x7FU || decoded == '\\' || decoded == '"') {
                return true;
            }
            i += 2U;
        }
    }
    return false;
}

static bool validate_ipv6_literal(const char *start, const char *end) {
    if (start >= end) {
        return false;
    }
    size_t groups = 0U;
    bool has_colon = false;
    bool has_double_colon = false;
    const char *p = start;

    if (*p == ':') {
        if (p + 1 >= end || p[1] != ':') {
            return false;
        }
        has_colon = true;
        has_double_colon = true;
        p += 2;
        if (p == end) {
            return true; /* "::" */
        }
    }

    while (p < end) {
        size_t hex_digits = 0U;
        while (p < end && isxdigit((unsigned char)*p)) {
            hex_digits++;
            if (hex_digits > 4U) {
                return false;
            }
            p++;
        }
        if (hex_digits == 0U) {
            return false;
        }
        groups++;
        if (groups > 8U) {
            return false;
        }
        if (p == end) {
            break;
        }
        if (*p != ':') {
            return false;
        }
        has_colon = true;
        p++;
        if (p == end) {
            return false; /* trailing single ':' */
        }
        if (*p == ':') {
            if (has_double_colon) {
                return false;
            }
            has_double_colon = true;
            p++;
            if (p == end) {
                break; /* trailing "::" */
            }
            if (*p == ':') {
                return false; /* ":::" */
            }
        }
    }

    if (!has_colon) {
        return false;
    }
    if (has_double_colon) {
        return groups < 8U;
    }
    return groups == 8U;
}

static const char *validate_optional_port(const char *p) {
    if (*p != ':') {
        return p;
    }
    p++;
    if (!isdigit((unsigned char)*p) || *p == '0') {
        return NULL;
    }
    unsigned long port = 0UL;
    size_t digits = 0U;
    while (isdigit((unsigned char)*p)) {
        if (digits >= 5U) {
            return NULL;
        }
        port = port * 10UL + (unsigned long)(*p - '0');
        digits++;
        p++;
    }
    if (port == 0UL || port > 65535UL) {
        return NULL;
    }
    return p;
}

static bool is_url_authority_delim(char c) {
    return c == '\0' || c == '/' || c == '?' || c == '#';
}

static bool has_dotdot_path_segment(const char *path, size_t len) {
    size_t i = 0U;
    while (i < len) {
        while (i < len && path[i] == '/') {
            i++;
        }
        size_t seg_start = i;
        while (i < len && path[i] != '/') {
            i++;
        }
        size_t seg_len = i - seg_start;
        if (seg_len == 2U && path[seg_start] == '.' && path[seg_start + 1U] == '.') {
            return true;
        }
    }
    return false;
}

static bool is_pct_encoded_byte(const char *s, size_t len, size_t idx, unsigned char target) {
    if (len - idx < 3U || s[idx] != '%') {
        return false;
    }
    int hi = hex_val(s[idx + 1U]);
    int lo = hex_val(s[idx + 2U]);
    if (hi < 0 || lo < 0) {
        return false;
    }
    return (((unsigned int)hi << 4U) | (unsigned int)lo) == (unsigned int)target;
}

static bool has_dotdot_url_path_segment(const char *path, size_t len) {
    size_t i = 0U;
    while (i < len) {
        while (i < len) {
            if (path[i] == '/') {
                i++;
            } else if (is_pct_encoded_byte(path, len, i, '/')) {
                i += 3U;
            } else {
                break;
            }
        }
        size_t dot_count = 0U;
        bool all_dots = true;
        size_t seg_chars = 0U;
        while (i < len) {
            if (path[i] == '/' || is_pct_encoded_byte(path, len, i, '/')) {
                break;
            }
            if (path[i] == '.') {
                dot_count++;
                seg_chars++;
                i++;
            } else if (is_pct_encoded_byte(path, len, i, '.')) {
                dot_count++;
                seg_chars++;
                i += 3U;
            } else {
                all_dots = false;
                seg_chars++;
                i++;
            }
        }
        if (all_dots && seg_chars == 2U && dot_count == 2U) {
            return true;
        }
    }
    return false;
}

static bool url_path_has_dotdot(const char *after_authority) {
    if (*after_authority != '/') {
        return false;
    }
    size_t path_len = 0U;
    while (after_authority[path_len] != '\0' &&
           after_authority[path_len] != '?' &&
           after_authority[path_len] != '#') {
        path_len++;
    }
    return has_dotdot_url_path_segment(after_authority, path_len);
}

static bool has_dot_or_dotdot_path_segment(const char *path, size_t len) {
    size_t i = 0U;
    while (i < len) {
        while (i < len && path[i] == '/') {
            i++;
        }
        size_t seg_start = i;
        while (i < len && path[i] != '/') {
            i++;
        }
        size_t seg_len = i - seg_start;
        if (seg_len == 1U && path[seg_start] == '.') {
            return true;
        }
        if (seg_len == 2U && path[seg_start] == '.' && path[seg_start + 1U] == '.') {
            return true;
        }
    }
    return false;
}

static int validate_contained_path(const char *path) {
    if (path == NULL || path[0] != '/' || path[1] == '\0') {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }
    bool has_non_slash = false;
    size_t len = 0U;
    while (path[len] != '\0') {
        if (len >= KIRA_PWA_ARG_BUF_MAX - 1U) {
            return KIRA_PWA_ERR_OVERFLOW;
        }
        unsigned char c = (unsigned char)path[len];
        if (c <= 0x20U || c >= 0x7FU || c == '\\' || c == '\'' ||
            c == '"' || c == '&' || is_shell_metachar(c)) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        if (c != '/') {
            has_non_slash = true;
        }
        len++;
    }
    if (!has_non_slash) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }
    if (has_dot_or_dotdot_path_segment(path, len)) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }
    return KIRA_PWA_OK;
}

/*
 * Validate a PWA URL (https:// or loopback http://, no userinfo, no '..' traversal).
 *
 * Contract:
 *   requires:   url == NULL || NUL-terminated.
 *   ensures:    Returns KIRA_PWA_OK iff url is bounded, free of unsafe/control chars,
 *               uses https:// or loopback http://, and has no '..' path segments.
 *   terminates: Always terminates in O(min(strlen(url), KIRA_PWA_ARG_BUF_MAX)) time.
 *   effects:    Pure read-only inspection.
 */
int kira_pwa_validate_url(const char *url) {
    if (url == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    size_t url_len = 0U;
    while (url_len < KIRA_PWA_ARG_BUF_MAX && url[url_len] != '\0') {
        url_len++;
    }
    if (url_len >= KIRA_PWA_ARG_BUF_MAX) {
        return KIRA_PWA_ERR_OVERFLOW;
    }
    if (url_len == 0U || has_unsafe_url_chars(url)) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    if (ascii_istarts_with(url, "https://")) {
        const char *auth = url + 8U;
        const char *end = auth;
        while (!is_url_authority_delim(*end)) {
            if (*end == '@') {
                /* Reject userinfo@host spoofing. */
                return KIRA_PWA_ERR_UNSAFE_VALUE;
            }
            end++;
        }
        if (end == auth) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }

        const char *after_host = NULL;
        if (*auth == '[') {
            /* IPv6 literal authority */
            const char *close_b = auth + 1U;
            while (close_b < end && *close_b != ']') {
                close_b++;
            }
            if (close_b >= end || *close_b != ']' ||
                !validate_ipv6_literal(auth + 1U, close_b)) {
                return KIRA_PWA_ERR_UNSAFE_VALUE;
            }
            after_host = close_b + 1U;
        } else {
            /* DNS hostname or IPv4 authority */
            const char *host_end = auth;
            size_t label_len = 0U;
            while (host_end < end && *host_end != ':') {
                unsigned char c = (unsigned char)*host_end;
                if (!isalnum(c) && c != '.' && c != '-') {
                    return KIRA_PWA_ERR_UNSAFE_VALUE;
                }
                if (c == '.') {
                    if (label_len == 0U || label_len > 63U) {
                        return KIRA_PWA_ERR_UNSAFE_VALUE;
                    }
                    label_len = 0U;
                } else {
                    label_len++;
                    if (label_len > 63U) {
                        return KIRA_PWA_ERR_UNSAFE_VALUE;
                    }
                }
                if (host_end > auth) {
                    char prev = *(host_end - 1);
                    if ((c == '.' && (prev == '.' || prev == '-')) ||
                        (c == '-' && prev == '.')) {
                        return KIRA_PWA_ERR_UNSAFE_VALUE;
                    }
                }
                host_end++;
            }
            size_t host_len = (size_t)(host_end - auth);
            if (host_len == 0U || host_len > 253U || label_len == 0U ||
                auth[0] == '.' || auth[0] == '-' ||
                auth[host_len - 1U] == '.' || auth[host_len - 1U] == '-') {
                return KIRA_PWA_ERR_UNSAFE_VALUE;
            }
            after_host = host_end;
        }

        const char *after_port = validate_optional_port(after_host);
        if (after_port == NULL || after_port != end) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        if (url_path_has_dotdot(after_port)) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        return KIRA_PWA_OK;
    }

    if (ascii_istarts_with(url, "http://")) {
        const char *auth = url + 7U;
        const char *after_host = NULL;

        if (ascii_istarts_with(auth, "localhost")) {
            after_host = auth + 9U;
        } else if (strncmp(auth, "127.0.0.1", 9U) == 0) {
            after_host = auth + 9U;
        } else if (strncmp(auth, "[::1]", 5U) == 0) {
            after_host = auth + 5U;
        } else {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }

        const char *after_port = validate_optional_port(after_host);
        if (after_port == NULL || !is_url_authority_delim(*after_port)) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        if (url_path_has_dotdot(after_port)) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        return KIRA_PWA_OK;
    }

    return KIRA_PWA_ERR_UNSAFE_VALUE;
}

/*
 * Validate a PWA launch URL, additionally rejecting leading '-' flag injection.
 *
 * Contract:
 *   requires:   url == NULL || NUL-terminated.
 *   ensures:    Rejects NULL, empty, leading '-', or invalid URLs per kira_pwa_validate_url().
 *   terminates: Always terminates in O(min(strlen(url), KIRA_PWA_ARG_BUF_MAX)) time.
 *   effects:    Pure read-only inspection.
 */
int kira_pwa_validate_app_url(const char *url) {
    if (url == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    if (url[0] == '\0' || url[0] == '-') {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }
    return kira_pwa_validate_url(url);
}

typedef struct {
    bool        is_https;
    const char *host;
    size_t      host_len;
    uint16_t    port;
    const char *path;
    size_t      path_len;
} pwa_parsed_url_t;

static bool parse_validated_url(const char *url, pwa_parsed_url_t *out) {
    if (kira_pwa_validate_url(url) != KIRA_PWA_OK) {
        return false;
    }

    const char *p = NULL;
    uint16_t default_port = 0U;
    if (ascii_istarts_with(url, "https://")) {
        out->is_https = true;
        p = url + 8U;
        default_port = 443U;
    } else if (ascii_istarts_with(url, "http://")) {
        out->is_https = false;
        p = url + 7U;
        default_port = 80U;
    } else {
        return false;
    }

    if (*p == '[') {
        const char *close_b = strchr(p + 1U, ']');
        if (close_b == NULL) {
            return false;
        }
        out->host = p;
        out->host_len = (size_t)(close_b - p + 1);
        p = close_b + 1U;
    } else {
        const char *host_end = p;
        while (*host_end != ':' && !is_url_authority_delim(*host_end)) {
            host_end++;
        }
        out->host = p;
        out->host_len = (size_t)(host_end - p);
        p = host_end;
    }

    if (*p == ':') {
        p++;
        unsigned long port = 0UL;
        while (isdigit((unsigned char)*p)) {
            port = port * 10UL + (unsigned long)(*p - '0');
            p++;
        }
        out->port = (uint16_t)port;
    } else {
        out->port = default_port;
    }

    if (*p == '/') {
        out->path = p;
        const char *path_end = p;
        while (*path_end != '\0' && *path_end != '?' && *path_end != '#') {
            path_end++;
        }
        out->path_len = (size_t)(path_end - p);
    } else {
        out->path = "/";
        out->path_len = 1U;
    }

    return true;
}

static bool same_origin(const pwa_parsed_url_t *a, const pwa_parsed_url_t *b) {
    if (a->is_https != b->is_https ||
        a->port != b->port ||
        a->host_len != b->host_len) {
        return false;
    }
    for (size_t i = 0U; i < a->host_len; i++) {
        if (tolower((unsigned char)a->host[i]) !=
            tolower((unsigned char)b->host[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Check whether start_url is same-origin and path-prefix-contained within scope.
 *
 * Contract:
 *   requires:   start_url/scope == NULL || NUL-terminated.
 *   ensures:    Returns true iff both URLs are valid, same-origin, scope has no
 *               query/fragment, and start_url path matches scope on segment boundary.
 *   terminates: Always terminates in O(strlen(start_url) + strlen(scope)) time.
 *   effects:    Pure read-only inspection.
 */
bool kira_pwa_validate_scope_match(const char *start_url, const char *scope) {
    if (start_url == NULL || scope == NULL) {
        return false;
    }
    if (strchr(scope, '?') != NULL || strchr(scope, '#') != NULL) {
        return false;
    }

    pwa_parsed_url_t start_u;
    pwa_parsed_url_t scope_u;
    if (!parse_validated_url(start_url, &start_u) ||
        !parse_validated_url(scope, &scope_u)) {
        return false;
    }

    if (!same_origin(&start_u, &scope_u)) {
        return false;
    }

    if (start_u.path_len < scope_u.path_len) {
        return false;
    }
    if (memcmp(start_u.path, scope_u.path, scope_u.path_len) != 0) {
        return false;
    }

    /* Enforce path-segment boundary when scope does not end with '/'. */
    if (scope_u.path[scope_u.path_len - 1U] != '/' &&
        start_u.path_len > scope_u.path_len &&
        start_u.path[scope_u.path_len] != '/') {
        return false;
    }

    return true;
}

/*
 * Validate a CSS hex theme color (#RGB, #RGBA, #RRGGBB, or #RRGGBBAA).
 *
 * Contract:
 *   requires:   color == NULL || NUL-terminated.
 *   ensures:    Returns true iff color matches #[0-9A-Fa-f]{3,4,6,8}.
 *   terminates: Always terminates in O(strlen(color)) time.
 *   effects:    Pure read-only inspection.
 */
bool kira_pwa_validate_theme_color(const char *color) {
    if (color == NULL || color[0] != '#') {
        return false;
    }
    size_t len = strlen(color);
    size_t hex_len = len - 1U;
    if (hex_len != 3U && hex_len != 4U && hex_len != 6U && hex_len != 8U) {
        return false;
    }
    for (size_t i = 1U; i < len; i++) {
        if (!isxdigit((unsigned char)color[i])) {
            return false;
        }
    }
    return true;
}

static bool is_profile_id_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '-';
}

/*
 * Validate a PWA profile identifier against traversal, leading '-', and length bounds.
 *
 * Contract:
 *   requires:   id == NULL || NUL-terminated.
 *   ensures:    Returns KIRA_PWA_OK iff 1 <= strlen(id) <= KIRA_PWA_PROFILE_ID_MAX,
 *               id[0] != '-', and all chars are [A-Za-z0-9_-].
 *   terminates: Always terminates in O(strlen(id)) time.
 *   effects:    Pure read-only inspection.
 */
int kira_pwa_validate_profile_id(const char *id) {
    if (id == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    if (id[0] == '\0' || id[0] == '-') {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }
    size_t len = strlen(id);
    if (len > KIRA_PWA_PROFILE_ID_MAX) {
        return KIRA_PWA_ERR_OVERFLOW;
    }
    for (size_t i = 0U; i < len; i++) {
        if (!is_profile_id_char((unsigned char)id[i])) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
    }
    return KIRA_PWA_OK;
}

/*
 * Resolve a safe, contained Chromium user-data-dir path from root and profile_id.
 *
 * Contract:
 *   requires:   profile_root == NULL || NUL-terminated; profile_id NUL-terminated; out_dir writable.
 *   ensures:    Validates root containment and profile_id, then writes <root>/<id> into out_dir.
 *   terminates: Always terminates in O(strlen(root) + strlen(profile_id)) time.
 *   effects:    Mutates only out_dir[0..out_cap-1].
 */
int kira_pwa_resolve_profile_dir(const char *profile_root,
                                 const char *profile_id,
                                 char *out_dir,
                                 size_t out_cap) {
    if (out_dir == NULL || out_cap == 0U || profile_id == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }

    const char *root = (profile_root != NULL && profile_root[0] != '\0')
                           ? profile_root
                           : KIRA_PWA_DEFAULT_PROFILES;

    int rc = validate_contained_path(root);
    if (rc != KIRA_PWA_OK) {
        return rc;
    }
    rc = kira_pwa_validate_profile_id(profile_id);
    if (rc != KIRA_PWA_OK) {
        return rc;
    }

    size_t root_len = strlen(root);
    while (root_len > 1U && root[root_len - 1U] == '/') {
        root_len--;
    }
    if (root_len <= 1U) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    size_t id_len = strlen(profile_id);
    if (root_len >= out_cap || id_len >= out_cap - root_len - 1U) {
        return KIRA_PWA_ERR_OVERFLOW;
    }

    memcpy(out_dir, root, root_len);
    out_dir[root_len] = '/';
    memcpy(out_dir + root_len + 1U, profile_id, id_len + 1U);
    return KIRA_PWA_OK;
}

/*
 * Initialize a kira_pwa_manifest_t structure to default browser display mode.
 *
 * Contract:
 *   requires:   out == NULL || out is writable.
 *   ensures:    Zeroes *out and sets display = KIRA_PWA_DISPLAY_BROWSER when non-NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates only *out.
 */
void kira_pwa_manifest_init(kira_pwa_manifest_t *out) {
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->display = KIRA_PWA_DISPLAY_BROWSER;
}

/*
 * Convert a kira_pwa_display_t enum to its W3C manifest string representation.
 *
 * Contract:
 *   requires:   Any kira_pwa_display_t value.
 *   ensures:    Returns a non-NULL static string literal.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function.
 */
const char *kira_pwa_display_to_string(kira_pwa_display_t display) {
    switch (display) {
        case KIRA_PWA_DISPLAY_BROWSER:    return "browser";
        case KIRA_PWA_DISPLAY_MINIMAL_UI: return "minimal-ui";
        case KIRA_PWA_DISPLAY_STANDALONE: return "standalone";
        case KIRA_PWA_DISPLAY_FULLSCREEN: return "fullscreen";
        default:                          return "browser";
    }
}

/*
 * Parse a W3C PWA display mode string (case-insensitive) into kira_pwa_display_t.
 *
 * Contract:
 *   requires:   str == NULL || NUL-terminated; out == NULL || writable.
 *   ensures:    Returns KIRA_PWA_OK and sets *out for standalone/fullscreen/minimal-ui/browser.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates only *out on success.
 */
int kira_pwa_parse_display(const char *str, kira_pwa_display_t *out) {
    if (str == NULL || out == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    if (ascii_ieq(str, "standalone")) {
        *out = KIRA_PWA_DISPLAY_STANDALONE;
        return KIRA_PWA_OK;
    }
    if (ascii_ieq(str, "fullscreen")) {
        *out = KIRA_PWA_DISPLAY_FULLSCREEN;
        return KIRA_PWA_OK;
    }
    if (ascii_ieq(str, "minimal-ui")) {
        *out = KIRA_PWA_DISPLAY_MINIMAL_UI;
        return KIRA_PWA_OK;
    }
    if (ascii_ieq(str, "browser")) {
        *out = KIRA_PWA_DISPLAY_BROWSER;
        return KIRA_PWA_OK;
    }
    return KIRA_PWA_ERR_INVALID_MANIFEST;
}

/*
 * Parse and validate an RFC 8259 PWA manifest JSON buffer into kira_pwa_manifest_t.
 *
 * Contract:
 *   requires:   json == NULL || json[0..json_len-1] readable; out == NULL || writable.
 *   ensures:    Enforces KIRA_PWA_MAX_FILE_SIZE, nesting depth <= KIRA_PWA_MAX_DEPTH,
 *               rejects embedded NULs and unsafe characters, and populates *out on KIRA_PWA_OK.
 *   terminates: Always terminates in O(json_len) time.
 *   effects:    Mutates only *out on success.
 */
int kira_pwa_parse_json(const char *json, size_t json_len, kira_pwa_manifest_t *out) {
    if (json == NULL || out == NULL || json_len == 0U) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    if (json_len > KIRA_PWA_MAX_FILE_SIZE) {
        return KIRA_PWA_ERR_OVERFLOW;
    }

    kira_pwa_manifest_t tmp;
    kira_pwa_manifest_init(&tmp);

    json_parser_t p = {
        .src = json,
        .len = json_len,
        .pos = 0U,
        .depth = 1U
    };

    /* Optional UTF-8 BOM handling */
    if (p.len >= 3U &&
        (unsigned char)p.src[0] == 0xEFU &&
        (unsigned char)p.src[1] == 0xBBU &&
        (unsigned char)p.src[2] == 0xBFU) {
        p.pos = 3U;
    }

    skip_ws(&p);
    if (p.pos >= p.len || p.src[p.pos] != '{') {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    p.pos++; /* consume '{' */
    skip_ws(&p);

    if (p.pos < p.len && p.src[p.pos] == '}') {
        p.pos++;
        skip_ws(&p);
        if (p.pos != p.len) {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        *out = tmp;
        return KIRA_PWA_OK;
    }

    for (;;) {
        char key[64];
        size_t key_start = p.pos;
        int rc = parse_string(&p, key, sizeof(key), true);
        bool known_key = false;

        if (rc == KIRA_PWA_ERR_OVERFLOW) {
            /* Long unknown key: rewind and validate/skip without storing. */
            p.pos = key_start;
            rc = parse_string(&p, NULL, 0U, false);
            if (rc != KIRA_PWA_OK) {
                return rc;
            }
            key[0] = '\0';
        } else if (rc != KIRA_PWA_OK) {
            return rc;
        } else {
            known_key = (strcmp(key, "name") == 0 ||
                         strcmp(key, "short_name") == 0 ||
                         strcmp(key, "start_url") == 0 ||
                         strcmp(key, "scope") == 0 ||
                         strcmp(key, "display") == 0 ||
                         strcmp(key, "theme_color") == 0);
        }

        skip_ws(&p);
        if (p.pos >= p.len || p.src[p.pos] != ':') {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        p.pos++;
        skip_ws(&p);

        if (p.pos >= p.len) {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }

        if (known_key) {
            if (p.src[p.pos] != '"') {
                return KIRA_PWA_ERR_INVALID_MANIFEST;
            }
            if (strcmp(key, "name") == 0) {
                rc = parse_string(&p, tmp.name, sizeof(tmp.name), true);
                if (rc != KIRA_PWA_OK) return rc;
                if (has_shell_or_control_chars(tmp.name)) {
                    return KIRA_PWA_ERR_UNSAFE_VALUE;
                }
                tmp.has_name = true;
            } else if (strcmp(key, "short_name") == 0) {
                rc = parse_string(&p, tmp.short_name, sizeof(tmp.short_name), true);
                if (rc != KIRA_PWA_OK) return rc;
                if (has_shell_or_control_chars(tmp.short_name)) {
                    return KIRA_PWA_ERR_UNSAFE_VALUE;
                }
                tmp.has_short_name = true;
            } else if (strcmp(key, "start_url") == 0) {
                rc = parse_string(&p, tmp.start_url, sizeof(tmp.start_url), true);
                if (rc != KIRA_PWA_OK) return rc;
                tmp.has_start_url = true;
            } else if (strcmp(key, "scope") == 0) {
                rc = parse_string(&p, tmp.scope, sizeof(tmp.scope), true);
                if (rc != KIRA_PWA_OK) return rc;
                tmp.has_scope = true;
            } else if (strcmp(key, "display") == 0) {
                char disp_buf[32];
                rc = parse_string(&p, disp_buf, sizeof(disp_buf), true);
                if (rc != KIRA_PWA_OK) return rc;
                rc = kira_pwa_parse_display(disp_buf, &tmp.display);
                if (rc != KIRA_PWA_OK) return rc;
                tmp.has_display = true;
            } else if (strcmp(key, "theme_color") == 0) {
                rc = parse_string(&p, tmp.theme_color, sizeof(tmp.theme_color), true);
                if (rc != KIRA_PWA_OK) return rc;
                if (!kira_pwa_validate_theme_color(tmp.theme_color)) {
                    return KIRA_PWA_ERR_UNSAFE_VALUE;
                }
                tmp.has_theme_color = true;
            }
        } else {
            rc = skip_value(&p);
            if (rc != KIRA_PWA_OK) {
                return rc;
            }
        }

        skip_ws(&p);
        if (p.pos >= p.len) {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        if (p.src[p.pos] == '}') {
            p.pos++;
            break;
        }
        if (p.src[p.pos] != ',') {
            return KIRA_PWA_ERR_MALFORMED_JSON;
        }
        p.pos++;
        skip_ws(&p);
    }

    skip_ws(&p);
    if (p.pos != p.len) {
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }

    *out = tmp;
    return KIRA_PWA_OK;
}

/*
 * Open, read, and parse a PWA manifest JSON file safely (O_NOFOLLOW + S_ISREG).
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated; out == NULL || writable.
 *   ensures:    Rejects control chars, '..' path segments, symlinks, non-regular
 *               files, and oversized files; parses JSON via kira_pwa_parse_json().
 *   terminates: Always terminates in O(file_size) time (bounded by KIRA_PWA_MAX_FILE_SIZE).
 *   effects:    Read-only file I/O, temporary heap allocation, mutates *out.
 */
int kira_pwa_parse_file(const char *path, kira_pwa_manifest_t *out) {
    if (path == NULL || path[0] == '\0' || out == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    size_t path_len = 0U;
    while (path[path_len] != '\0') {
        if (path_len >= 4095U) {
            return KIRA_PWA_ERR_OVERFLOW;
        }
        unsigned char c = (unsigned char)path[path_len];
        if (c < 0x20U || c == 0x7FU) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        path_len++;
    }
    if (has_dotdot_path_segment(path, path_len)) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ELOOP) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        return KIRA_PWA_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return KIRA_PWA_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }
    if (st.st_size < 0) {
        close(fd);
        return KIRA_PWA_ERR_IO;
    }
    if ((uintmax_t)st.st_size > (uintmax_t)KIRA_PWA_MAX_FILE_SIZE) {
        close(fd);
        return KIRA_PWA_ERR_OVERFLOW;
    }

    size_t alloc_cap = (st.st_size > 0 && (uintmax_t)st.st_size < (uintmax_t)KIRA_PWA_MAX_FILE_SIZE)
                           ? ((size_t)st.st_size + 2U)
                           : (KIRA_PWA_MAX_FILE_SIZE + 1U);
    char *buf = (char *)malloc(alloc_cap);
    if (buf == NULL) {
        close(fd);
        return KIRA_PWA_ERR_IO;
    }

    size_t nread = 0U;
    size_t max_read = alloc_cap;
    while (nread < max_read) {
        ssize_t r = read(fd, buf + nread, max_read - nread);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            free(buf);
            return KIRA_PWA_ERR_IO;
        }
        if (r == 0) {
            break;
        }
        nread += (size_t)r;
    }
    close(fd);

    if (nread == 0U) {
        free(buf);
        return KIRA_PWA_ERR_MALFORMED_JSON;
    }
    if (nread > KIRA_PWA_MAX_FILE_SIZE) {
        free(buf);
        return KIRA_PWA_ERR_OVERFLOW;
    }

    int rc = kira_pwa_parse_json(buf, nread, out);
    free(buf);
    return rc;
}

/* Safely appends raw text to a bounded command buffer. */
static int cmd_append_raw(char *dst, size_t cap, size_t *pos, const char *s) {
    size_t slen = strlen(s);
    if (cap == 0U || *pos >= cap || slen >= cap - *pos) {
        return KIRA_PWA_ERR_OVERFLOW;
    }
    memcpy(dst + *pos, s, slen);
    *pos += slen;
    dst[*pos] = '\0';
    return KIRA_PWA_OK;
}

/* Safely appends a POSIX single-quoted argument (escaping ' as '\''). */
static int cmd_append_quoted(char *dst, size_t cap, size_t *pos, const char *arg) {
    int rc = cmd_append_raw(dst, cap, pos, "'");
    if (rc != KIRA_PWA_OK) return rc;

    for (size_t i = 0; arg[i] != '\0'; i++) {
        if (arg[i] == '\'') {
            rc = cmd_append_raw(dst, cap, pos, "'\\''");
        } else {
            char ch[2] = { arg[i], '\0' };
            rc = cmd_append_raw(dst, cap, pos, ch);
        }
        if (rc != KIRA_PWA_OK) return rc;
    }

    return cmd_append_raw(dst, cap, pos, "'");
}

/*
 * Resolves and strictly validates a PWA start_url or scope URL.
 * Allows only https://, http://localhost, http://127.0.0.1, or http://[::1].
 * Enforces same-origin confinement when origin_url is provided.
 */
static int resolve_and_validate_url(const char *start_url,
                                    const char *origin_url,
                                    char *out_url,
                                    size_t out_cap) {
    if (start_url == NULL || start_url[0] == '\0') {
        return KIRA_PWA_ERR_INVALID_MANIFEST;
    }
    if (has_unsafe_url_chars(start_url)) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    if (ascii_istarts_with(start_url, "http://") ||
        ascii_istarts_with(start_url, "https://")) {
        int rc = kira_pwa_validate_url(start_url);
        if (rc != KIRA_PWA_OK) {
            return rc;
        }
        if (origin_url != NULL && origin_url[0] != '\0') {
            pwa_parsed_url_t target_u;
            pwa_parsed_url_t orig_u;
            if (!parse_validated_url(start_url, &target_u) ||
                !parse_validated_url(origin_url, &orig_u) ||
                !same_origin(&target_u, &orig_u)) {
                return KIRA_PWA_ERR_UNSAFE_VALUE;
            }
        }
        size_t len = strlen(start_url);
        if (len >= out_cap) {
            return KIRA_PWA_ERR_OVERFLOW;
        }
        memcpy(out_url, start_url, len + 1U);
        return KIRA_PWA_OK;
    }

    /* Reject protocol-relative URLs (e.g. //evil.com/app). */
    if (start_url[0] == '/' && start_url[1] == '/') {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    /* Reject any explicit non-HTTP(S) scheme such as javascript:, data:, file:, chrome:. */
    for (size_t i = 0; start_url[i] != '\0'; i++) {
        char c = start_url[i];
        if (c == ':') {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        if (c == '/' || c == '?' || c == '#') {
            break;
        }
    }

    /* Reject path traversal segments (raw or percent-encoded) in relative URLs. */
    size_t rel_path_len = 0U;
    while (start_url[rel_path_len] != '\0' &&
           start_url[rel_path_len] != '?' &&
           start_url[rel_path_len] != '#') {
        rel_path_len++;
    }
    if (has_dotdot_url_path_segment(start_url, rel_path_len)) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    /* Relative URL requires a strictly valid origin_url. */
    if (origin_url == NULL || kira_pwa_validate_url(origin_url) != KIRA_PWA_OK) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    const char *rel = start_url;
    if (rel[0] == '.' && rel[1] == '/') {
        rel += 2;
    }
    /* Reject protocol-relative escapes even after stripping a leading "./". */
    if (rel[0] == '/' && rel[1] == '/') {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    size_t orig_len = 0U;
    if (rel[0] == '/') {
        /* Resolve root-relative paths strictly against origin (scheme://authority). */
        const char *scheme_end = strstr(origin_url, "://");
        if (scheme_end == NULL) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        const char *auth_end = scheme_end + 3U;
        while (!is_url_authority_delim(*auth_end)) {
            auth_end++;
        }
        orig_len = (size_t)(auth_end - origin_url);
    } else {
        /* Strip any query/fragment and trailing slashes from origin_url before joining. */
        while (origin_url[orig_len] != '\0' &&
               origin_url[orig_len] != '?' &&
               origin_url[orig_len] != '#') {
            orig_len++;
        }
        while (orig_len > 0U && origin_url[orig_len - 1U] == '/') {
            orig_len--;
        }
    }

    bool need_slash = (rel[0] != '/');

    size_t rel_len = strlen(rel);
    size_t slash_len = need_slash ? 1U : 0U;
    if (orig_len >= out_cap || slash_len >= out_cap - orig_len ||
        rel_len >= out_cap - orig_len - slash_len) {
        return KIRA_PWA_ERR_OVERFLOW;
    }

    memcpy(out_url, origin_url, orig_len);
    size_t pos = orig_len;
    if (need_slash) {
        out_url[pos++] = '/';
    }
    memcpy(out_url + pos, rel, rel_len + 1U);

    int rc = kira_pwa_validate_url(out_url);
    if (rc != KIRA_PWA_OK) {
        return rc;
    }

    /* Defense-in-depth: guarantee resolved URL never escapes origin_url's origin. */
    pwa_parsed_url_t resolved_u;
    pwa_parsed_url_t orig_u;
    if (!parse_validated_url(out_url, &resolved_u) ||
        !parse_validated_url(origin_url, &orig_u) ||
        !same_origin(&resolved_u, &orig_u)) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }
    return KIRA_PWA_OK;
}

static void make_app_slug(const kira_pwa_manifest_t *m, char *slug, size_t slug_cap) {
    const char *src = "webapp";
    if (m->has_short_name && m->short_name[0] != '\0') {
        src = m->short_name;
    } else if (m->has_name && m->name[0] != '\0') {
        src = m->name;
    }

    size_t pos = 0;
    bool prev_dash = false;
    for (size_t i = 0; src[i] != '\0' && pos + 1U < slug_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isalnum(c)) {
            slug[pos++] = (char)tolower(c);
            prev_dash = false;
        } else if (!prev_dash && pos > 0U) {
            slug[pos++] = '-';
            prev_dash = true;
        }
    }
    while (pos > 0U && slug[pos - 1U] == '-') {
        pos--;
    }
    if (pos == 0U) {
        const char *fallback = "webapp";
        size_t flen = strlen(fallback);
        if (flen >= slug_cap) flen = slug_cap - 1U;
        memcpy(slug, fallback, flen);
        pos = flen;
    }
    slug[pos] = '\0';
}

static int argv_push(kira_pwa_argv_t *out, const char *arg) {
    if (out == NULL || arg == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    if (out->argc + 1U >= KIRA_PWA_ARGV_MAX) {
        return KIRA_PWA_ERR_OVERFLOW;
    }
    size_t len = strlen(arg);
    if (out->storage_used >= sizeof(out->storage) ||
        len >= sizeof(out->storage) - out->storage_used) {
        return KIRA_PWA_ERR_OVERFLOW;
    }
    char *dst = out->storage + out->storage_used;
    memcpy(dst, arg, len + 1U);
    out->storage_used += len + 1U;
    out->argv[out->argc++] = dst;
    out->argv[out->argc] = NULL;
    return KIRA_PWA_OK;
}

/*
 * Build a sanitized Chromium argv vector for launching a validated PWA manifest.
 *
 * Contract:
 *   requires:   manifest readable; opts == NULL || readable; out_argv writable.
 *   ensures:    Validates start_url, scope, browser path, profile_dir containment,
 *               and theme color; populates out_argv->argv[] without overflow.
 *   terminates: Always terminates in O(KIRA_PWA_ARGV_MAX) time.
 *   effects:    Mutates *out_argv; may read lockdown web config if lockdown_jitless is set.
 */
int kira_pwa_build_argv(const kira_pwa_manifest_t *manifest,
                        const kira_pwa_launch_opts_t *opts,
                        kira_pwa_argv_t *out_argv) {
    if (manifest == NULL || out_argv == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    if (!manifest->has_start_url) {
        return KIRA_PWA_ERR_INVALID_MANIFEST;
    }
    if ((manifest->has_name && has_shell_or_control_chars(manifest->name)) ||
        (manifest->has_short_name && has_shell_or_control_chars(manifest->short_name))) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    memset(out_argv, 0, sizeof(*out_argv));

    const char *browser = KIRA_PWA_DEFAULT_BROWSER;
    const char *profile_dir = NULL;
    const char *profile_root = NULL;
    const char *profile_id = NULL;
    const char *origin_url = NULL;
    bool no_first_run = true;
    bool isolate_class = true;
    bool lockdown_jitless = false;
    bool disable_gpu = false;

    if (opts != NULL) {
        if (opts->browser_bin != NULL && opts->browser_bin[0] != '\0') {
            browser = opts->browser_bin;
        }
        if (opts->profile_dir != NULL && opts->profile_dir[0] != '\0') {
            profile_dir = opts->profile_dir;
        }
        if (opts->profile_root != NULL && opts->profile_root[0] != '\0') {
            profile_root = opts->profile_root;
        }
        if (opts->profile_id != NULL && opts->profile_id[0] != '\0') {
            profile_id = opts->profile_id;
        }
        origin_url = opts->origin_url;
        no_first_run = opts->no_first_run;
        isolate_class = opts->isolate_class;
        lockdown_jitless = opts->lockdown_jitless;
        disable_gpu = opts->disable_gpu;
    }

    if (validate_contained_path(browser) != KIRA_PWA_OK) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }

    char resolved_url[KIRA_PWA_URL_MAX];
    int rc = resolve_and_validate_url(manifest->start_url, origin_url,
                                      resolved_url, sizeof(resolved_url));
    if (rc != KIRA_PWA_OK) {
        return rc;
    }
    rc = kira_pwa_validate_app_url(resolved_url);
    if (rc != KIRA_PWA_OK) {
        return rc;
    }

    if (manifest->has_scope) {
        const char *scope_origin = (origin_url != NULL && origin_url[0] != '\0')
                                       ? origin_url
                                       : resolved_url;
        char resolved_scope[KIRA_PWA_URL_MAX];
        rc = resolve_and_validate_url(manifest->scope, scope_origin,
                                      resolved_scope, sizeof(resolved_scope));
        if (rc != KIRA_PWA_OK) {
            return rc;
        }
        if (!kira_pwa_validate_scope_match(resolved_url, resolved_scope)) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
    }

    char slug[KIRA_PWA_PROFILE_ID_MAX];
    make_app_slug(manifest, slug, sizeof(slug));

    char resolved_profile[KIRA_PWA_URL_MAX];
    if (profile_id != NULL) {
        rc = kira_pwa_resolve_profile_dir(profile_root, profile_id,
                                          resolved_profile, sizeof(resolved_profile));
        if (rc != KIRA_PWA_OK) {
            return rc;
        }
        profile_dir = resolved_profile;
    } else if (profile_dir != NULL) {
        rc = validate_contained_path(profile_dir);
        if (rc != KIRA_PWA_OK) {
            return rc;
        }
        if (profile_root != NULL) {
            rc = validate_contained_path(profile_root);
            if (rc != KIRA_PWA_OK) {
                return rc;
            }
            size_t root_len = strlen(profile_root);
            while (root_len > 1U && profile_root[root_len - 1U] == '/') {
                root_len--;
            }
            if (root_len <= 1U ||
                strncmp(profile_dir, profile_root, root_len) != 0 ||
                profile_dir[root_len] != '/') {
                return KIRA_PWA_ERR_UNSAFE_VALUE;
            }
            const char *child = profile_dir + root_len + 1U;
            while (*child == '/') {
                child++;
            }
            if (*child == '\0' || (child[0] == '.' && (child[1] == '\0' || child[1] == '/'))) {
                return KIRA_PWA_ERR_UNSAFE_VALUE;
            }
        }
    } else {
        rc = kira_pwa_resolve_profile_dir(profile_root, slug,
                                          resolved_profile, sizeof(resolved_profile));
        if (rc != KIRA_PWA_OK) {
            return rc;
        }
        profile_dir = resolved_profile;
    }

    char flag_buf[KIRA_PWA_URL_MAX + 32U];
    {
        int n = snprintf(flag_buf, sizeof(flag_buf), "--app=%s", resolved_url);
        if (n < 0 || (size_t)n >= sizeof(flag_buf)) {
            return KIRA_PWA_ERR_OVERFLOW;
        }
    }

    rc = argv_push(out_argv, browser);
    if (rc != KIRA_PWA_OK) return rc;

    rc = argv_push(out_argv, flag_buf);
    if (rc != KIRA_PWA_OK) return rc;

    {
        int n = snprintf(flag_buf, sizeof(flag_buf), "--user-data-dir=%s", profile_dir);
        if (n < 0 || (size_t)n >= sizeof(flag_buf)) {
            return KIRA_PWA_ERR_OVERFLOW;
        }
    }

    rc = argv_push(out_argv, flag_buf);
    if (rc != KIRA_PWA_OK) return rc;

    if (isolate_class) {
        int n = snprintf(flag_buf, sizeof(flag_buf), "--class=kira-pwa-%s", slug);
        if (n < 0 || (size_t)n >= sizeof(flag_buf)) {
            return KIRA_PWA_ERR_OVERFLOW;
        }
        rc = argv_push(out_argv, flag_buf);
        if (rc != KIRA_PWA_OK) return rc;
    }

    switch (manifest->display) {
        case KIRA_PWA_DISPLAY_FULLSCREEN:
            rc = argv_push(out_argv, "--start-fullscreen");
            break;
        case KIRA_PWA_DISPLAY_MINIMAL_UI:
            rc = argv_push(out_argv, "--new-window");
            if (rc == KIRA_PWA_OK) {
                rc = argv_push(out_argv, "--enable-features=DesktopPWAsMinimalUi");
            }
            break;
        case KIRA_PWA_DISPLAY_STANDALONE:
        case KIRA_PWA_DISPLAY_BROWSER:
        default:
            rc = argv_push(out_argv, "--new-window");
            break;
    }
    if (rc != KIRA_PWA_OK) return rc;

    if (no_first_run) {
        rc = argv_push(out_argv, "--no-first-run");
        if (rc != KIRA_PWA_OK) return rc;
        rc = argv_push(out_argv, "--no-default-browser-check");
        if (rc != KIRA_PWA_OK) return rc;
    }

    rc = argv_push(out_argv, "--disable-default-apps");
    if (rc != KIRA_PWA_OK) return rc;

    if (manifest->has_theme_color && manifest->theme_color[0] != '\0') {
        if (!kira_pwa_validate_theme_color(manifest->theme_color)) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
        int n = snprintf(flag_buf, sizeof(flag_buf),
                         "--kira-theme-color=%s", manifest->theme_color);
        if (n < 0 || (size_t)n >= sizeof(flag_buf)) {
            return KIRA_PWA_ERR_OVERFLOW;
        }
        rc = argv_push(out_argv, flag_buf);
        if (rc != KIRA_PWA_OK) return rc;
    }

    if (lockdown_jitless) {
        kira_lw_policy_t lw_pol;
        kira_lw_policy_init(&lw_pol, true, disable_gpu);
        (void)kira_lw_load_root_config(&lw_pol, KIRA_LW_CONF_PATH);
        const char *lw_flags[4];
        size_t lw_n = kira_lw_extra_flags(&lw_pol, resolved_url,
                                          lw_flags,
                                          sizeof(lw_flags) / sizeof(lw_flags[0]));
        for (size_t i = 0U; i < lw_n; i++) {
            rc = argv_push(out_argv, lw_flags[i]);
            if (rc != KIRA_PWA_OK) return rc;
        }
    }

    return KIRA_PWA_OK;
}

static bool is_static_safe_flag(const char *arg) {
    return strcmp(arg, "--start-fullscreen") == 0 ||
           strcmp(arg, "--new-window") == 0 ||
           strcmp(arg, "--enable-features=DesktopPWAsMinimalUi") == 0 ||
           strcmp(arg, "--no-first-run") == 0 ||
           strcmp(arg, "--no-default-browser-check") == 0 ||
           strcmp(arg, "--disable-default-apps") == 0 ||
           strcmp(arg, "--js-flags=--jitless") == 0 ||
           strcmp(arg, "--disable-features=WebAssembly,WebAssemblyBaseline,WebAssemblyTiering") == 0 ||
           strcmp(arg, "--disable-gpu") == 0;
}

/*
 * Format a shell-safe Chromium PWA launch command string from manifest and options.
 *
 * Contract:
 *   requires:   manifest readable; opts == NULL || readable; out_cmd writable for out_cap.
 *   ensures:    Builds argv via kira_pwa_build_argv() and POSIX-quotes dynamic arguments.
 *   terminates: Always terminates in O(KIRA_PWA_ARGV_MAX) time.
 *   effects:    Mutates out_cmd[0..out_cap-1].
 */
int kira_pwa_format_launch_cmd(const kira_pwa_manifest_t *manifest,
                               const kira_pwa_launch_opts_t *opts,
                               char *out_cmd,
                               size_t out_cap) {
    if (manifest == NULL || out_cmd == NULL || out_cap == 0U) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }

    kira_pwa_argv_t argv_res;
    int rc = kira_pwa_build_argv(manifest, opts, &argv_res);
    if (rc != KIRA_PWA_OK) {
        return rc;
    }

    out_cmd[0] = '\0';
    size_t pos = 0U;

    for (size_t i = 0U; i < argv_res.argc; i++) {
        if (i > 0U) {
            rc = cmd_append_raw(out_cmd, out_cap, &pos, " ");
            if (rc != KIRA_PWA_OK) return rc;
        }
        if (is_static_safe_flag(argv_res.argv[i])) {
            rc = cmd_append_raw(out_cmd, out_cap, &pos, argv_res.argv[i]);
        } else {
            rc = cmd_append_quoted(out_cmd, out_cap, &pos, argv_res.argv[i]);
        }
        if (rc != KIRA_PWA_OK) return rc;
    }

    return KIRA_PWA_OK;
}

static bool is_chromium_cmd_shell_meta(unsigned char c) {
    return c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
           c == '<' || c == '>' || c == '(' || c == ')' || c == '{' ||
           c == '}' || c == '*' || c == '!' || c == '\\' ||
           c == '\'' || c == '"';
}

static bool validate_strict_https_url(const char *https_url) {
    if (https_url == NULL || strncmp(https_url, "https://", 8U) != 0) {
        return false;
    }
    for (size_t i = 0U; https_url[i] != '\0'; i++) {
        unsigned char c = (unsigned char)https_url[i];
        if (c <= 0x20U || c >= 0x7FU || is_chromium_cmd_shell_meta(c)) {
            return false;
        }
    }
    return kira_pwa_validate_url(https_url) == KIRA_PWA_OK;
}

static bool validate_strict_profile_dir(const char *profile_dir) {
    if (profile_dir == NULL || profile_dir[0] != '/' || profile_dir[1] == '\0') {
        return false;
    }
    size_t len = strlen(profile_dir);
    if (strstr(profile_dir, "..") != NULL ||
        has_dot_or_dotdot_path_segment(profile_dir, len)) {
        return false;
    }
    bool has_non_slash = false;
    for (size_t i = 0U; profile_dir[i] != '\0'; i++) {
        unsigned char c = (unsigned char)profile_dir[i];
        if (c <= 0x20U || c >= 0x7FU || is_chromium_cmd_shell_meta(c) ||
            c == '?' || c == '~' || c == '[' || c == ']' || c == '#') {
            return false;
        }
        if (c != '/') {
            has_non_slash = true;
        }
    }
    return has_non_slash;
}

/*
 * Format a minimal strict HTTPS Chromium command line with validated profile_dir.
 *
 * Contract:
 *   requires:   https_url/profile_dir == NULL || NUL-terminated; out_buf writable for out_cap.
 *   ensures:    Returns 0 iff https_url is strict https:// and profile_dir is clean absolute path;
 *               returns -1 and clears out_buf[0] otherwise.
 *   terminates: Always terminates in O(strlen(https_url) + strlen(profile_dir)) time.
 *   effects:    Mutates out_buf[0..out_cap-1].
 */
int kira_pwa_build_chromium_cmd(const char *https_url,
                                const char *profile_dir,
                                char *out_buf,
                                size_t out_cap) {
    if (out_buf == NULL || out_cap == 0U) {
        return -1;
    }
    out_buf[0] = '\0';

    if (!validate_strict_https_url(https_url) ||
        !validate_strict_profile_dir(profile_dir)) {
        return -1;
    }

    int n = snprintf(out_buf, out_cap,
                     "chromium --app=%s --user-data-dir=%s "
                     "--no-first-run --disable-background-networking",
                     https_url, profile_dir);
    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -1;
    }
    return 0;
}

/*
 * Map a KIRA_PWA_* status code to a static human-readable string.
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL static string literal.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function.
 */
const char *kira_pwa_strerror(int err) {
    switch (err) {
        case KIRA_PWA_OK:                   return "ok";
        case KIRA_PWA_ERR_INVALID_ARG:      return "invalid argument";
        case KIRA_PWA_ERR_MALFORMED_JSON:   return "malformed json";
        case KIRA_PWA_ERR_OVERFLOW:         return "buffer overflow";
        case KIRA_PWA_ERR_IO:               return "io error";
        case KIRA_PWA_ERR_INVALID_MANIFEST: return "invalid manifest";
        case KIRA_PWA_ERR_UNSAFE_VALUE:     return "unsafe value";
        default:                            return "unknown error";
    }
}

static const char *pwa_fs_magic_name(uint64_t magic) {
    switch (magic) {
        case 0xEF53ULL:     return "ext4";
        case 0xF2F52010ULL: return "f2fs";
        case 0x01021994ULL: return "tmpfs";
        case 0x794C7630ULL: return "overlayfs";
        case 0x9123683EULL: return "btrfs";
        case 0x58465342ULL: return "xfs";
        case 0x65735546ULL: return "fuse";
        case 0x6969ULL:     return "nfs";
        case 0x01021997ULL: return "v9fs";
        default:            return "unknown";
    }
}

/*
 * Probe whether profile_dir resides on a filesystem supporting fscrypt v2 (ext4/f2fs).
 *
 * Contract:
 *   requires:   profile_dir == NULL || NUL-terminated; out == NULL || writable.
 *   ensures:    Rejects control chars, '..' segments, symlinks, and non-directories;
 *               populates *out via fstatfs() on O_NOFOLLOW | O_DIRECTORY fd.
 *   terminates: Always terminates in O(strlen(profile_dir)) time.
 *   effects:    Read-only directory open/fstatfs; mutates *out.
 */
int kira_pwa_probe_fscrypt_v2(const char *profile_dir, kira_pwa_fscrypt_status_t *out) {
    if (profile_dir == NULL || profile_dir[0] == '\0' || out == NULL) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));

    size_t dir_len = 0U;
    while (profile_dir[dir_len] != '\0') {
        if (dir_len >= 4095U) {
            return -ENAMETOOLONG;
        }
        unsigned char c = (unsigned char)profile_dir[dir_len];
        if (c < 0x20U || c == 0x7FU) {
            return -EINVAL;
        }
        dir_len++;
    }
    if (has_dotdot_path_segment(profile_dir, dir_len)) {
        return -EINVAL;
    }

    struct statfs st;
    int dir_fd = open(profile_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        int err = errno;
        return err > 0 ? -err : -EIO;
    }
    if (fstatfs(dir_fd, &st) != 0) {
        int err = errno;
        (void)close(dir_fd);
        return err > 0 ? -err : -EIO;
    }
    (void)close(dir_fd);

    uint64_t magic = (uint64_t)(unsigned long)st.f_type;
    out->lacros_disabled = true;
    out->crosvm_disabled = true;
    out->fs_magic = magic;

    if (magic == 0xEF53ULL || magic == 0xF2F52010ULL) {
        out->fs_supports_fscrypt_v2 = true;
        out->fallback_warn = false;
    } else {
        out->fs_supports_fscrypt_v2 = false;
        out->fallback_warn = true;
    }

    snprintf(out->fs_name, sizeof(out->fs_name), "%s", pwa_fs_magic_name(magic));
    return 0;
}

/*
 * Build a PWA profile lock/teardown plan based on fscrypt_active status.
 *
 * Contract:
 *   requires:   out == NULL || writable.
 *   ensures:    Returns -EINVAL if out == NULL; otherwise sets cgroup_kill_first,
 *               evict_fscrypt_v2_key = fscrypt_active, and require_populated_zero.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates only *out.
 */
int kira_pwa_build_lock_plan(bool fscrypt_active, kira_pwa_lock_plan_t *out) {
    if (out == NULL) {
        return -EINVAL;
    }
    out->cgroup_kill_first = true;
    out->evict_fscrypt_v2_key = fscrypt_active;
    out->require_populated_zero = true;
    return 0;
}

/*
 * Run self-tests for fscrypt v2 probing and PWA profile lock plan construction.
 *
 * Contract:
 *   requires:   /tmp exists and is an accessible directory.
 *   ensures:    Returns 0 iff all assertions pass; negative error code otherwise.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Read-only fstatfs probe on /tmp.
 */
int kira_pwa_w28_selftest(void) {
    kira_pwa_fscrypt_status_t st;
    if (kira_pwa_probe_fscrypt_v2(NULL, &st) != -EINVAL) {
        return -1;
    }
    if (kira_pwa_probe_fscrypt_v2("/tmp", NULL) != -EINVAL) {
        return -2;
    }
    if (kira_pwa_probe_fscrypt_v2("", &st) != -EINVAL) {
        return -3;
    }
    if (kira_pwa_probe_fscrypt_v2("/tmp", &st) != 0) {
        return -4;
    }
    if (!st.lacros_disabled || !st.crosvm_disabled || st.fs_name[0] == '\0') {
        return -5;
    }
    bool expected_fscrypt = (st.fs_magic == 0xEF53U || st.fs_magic == 0xF2F52010U);
    if (st.fs_supports_fscrypt_v2 != expected_fscrypt ||
        st.fallback_warn != !expected_fscrypt) {
        return -6;
    }

    kira_pwa_lock_plan_t plan;
    if (kira_pwa_build_lock_plan(true, NULL) != -EINVAL) {
        return -7;
    }
    if (kira_pwa_build_lock_plan(true, &plan) != 0 ||
        !plan.cgroup_kill_first ||
        !plan.evict_fscrypt_v2_key ||
        !plan.require_populated_zero) {
        return -8;
    }
    if (kira_pwa_build_lock_plan(false, &plan) != 0 ||
        !plan.cgroup_kill_first ||
        plan.evict_fscrypt_v2_key ||
        !plan.require_populated_zero) {
        return -9;
    }
    return 0;
}

static int pwa_validate_secure_context(const char *url) {
    if (url == NULL) {
        return KIRA_PWA_ERR_INVALID_ARG;
    }
    size_t len = 0U;
    while (len < KIRA_PWA_URL_MAX && url[len] != '\0') {
        len++;
    }
    if (len == 0U) {
        return KIRA_PWA_ERR_UNSAFE_VALUE;
    }
    if (len >= KIRA_PWA_URL_MAX) {
        return KIRA_PWA_ERR_OVERFLOW;
    }
    int rc = kira_pwa_validate_url(url);
    if (rc != KIRA_PWA_OK) {
        return rc;
    }
    if (ascii_istarts_with(url, "https://")) {
        return KIRA_PWA_OK;
    }
    if (ascii_istarts_with(url, "http://")) {
        const char *auth = url + 7U;
        if ((ascii_istarts_with(auth, "localhost") ||
             strncmp(auth, "127.0.0.1", 9U) == 0) &&
            (auth[9U] == ':' || is_url_authority_delim(auth[9U]))) {
            return KIRA_PWA_OK;
        }
    }
    return KIRA_PWA_ERR_UNSAFE_VALUE;
}

/*
 * Validate that start_url (and optional scope) use a secure context and match scope.
 *
 * Contract:
 *   requires:   start_url/scope == NULL || NUL-terminated.
 *   ensures:    Returns KIRA_PWA_OK iff start_url and optional scope are https:// or
 *               loopback http://localhost|127.0.0.1 and scope matches start_url.
 *   terminates: Always terminates in O(strlen(start_url) + strlen(scope)) time.
 *   effects:    Pure read-only inspection.
 */
int kira_pwa_validate_origin_scope(const char *start_url, const char *scope) {
    int rc = pwa_validate_secure_context(start_url);
    if (rc != KIRA_PWA_OK) {
        return rc;
    }
    if (scope != NULL) {
        rc = pwa_validate_secure_context(scope);
        if (rc != KIRA_PWA_OK) {
            return rc;
        }
        if (!kira_pwa_validate_scope_match(start_url, scope)) {
            return KIRA_PWA_ERR_UNSAFE_VALUE;
        }
    }
    return KIRA_PWA_OK;
}

/*
 * Run self-tests for PWA secure-context and origin/scope confinement validation.
 *
 * Contract:
 *   requires:   None.
 *   ensures:    Returns 0 iff all origin/scope validation test cases pass.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
int kira_pwa_origin_selftest(void) {
    if (kira_pwa_validate_origin_scope("https://app.example.com/ui/home",
                                       "https://app.example.com/ui/") != KIRA_PWA_OK) return -1;
    if (kira_pwa_validate_origin_scope("http://localhost:3000/app",
                                       "http://localhost:3000/") != KIRA_PWA_OK) return -2;
    if (kira_pwa_validate_origin_scope("http://127.0.0.1:8080/app/index",
                                       "http://127.0.0.1:8080/app") != KIRA_PWA_OK) return -3;
    if (kira_pwa_validate_origin_scope("https://app.example.com/app", NULL) != KIRA_PWA_OK) return -4;
    if (kira_pwa_validate_origin_scope(NULL, NULL) != KIRA_PWA_ERR_INVALID_ARG) return -5;
    if (kira_pwa_validate_origin_scope("javascript:alert(1)", NULL) != KIRA_PWA_ERR_UNSAFE_VALUE) return -6;
    if (kira_pwa_validate_origin_scope("data:text/html,<h1>x</h1>", NULL) != KIRA_PWA_ERR_UNSAFE_VALUE) return -7;
    if (kira_pwa_validate_origin_scope("file:///etc/passwd", NULL) != KIRA_PWA_ERR_UNSAFE_VALUE) return -8;
    if (kira_pwa_validate_origin_scope("http://example.com/app", NULL) != KIRA_PWA_ERR_UNSAFE_VALUE) return -9;
    if (kira_pwa_validate_origin_scope("http://[::1]:8080/app", NULL) != KIRA_PWA_ERR_UNSAFE_VALUE) return -10;
    if (kira_pwa_validate_origin_scope("https://user:pass@example.com/app", NULL) != KIRA_PWA_ERR_UNSAFE_VALUE) return -11;
    if (kira_pwa_validate_origin_scope("http://user@localhost/app", NULL) != KIRA_PWA_ERR_UNSAFE_VALUE) return -12;
    if (kira_pwa_validate_origin_scope("https://example.com/app/../admin",
                                       "https://example.com/app/") != KIRA_PWA_ERR_UNSAFE_VALUE) return -13;
    if (kira_pwa_validate_origin_scope("https://example.com/app/%2e%2e/admin",
                                       "https://example.com/app/") != KIRA_PWA_ERR_UNSAFE_VALUE) return -14;
    if (kira_pwa_validate_origin_scope("https://evil.com/app/home",
                                       "https://example.com/app/") != KIRA_PWA_ERR_UNSAFE_VALUE) return -15;
    if (kira_pwa_validate_origin_scope("https://example.com:8443/app/",
                                       "https://example.com/app/") != KIRA_PWA_ERR_UNSAFE_VALUE) return -16;
    if (kira_pwa_validate_origin_scope("https://example.com/app-evil/home",
                                       "https://example.com/app") != KIRA_PWA_ERR_UNSAFE_VALUE) return -17;
    if (kira_pwa_validate_origin_scope("https://example.com/other",
                                       "https://example.com/app/") != KIRA_PWA_ERR_UNSAFE_VALUE) return -18;
    return 0;
}
