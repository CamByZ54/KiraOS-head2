#include "kira_wsock.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Minimal Self-Contained SHA-1 (FIPS 180-4)
 * ========================================================================= */

typedef struct {
    uint32_t state[5];
    uint64_t total_bytes;
    uint8_t  block[64];
    size_t   block_len;
} ws_sha1_ctx_t;

static inline uint32_t ws_rol32(uint32_t v, unsigned int bits) {
    return (v << bits) | (v >> (32U - bits));
}

static inline uint32_t ws_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline uint16_t ws_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint64_t ws_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           ((uint64_t)p[7]);
}

static inline void ws_put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void ws_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline void ws_put_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)((v >> 48) & 0xFFU);
    p[2] = (uint8_t)((v >> 40) & 0xFFU);
    p[3] = (uint8_t)((v >> 32) & 0xFFU);
    p[4] = (uint8_t)((v >> 24) & 0xFFU);
    p[5] = (uint8_t)((v >> 16) & 0xFFU);
    p[6] = (uint8_t)((v >> 8) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

static void ws_sha1_compress(ws_sha1_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ws_be32(block + (size_t)i * 4U);
    }
    for (int i = 16; i < 80; i++) {
        w[i] = ws_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1U);
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];

    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999U;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1U;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCU;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6U;
        }
        uint32_t temp = ws_rol32(a, 5U) + f + e + k + w[i];
        e = d;
        d = c;
        c = ws_rol32(b, 30U);
        b = a;
        a = temp;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
}

static void ws_sha1_init(ws_sha1_ctx_t *ctx) {
    ctx->state[0] = 0x67452301U;
    ctx->state[1] = 0xEFCDAB89U;
    ctx->state[2] = 0x98BADCFEU;
    ctx->state[3] = 0x10325476U;
    ctx->state[4] = 0xC3D2E1F0U;
    ctx->total_bytes = 0;
    ctx->block_len = 0;
}

static void ws_sha1_update(ws_sha1_ctx_t *ctx, const uint8_t *data, size_t len) {
    ctx->total_bytes += (uint64_t)len;
    size_t offset = 0;

    while (offset < len) {
        size_t need = 64U - ctx->block_len;
        size_t rem  = len - offset;
        size_t take = (rem < need) ? rem : need;
        memcpy(ctx->block + ctx->block_len, data + offset, take);
        ctx->block_len += take;
        offset += take;
        if (ctx->block_len == 64U) {
            ws_sha1_compress(ctx, ctx->block);
            ctx->block_len = 0;
        }
    }
}

static void ws_sha1_final(ws_sha1_ctx_t *ctx, uint8_t out_digest[20]) {
    uint64_t bit_len = ctx->total_bytes * 8ULL;

    ctx->block[ctx->block_len++] = 0x80U;
    if (ctx->block_len > 56U) {
        memset(ctx->block + ctx->block_len, 0, 64U - ctx->block_len);
        ws_sha1_compress(ctx, ctx->block);
        ctx->block_len = 0;
    }
    memset(ctx->block + ctx->block_len, 0, 56U - ctx->block_len);
    ws_put_be64(ctx->block + 56U, bit_len);
    ws_sha1_compress(ctx, ctx->block);

    for (int i = 0; i < 5; i++) {
        ws_put_be32(out_digest + (size_t)i * 4U, ctx->state[i]);
    }
}

/* =========================================================================
 * Minimal Self-Contained Base64 Encoder (RFC 4648)
 * ========================================================================= */

static size_t ws_base64_encode(const uint8_t *in, size_t in_len, char *out) {
    static const char B64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0;
    size_t o = 0;

    while (i + 3U <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((uint32_t)in[i + 1U] << 8) |
                     ((uint32_t)in[i + 2U]);
        out[o++] = B64[(v >> 18) & 0x3FU];
        out[o++] = B64[(v >> 12) & 0x3FU];
        out[o++] = B64[(v >> 6)  & 0x3FU];
        out[o++] = B64[v & 0x3FU];
        i += 3U;
    }

    size_t rem = in_len - i;
    if (rem == 1U) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64[(v >> 18) & 0x3FU];
        out[o++] = B64[(v >> 12) & 0x3FU];
        out[o++] = '=';
        out[o++] = '=';
    } else if (rem == 2U) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1U] << 8);
        out[o++] = B64[(v >> 18) & 0x3FU];
        out[o++] = B64[(v >> 12) & 0x3FU];
        out[o++] = B64[(v >> 6)  & 0x3FU];
        out[o++] = '=';
    }

    out[o] = '\0';
    return o;
}

/* =========================================================================
 * Diagnostics & Validation Helpers
 * ========================================================================= */

const char *kira_wsock_strerror(int err) {
    switch (err) {
        case KIRA_WSOCK_OK:                 return "ok";
        case KIRA_WSOCK_ERR_ARGS:           return "invalid arguments";
        case KIRA_WSOCK_ERR_BUF_TOO_SMALL:  return "buffer too small";
        case KIRA_WSOCK_ERR_INCOMPLETE:     return "incomplete input";
        case KIRA_WSOCK_ERR_PROTOCOL:       return "RFC 6455 protocol violation";
        case KIRA_WSOCK_ERR_HANDSHAKE:      return "invalid WebSocket handshake";
        case KIRA_WSOCK_ERR_BAD_KEY:        return "invalid WebSocket key/accept";
        case KIRA_WSOCK_ERR_UTF8:           return "invalid UTF-8 sequence";
        case KIRA_WSOCK_ERR_CLOSE_CODE:     return "invalid close status code";
        case KIRA_WSOCK_ERR_OVERFLOW:       return "integer overflow";
        default:                            return "unknown error";
    }
}

bool kira_wsock_opcode_is_control(kira_wsock_opcode_t op) {
    return ((uint8_t)op & 0x08U) != 0;
}

bool kira_wsock_opcode_is_valid(uint8_t op) {
    switch (op) {
        case KIRA_WSOCK_OP_CONT:
        case KIRA_WSOCK_OP_TEXT:
        case KIRA_WSOCK_OP_BINARY:
        case KIRA_WSOCK_OP_CLOSE:
        case KIRA_WSOCK_OP_PING:
        case KIRA_WSOCK_OP_PONG:
            return true;
        default:
            return false;
    }
}

bool kira_wsock_close_code_is_valid(uint16_t code) {
    if (code >= 1000U && code <= 1003U) {
        return true;
    }
    if (code >= 1007U && code <= 1011U) {
        return true;
    }
    if (code >= 3000U && code <= 4999U) {
        return true;
    }
    return false;
}

bool kira_wsock_validate_utf8(const uint8_t *data, size_t len) {
    if (len == 0) {
        return true;
    }
    if (!data) {
        return false;
    }

    size_t i = 0;
    while (i < len) {
        uint8_t b0 = data[i];
        if (b0 <= 0x7FU) {
            i += 1U;
        } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
            if (i + 1U >= len) {
                return false;
            }
            if ((data[i + 1U] & 0xC0U) != 0x80U) {
                return false;
            }
            i += 2U;
        } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
            if (i + 2U >= len) {
                return false;
            }
            uint8_t b1 = data[i + 1U];
            uint8_t b2 = data[i + 2U];
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
                return false;
            }
            if (b0 == 0xE0U && b1 < 0xA0U) {
                return false; /* Overlong */
            }
            if (b0 == 0xEDU && b1 >= 0xA0U) {
                return false; /* UTF-16 surrogate U+D800..U+DFFF */
            }
            i += 3U;
        } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
            if (i + 3U >= len) {
                return false;
            }
            uint8_t b1 = data[i + 1U];
            uint8_t b2 = data[i + 2U];
            uint8_t b3 = data[i + 3U];
            if ((b1 & 0xC0U) != 0x80U ||
                (b2 & 0xC0U) != 0x80U ||
                (b3 & 0xC0U) != 0x80U) {
                return false;
            }
            if (b0 == 0xF0U && b1 < 0x90U) {
                return false; /* Overlong */
            }
            if (b0 == 0xF4U && b1 > 0x8FU) {
                return false; /* > U+10FFFF */
            }
            i += 4U;
        } else {
            return false;
        }
    }
    return true;
}

/* =========================================================================
 * HTTP Header Parsing & Sanitization Utilities (Internal)
 * ========================================================================= */

static bool ws_is_b64_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '+' || c == '/';
}

/* Validate RFC 6455 Sec-WebSocket-Key: 16-byte nonce encoded as 24-char Base64 ("...=="). */
static bool ws_is_valid_ws_key(const char *key) {
    if (!key) {
        return false;
    }
    size_t len = strlen(key);
    if (len != KIRA_WSOCK_KEY_LEN) {
        return false;
    }
    for (size_t i = 0; i < 22U; i++) {
        if (!ws_is_b64_char((unsigned char)key[i])) {
            return false;
        }
    }
    if (key[22] != '=' || key[23] != '=') {
        return false;
    }
    return true;
}

/* Reject \r, \n, and all C0 (0x00..0x1F) / DEL (0x7F) control characters. */
static bool ws_str_has_ctl(const char *s) {
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) {
            return true;
        }
    }
    return false;
}

/* Same as ws_str_has_ctl, also rejecting SP (0x20) for Host and request-target URI. */
static bool ws_str_has_ctl_or_sp(const char *s) {
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20U || c == 0x7FU) {
            return true;
        }
    }
    return false;
}

/* Reject embedded NUL, bare CR/LF, C0 controls (other than HTAB/CRLF), and DEL. */
static bool ws_validate_handshake_bytes(const char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\r') {
            if (i + 1U >= len || buf[i + 1U] != '\n') {
                return false;
            }
            i++; /* consume paired LF */
        } else if (c == '\n') {
            return false;
        } else if (c == '\t') {
            continue;
        } else if (c < 0x20U || c == 0x7FU) {
            return false;
        }
    }
    return true;
}

static bool ws_strncaseeq(const char *a, size_t a_len, const char *b) {
    size_t b_len = strlen(b);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0; i < a_len; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

static void ws_trim_slice(const char **p, size_t *len) {
    const char *s = *p;
    size_t n = *len;
    while (n > 0 && (s[0] == ' ' || s[0] == '\t')) {
        s++;
        n--;
    }
    while (n > 0 && (s[n - 1U] == ' ' || s[n - 1U] == '\t')) {
        n--;
    }
    *p = s;
    *len = n;
}

/* Reject empty header field-names and RFC 9110/7230 illegal whitespace in field-names. */
static bool ws_is_valid_header_name(const char *name, size_t len) {
    if (len == 0U) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (name[i] == ' ' || name[i] == '\t') {
            return false;
        }
    }
    return true;
}

/* Check if a comma-separated HTTP header value contains token (case-insensitive) */
static bool ws_header_has_token(const char *val, size_t val_len, const char *token) {
    size_t i = 0;
    while (i < val_len) {
        size_t start = i;
        while (i < val_len && val[i] != ',') {
            i++;
        }
        const char *seg = val + start;
        size_t seg_len = i - start;
        ws_trim_slice(&seg, &seg_len);
        if (ws_strncaseeq(seg, seg_len, token)) {
            return true;
        }
        if (i < val_len && val[i] == ',') {
            i++;
        }
    }
    return false;
}

static const char *ws_find_header_end(const char *buf, size_t len) {
    if (len < 4U) {
        return NULL;
    }
    for (size_t i = 0; i + 3U < len; i++) {
        if (buf[i] == '\r' && buf[i + 1U] == '\n' &&
            buf[i + 2U] == '\r' && buf[i + 3U] == '\n') {
            return buf + i;
        }
    }
    return NULL;
}

static bool ws_copy_slice(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (dst_cap == 0U || src_len >= dst_cap) {
        return false;
    }
    if (src_len > 0U) {
        memcpy(dst, src, src_len);
    }
    dst[src_len] = '\0';
    return true;
}

/* =========================================================================
 * Opening Handshake (RFC 6455 Section 1.3 & Section 4)
 * ========================================================================= */

int kira_wsock_compute_accept(const char *client_key,
                              char *out_accept, size_t out_cap) {
    if (!client_key || !out_accept) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (out_cap < KIRA_WSOCK_ACCEPT_BUF_SIZE) {
        return KIRA_WSOCK_ERR_BUF_TOO_SMALL;
    }
    if (!ws_is_valid_ws_key(client_key)) {
        return KIRA_WSOCK_ERR_BAD_KEY;
    }

    ws_sha1_ctx_t ctx;
    ws_sha1_init(&ctx);
    ws_sha1_update(&ctx, (const uint8_t *)client_key, KIRA_WSOCK_KEY_LEN);
    ws_sha1_update(&ctx, (const uint8_t *)KIRA_WSOCK_GUID,
                   sizeof(KIRA_WSOCK_GUID) - 1U);

    uint8_t digest[20];
    ws_sha1_final(&ctx, digest);

    ws_base64_encode(digest, sizeof(digest), out_accept);
    return KIRA_WSOCK_OK;
}

int kira_wsock_build_handshake_req(const char *host, const char *uri,
                                   const char *client_key,
                                   const char *subprotocol,
                                   char *out_buf, size_t out_cap,
                                   size_t *out_len) {
    if (!host || !uri || !client_key || !out_buf || host[0] == '\0' ||
        uri[0] == '\0' || client_key[0] == '\0') {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (ws_str_has_ctl_or_sp(host) || ws_str_has_ctl_or_sp(uri) ||
        ws_str_has_ctl(client_key)) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (subprotocol && ws_str_has_ctl(subprotocol)) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (!ws_is_valid_ws_key(client_key)) {
        return KIRA_WSOCK_ERR_BAD_KEY;
    }

    int n;
    if (subprotocol && subprotocol[0] != '\0') {
        n = snprintf(out_buf, out_cap,
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Protocol: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n"
                     "\r\n",
                     uri, host, client_key, subprotocol);
    } else {
        n = snprintf(out_buf, out_cap,
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n"
                     "\r\n",
                     uri, host, client_key);
    }

    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WSOCK_ERR_BUF_TOO_SMALL;
    }
    if ((size_t)n > KIRA_WSOCK_MAX_HANDSHAKE_BYTES) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return KIRA_WSOCK_OK;
}

int kira_wsock_parse_handshake_req(const char *http_req, size_t req_len,
                                   kira_wsock_handshake_req_t *out) {
    if (!http_req || !out) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    size_t scan_len = (req_len > KIRA_WSOCK_MAX_HANDSHAKE_BYTES)
                          ? KIRA_WSOCK_MAX_HANDSHAKE_BYTES
                          : req_len;
    const char *hdr_end = ws_find_header_end(http_req, scan_len);
    if (!hdr_end) {
        if (req_len >= KIRA_WSOCK_MAX_HANDSHAKE_BYTES) {
            return KIRA_WSOCK_ERR_HANDSHAKE;
        }
        return KIRA_WSOCK_ERR_INCOMPLETE;
    }

    size_t hdr_block_len = (size_t)((hdr_end + 4U) - http_req);
    if (hdr_block_len > KIRA_WSOCK_MAX_HANDSHAKE_BYTES) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    if (!ws_validate_handshake_bytes(http_req, hdr_block_len)) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }

    const char *p = http_req;
    const char *end = hdr_end + 2U; /* Include final \r\n of last header line */

    /* Parse Request-Line: GET <uri> HTTP/1.1\r\n */
    const char *line_end = NULL;
    for (const char *q = p; q + 1 < end; q++) {
        if (q[0] == '\r' && q[1] == '\n') {
            line_end = q;
            break;
        }
    }
    if (!line_end) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }

    size_t rline_len = (size_t)(line_end - p);
    if (rline_len < 14U || strncmp(p, "GET ", 4U) != 0) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    const char *uri_start = p + 4U;
    const char *sp2 = memchr(uri_start, ' ', (size_t)(line_end - uri_start));
    if (!sp2 || sp2 == uri_start) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    const char *ver_start = sp2 + 1U;
    size_t ver_len = (size_t)(line_end - ver_start);
    if (ver_len != 8U || memcmp(ver_start, "HTTP/1.1", 8U) != 0) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    if (!ws_copy_slice(out->uri, sizeof(out->uri),
                       uri_start, (size_t)(sp2 - uri_start))) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }

    /* Parse Headers */
    bool seen_host    = false;
    bool seen_key     = false;
    bool seen_version = false;

    p = line_end + 2U;
    while (p < hdr_end) {
        const char *nl = NULL;
        for (const char *q = p; q + 1 < end; q++) {
            if (q[0] == '\r' && q[1] == '\n') {
                nl = q;
                break;
            }
        }
        if (!nl) {
            break;
        }
        const char *colon = memchr(p, ':', (size_t)(nl - p));
        if (!colon) {
            return KIRA_WSOCK_ERR_HANDSHAKE;
        }

        const char *name = p;
        size_t name_len = (size_t)(colon - p);
        if (!ws_is_valid_header_name(name, name_len)) {
            return KIRA_WSOCK_ERR_HANDSHAKE;
        }

        const char *val = colon + 1U;
        size_t val_len = (size_t)(nl - val);
        ws_trim_slice(&val, &val_len);

        if (ws_strncaseeq(name, name_len, "Host")) {
            if (seen_host) {
                return KIRA_WSOCK_ERR_HANDSHAKE;
            }
            seen_host = true;
            if (!ws_copy_slice(out->host, sizeof(out->host), val, val_len)) {
                return KIRA_WSOCK_ERR_HANDSHAKE;
            }
        } else if (ws_strncaseeq(name, name_len, "Upgrade")) {
            if (ws_header_has_token(val, val_len, "websocket")) {
                out->has_upgrade_ws = true;
            }
        } else if (ws_strncaseeq(name, name_len, "Connection")) {
            if (ws_header_has_token(val, val_len, "upgrade")) {
                out->has_conn_upgrade = true;
            }
        } else if (ws_strncaseeq(name, name_len, "Sec-WebSocket-Key")) {
            if (seen_key) {
                return KIRA_WSOCK_ERR_HANDSHAKE;
            }
            seen_key = true;
            if (!ws_copy_slice(out->key, sizeof(out->key), val, val_len)) {
                return KIRA_WSOCK_ERR_BAD_KEY;
            }
        } else if (ws_strncaseeq(name, name_len, "Sec-WebSocket-Version")) {
            if (seen_version) {
                return KIRA_WSOCK_ERR_HANDSHAKE;
            }
            seen_version = true;
            if (val_len == 2U && val[0] == '1' && val[1] == '3') {
                out->version = 13;
            } else {
                out->version = -1;
            }
        } else if (ws_strncaseeq(name, name_len, "Sec-WebSocket-Protocol")) {
            (void)ws_copy_slice(out->protocol, sizeof(out->protocol), val, val_len);
        }

        p = nl + 2U;
    }

    /* Validate mandatory RFC 6455 Section 4.2.1 requirements */
    if (out->host[0] == '\0' || !out->has_upgrade_ws || !out->has_conn_upgrade ||
        out->version != 13) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    if (!ws_is_valid_ws_key(out->key)) {
        return KIRA_WSOCK_ERR_BAD_KEY;
    }

    return KIRA_WSOCK_OK;
}

int kira_wsock_build_handshake_resp(const char *client_key,
                                    const char *subprotocol,
                                    char *out_buf, size_t out_cap,
                                    size_t *out_len) {
    if (!client_key || !out_buf) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (ws_str_has_ctl(client_key)) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (subprotocol && ws_str_has_ctl(subprotocol)) {
        return KIRA_WSOCK_ERR_ARGS;
    }

    char accept[KIRA_WSOCK_ACCEPT_BUF_SIZE];
    int rc = kira_wsock_compute_accept(client_key, accept, sizeof(accept));
    if (rc != KIRA_WSOCK_OK) {
        return rc;
    }

    int n;
    if (subprotocol && subprotocol[0] != '\0') {
        n = snprintf(out_buf, out_cap,
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n"
                     "Sec-WebSocket-Protocol: %s\r\n"
                     "\r\n",
                     accept, subprotocol);
    } else {
        n = snprintf(out_buf, out_cap,
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n"
                     "\r\n",
                     accept);
    }

    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WSOCK_ERR_BUF_TOO_SMALL;
    }
    if ((size_t)n > KIRA_WSOCK_MAX_HANDSHAKE_BYTES) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return KIRA_WSOCK_OK;
}

int kira_wsock_verify_handshake_resp(const char *http_resp, size_t resp_len,
                                     const char *client_key,
                                     kira_wsock_handshake_resp_t *out) {
    if (!http_resp || !client_key || !out) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    size_t scan_len = (resp_len > KIRA_WSOCK_MAX_HANDSHAKE_BYTES)
                          ? KIRA_WSOCK_MAX_HANDSHAKE_BYTES
                          : resp_len;
    const char *hdr_end = ws_find_header_end(http_resp, scan_len);
    if (!hdr_end) {
        if (resp_len >= KIRA_WSOCK_MAX_HANDSHAKE_BYTES) {
            return KIRA_WSOCK_ERR_HANDSHAKE;
        }
        return KIRA_WSOCK_ERR_INCOMPLETE;
    }

    size_t hdr_block_len = (size_t)((hdr_end + 4U) - http_resp);
    if (hdr_block_len > KIRA_WSOCK_MAX_HANDSHAKE_BYTES) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    if (!ws_validate_handshake_bytes(http_resp, hdr_block_len)) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }

    const char *p = http_resp;
    const char *end = hdr_end + 2U;

    /* Status-Line: HTTP/1.1 101 ...\r\n */
    const char *line_end = NULL;
    for (const char *q = p; q + 1 < end; q++) {
        if (q[0] == '\r' && q[1] == '\n') {
            line_end = q;
            break;
        }
    }
    if (!line_end) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    size_t sline_len = (size_t)(line_end - p);
    if (sline_len < 12U || memcmp(p, "HTTP/1.1 ", 9U) != 0) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    if (!isdigit((unsigned char)p[9]) || !isdigit((unsigned char)p[10]) ||
        !isdigit((unsigned char)p[11])) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    if (sline_len > 12U && p[12] != ' ') {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }
    out->status_code = (p[9] - '0') * 100 + (p[10] - '0') * 10 + (p[11] - '0');
    if (out->status_code != 101) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }

    bool seen_accept = false;

    p = line_end + 2U;
    while (p < hdr_end) {
        const char *nl = NULL;
        for (const char *q = p; q + 1 < end; q++) {
            if (q[0] == '\r' && q[1] == '\n') {
                nl = q;
                break;
            }
        }
        if (!nl) {
            break;
        }
        const char *colon = memchr(p, ':', (size_t)(nl - p));
        if (!colon) {
            return KIRA_WSOCK_ERR_HANDSHAKE;
        }

        const char *name = p;
        size_t name_len = (size_t)(colon - p);
        if (!ws_is_valid_header_name(name, name_len)) {
            return KIRA_WSOCK_ERR_HANDSHAKE;
        }

        const char *val = colon + 1U;
        size_t val_len = (size_t)(nl - val);
        ws_trim_slice(&val, &val_len);

        if (ws_strncaseeq(name, name_len, "Upgrade")) {
            if (ws_header_has_token(val, val_len, "websocket")) {
                out->has_upgrade_ws = true;
            }
        } else if (ws_strncaseeq(name, name_len, "Connection")) {
            if (ws_header_has_token(val, val_len, "upgrade")) {
                out->has_conn_upgrade = true;
            }
        } else if (ws_strncaseeq(name, name_len, "Sec-WebSocket-Accept")) {
            if (seen_accept) {
                return KIRA_WSOCK_ERR_HANDSHAKE;
            }
            seen_accept = true;
            if (!ws_copy_slice(out->accept, sizeof(out->accept), val, val_len)) {
                return KIRA_WSOCK_ERR_BAD_KEY;
            }
        } else if (ws_strncaseeq(name, name_len, "Sec-WebSocket-Protocol")) {
            (void)ws_copy_slice(out->protocol, sizeof(out->protocol), val, val_len);
        }

        p = nl + 2U;
    }

    if (!out->has_upgrade_ws || !out->has_conn_upgrade) {
        return KIRA_WSOCK_ERR_HANDSHAKE;
    }

    char expected_accept[KIRA_WSOCK_ACCEPT_BUF_SIZE];
    int rc = kira_wsock_compute_accept(client_key, expected_accept,
                                       sizeof(expected_accept));
    if (rc != KIRA_WSOCK_OK) {
        return rc;
    }
    if (strcmp(out->accept, expected_accept) != 0) {
        return KIRA_WSOCK_ERR_BAD_KEY;
    }

    return KIRA_WSOCK_OK;
}

/* =========================================================================
 * Frame Sizing, Masking & Codec (RFC 6455 Section 5)
 * ========================================================================= */

size_t kira_wsock_header_size(uint64_t payload_len, bool masked) {
    size_t hdr = 2U;
    if (payload_len >= 65536ULL) {
        hdr += 8U;
    } else if (payload_len >= 126ULL) {
        hdr += 2U;
    }
    if (masked) {
        hdr += 4U;
    }
    return hdr;
}

int kira_wsock_frame_size(uint64_t payload_len, bool masked, size_t *out_total) {
    if (!out_total) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if ((payload_len & (1ULL << 63)) != 0) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    size_t hdr = kira_wsock_header_size(payload_len, masked);
    if (payload_len > (uint64_t)(SIZE_MAX - hdr)) {
        return KIRA_WSOCK_ERR_OVERFLOW;
    }
    *out_total = hdr + (size_t)payload_len;
    return KIRA_WSOCK_OK;
}

void kira_wsock_apply_mask(uint8_t *buf, size_t len, const uint8_t mask_key[4]) {
    if (!buf || !mask_key || len == 0) {
        return;
    }
    for (size_t i = 0; i < len; i++) {
        buf[i] ^= mask_key[i & 3U];
    }
}

int kira_wsock_encode_frame(const kira_wsock_frame_t *frame,
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len) {
    if (!frame || !out_buf) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (frame->payload_len > 0 && !frame->payload) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if ((unsigned int)frame->opcode > 0x0FU ||
        !kira_wsock_opcode_is_valid((uint8_t)frame->opcode)) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    if (frame->rsv1 || frame->rsv2 || frame->rsv3) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    if ((frame->payload_len & (1ULL << 63)) != 0) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    if (kira_wsock_opcode_is_control(frame->opcode)) {
        if (!frame->fin || frame->payload_len > KIRA_WSOCK_MAX_CTRL_PAYLOAD) {
            return KIRA_WSOCK_ERR_PROTOCOL;
        }
    }

    size_t total_len = 0;
    int rc = kira_wsock_frame_size(frame->payload_len, frame->masked, &total_len);
    if (rc != KIRA_WSOCK_OK) {
        return rc;
    }
    if (out_cap < total_len) {
        return KIRA_WSOCK_ERR_BUF_TOO_SMALL;
    }

    size_t pos = 0;
    uint8_t b0 = (uint8_t)((frame->fin ? 0x80U : 0x00U) |
                           ((uint8_t)frame->opcode & 0x0FU));
    out_buf[pos++] = b0;

    uint8_t mask_bit = frame->masked ? 0x80U : 0x00U;
    if (frame->payload_len <= 125ULL) {
        out_buf[pos++] = (uint8_t)(mask_bit | (uint8_t)frame->payload_len);
    } else if (frame->payload_len <= 65535ULL) {
        out_buf[pos++] = (uint8_t)(mask_bit | 126U);
        ws_put_be16(out_buf + pos, (uint16_t)frame->payload_len);
        pos += 2U;
    } else {
        out_buf[pos++] = (uint8_t)(mask_bit | 127U);
        ws_put_be64(out_buf + pos, frame->payload_len);
        pos += 8U;
    }

    if (frame->masked) {
        memcpy(out_buf + pos, frame->mask_key, 4U);
        pos += 4U;
    }

    if (frame->payload_len > 0) {
        memcpy(out_buf + pos, frame->payload, (size_t)frame->payload_len);
        if (frame->masked) {
            kira_wsock_apply_mask(out_buf + pos, (size_t)frame->payload_len,
                                  frame->mask_key);
        }
        pos += (size_t)frame->payload_len;
    }

    if (out_len) {
        *out_len = pos;
    }
    return KIRA_WSOCK_OK;
}

int kira_wsock_decode_header(const uint8_t *in_buf, size_t in_len,
                             kira_wsock_frame_t *out_frame,
                             size_t *out_header_len) {
    if (!in_buf || !out_frame) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (in_len < 2U) {
        return KIRA_WSOCK_ERR_INCOMPLETE;
    }

    memset(out_frame, 0, sizeof(*out_frame));

    uint8_t b0 = in_buf[0];
    uint8_t b1 = in_buf[1];

    out_frame->fin  = (b0 & 0x80U) != 0;
    out_frame->rsv1 = (b0 & 0x40U) != 0;
    out_frame->rsv2 = (b0 & 0x20U) != 0;
    out_frame->rsv3 = (b0 & 0x10U) != 0;
    uint8_t raw_op  = (uint8_t)(b0 & 0x0FU);

    if (out_frame->rsv1 || out_frame->rsv2 || out_frame->rsv3) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    if (!kira_wsock_opcode_is_valid(raw_op)) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    out_frame->opcode = (kira_wsock_opcode_t)raw_op;
    out_frame->masked = (b1 & 0x80U) != 0;

    uint8_t len7 = (uint8_t)(b1 & 0x7FU);

    /* RFC 6455 Section 5.5: control frames MUST NOT be fragmented (FIN=1)
     * and MUST have a payload length of 125 bytes or less. Enforce before
     * reading extended lengths so truncated adversarial control frames fail
     * immediately with ERR_PROTOCOL rather than stalling with ERR_INCOMPLETE. */
    if (kira_wsock_opcode_is_control(out_frame->opcode)) {
        if (!out_frame->fin || len7 > KIRA_WSOCK_MAX_CTRL_PAYLOAD) {
            return KIRA_WSOCK_ERR_PROTOCOL;
        }
    }

    size_t pos = 2U;
    uint64_t plen = 0;

    if (len7 <= 125U) {
        plen = len7;
    } else if (len7 == 126U) {
        if (in_len < pos + 2U) {
            return KIRA_WSOCK_ERR_INCOMPLETE;
        }
        plen = ws_be16(in_buf + pos);
        pos += 2U;
        if (plen < 126ULL) {
            return KIRA_WSOCK_ERR_PROTOCOL; /* Non-canonical 16-bit length */
        }
    } else { /* len7 == 127U */
        if (in_len < pos + 8U) {
            return KIRA_WSOCK_ERR_INCOMPLETE;
        }
        plen = ws_be64(in_buf + pos);
        pos += 8U;
        if ((plen & (1ULL << 63)) != 0 || plen < 65536ULL) {
            return KIRA_WSOCK_ERR_PROTOCOL; /* MSB bit 63 set or non-canonical 64-bit length */
        }
    }

    if (out_frame->masked) {
        if (in_len < pos + 4U) {
            return KIRA_WSOCK_ERR_INCOMPLETE;
        }
        memcpy(out_frame->mask_key, in_buf + pos, 4U);
        pos += 4U;
    }

    if (plen > (uint64_t)(SIZE_MAX - pos)) {
        return KIRA_WSOCK_ERR_OVERFLOW;
    }

    out_frame->payload_len = plen;
    out_frame->payload = NULL;

    if (out_header_len) {
        *out_header_len = pos;
    }
    return KIRA_WSOCK_OK;
}

int kira_wsock_decode_frame(const uint8_t *in_buf, size_t in_len,
                            kira_wsock_frame_t *out_frame,
                            uint8_t *payload_out, size_t payload_cap,
                            size_t *out_consumed) {
    if (!in_buf || !out_frame) {
        return KIRA_WSOCK_ERR_ARGS;
    }

    size_t hdr_len = 0;
    int rc = kira_wsock_decode_header(in_buf, in_len, out_frame, &hdr_len);
    if (rc != KIRA_WSOCK_OK) {
        return rc;
    }

    /* Fast-fail BEFORE ERR_INCOMPLETE to prevent 4-EiB declared payload stalls. */
    if (out_frame->payload_len > (uint64_t)payload_cap) {
        return KIRA_WSOCK_ERR_BUF_TOO_SMALL;
    }

    if (out_frame->payload_len > (uint64_t)(in_len - hdr_len)) {
        return KIRA_WSOCK_ERR_INCOMPLETE;
    }

    size_t plen = (size_t)out_frame->payload_len;
    if (plen > 0) {
        if (!payload_out) {
            return KIRA_WSOCK_ERR_ARGS;
        }
        memcpy(payload_out, in_buf + hdr_len, plen);
        if (out_frame->masked) {
            kira_wsock_apply_mask(payload_out, plen, out_frame->mask_key);
        }
        out_frame->payload = payload_out;
    } else {
        out_frame->payload = NULL;
    }

    if (out_consumed) {
        *out_consumed = hdr_len + plen;
    }
    return KIRA_WSOCK_OK;
}

int kira_wsock_decode_frame_ex(const uint8_t *in_buf, size_t in_len,
                               bool require_masked, size_t max_payload,
                               kira_wsock_frame_t *out_frame,
                               uint8_t *payload_out, size_t payload_cap,
                               size_t *out_consumed) {
    if (!in_buf || !out_frame) {
        return KIRA_WSOCK_ERR_ARGS;
    }

    size_t hdr_len = 0;
    int rc = kira_wsock_decode_header(in_buf, in_len, out_frame, &hdr_len);
    if (rc != KIRA_WSOCK_OK) {
        /* Fail fast on RFC 6455 §5.1 masking role mismatch even if truncated. */
        if (rc == KIRA_WSOCK_ERR_INCOMPLETE && in_len >= 2U) {
            bool is_masked = (in_buf[1] & 0x80U) != 0;
            if (is_masked != require_masked) {
                return KIRA_WSOCK_ERR_PROTOCOL;
            }
        }
        return rc;
    }

    /* RFC 6455 Section 5.1: enforce client-to-server masked / server-to-client unmasked. */
    if (out_frame->masked != require_masked) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }

    /* Fast-fail BEFORE ERR_INCOMPLETE to prevent 4-EiB declared payload stalls. */
    if (out_frame->payload_len > (uint64_t)max_payload ||
        out_frame->payload_len > (uint64_t)payload_cap) {
        return KIRA_WSOCK_ERR_BUF_TOO_SMALL;
    }

    if (out_frame->payload_len > (uint64_t)(in_len - hdr_len)) {
        return KIRA_WSOCK_ERR_INCOMPLETE;
    }

    size_t plen = (size_t)out_frame->payload_len;
    if (plen > 0) {
        if (!payload_out) {
            return KIRA_WSOCK_ERR_ARGS;
        }
        memcpy(payload_out, in_buf + hdr_len, plen);
        if (out_frame->masked) {
            kira_wsock_apply_mask(payload_out, plen, out_frame->mask_key);
        }
        out_frame->payload = payload_out;
    } else {
        out_frame->payload = NULL;
    }

    if (out_consumed) {
        *out_consumed = hdr_len + plen;
    }
    return KIRA_WSOCK_OK;
}

int kira_wsock_decode_frame_inplace(uint8_t *buf, size_t len,
                                    kira_wsock_frame_t *out_frame,
                                    size_t *out_consumed) {
    if (!buf || !out_frame) {
        return KIRA_WSOCK_ERR_ARGS;
    }

    size_t hdr_len = 0;
    int rc = kira_wsock_decode_header(buf, len, out_frame, &hdr_len);
    if (rc != KIRA_WSOCK_OK) {
        return rc;
    }

    if (out_frame->payload_len > (uint64_t)(len - hdr_len)) {
        return KIRA_WSOCK_ERR_INCOMPLETE;
    }

    size_t plen = (size_t)out_frame->payload_len;
    if (plen > 0) {
        if (out_frame->masked) {
            kira_wsock_apply_mask(buf + hdr_len, plen, out_frame->mask_key);
        }
        out_frame->payload = buf + hdr_len;
    } else {
        out_frame->payload = NULL;
    }

    if (out_consumed) {
        *out_consumed = hdr_len + plen;
    }
    return KIRA_WSOCK_OK;
}

/* =========================================================================
 * Control Frame Helpers (CLOSE / PONG)
 * ========================================================================= */

int kira_wsock_encode_close(uint16_t status_code, const char *reason,
                            bool masked, const uint8_t mask_key[4],
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len) {
    if (!out_buf) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (masked && !mask_key) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (!kira_wsock_close_code_is_valid(status_code)) {
        return KIRA_WSOCK_ERR_CLOSE_CODE;
    }

    size_t reason_len = reason ? strlen(reason) : 0;
    if (reason_len > KIRA_WSOCK_MAX_CTRL_PAYLOAD - 2U) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    if (reason_len > 0 &&
        !kira_wsock_validate_utf8((const uint8_t *)reason, reason_len)) {
        return KIRA_WSOCK_ERR_UTF8;
    }

    uint8_t payload[KIRA_WSOCK_MAX_CTRL_PAYLOAD];
    ws_put_be16(payload, status_code);
    if (reason_len > 0) {
        memcpy(payload + 2U, reason, reason_len);
    }

    kira_wsock_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.fin = true;
    frame.opcode = KIRA_WSOCK_OP_CLOSE;
    frame.masked = masked;
    if (masked) {
        memcpy(frame.mask_key, mask_key, 4U);
    }
    frame.payload_len = 2U + reason_len;
    frame.payload = payload;

    return kira_wsock_encode_frame(&frame, out_buf, out_cap, out_len);
}

int kira_wsock_parse_close_payload(const uint8_t *payload, size_t payload_len,
                                   uint16_t *out_code,
                                   char *out_reason, size_t reason_cap) {
    if (payload_len > KIRA_WSOCK_MAX_CTRL_PAYLOAD) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    if (payload_len == 0) {
        if (out_code) {
            *out_code = (uint16_t)KIRA_WSOCK_CLOSE_NO_STATUS;
        }
        if (out_reason && reason_cap > 0) {
            out_reason[0] = '\0';
        }
        return KIRA_WSOCK_OK;
    }
    if (!payload) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (payload_len == 1U) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }

    uint16_t code = ws_be16(payload);
    if (!kira_wsock_close_code_is_valid(code)) {
        return KIRA_WSOCK_ERR_CLOSE_CODE;
    }

    size_t rlen = payload_len - 2U;
    if (rlen > 0 && !kira_wsock_validate_utf8(payload + 2U, rlen)) {
        return KIRA_WSOCK_ERR_UTF8;
    }

    if (out_code) {
        *out_code = code;
    }
    if (out_reason) {
        if (reason_cap < rlen + 1U) {
            return KIRA_WSOCK_ERR_BUF_TOO_SMALL;
        }
        if (rlen > 0) {
            memcpy(out_reason, payload + 2U, rlen);
        }
        out_reason[rlen] = '\0';
    }
    return KIRA_WSOCK_OK;
}

int kira_wsock_encode_pong_for_ping(const kira_wsock_frame_t *ping,
                                    bool masked, const uint8_t mask_key[4],
                                    uint8_t *out_buf, size_t out_cap,
                                    size_t *out_len) {
    if (!ping || !out_buf) {
        return KIRA_WSOCK_ERR_ARGS;
    }
    if (ping->opcode != KIRA_WSOCK_OP_PING) {
        return KIRA_WSOCK_ERR_PROTOCOL;
    }
    if (masked && !mask_key) {
        return KIRA_WSOCK_ERR_ARGS;
    }

    kira_wsock_frame_t pong;
    memset(&pong, 0, sizeof(pong));
    pong.fin = true;
    pong.opcode = KIRA_WSOCK_OP_PONG;
    pong.masked = masked;
    if (masked) {
        memcpy(pong.mask_key, mask_key, 4U);
    }
    pong.payload_len = ping->payload_len;
    pong.payload = ping->payload;

    return kira_wsock_encode_frame(&pong, out_buf, out_cap, out_len);
}
