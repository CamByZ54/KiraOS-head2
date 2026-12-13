/*
 * KiraOS v1.6.0 Zero-Dependency TOML Config Parser
 * Pure C11, 100% self-contained, zero external libraries.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_toml.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- Internal Dynamic Byte Buffer ---- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} strbuf_t;

static void sb_init(strbuf_t *sb) {
    sb->data = NULL;
    sb->len  = 0U;
    sb->cap  = 0U;
}

static void sb_free(strbuf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len  = 0U;
    sb->cap  = 0U;
}

static int sb_reserve(strbuf_t *sb, size_t extra) {
    if (extra > SIZE_MAX - sb->len - 1U) {
        return KIRA_TOML_ERR_NOMEM;
    }
    size_t needed = sb->len + extra + 1U;
    if (needed <= sb->cap) {
        return KIRA_TOML_OK;
    }
    size_t new_cap = (sb->cap == 0U) ? 32U : sb->cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = needed;
            break;
        }
        new_cap *= 2U;
    }
    char *p = (char *)realloc(sb->data, new_cap);
    if (!p) {
        return KIRA_TOML_ERR_NOMEM;
    }
    sb->data = p;
    sb->cap  = new_cap;
    return KIRA_TOML_OK;
}

static int sb_push_char(strbuf_t *sb, char c) {
    int rc = sb_reserve(sb, 1U);
    if (rc != KIRA_TOML_OK) {
        return rc;
    }
    sb->data[sb->len++] = c;
    sb->data[sb->len]   = '\0';
    return KIRA_TOML_OK;
}

static int sb_push_bytes(strbuf_t *sb, const char *src, size_t n) {
    int rc = sb_reserve(sb, n);
    if (rc != KIRA_TOML_OK) {
        return rc;
    }
    if (n > 0U) {
        memcpy(sb->data + sb->len, src, n);
        sb->len += n;
    }
    sb->data[sb->len] = '\0';
    return KIRA_TOML_OK;
}

static int sb_push_utf8(strbuf_t *sb, uint32_t cp) {
    char buf[4];
    size_t n = 0U;

    if (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
        return KIRA_TOML_ERR_ESCAPE;
    }
    if (cp <= 0x7FU) {
        buf[0] = (char)cp;
        n = 1U;
    } else if (cp <= 0x7FFU) {
        buf[0] = (char)(0xC0U | (cp >> 6));
        buf[1] = (char)(0x80U | (cp & 0x3FU));
        n = 2U;
    } else if (cp <= 0xFFFFU) {
        buf[0] = (char)(0xE0U | (cp >> 12));
        buf[1] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        buf[2] = (char)(0x80U | (cp & 0x3FU));
        n = 3U;
    } else {
        buf[0] = (char)(0xF0U | (cp >> 18));
        buf[1] = (char)(0x80U | ((cp >> 12) & 0x3FU));
        buf[2] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        buf[3] = (char)(0x80U | (cp & 0x3FU));
        n = 4U;
    }
    return sb_push_bytes(sb, buf, n);
}

/* Detach NUL-terminated buffer (always returns a heap-allocated string, even if empty). */
static char *sb_detach(strbuf_t *sb, size_t *out_len) {
    if (!sb->data) {
        char *empty = (char *)malloc(1U);
        if (!empty) {
            return NULL;
        }
        empty[0] = '\0';
        if (out_len) {
            *out_len = 0U;
        }
        return empty;
    }
    sb->data[sb->len] = '\0';
    if (out_len) {
        *out_len = sb->len;
    }
    char *res = sb->data;
    sb->data = NULL;
    sb->len  = 0U;
    sb->cap  = 0U;
    return res;
}

static char *dup_str(const char *s, size_t len) {
    char *p = (char *)malloc(len + 1U);
    if (!p) {
        return NULL;
    }
    if (len > 0U) {
        memcpy(p, s, len);
    }
    p[len] = '\0';
    return p;
}

/* ---- Character Classification ---- */

static bool is_ws(unsigned char c) {
    return (c == ' ' || c == '\t');
}

static bool is_bare_key_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9')
        || c == '_'
        || c == '-';
}

static bool is_disallowed_ctrl(unsigned char c) {
    /* Control chars 0x00..0x08, 0x0A..0x1F, 0x7F are disallowed inside strings/comments */
    return (c <= 0x08U) || (c >= 0x0AU && c <= 0x1FU) || (c == 0x7FU);
}

static bool is_unescaped_ctrl_octet(unsigned char c) {
    /* Unescaped control octets < 0x20 (except \t, \r, \n) and 0x7F (DEL) */
    return (c < 0x20U && c != '\t' && c != '\r' && c != '\n') || (c == 0x7FU);
}

static int hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

/* ---- Parser Context ---- */

typedef struct {
    const char        *src;
    size_t             len;
    size_t             pos;
    size_t             line;
    size_t             col;
    kira_toml_table_t *tbl;
} parser_t;

static int set_error(parser_t *p, int code, const char *msg) {
    p->tbl->err.code = code;
    p->tbl->err.line = p->line;
    p->tbl->err.col  = p->col;
    if (msg) {
        snprintf(p->tbl->err.msg, sizeof(p->tbl->err.msg), "%s", msg);
    } else {
        p->tbl->err.msg[0] = '\0';
    }
    return code;
}

static bool at_eof(const parser_t *p) {
    return p->pos >= p->len;
}

static unsigned char peek(const parser_t *p) {
    return (p->pos < p->len) ? (unsigned char)p->src[p->pos] : 0U;
}

static unsigned char peek_at(const parser_t *p, size_t offset) {
    return (p->pos + offset < p->len) ? (unsigned char)p->src[p->pos + offset] : 0U;
}

static unsigned char advance(parser_t *p) {
    unsigned char c = (unsigned char)p->src[p->pos++];
    if (c == '\n') {
        p->line++;
        p->col = 1U;
    } else {
        p->col++;
    }
    return c;
}

static void skip_ws(parser_t *p) {
    while (!at_eof(p) && is_ws(peek(p))) {
        advance(p);
    }
}

static int skip_comment(parser_t *p) {
    /* Assumes current char is '#' */
    advance(p);
    while (!at_eof(p)) {
        unsigned char c = peek(p);
        if (c == '\n') {
            break;
        }
        if (c == '\r') {
            if (peek_at(p, 1U) == '\n') {
                break;
            }
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "bare carriage return in comment");
        }
        if (is_disallowed_ctrl(c)) {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in comment");
        }
        advance(p);
    }
    return KIRA_TOML_OK;
}

static int expect_eol_or_eof(parser_t *p) {
    skip_ws(p);
    if (at_eof(p)) {
        return KIRA_TOML_OK;
    }
    unsigned char c = peek(p);
    if (c == '#') {
        int rc = skip_comment(p);
        if (rc != KIRA_TOML_OK) {
            return rc;
        }
        if (at_eof(p)) {
            return KIRA_TOML_OK;
        }
        c = peek(p);
    }
    if (c == '\n') {
        advance(p);
        return KIRA_TOML_OK;
    }
    if (c == '\r') {
        if (peek_at(p, 1U) == '\n') {
            advance(p);
            advance(p);
            return KIRA_TOML_OK;
        }
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "bare carriage return");
    }
    if (is_unescaped_ctrl_octet(c)) {
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "disallowed control character at end of line");
    }
    return set_error(p, KIRA_TOML_ERR_SYNTAX, "unexpected trailing characters");
}

/* ---- String Parsing ---- */

static int parse_hex_escape(parser_t *p, size_t digits, uint32_t *out_cp) {
    uint32_t cp = 0U;
    for (size_t i = 0U; i < digits; i++) {
        if (at_eof(p)) {
            return set_error(p, KIRA_TOML_ERR_ESCAPE, "truncated unicode escape");
        }
        int hv = hex_val(peek(p));
        if (hv < 0) {
            return set_error(p, KIRA_TOML_ERR_ESCAPE, "invalid hex digit in unicode escape");
        }
        advance(p);
        cp = (cp << 4) | (uint32_t)hv;
    }
    if (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
        return set_error(p, KIRA_TOML_ERR_ESCAPE, "invalid unicode scalar value");
    }
    *out_cp = cp;
    return KIRA_TOML_OK;
}

static int parse_basic_string(parser_t *p, strbuf_t *out, size_t max_len) {
    /* Current char is '"' */
    advance(p);
    while (!at_eof(p)) {
        unsigned char c = peek(p);
        if (c == '"') {
            advance(p);
            return KIRA_TOML_OK;
        }
        if (c == '\\') {
            advance(p);
            if (at_eof(p)) {
                return set_error(p, KIRA_TOML_ERR_ESCAPE, "unterminated escape sequence");
            }
            unsigned char esc = advance(p);
            int rc = KIRA_TOML_OK;
            switch (esc) {
                case '"':  rc = sb_push_char(out, '"');  break;
                case '\\': rc = sb_push_char(out, '\\'); break;
                case 'b':  rc = sb_push_char(out, '\b'); break;
                case 'f':  rc = sb_push_char(out, '\f'); break;
                case 'n':  rc = sb_push_char(out, '\n'); break;
                case 'r':  rc = sb_push_char(out, '\r'); break;
                case 't':  rc = sb_push_char(out, '\t'); break;
                case 'u': {
                    uint32_t cp = 0U;
                    rc = parse_hex_escape(p, 4U, &cp);
                    if (rc == KIRA_TOML_OK) {
                        rc = sb_push_utf8(out, cp);
                    }
                    break;
                }
                case 'U': {
                    uint32_t cp = 0U;
                    rc = parse_hex_escape(p, 8U, &cp);
                    if (rc == KIRA_TOML_OK) {
                        rc = sb_push_utf8(out, cp);
                    }
                    break;
                }
                default:
                    return set_error(p, KIRA_TOML_ERR_ESCAPE, "unknown escape sequence");
            }
            if (rc != KIRA_TOML_OK) {
                if (rc == KIRA_TOML_ERR_NOMEM) {
                    return set_error(p, rc, "out of memory");
                }
                return rc;
            }
            if (max_len > 0U && out->len > max_len) {
                return set_error(p, KIRA_TOML_ERR_DEPTH, "key segment exceeds maximum length");
            }
            continue;
        }
        if (c == '\n' || c == '\r') {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "unterminated string literal");
        }
        if (is_disallowed_ctrl(c)) {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in string");
        }
        if (max_len > 0U && out->len >= max_len) {
            return set_error(p, KIRA_TOML_ERR_DEPTH, "key segment exceeds maximum length");
        }
        advance(p);
        int rc = sb_push_char(out, (char)c);
        if (rc != KIRA_TOML_OK) {
            return set_error(p, rc, "out of memory");
        }
    }
    return set_error(p, KIRA_TOML_ERR_SYNTAX, "unterminated string literal");
}

static int parse_literal_string(parser_t *p, strbuf_t *out, size_t max_len) {
    /* Current char is '\'' */
    advance(p);
    while (!at_eof(p)) {
        unsigned char c = peek(p);
        if (c == '\'') {
            advance(p);
            return KIRA_TOML_OK;
        }
        if (c == '\n' || c == '\r') {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "unterminated literal string");
        }
        if (is_disallowed_ctrl(c)) {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in literal string");
        }
        if (max_len > 0U && out->len >= max_len) {
            return set_error(p, KIRA_TOML_ERR_DEPTH, "key segment exceeds maximum length");
        }
        advance(p);
        int rc = sb_push_char(out, (char)c);
        if (rc != KIRA_TOML_OK) {
            return set_error(p, rc, "out of memory");
        }
    }
    return set_error(p, KIRA_TOML_ERR_SYNTAX, "unterminated literal string");
}

/* ---- Key Parsing ---- */

static int parse_single_key(parser_t *p, strbuf_t *out) {
    if (at_eof(p)) {
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "expected key");
    }
    unsigned char c = peek(p);
    if (is_unescaped_ctrl_octet(c)) {
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in key");
    }
    if (c == '"') {
        return parse_basic_string(p, out, KIRA_TOML_MAX_KEY_LEN);
    }
    if (c == '\'') {
        return parse_literal_string(p, out, KIRA_TOML_MAX_KEY_LEN);
    }
    if (!is_bare_key_char(c)) {
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "invalid character in key");
    }
    while (!at_eof(p) && is_bare_key_char(peek(p))) {
        if (out->len >= KIRA_TOML_MAX_KEY_LEN) {
            return set_error(p, KIRA_TOML_ERR_DEPTH, "key segment exceeds maximum length");
        }
        int rc = sb_push_char(out, (char)advance(p));
        if (rc != KIRA_TOML_OK) {
            return set_error(p, rc, "out of memory");
        }
    }
    if (!at_eof(p) && is_unescaped_ctrl_octet(peek(p))) {
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in bare key");
    }
    return KIRA_TOML_OK;
}

/*
 * Parse a dotted key sequence (e.g. `a`, `a.b`, `"a.b".c`).
 * Outputs `prefix` (all segments before last, joined by '.', or empty if single segment)
 * and `last` (final segment).
 * If `join_all` is true, joins all segments into `last` (used for [section.sub] headers).
 * Enforces KIRA_TOML_MAX_KEY_DEPTH (including `base_depth`) and KIRA_TOML_MAX_PATH_LEN.
 */
static int parse_dotted_key(parser_t *p,
                            strbuf_t *prefix,
                            strbuf_t *last,
                            bool join_all,
                            size_t base_depth,
                            size_t *out_depth) {
    size_t depth = base_depth + 1U;
    if (depth > KIRA_TOML_MAX_KEY_DEPTH) {
        return set_error(p, KIRA_TOML_ERR_DEPTH, "dotted key nesting exceeds maximum depth");
    }

    strbuf_t seg;
    sb_init(&seg);

    int rc = parse_single_key(p, &seg);
    if (rc != KIRA_TOML_OK) {
        sb_free(&seg);
        return rc;
    }

    size_t total_len = seg.len;
    if (total_len > KIRA_TOML_MAX_PATH_LEN) {
        sb_free(&seg);
        return set_error(p, KIRA_TOML_ERR_DEPTH, "dotted key path exceeds maximum length");
    }

    if (join_all) {
        rc = sb_push_bytes(last, seg.data ? seg.data : "", seg.len);
        sb_free(&seg);
        if (rc != KIRA_TOML_OK) {
            return set_error(p, rc, "out of memory");
        }
    } else {
        *last = seg;
        sb_init(&seg);
    }

    for (;;) {
        skip_ws(p);
        if (!at_eof(p) && is_unescaped_ctrl_octet(peek(p))) {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in dotted key");
        }
        if (at_eof(p) || peek(p) != '.') {
            break;
        }
        advance(p); /* consume '.' */
        skip_ws(p);
        if (!at_eof(p) && is_unescaped_ctrl_octet(peek(p))) {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in dotted key");
        }

        depth++;
        if (depth > KIRA_TOML_MAX_KEY_DEPTH) {
            return set_error(p, KIRA_TOML_ERR_DEPTH, "dotted key nesting exceeds maximum depth");
        }

        sb_init(&seg);
        rc = parse_single_key(p, &seg);
        if (rc != KIRA_TOML_OK) {
            sb_free(&seg);
            return rc;
        }

        if (seg.len > KIRA_TOML_MAX_PATH_LEN
            || total_len + 1U + seg.len > KIRA_TOML_MAX_PATH_LEN) {
            sb_free(&seg);
            return set_error(p, KIRA_TOML_ERR_DEPTH, "dotted key path exceeds maximum length");
        }
        total_len += 1U + seg.len;

        if (join_all) {
            rc = sb_push_char(last, '.');
            if (rc == KIRA_TOML_OK) {
                rc = sb_push_bytes(last, seg.data ? seg.data : "", seg.len);
            }
            sb_free(&seg);
            if (rc != KIRA_TOML_OK) {
                return set_error(p, rc, "out of memory");
            }
        } else {
            if (prefix->len > 0U) {
                rc = sb_push_char(prefix, '.');
                if (rc != KIRA_TOML_OK) {
                    sb_free(&seg);
                    return set_error(p, rc, "out of memory");
                }
            }
            rc = sb_push_bytes(prefix, last->data ? last->data : "", last->len);
            if (rc != KIRA_TOML_OK) {
                sb_free(&seg);
                return set_error(p, rc, "out of memory");
            }
            sb_free(last);
            *last = seg;
            sb_init(&seg);
        }
    }
    if (out_depth) {
        *out_depth = depth - base_depth;
    }
    return KIRA_TOML_OK;
}

/* ---- Value Parsing ---- */

static bool is_val_delim(const parser_t *p) {
    if (at_eof(p)) return true;
    unsigned char c = peek(p);
    return is_ws(c) || c == '#' || c == '\n' || c == '\r';
}

static int parse_bool(parser_t *p, bool *out_val) {
    if (p->pos + 4U <= p->len && memcmp(p->src + p->pos, "true", 4U) == 0) {
        size_t saved = p->pos;
        p->pos += 4U;
        p->col += 4U;
        if (is_val_delim(p)) {
            *out_val = true;
            return KIRA_TOML_OK;
        }
        p->pos = saved;
        p->col -= 4U;
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "invalid token after 'true'");
    }
    if (p->pos + 5U <= p->len && memcmp(p->src + p->pos, "false", 5U) == 0) {
        size_t saved = p->pos;
        p->pos += 5U;
        p->col += 5U;
        if (is_val_delim(p)) {
            *out_val = false;
            return KIRA_TOML_OK;
        }
        p->pos = saved;
        p->col -= 5U;
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "invalid token after 'false'");
    }
    return set_error(p, KIRA_TOML_ERR_SYNTAX, "invalid boolean or unquoted string");
}

static int digit_for_base(unsigned char c, unsigned int base) {
    int v = -1;
    if (c >= '0' && c <= '9')      v = (int)(c - '0');
    else if (c >= 'a' && c <= 'f') v = (int)(c - 'a') + 10;
    else if (c >= 'A' && c <= 'F') v = (int)(c - 'A') + 10;
    if (v < 0 || (unsigned int)v >= base) {
        return -1;
    }
    return v;
}

static int parse_int64(parser_t *p, int64_t *out_val) {
    bool neg = false;
    bool has_sign = false;
    unsigned int base = 10U;

    unsigned char c = peek(p);
    if (c == '+' || c == '-') {
        neg = (c == '-');
        has_sign = true;
        advance(p);
        if (at_eof(p)) {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "sign without digits");
        }
        c = peek(p);
    }

    if (c == '0' && !has_sign && p->pos + 1U < p->len) {
        unsigned char nxt = peek_at(p, 1U);
        if (nxt == 'x') {
            base = 16U;
            advance(p);
            advance(p);
        } else if (nxt == 'o') {
            base = 8U;
            advance(p);
            advance(p);
        } else if (nxt == 'b') {
            base = 2U;
            advance(p);
            advance(p);
        }
    }

    if (at_eof(p)) {
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "missing integer digits");
    }

    /* Check leading zero rule for decimal integers */
    if (base == 10U && peek(p) == '0') {
        advance(p);
        if (!is_val_delim(p)) {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "leading zeros are not allowed in decimal integers");
        }
        *out_val = 0;
        return KIRA_TOML_OK;
    }

    /* First char after optional sign/prefix must be a valid digit (not '_') */
    int d = digit_for_base(peek(p), base);
    if (d < 0) {
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "invalid integer literal");
    }

    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    uint64_t acc = 0ULL;
    bool prev_underscore = false;

    while (!at_eof(p) && !is_val_delim(p)) {
        c = peek(p);
        if (c == '_') {
            if (prev_underscore) {
                return set_error(p, KIRA_TOML_ERR_SYNTAX, "consecutive underscores in integer");
            }
            prev_underscore = true;
            advance(p);
            continue;
        }
        d = digit_for_base(c, base);
        if (d < 0) {
            return set_error(p, KIRA_TOML_ERR_SYNTAX, "invalid character in integer literal");
        }
        prev_underscore = false;
        advance(p);

        uint64_t ud = (uint64_t)d;
        if (acc > (limit - ud) / (uint64_t)base) {
            return set_error(p, KIRA_TOML_ERR_OVERFLOW, "integer exceeds 64-bit signed range");
        }
        acc = acc * (uint64_t)base + ud;
    }

    if (prev_underscore) {
        return set_error(p, KIRA_TOML_ERR_SYNTAX, "trailing underscore in integer");
    }

    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1ULL) {
            *out_val = INT64_MIN;
        } else {
            *out_val = -(int64_t)acc;
        }
    } else {
        *out_val = (int64_t)acc;
    }
    return KIRA_TOML_OK;
}

/* ---- Table Management Helpers ---- */

static void free_entries_only(kira_toml_table_t *tbl) {
    if (tbl->entries) {
        for (size_t i = 0U; i < tbl->count; i++) {
            free(tbl->entries[i].section);
            free(tbl->entries[i].key);
            if (tbl->entries[i].type == KIRA_TOML_TYPE_STR) {
                free(tbl->entries[i].val.str.ptr);
            }
        }
        free(tbl->entries);
        tbl->entries = NULL;
    }
    tbl->count = 0U;
    tbl->cap   = 0U;

    if (tbl->sections) {
        for (size_t i = 0U; i < tbl->section_count; i++) {
            free(tbl->sections[i]);
        }
        free(tbl->sections);
        tbl->sections = NULL;
    }
    tbl->section_count = 0U;
    tbl->section_cap   = 0U;
}

static bool has_declared_section(const kira_toml_table_t *tbl, const char *sec) {
    for (size_t i = 0U; i < tbl->section_count; i++) {
        if (strcmp(tbl->sections[i], sec) == 0) {
            return true;
        }
    }
    return false;
}

static int add_declared_section(parser_t *p, const char *sec, size_t len) {
    if (has_declared_section(p->tbl, sec)) {
        return set_error(p, KIRA_TOML_ERR_DUPLICATE, "duplicate section header");
    }
    if (p->tbl->section_count == p->tbl->section_cap) {
        size_t new_cap = (p->tbl->section_cap == 0U) ? 8U : p->tbl->section_cap * 2U;
        char **ns = (char **)realloc(p->tbl->sections, new_cap * sizeof(char *));
        if (!ns) {
            return set_error(p, KIRA_TOML_ERR_NOMEM, "out of memory");
        }
        p->tbl->sections    = ns;
        p->tbl->section_cap = new_cap;
    }
    char *copy = dup_str(sec, len);
    if (!copy) {
        return set_error(p, KIRA_TOML_ERR_NOMEM, "out of memory");
    }
    p->tbl->sections[p->tbl->section_count++] = copy;
    return KIRA_TOML_OK;
}

static int add_entry(parser_t *p, const kira_toml_entry_t *entry) {
    if (kira_toml_find(p->tbl, entry->section, entry->key) != NULL) {
        return set_error(p, KIRA_TOML_ERR_DUPLICATE, "duplicate key in section");
    }
    if (p->tbl->count == p->tbl->cap) {
        size_t new_cap = (p->tbl->cap == 0U) ? 16U : p->tbl->cap * 2U;
        kira_toml_entry_t *ne = (kira_toml_entry_t *)realloc(
            p->tbl->entries, new_cap * sizeof(kira_toml_entry_t));
        if (!ne) {
            return set_error(p, KIRA_TOML_ERR_NOMEM, "out of memory");
        }
        p->tbl->entries = ne;
        p->tbl->cap     = new_cap;
    }
    p->tbl->entries[p->tbl->count++] = *entry;
    return KIRA_TOML_OK;
}

/* ---- Public Lifecycle & Parsing API ---- */

void kira_toml_init(kira_toml_table_t *tbl) {
    if (!tbl) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

void kira_toml_free(kira_toml_table_t *tbl) {
    if (!tbl) {
        return;
    }
    free_entries_only(tbl);
    memset(&tbl->err, 0, sizeof(tbl->err));
}

int kira_toml_parse(kira_toml_table_t *tbl, const char *src, size_t len) {
    if (!tbl || (!src && len > 0U)) {
        return KIRA_TOML_ERR_ARGS;
    }

    free_entries_only(tbl);
    memset(&tbl->err, 0, sizeof(tbl->err));

    parser_t p;
    p.src  = src ? src : "";
    p.len  = len;
    p.pos  = 0U;
    p.line = 1U;
    p.col  = 1U;
    p.tbl  = tbl;

    /* Reject embedded NUL bytes anywhere in buffer */
    {
        size_t scan_line = 1U;
        size_t scan_col  = 1U;
        for (size_t i = 0U; i < len; i++) {
            if (src[i] == '\0') {
                p.pos  = i;
                p.line = scan_line;
                p.col  = scan_col;
                return set_error(&p, KIRA_TOML_ERR_SYNTAX, "embedded NUL byte in TOML input");
            }
            if (src[i] == '\n') {
                scan_line++;
                scan_col = 1U;
            } else {
                scan_col++;
            }
        }
    }

    /* Skip optional UTF-8 BOM */
    if (len >= 3U
        && (unsigned char)src[0] == 0xEFU
        && (unsigned char)src[1] == 0xBBU
        && (unsigned char)src[2] == 0xBFU) {
        p.pos = 3U;
    }

    char *cur_section = dup_str("", 0U);
    if (!cur_section) {
        return set_error(&p, KIRA_TOML_ERR_NOMEM, "out of memory");
    }
    size_t cur_section_depth = 0U;

    int rc = KIRA_TOML_OK;

    while (!at_eof(&p)) {
        skip_ws(&p);
        if (at_eof(&p)) {
            break;
        }

        unsigned char c = peek(&p);
        if (c == '\n') {
            advance(&p);
            continue;
        }
        if (c == '\r') {
            if (peek_at(&p, 1U) == '\n') {
                advance(&p);
                advance(&p);
                continue;
            }
            rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "bare carriage return");
            break;
        }
        if (c == '#') {
            rc = skip_comment(&p);
            if (rc != KIRA_TOML_OK) {
                break;
            }
            if (!at_eof(&p)) {
                if (peek(&p) == '\r') {
                    advance(&p);
                }
                if (!at_eof(&p) && peek(&p) == '\n') {
                    advance(&p);
                }
            }
            continue;
        }

        if (is_unescaped_ctrl_octet(c)) {
            rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in TOML input");
            break;
        }

        /* Section header: [section] or [section.sub] */
        if (c == '[') {
            advance(&p);
            skip_ws(&p);
            if (!at_eof(&p) && is_unescaped_ctrl_octet(peek(&p))) {
                rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in section header");
                break;
            }
            if (!at_eof(&p) && peek(&p) == '[') {
                rc = set_error(&p, KIRA_TOML_ERR_DEPTH, "nested section brackets exceed maximum depth");
                break;
            }
            if (at_eof(&p) || peek(&p) == ']') {
                rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "empty section header");
                break;
            }

            strbuf_t sec_buf;
            sb_init(&sec_buf);
            size_t sec_depth = 0U;
            rc = parse_dotted_key(&p, NULL, &sec_buf, true, 0U, &sec_depth);
            if (rc != KIRA_TOML_OK) {
                sb_free(&sec_buf);
                break;
            }

            skip_ws(&p);
            if (!at_eof(&p) && is_unescaped_ctrl_octet(peek(&p))) {
                sb_free(&sec_buf);
                rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in section header");
                break;
            }
            if (!at_eof(&p) && peek(&p) == '[') {
                sb_free(&sec_buf);
                rc = set_error(&p, KIRA_TOML_ERR_DEPTH, "nested bracket in section header");
                break;
            }
            if (at_eof(&p) || peek(&p) != ']') {
                sb_free(&sec_buf);
                rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "unterminated section header (expected ']')");
                break;
            }
            advance(&p); /* consume ']' */

            rc = expect_eol_or_eof(&p);
            if (rc != KIRA_TOML_OK) {
                sb_free(&sec_buf);
                break;
            }

            size_t sec_len = 0U;
            char *sec_name = sb_detach(&sec_buf, &sec_len);
            if (!sec_name) {
                rc = set_error(&p, KIRA_TOML_ERR_NOMEM, "out of memory");
                break;
            }

            rc = add_declared_section(&p, sec_name, sec_len);
            if (rc != KIRA_TOML_OK) {
                free(sec_name);
                break;
            }

            free(cur_section);
            cur_section = sec_name;
            cur_section_depth = sec_depth;
            continue;
        }

        /* Key = Value statement */
        strbuf_t key_prefix, key_name;
        sb_init(&key_prefix);
        sb_init(&key_name);

        rc = parse_dotted_key(&p, &key_prefix, &key_name, false, cur_section_depth, NULL);
        if (rc != KIRA_TOML_OK) {
            sb_free(&key_prefix);
            sb_free(&key_name);
            break;
        }

        skip_ws(&p);
        if (!at_eof(&p) && is_unescaped_ctrl_octet(peek(&p))) {
            sb_free(&key_prefix);
            sb_free(&key_name);
            rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "disallowed control character in key");
            break;
        }
        if (at_eof(&p) || peek(&p) != '=') {
            sb_free(&key_prefix);
            sb_free(&key_name);
            rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "expected '=' after key");
            break;
        }
        advance(&p); /* consume '=' */
        skip_ws(&p);

        if (at_eof(&p) || peek(&p) == '\n' || peek(&p) == '\r' || peek(&p) == '#') {
            sb_free(&key_prefix);
            sb_free(&key_name);
            rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "missing value after '='");
            break;
        }

        /* Compute effective section = cur_section (+ "." + key_prefix if dotted key) */
        strbuf_t full_sec;
        sb_init(&full_sec);
        size_t cur_sec_len = strlen(cur_section);
        if (cur_sec_len > 0U) {
            rc = sb_push_bytes(&full_sec, cur_section, cur_sec_len);
        }
        if (rc == KIRA_TOML_OK && key_prefix.len > 0U) {
            if (full_sec.len > 0U) {
                rc = sb_push_char(&full_sec, '.');
            }
            if (rc == KIRA_TOML_OK) {
                rc = sb_push_bytes(&full_sec, key_prefix.data, key_prefix.len);
            }
        }
        sb_free(&key_prefix);
        if (rc != KIRA_TOML_OK) {
            sb_free(&full_sec);
            sb_free(&key_name);
            rc = set_error(&p, rc, "out of memory");
            break;
        }
        if (full_sec.len > KIRA_TOML_MAX_PATH_LEN
            || key_name.len > KIRA_TOML_MAX_PATH_LEN
            || full_sec.len + (full_sec.len > 0U ? 1U : 0U) + key_name.len > KIRA_TOML_MAX_PATH_LEN) {
            sb_free(&full_sec);
            sb_free(&key_name);
            rc = set_error(&p, KIRA_TOML_ERR_DEPTH, "full key path exceeds maximum length");
            break;
        }

        kira_toml_entry_t entry;
        memset(&entry, 0, sizeof(entry));

        unsigned char vc = peek(&p);
        if (vc == '"') {
            strbuf_t val_buf;
            sb_init(&val_buf);
            rc = parse_basic_string(&p, &val_buf, 0U);
            if (rc == KIRA_TOML_OK) {
                entry.type = KIRA_TOML_TYPE_STR;
                entry.val.str.ptr = sb_detach(&val_buf, &entry.val.str.len);
                if (!entry.val.str.ptr) {
                    rc = set_error(&p, KIRA_TOML_ERR_NOMEM, "out of memory");
                }
            } else {
                sb_free(&val_buf);
            }
        } else if (vc == '\'') {
            strbuf_t val_buf;
            sb_init(&val_buf);
            rc = parse_literal_string(&p, &val_buf, 0U);
            if (rc == KIRA_TOML_OK) {
                entry.type = KIRA_TOML_TYPE_STR;
                entry.val.str.ptr = sb_detach(&val_buf, &entry.val.str.len);
                if (!entry.val.str.ptr) {
                    rc = set_error(&p, KIRA_TOML_ERR_NOMEM, "out of memory");
                }
            } else {
                sb_free(&val_buf);
            }
        } else if (vc == 't' || vc == 'f') {
            bool bval = false;
            rc = parse_bool(&p, &bval);
            if (rc == KIRA_TOML_OK) {
                entry.type        = KIRA_TOML_TYPE_BOOL;
                entry.val.boolean = bval;
            }
        } else if (vc == '+' || vc == '-' || (vc >= '0' && vc <= '9')) {
            int64_t ival = 0;
            rc = parse_int64(&p, &ival);
            if (rc == KIRA_TOML_OK) {
                entry.type    = KIRA_TOML_TYPE_I64;
                entry.val.i64 = ival;
            }
        } else {
            rc = set_error(&p, KIRA_TOML_ERR_SYNTAX, "unsupported or invalid value");
        }

        if (rc == KIRA_TOML_OK) {
            rc = expect_eol_or_eof(&p);
        }

        if (rc != KIRA_TOML_OK) {
            sb_free(&full_sec);
            sb_free(&key_name);
            if (entry.type == KIRA_TOML_TYPE_STR) {
                free(entry.val.str.ptr);
            }
            break;
        }

        entry.section = sb_detach(&full_sec, NULL);
        entry.key     = sb_detach(&key_name, NULL);
        if (!entry.section || !entry.key) {
            free(entry.section);
            free(entry.key);
            if (entry.type == KIRA_TOML_TYPE_STR) {
                free(entry.val.str.ptr);
            }
            rc = set_error(&p, KIRA_TOML_ERR_NOMEM, "out of memory");
            break;
        }

        rc = add_entry(&p, &entry);
        if (rc != KIRA_TOML_OK) {
            free(entry.section);
            free(entry.key);
            if (entry.type == KIRA_TOML_TYPE_STR) {
                free(entry.val.str.ptr);
            }
            break;
        }
    }

    free(cur_section);

    if (rc != KIRA_TOML_OK) {
        free_entries_only(tbl);
    }
    return rc;
}

int kira_toml_parse_str(kira_toml_table_t *tbl, const char *src) {
    if (!tbl || !src) {
        return KIRA_TOML_ERR_ARGS;
    }
    return kira_toml_parse(tbl, src, strlen(src));
}

static int parse_file_internal(kira_toml_table_t *tbl,
                               const char *path,
                               int *out_open_errno) {
    if (out_open_errno) {
        *out_open_errno = 0;
    }
    if (!tbl || !path) {
        return KIRA_TOML_ERR_ARGS;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int saved_errno = errno;
        if (out_open_errno) {
            *out_open_errno = saved_errno;
        }
        free_entries_only(tbl);
        tbl->err.code = KIRA_TOML_ERR_IO;
        tbl->err.line = 0U;
        tbl->err.col  = 0U;
        snprintf(tbl->err.msg, sizeof(tbl->err.msg),
                 (saved_errno == ELOOP) ? "refusing to follow symlink" : "failed to open file");
        return KIRA_TOML_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        free_entries_only(tbl);
        tbl->err.code = KIRA_TOML_ERR_IO;
        tbl->err.line = 0U;
        tbl->err.col  = 0U;
        snprintf(tbl->err.msg, sizeof(tbl->err.msg), "not a regular file");
        return KIRA_TOML_ERR_IO;
    }

    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)KIRA_TOML_MAX_FILE_BYTES) {
        close(fd);
        free_entries_only(tbl);
        tbl->err.code = KIRA_TOML_ERR_IO;
        tbl->err.line = 0U;
        tbl->err.col  = 0U;
        snprintf(tbl->err.msg, sizeof(tbl->err.msg), "file exceeds KIRA_TOML_MAX_FILE_BYTES limit");
        return KIRA_TOML_ERR_IO;
    }

    strbuf_t content;
    sb_init(&content);
    char chunk[4096];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            sb_free(&content);
            free_entries_only(tbl);
            tbl->err.code = KIRA_TOML_ERR_IO;
            tbl->err.line = 0U;
            tbl->err.col  = 0U;
            snprintf(tbl->err.msg, sizeof(tbl->err.msg), "I/O error reading file");
            return KIRA_TOML_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        if ((size_t)n > (size_t)KIRA_TOML_MAX_FILE_BYTES - content.len) {
            close(fd);
            sb_free(&content);
            free_entries_only(tbl);
            tbl->err.code = KIRA_TOML_ERR_IO;
            tbl->err.line = 0U;
            tbl->err.col  = 0U;
            snprintf(tbl->err.msg, sizeof(tbl->err.msg), "file exceeds KIRA_TOML_MAX_FILE_BYTES limit");
            return KIRA_TOML_ERR_IO;
        }
        int rc = sb_push_bytes(&content, chunk, (size_t)n);
        if (rc != KIRA_TOML_OK) {
            close(fd);
            sb_free(&content);
            free_entries_only(tbl);
            tbl->err.code = KIRA_TOML_ERR_NOMEM;
            tbl->err.line = 0U;
            tbl->err.col  = 0U;
            snprintf(tbl->err.msg, sizeof(tbl->err.msg), "out of memory reading file");
            return KIRA_TOML_ERR_NOMEM;
        }
    }
    close(fd);

    int rc = kira_toml_parse(tbl, content.data ? content.data : "", content.len);
    sb_free(&content);
    return rc;
}

int kira_toml_parse_file(kira_toml_table_t *tbl, const char *path) {
    return parse_file_internal(tbl, path, NULL);
}

static kira_toml_entry_t *find_entry_mut(kira_toml_table_t *tbl,
                                         const char *section,
                                         const char *key) {
    if (!tbl || !key) {
        return NULL;
    }
    const char *sec = section ? section : "";
    for (size_t i = 0U; i < tbl->count; i++) {
        if (strcmp(tbl->entries[i].section, sec) == 0
            && strcmp(tbl->entries[i].key, key) == 0) {
            return &tbl->entries[i];
        }
    }
    return NULL;
}

int kira_toml_load_layered(kira_toml_table_t *out,
                           const char *lower_path,
                           const char *upper_path) {
    if (!out || !lower_path) {
        return KIRA_TOML_ERR_ARGS;
    }

    int rc = parse_file_internal(out, lower_path, NULL);
    if (rc != KIRA_TOML_OK) {
        return rc;
    }
    if (!upper_path) {
        return KIRA_TOML_OK;
    }

    kira_toml_table_t upper;
    kira_toml_init(&upper);
    int open_errno = 0;
    rc = parse_file_internal(&upper, upper_path, &open_errno);
    if (rc != KIRA_TOML_OK) {
        if (rc == KIRA_TOML_ERR_IO && open_errno == ENOENT) {
            kira_toml_free(&upper);
            return KIRA_TOML_OK;
        }
        out->err = upper.err;
        kira_toml_free(&upper);
        free_entries_only(out);
        return rc;
    }

    /* Pre-reserve capacity for new entries and sections so merge cannot fail mid-way */
    size_t new_entries = 0U;
    for (size_t i = 0U; i < upper.count; i++) {
        if (!find_entry_mut(out, upper.entries[i].section, upper.entries[i].key)) {
            new_entries++;
        }
    }
    if (new_entries > SIZE_MAX - out->count) {
        kira_toml_free(&upper);
        free_entries_only(out);
        out->err.code = KIRA_TOML_ERR_NOMEM;
        out->err.line = 0U;
        out->err.col  = 0U;
        snprintf(out->err.msg, sizeof(out->err.msg), "out of memory merging layered config");
        return KIRA_TOML_ERR_NOMEM;
    }
    if (out->count + new_entries > out->cap) {
        size_t new_cap = (out->cap == 0U) ? 16U : out->cap;
        size_t needed  = out->count + new_entries;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2U) {
                new_cap = needed;
                break;
            }
            new_cap *= 2U;
        }
        if (new_cap > SIZE_MAX / sizeof(kira_toml_entry_t)) {
            kira_toml_free(&upper);
            free_entries_only(out);
            out->err.code = KIRA_TOML_ERR_NOMEM;
            out->err.line = 0U;
            out->err.col  = 0U;
            snprintf(out->err.msg, sizeof(out->err.msg), "out of memory merging layered config");
            return KIRA_TOML_ERR_NOMEM;
        }
        kira_toml_entry_t *ne = (kira_toml_entry_t *)realloc(
            out->entries, new_cap * sizeof(kira_toml_entry_t));
        if (!ne) {
            kira_toml_free(&upper);
            free_entries_only(out);
            out->err.code = KIRA_TOML_ERR_NOMEM;
            out->err.line = 0U;
            out->err.col  = 0U;
            snprintf(out->err.msg, sizeof(out->err.msg), "out of memory merging layered config");
            return KIRA_TOML_ERR_NOMEM;
        }
        out->entries = ne;
        out->cap     = new_cap;
    }

    size_t new_sections = 0U;
    for (size_t i = 0U; i < upper.section_count; i++) {
        if (!has_declared_section(out, upper.sections[i])) {
            new_sections++;
        }
    }
    if (new_sections > SIZE_MAX - out->section_count) {
        kira_toml_free(&upper);
        free_entries_only(out);
        out->err.code = KIRA_TOML_ERR_NOMEM;
        out->err.line = 0U;
        out->err.col  = 0U;
        snprintf(out->err.msg, sizeof(out->err.msg), "out of memory merging layered config");
        return KIRA_TOML_ERR_NOMEM;
    }
    if (out->section_count + new_sections > out->section_cap) {
        size_t new_cap = (out->section_cap == 0U) ? 8U : out->section_cap;
        size_t needed  = out->section_count + new_sections;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2U) {
                new_cap = needed;
                break;
            }
            new_cap *= 2U;
        }
        if (new_cap > SIZE_MAX / sizeof(char *)) {
            kira_toml_free(&upper);
            free_entries_only(out);
            out->err.code = KIRA_TOML_ERR_NOMEM;
            out->err.line = 0U;
            out->err.col  = 0U;
            snprintf(out->err.msg, sizeof(out->err.msg), "out of memory merging layered config");
            return KIRA_TOML_ERR_NOMEM;
        }
        char **ns = (char **)realloc(out->sections, new_cap * sizeof(char *));
        if (!ns) {
            kira_toml_free(&upper);
            free_entries_only(out);
            out->err.code = KIRA_TOML_ERR_NOMEM;
            out->err.line = 0U;
            out->err.col  = 0U;
            snprintf(out->err.msg, sizeof(out->err.msg), "out of memory merging layered config");
            return KIRA_TOML_ERR_NOMEM;
        }
        out->sections    = ns;
        out->section_cap = new_cap;
    }

    /* Apply overrides and append new keys by transferring ownership from `upper` */
    for (size_t i = 0U; i < upper.count; i++) {
        kira_toml_entry_t *ue  = &upper.entries[i];
        kira_toml_entry_t *dst = find_entry_mut(out, ue->section, ue->key);
        if (dst) {
            if (dst->type == KIRA_TOML_TYPE_STR) {
                free(dst->val.str.ptr);
            }
            dst->type = ue->type;
            dst->val  = ue->val;
            if (ue->type == KIRA_TOML_TYPE_STR) {
                ue->val.str.ptr = NULL;
                ue->val.str.len = 0U;
            }
        } else {
            out->entries[out->count++] = *ue;
            ue->section = NULL;
            ue->key     = NULL;
            ue->type    = (kira_toml_type_t)0;
            ue->val.str.ptr = NULL;
            ue->val.str.len = 0U;
        }
    }

    for (size_t i = 0U; i < upper.section_count; i++) {
        if (!has_declared_section(out, upper.sections[i])) {
            out->sections[out->section_count++] = upper.sections[i];
            upper.sections[i] = NULL;
        }
    }

    kira_toml_free(&upper);
    return KIRA_TOML_OK;
}

/* ---- Query API ---- */

const kira_toml_entry_t *kira_toml_find(const kira_toml_table_t *tbl,
                                        const char *section,
                                        const char *key) {
    if (!tbl || !key) {
        return NULL;
    }
    const char *sec = section ? section : "";
    for (size_t i = 0U; i < tbl->count; i++) {
        if (strcmp(tbl->entries[i].section, sec) == 0
            && strcmp(tbl->entries[i].key, key) == 0) {
            return &tbl->entries[i];
        }
    }
    return NULL;
}

bool kira_toml_has_key(const kira_toml_table_t *tbl,
                       const char *section,
                       const char *key) {
    return kira_toml_find(tbl, section, key) != NULL;
}

int kira_toml_get_str(const kira_toml_table_t *tbl,
                      const char *section,
                      const char *key,
                      const char **out_val) {
    if (!tbl || !key || !out_val) {
        return KIRA_TOML_ERR_ARGS;
    }
    const kira_toml_entry_t *e = kira_toml_find(tbl, section, key);
    if (!e) {
        return KIRA_TOML_ERR_NOT_FOUND;
    }
    if (e->type != KIRA_TOML_TYPE_STR) {
        return KIRA_TOML_ERR_TYPE;
    }
    *out_val = e->val.str.ptr;
    return KIRA_TOML_OK;
}

int kira_toml_get_i64(const kira_toml_table_t *tbl,
                      const char *section,
                      const char *key,
                      int64_t *out_val) {
    if (!tbl || !key || !out_val) {
        return KIRA_TOML_ERR_ARGS;
    }
    const kira_toml_entry_t *e = kira_toml_find(tbl, section, key);
    if (!e) {
        return KIRA_TOML_ERR_NOT_FOUND;
    }
    if (e->type != KIRA_TOML_TYPE_I64) {
        return KIRA_TOML_ERR_TYPE;
    }
    *out_val = e->val.i64;
    return KIRA_TOML_OK;
}

int kira_toml_get_bool(const kira_toml_table_t *tbl,
                       const char *section,
                       const char *key,
                       bool *out_val) {
    if (!tbl || !key || !out_val) {
        return KIRA_TOML_ERR_ARGS;
    }
    const kira_toml_entry_t *e = kira_toml_find(tbl, section, key);
    if (!e) {
        return KIRA_TOML_ERR_NOT_FOUND;
    }
    if (e->type != KIRA_TOML_TYPE_BOOL) {
        return KIRA_TOML_ERR_TYPE;
    }
    *out_val = e->val.boolean;
    return KIRA_TOML_OK;
}

size_t kira_toml_count(const kira_toml_table_t *tbl) {
    return tbl ? tbl->count : 0U;
}

const kira_toml_entry_t *kira_toml_entry_at(const kira_toml_table_t *tbl,
                                            size_t idx) {
    if (!tbl || idx >= tbl->count) {
        return NULL;
    }
    return &tbl->entries[idx];
}

const char *kira_toml_strerror(int code) {
    switch (code) {
        case KIRA_TOML_OK:            return "ok";
        case KIRA_TOML_ERR_ARGS:      return "invalid arguments";
        case KIRA_TOML_ERR_NOMEM:     return "out of memory";
        case KIRA_TOML_ERR_SYNTAX:    return "syntax error";
        case KIRA_TOML_ERR_ESCAPE:    return "invalid escape sequence";
        case KIRA_TOML_ERR_OVERFLOW:  return "integer overflow";
        case KIRA_TOML_ERR_DUPLICATE: return "duplicate key or section";
        case KIRA_TOML_ERR_NOT_FOUND: return "key not found";
        case KIRA_TOML_ERR_TYPE:      return "type mismatch";
        case KIRA_TOML_ERR_IO:        return "I/O error";
        case KIRA_TOML_ERR_DEPTH:     return "nesting depth or key length limit exceeded";
        default:                      return "unknown error";
    }
}
