#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_md.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_MD_MAX_INLINE_DEPTH 16U
#define KIRA_MD_MAX_DELIM_SCAN   4096U

/* =========================================================================
 * Internal dynamic byte buffer
 * ========================================================================= */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} md_strbuf_t;

static void sb_init(md_strbuf_t *sb) {
    sb->data = NULL;
    sb->len  = 0;
    sb->cap  = 0;
}

static void sb_free(md_strbuf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len  = 0;
    sb->cap  = 0;
}

static int sb_reserve(md_strbuf_t *sb, size_t extra) {
    if (extra > SIZE_MAX - 1U || sb->len > SIZE_MAX - 1U - extra) {
        return KIRA_MD_ERR_NOMEM;
    }
    size_t needed = sb->len + extra + 1U;
    if (needed <= sb->cap) {
        return KIRA_MD_OK;
    }
    size_t new_cap = sb->cap ? sb->cap : 64U;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            return KIRA_MD_ERR_NOMEM;
        }
        new_cap *= 2U;
    }
    char *p = (char *)realloc(sb->data, new_cap);
    if (!p) {
        return KIRA_MD_ERR_NOMEM;
    }
    sb->data = p;
    sb->cap  = new_cap;
    return KIRA_MD_OK;
}

static int sb_append_mem(md_strbuf_t *sb, const char *s, size_t n) {
    int rc = sb_reserve(sb, n);
    if (rc != KIRA_MD_OK) {
        return rc;
    }
    if (n > 0) {
        memcpy(sb->data + sb->len, s, n);
        sb->len += n;
    }
    sb->data[sb->len] = '\0';
    return KIRA_MD_OK;
}

static int sb_append_char(md_strbuf_t *sb, char c) {
    return sb_append_mem(sb, &c, 1U);
}

static int sb_ensure_nul(md_strbuf_t *sb) {
    int rc = sb_reserve(sb, 0U);
    if (rc != KIRA_MD_OK) {
        return rc;
    }
    sb->data[sb->len] = '\0';
    return KIRA_MD_OK;
}

static bool md_is_disallowed_ctrl(unsigned char c) {
    return (c < 0x20U && c != (unsigned char)'\t' && c != (unsigned char)'\n') ||
           c == 0x7FU;
}

static int sb_append_sanitized(md_strbuf_t *sb, const char *s, size_t n) {
    if (n == 0U) {
        return sb_ensure_nul(sb);
    }
    int rc = sb_reserve(sb, n);
    if (rc != KIRA_MD_OK) {
        return rc;
    }
    for (size_t i = 0U; i < n; i++) {
        unsigned char u = (unsigned char)s[i];
        if (!md_is_disallowed_ctrl(u)) {
            sb->data[sb->len++] = (char)u;
        }
    }
    sb->data[sb->len] = '\0';
    return KIRA_MD_OK;
}

/* =========================================================================
 * UTF-8 & character classification helpers
 * ========================================================================= */

static bool md_is_space(char c) {
    return c == ' ' || c == '\t';
}

static bool md_is_word_char(char c) {
    unsigned char u = (unsigned char)c;
    return (u >= 'a' && u <= 'z') ||
           (u >= 'A' && u <= 'Z') ||
           (u >= '0' && u <= '9');
}

/* Return byte length of the UTF-8 character starting at s[0] (clamped to max_len) */
static size_t md_utf8_char_len(const char *s, size_t max_len) {
    if (max_len == 0U) {
        return 0U;
    }
    unsigned char b0 = (unsigned char)s[0];
    size_t need = 1U;
    if ((b0 & 0x80U) == 0x00U) {
        need = 1U;
    } else if ((b0 & 0xE0U) == 0xC0U) {
        need = 2U;
    } else if ((b0 & 0xF0U) == 0xE0U) {
        need = 3U;
    } else if ((b0 & 0xF8U) == 0xF0U) {
        need = 4U;
    } else {
        return 1U;
    }
    if (need > max_len) {
        return max_len;
    }
    /* Verify continuation bytes; if malformed, advance 1 byte */
    for (size_t i = 1U; i < need; i++) {
        if (((unsigned char)s[i] & 0xC0U) != 0x80U) {
            return 1U;
        }
    }
    return need;
}

size_t kira_md_utf8_cols(const char *s, size_t len) {
    if (!s || len == 0U) {
        return 0U;
    }
    size_t cols = 0U;
    size_t i = 0U;
    while (i < len) {
        size_t clen = md_utf8_char_len(s + i, len - i);
        i += clen ? clen : 1U;
        cols++;
    }
    return cols;
}

/* =========================================================================
 * Inline Markdown parser
 * ========================================================================= */

typedef struct {
    kira_md_span_t *items;
    size_t          count;
    size_t          cap;
} md_span_vec_t;

static void sv_init(md_span_vec_t *sv) {
    sv->items = NULL;
    sv->count = 0U;
    sv->cap   = 0U;
}

static void sv_free(md_span_vec_t *sv) {
    free(sv->items);
    sv->items = NULL;
    sv->count = 0U;
    sv->cap   = 0U;
}

static int sv_push(md_span_vec_t *sv, size_t start, size_t length, uint8_t style) {
    if (length == 0U || style == KIRA_MD_STYLE_NONE) {
        return KIRA_MD_OK;
    }
    if (sv->count == sv->cap) {
        if (sv->cap > SIZE_MAX / 2U) {
            return KIRA_MD_ERR_NOMEM;
        }
        size_t new_cap = sv->cap ? sv->cap * 2U : 8U;
        if (new_cap > SIZE_MAX / sizeof(kira_md_span_t)) {
            return KIRA_MD_ERR_NOMEM;
        }
        kira_md_span_t *p = (kira_md_span_t *)realloc(
            sv->items, new_cap * sizeof(kira_md_span_t));
        if (!p) {
            return KIRA_MD_ERR_NOMEM;
        }
        sv->items = p;
        sv->cap   = new_cap;
    }
    sv->items[sv->count].start  = start;
    sv->items[sv->count].length = length;
    sv->items[sv->count].style  = style;
    sv->count++;
    return KIRA_MD_OK;
}

static bool find_closing_delim(const char *s,
                               size_t len,
                               size_t from,
                               const char *delim,
                               size_t dlen,
                               size_t *out_pos) {
    if (from >= len || dlen == 0U || len - from < dlen) {
        return false;
    }
    size_t max_scan = (KIRA_MD_MAX_DELIM_SCAN >= dlen) ? KIRA_MD_MAX_DELIM_SCAN : dlen;
    size_t limit = (len - from > max_scan) ? (from + max_scan) : len;
    for (size_t i = from; i <= limit - dlen; i++) {
        if (s[i] == '\\' && i + 1U < limit) {
            i++;
            continue;
        }
        if (memcmp(s + i, delim, dlen) == 0) {
            /* Single-char '_' should not close in the middle of a word */
            if (dlen == 1U && delim[0] == '_' &&
                i + 1U < len && md_is_word_char(s[i + 1U])) {
                continue;
            }
            if (i > from) {
                *out_pos = i;
                return true;
            }
        }
    }
    return false;
}

static bool md_ascii_tolower_eq(char a, char b) {
    if (a >= 'A' && a <= 'Z') {
        a = (char)(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
        b = (char)(b - 'A' + 'a');
    }
    return a == b;
}

static bool md_is_allowed_link_url(const char *url, size_t len) {
    if (!url || len == 0U) {
        return false;
    }
    size_t s = 0U;
    while (s < len && (url[s] == ' ' || url[s] == '\t')) {
        s++;
    }
    size_t e = len;
    while (e > s && (url[e - 1U] == ' ' || url[e - 1U] == '\t')) {
        e--;
    }
    size_t n = e - s;
    const char *p = url + s;
    for (size_t i = 0U; i < n; i++) {
        unsigned char u = (unsigned char)p[i];
        if (u <= 0x20U || u == 0x7FU) {
            return false;
        }
    }
    static const char k_https[] = "https://";
    static const char k_http[]  = "http://";
    bool ok = false;
    if (n > 8U) {
        ok = true;
        for (size_t i = 0U; i < 8U; i++) {
            if (!md_ascii_tolower_eq(p[i], k_https[i])) {
                ok = false;
                break;
            }
        }
    }
    if (!ok && n > 7U) {
        ok = true;
        for (size_t i = 0U; i < 7U; i++) {
            if (!md_ascii_tolower_eq(p[i], k_http[i])) {
                ok = false;
                break;
            }
        }
    }
    return ok;
}

static int parse_inline_rec(const char *src,
                            size_t len,
                            uint8_t active_style,
                            unsigned depth,
                            bool strict_links,
                            md_strbuf_t *out_text,
                            md_span_vec_t *out_spans) {
    if (depth >= KIRA_MD_MAX_INLINE_DEPTH) {
        size_t start = out_text->len;
        int rc = sb_append_sanitized(out_text, src, len);
        if (rc != KIRA_MD_OK) {
            return rc;
        }
        size_t added = out_text->len - start;
        if (added > 0U && active_style != KIRA_MD_STYLE_NONE) {
            if (out_spans->count > 0U &&
                out_spans->items[out_spans->count - 1U].style == active_style &&
                out_spans->items[out_spans->count - 1U].start +
                out_spans->items[out_spans->count - 1U].length == start) {
                out_spans->items[out_spans->count - 1U].length += added;
            } else {
                rc = sv_push(out_spans, start, added, active_style);
                if (rc != KIRA_MD_OK) {
                    return rc;
                }
            }
        }
        return sb_ensure_nul(out_text);
    }

    size_t i = 0U;
    while (i < len) {
        /* Strip disallowed C0 control bytes and DEL */
        if (md_is_disallowed_ctrl((unsigned char)src[i])) {
            i++;
            continue;
        }

        /* Backslash escape */
        if (src[i] == '\\' && i + 1U < len) {
            char next = src[i + 1U];
            if (next == '\\' || next == '*' || next == '_' ||
                next == '`'  || next == '~' || next == '[' ||
                next == ']'  || next == '(' || next == ')' ||
                next == '#'  || next == '>') {
                size_t start = out_text->len;
                int rc = sb_append_char(out_text, next);
                if (rc != KIRA_MD_OK) {
                    return rc;
                }
                if (active_style != KIRA_MD_STYLE_NONE) {
                    rc = sv_push(out_spans, start, 1U, active_style);
                    if (rc != KIRA_MD_OK) {
                        return rc;
                    }
                }
                i += 2U;
                continue;
            }
        }

        /* Inline code: `...` */
        if (src[i] == '`') {
            size_t close = 0U;
            bool found = false;
            size_t code_limit = (len - (i + 1U) > KIRA_MD_MAX_DELIM_SCAN)
                              ? (i + 1U + KIRA_MD_MAX_DELIM_SCAN)
                              : len;
            for (size_t j = i + 1U; j < code_limit; j++) {
                if (src[j] == '`') {
                    close = j;
                    found = true;
                    break;
                }
            }
            if (found && close > i + 1U) {
                size_t start = out_text->len;
                size_t inner_len = close - (i + 1U);
                int rc = sb_append_sanitized(out_text, src + i + 1U, inner_len);
                if (rc != KIRA_MD_OK) {
                    return rc;
                }
                size_t added = out_text->len - start;
                rc = sv_push(out_spans, start, added,
                             (uint8_t)(active_style | KIRA_MD_STYLE_CODE));
                if (rc != KIRA_MD_OK) {
                    return rc;
                }
                i = close + 1U;
                continue;
            }
        }

        /* Link: [label](url) */
        if (src[i] == '[') {
            size_t rb = 0U;
            bool found_rb = false;
            size_t rb_limit = (len - (i + 1U) > KIRA_MD_MAX_DELIM_SCAN)
                            ? (i + 1U + KIRA_MD_MAX_DELIM_SCAN)
                            : len;
            for (size_t j = i + 1U; j < rb_limit; j++) {
                if (src[j] == '\\' && j + 1U < rb_limit) {
                    j++;
                    continue;
                }
                if (src[j] == ']') {
                    rb = j;
                    found_rb = true;
                    break;
                }
            }
            if (found_rb && rb + 1U < len && src[rb + 1U] == '(') {
                size_t rp = 0U;
                bool found_rp = false;
                size_t rp_limit = (len - (rb + 2U) > KIRA_MD_MAX_DELIM_SCAN)
                                ? (rb + 2U + KIRA_MD_MAX_DELIM_SCAN)
                                : len;
                for (size_t j = rb + 2U; j < rp_limit; j++) {
                    if (src[j] == ')') {
                        rp = j;
                        found_rp = true;
                        break;
                    }
                }
                if (found_rp && rb > i + 1U) {
                    const char *url_ptr = src + rb + 2U;
                    size_t url_len = rp - (rb + 2U);
                    if (!strict_links || md_is_allowed_link_url(url_ptr, url_len)) {
                        size_t start = out_text->len;
                        int rc = parse_inline_rec(
                            src + i + 1U,
                            rb - (i + 1U),
                            (uint8_t)(active_style | KIRA_MD_STYLE_LINK),
                            depth + 1U,
                            strict_links,
                            out_text,
                            out_spans);
                        if (rc != KIRA_MD_OK) {
                            return rc;
                        }
                        if (out_text->len > start && active_style == KIRA_MD_STYLE_NONE) {
                            /* Already pushed spans inside recursive call */
                            (void)start;
                        }
                        i = rp + 1U;
                        continue;
                    }
                }
            }
        }

        /* Bold: **...** or __...__ */
        if (i + 1U < len &&
            ((src[i] == '*' && src[i + 1U] == '*') ||
             (src[i] == '_' && src[i + 1U] == '_'))) {
            char delim[2] = { src[i], src[i + 1U] };
            size_t close = 0U;
            if (find_closing_delim(src, len, i + 2U, delim, 2U, &close)) {
                int rc = parse_inline_rec(
                    src + i + 2U,
                    close - (i + 2U),
                    (uint8_t)(active_style | KIRA_MD_STYLE_BOLD),
                    depth + 1U,
                    strict_links,
                    out_text,
                    out_spans);
                if (rc != KIRA_MD_OK) {
                    return rc;
                }
                i = close + 2U;
                continue;
            }
        }

        /* Strikethrough: ~~...~~ */
        if (i + 1U < len && src[i] == '~' && src[i + 1U] == '~') {
            size_t close = 0U;
            if (find_closing_delim(src, len, i + 2U, "~~", 2U, &close)) {
                int rc = parse_inline_rec(
                    src + i + 2U,
                    close - (i + 2U),
                    (uint8_t)(active_style | KIRA_MD_STYLE_STRIKE),
                    depth + 1U,
                    strict_links,
                    out_text,
                    out_spans);
                if (rc != KIRA_MD_OK) {
                    return rc;
                }
                i = close + 2U;
                continue;
            }
        }

        /* Italic: *...* or _..._ (avoid mid-word underscores) */
        if (src[i] == '*' ||
            (src[i] == '_' && (i == 0U || !md_is_word_char(src[i - 1U])))) {
            char delim[1] = { src[i] };
            size_t close = 0U;
            if (i + 1U < len && !md_is_space(src[i + 1U]) &&
                find_closing_delim(src, len, i + 1U, delim, 1U, &close) &&
                !md_is_space(src[close - 1U])) {
                int rc = parse_inline_rec(
                    src + i + 1U,
                    close - (i + 1U),
                    (uint8_t)(active_style | KIRA_MD_STYLE_ITALIC),
                    depth + 1U,
                    strict_links,
                    out_text,
                    out_spans);
                if (rc != KIRA_MD_OK) {
                    return rc;
                }
                i = close + 1U;
                continue;
            }
        }

        /* Plain character (copy full UTF-8 sequence as one unit) */
        size_t clen = md_utf8_char_len(src + i, len - i);
        size_t start = out_text->len;
        int rc = sb_append_mem(out_text, src + i, clen);
        if (rc != KIRA_MD_OK) {
            return rc;
        }
        if (active_style != KIRA_MD_STYLE_NONE) {
            /* Coalesce contiguous spans of identical style */
            if (out_spans->count > 0U &&
                out_spans->items[out_spans->count - 1U].style == active_style &&
                out_spans->items[out_spans->count - 1U].start +
                out_spans->items[out_spans->count - 1U].length == start) {
                out_spans->items[out_spans->count - 1U].length += clen;
            } else {
                rc = sv_push(out_spans, start, clen, active_style);
                if (rc != KIRA_MD_OK) {
                    return rc;
                }
            }
        }
        i += clen;
    }

    return sb_ensure_nul(out_text);
}

/* =========================================================================
 * Document builder helpers
 * ========================================================================= */

static int doc_push_block(kira_md_doc_t *doc,
                          kira_md_block_type_t type,
                          const char *raw_text,
                          size_t raw_len,
                          const char *lang,
                          uint8_t indent_level,
                          bool parse_inline,
                          bool strict_links) {
    if (doc->block_count == doc->block_cap) {
        if (doc->block_cap > SIZE_MAX / 2U) {
            return KIRA_MD_ERR_NOMEM;
        }
        size_t new_cap = doc->block_cap ? doc->block_cap * 2U : 16U;
        if (new_cap > SIZE_MAX / sizeof(kira_md_block_t)) {
            return KIRA_MD_ERR_NOMEM;
        }
        kira_md_block_t *p = (kira_md_block_t *)realloc(
            doc->blocks, new_cap * sizeof(kira_md_block_t));
        if (!p) {
            return KIRA_MD_ERR_NOMEM;
        }
        doc->blocks    = p;
        doc->block_cap = new_cap;
    }

    kira_md_block_t *blk = &doc->blocks[doc->block_count];
    memset(blk, 0, sizeof(*blk));
    blk->type         = type;
    blk->indent_level = indent_level;

    if (lang && lang[0] != '\0') {
        size_t out_l = 0U;
        for (size_t k = 0U; lang[k] != '\0' && out_l + 1U < KIRA_MD_LANG_MAX; k++) {
            unsigned char u = (unsigned char)lang[k];
            if (!md_is_disallowed_ctrl(u)) {
                blk->lang[out_l++] = (char)u;
            }
        }
        blk->lang[out_l] = '\0';
    }

    md_strbuf_t text_buf;
    md_span_vec_t span_vec;
    sb_init(&text_buf);
    sv_init(&span_vec);

    int rc = KIRA_MD_OK;
    if (parse_inline) {
        rc = parse_inline_rec(raw_text, raw_len, KIRA_MD_STYLE_NONE, 0U,
                              strict_links, &text_buf, &span_vec);
    } else {
        rc = sb_append_sanitized(&text_buf, raw_text, raw_len);
    }

    if (rc != KIRA_MD_OK) {
        sb_free(&text_buf);
        sv_free(&span_vec);
        return rc;
    }

    blk->text       = text_buf.data;
    blk->text_len   = text_buf.len;
    blk->spans      = span_vec.items;
    blk->span_count = span_vec.count;
    blk->span_cap   = span_vec.cap;

    doc->block_count++;
    return KIRA_MD_OK;
}

/* =========================================================================
 * Block-level line classifier
 * ========================================================================= */

static size_t trim_right_len(const char *s, size_t len) {
    while (len > 0U && md_is_space(s[len - 1U])) {
        len--;
    }
    return len;
}

static bool is_blank_line(const char *line, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        if (!md_is_space(line[i])) {
            return false;
        }
    }
    return true;
}

static bool is_fence_line(const char *line,
                          size_t len,
                          char *out_char,
                          size_t *out_count,
                          char *out_lang,
                          size_t lang_cap) {
    size_t i = 0U;
    size_t lead = 0U;
    while (i < len && line[i] == ' ' && lead < 3U) {
        i++;
        lead++;
    }
    if (i >= len || (line[i] != '`' && line[i] != '~')) {
        return false;
    }
    char fc = line[i];
    size_t cnt = 0U;
    while (i < len && line[i] == fc) {
        cnt++;
        i++;
    }
    if (cnt < 3U) {
        return false;
    }
    if (out_char) {
        *out_char = fc;
    }
    if (out_count) {
        *out_count = cnt;
    }
    if (out_lang && lang_cap > 0U) {
        while (i < len && md_is_space(line[i])) {
            i++;
        }
        size_t rem = trim_right_len(line + i, len - i);
        /* Stop info string at first space */
        size_t l = 0U;
        while (l < rem && !md_is_space(line[i + l])) {
            l++;
        }
        if (l >= lang_cap) {
            l = lang_cap - 1U;
        }
        if (l > 0U) {
            memcpy(out_lang, line + i, l);
        }
        out_lang[l] = '\0';
    }
    return true;
}

static bool is_heading_line(const char *line,
                            size_t len,
                            kira_md_block_type_t *out_type,
                            const char **out_text,
                            size_t *out_text_len) {
    size_t i = 0U;
    size_t lead = 0U;
    while (i < len && line[i] == ' ' && lead < 3U) {
        i++;
        lead++;
    }
    size_t hashes = 0U;
    while (i < len && line[i] == '#') {
        hashes++;
        i++;
    }
    if (hashes == 0U || hashes > 6U) {
        return false;
    }
    if (i < len && !md_is_space(line[i])) {
        return false;
    }
    while (i < len && md_is_space(line[i])) {
        i++;
    }
    size_t tlen = trim_right_len(line + i, len - i);
    /* Strip optional closing '#' sequence preceded by space */
    size_t end = tlen;
    while (end > 0U && line[i + end - 1U] == '#') {
        end--;
    }
    if (end < tlen && (end == 0U || md_is_space(line[i + end - 1U]))) {
        tlen = trim_right_len(line + i, end);
    }

    if (hashes == 1U) {
        *out_type = KIRA_MD_BLOCK_HEADING_1;
    } else if (hashes == 2U) {
        *out_type = KIRA_MD_BLOCK_HEADING_2;
    } else {
        *out_type = KIRA_MD_BLOCK_HEADING_3;
    }
    *out_text     = line + i;
    *out_text_len = tlen;
    return true;
}

static bool is_bullet_line(const char *line,
                           size_t len,
                           uint8_t *out_indent,
                           const char **out_text,
                           size_t *out_text_len) {
    size_t i = 0U;
    size_t spaces = 0U;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) {
        spaces += (line[i] == '\t') ? 2U : 1U;
        i++;
    }
    if (i + 1U >= len) {
        return false;
    }
    if ((line[i] == '-' || line[i] == '*' || line[i] == '+') &&
        md_is_space(line[i + 1U])) {
        i += 2U;
        while (i < len && md_is_space(line[i])) {
            i++;
        }
        size_t lvl = spaces / 2U;
        if (lvl > 8U) {
            lvl = 8U;
        }
        *out_indent   = (uint8_t)lvl;
        *out_text     = line + i;
        *out_text_len = trim_right_len(line + i, len - i);
        return true;
    }
    return false;
}

static bool is_quote_line(const char *line,
                          size_t len,
                          uint8_t *out_indent,
                          const char **out_text,
                          size_t *out_text_len) {
    size_t i = 0U;
    while (i < len && line[i] == ' ' && i < 3U) {
        i++;
    }
    if (i >= len || line[i] != '>') {
        return false;
    }
    size_t depth = 0U;
    while (i < len && line[i] == '>') {
        depth++;
        i++;
        if (i < len && line[i] == ' ') {
            i++;
        }
    }
    if (depth > 8U) {
        depth = 8U;
    }
    *out_indent   = (uint8_t)(depth - 1U);
    *out_text     = line + i;
    *out_text_len = trim_right_len(line + i, len - i);
    return true;
}

/* Append normalized inline-trimmed text to a pending block buffer with space join */
static int append_joined_line(md_strbuf_t *acc, const char *s, size_t len) {
    size_t start = 0U;
    while (start < len && md_is_space(s[start])) {
        start++;
    }
    size_t end = trim_right_len(s + start, len - start);
    if (end == 0U) {
        return KIRA_MD_OK;
    }
    if (acc->len > 0U) {
        int rc = sb_append_char(acc, ' ');
        if (rc != KIRA_MD_OK) {
            return rc;
        }
    }
    return sb_append_mem(acc, s + start, end);
}

/* =========================================================================
 * Public Parsing API
 * ========================================================================= */

static int kira_md_parse_internal(const char *markdown,
                                  size_t len,
                                  kira_md_doc_t *out_doc,
                                  bool strict_links) {
    if (!out_doc || (!markdown && len > 0U)) {
        return KIRA_MD_ERR_ARGS;
    }
    memset(out_doc, 0, sizeof(*out_doc));
    if (!markdown || len == 0U) {
        return KIRA_MD_OK;
    }

    bool in_code = false;
    char fence_char = '\0';
    size_t fence_count = 0U;
    char code_lang[KIRA_MD_LANG_MAX];
    code_lang[0] = '\0';
    md_strbuf_t code_buf;
    sb_init(&code_buf);

    bool has_pending = false;
    kira_md_block_type_t pending_type = KIRA_MD_BLOCK_PARAGRAPH;
    uint8_t pending_indent = 0U;
    md_strbuf_t pending_buf;
    sb_init(&pending_buf);

    int rc = KIRA_MD_OK;
    size_t pos = 0U;

    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && markdown[pos] != '\n' && markdown[pos] != '\r') {
            pos++;
        }
        size_t line_len = pos - line_start;
        const char *line = markdown + line_start;

        /* Advance past CRLF, LF, or CR */
        if (pos < len) {
            if (markdown[pos] == '\r' && pos + 1U < len && markdown[pos + 1U] == '\n') {
                pos += 2U;
            } else {
                pos += 1U;
            }
        }

        /* Inside fenced code block */
        if (in_code) {
            char c_char = '\0';
            size_t c_cnt = 0U;
            if (is_fence_line(line, line_len, &c_char, &c_cnt, NULL, 0U) &&
                c_char == fence_char && c_cnt >= fence_count) {
                rc = doc_push_block(out_doc, KIRA_MD_BLOCK_CODE_BLOCK,
                                    code_buf.data ? code_buf.data : "",
                                    code_buf.len, code_lang, 0U, false, strict_links);
                if (rc != KIRA_MD_OK) {
                    goto fail;
                }
                code_buf.len = 0U;
                code_lang[0] = '\0';
                in_code = false;
            } else {
                if (code_buf.len > 0U) {
                    rc = sb_append_char(&code_buf, '\n');
                    if (rc != KIRA_MD_OK) {
                        goto fail;
                    }
                }
                rc = sb_append_mem(&code_buf, line, line_len);
                if (rc != KIRA_MD_OK) {
                    goto fail;
                }
            }
            continue;
        }

        /* Blank line flushes any pending paragraph/bullet/quote */
        if (is_blank_line(line, line_len)) {
            if (has_pending) {
                rc = doc_push_block(out_doc, pending_type,
                                    pending_buf.data ? pending_buf.data : "",
                                    pending_buf.len, NULL, pending_indent, true, strict_links);
                if (rc != KIRA_MD_OK) {
                    goto fail;
                }
                pending_buf.len = 0U;
                has_pending = false;
            }
            continue;
        }

        /* Fenced code block start */
        char f_char = '\0';
        size_t f_cnt = 0U;
        char f_lang[KIRA_MD_LANG_MAX];
        if (is_fence_line(line, line_len, &f_char, &f_cnt, f_lang, sizeof(f_lang))) {
            if (has_pending) {
                rc = doc_push_block(out_doc, pending_type,
                                    pending_buf.data ? pending_buf.data : "",
                                    pending_buf.len, NULL, pending_indent, true, strict_links);
                if (rc != KIRA_MD_OK) {
                    goto fail;
                }
                pending_buf.len = 0U;
                has_pending = false;
            }
            in_code     = true;
            fence_char  = f_char;
            fence_count = f_cnt;
            memcpy(code_lang, f_lang, sizeof(code_lang));
            code_buf.len = 0U;
            continue;
        }

        /* Heading */
        kira_md_block_type_t h_type = KIRA_MD_BLOCK_HEADING_1;
        const char *h_text = NULL;
        size_t h_len = 0U;
        if (is_heading_line(line, line_len, &h_type, &h_text, &h_len)) {
            if (has_pending) {
                rc = doc_push_block(out_doc, pending_type,
                                    pending_buf.data ? pending_buf.data : "",
                                    pending_buf.len, NULL, pending_indent, true, strict_links);
                if (rc != KIRA_MD_OK) {
                    goto fail;
                }
                pending_buf.len = 0U;
                has_pending = false;
            }
            rc = doc_push_block(out_doc, h_type, h_text, h_len, NULL, 0U, true, strict_links);
            if (rc != KIRA_MD_OK) {
                goto fail;
            }
            continue;
        }

        /* Bullet list item */
        uint8_t b_indent = 0U;
        const char *b_text = NULL;
        size_t b_len = 0U;
        if (is_bullet_line(line, line_len, &b_indent, &b_text, &b_len)) {
            if (has_pending) {
                rc = doc_push_block(out_doc, pending_type,
                                    pending_buf.data ? pending_buf.data : "",
                                    pending_buf.len, NULL, pending_indent, true, strict_links);
                if (rc != KIRA_MD_OK) {
                    goto fail;
                }
                pending_buf.len = 0U;
            }
            has_pending    = true;
            pending_type   = KIRA_MD_BLOCK_BULLET;
            pending_indent = b_indent;
            rc = append_joined_line(&pending_buf, b_text, b_len);
            if (rc != KIRA_MD_OK) {
                goto fail;
            }
            continue;
        }

        /* Blockquote */
        uint8_t q_indent = 0U;
        const char *q_text = NULL;
        size_t q_len = 0U;
        if (is_quote_line(line, line_len, &q_indent, &q_text, &q_len)) {
            if (has_pending &&
                (pending_type != KIRA_MD_BLOCK_QUOTE || pending_indent != q_indent)) {
                rc = doc_push_block(out_doc, pending_type,
                                    pending_buf.data ? pending_buf.data : "",
                                    pending_buf.len, NULL, pending_indent, true, strict_links);
                if (rc != KIRA_MD_OK) {
                    goto fail;
                }
                pending_buf.len = 0U;
                has_pending = false;
            }
            has_pending    = true;
            pending_type   = KIRA_MD_BLOCK_QUOTE;
            pending_indent = q_indent;
            rc = append_joined_line(&pending_buf, q_text, q_len);
            if (rc != KIRA_MD_OK) {
                goto fail;
            }
            continue;
        }

        /* Continuation line for bullet or paragraph; flush quote if plain line follows */
        if (has_pending && pending_type == KIRA_MD_BLOCK_QUOTE) {
            rc = doc_push_block(out_doc, pending_type,
                                pending_buf.data ? pending_buf.data : "",
                                pending_buf.len, NULL, pending_indent, true, strict_links);
            if (rc != KIRA_MD_OK) {
                goto fail;
            }
            pending_buf.len = 0U;
            has_pending = false;
        }

        if (!has_pending) {
            has_pending    = true;
            pending_type   = KIRA_MD_BLOCK_PARAGRAPH;
            pending_indent = 0U;
        }
        rc = append_joined_line(&pending_buf, line, line_len);
        if (rc != KIRA_MD_OK) {
            goto fail;
        }
    }

    /* Flush unclosed code block or trailing pending block at EOF */
    if (in_code) {
        rc = doc_push_block(out_doc, KIRA_MD_BLOCK_CODE_BLOCK,
                            code_buf.data ? code_buf.data : "",
                            code_buf.len, code_lang, 0U, false, strict_links);
        if (rc != KIRA_MD_OK) {
            goto fail;
        }
    } else if (has_pending) {
        rc = doc_push_block(out_doc, pending_type,
                            pending_buf.data ? pending_buf.data : "",
                            pending_buf.len, NULL, pending_indent, true, strict_links);
        if (rc != KIRA_MD_OK) {
            goto fail;
        }
    }

    sb_free(&code_buf);
    sb_free(&pending_buf);
    return KIRA_MD_OK;

fail:
    sb_free(&code_buf);
    sb_free(&pending_buf);
    kira_md_doc_free(out_doc);
    return rc;
}

int kira_md_parse(const char *markdown, size_t len, kira_md_doc_t *out_doc) {
    return kira_md_parse_internal(markdown, len, out_doc, false);
}

int kira_md_parse_cstr(const char *markdown, kira_md_doc_t *out_doc) {
    if (!markdown || !out_doc) {
        return KIRA_MD_ERR_ARGS;
    }
    return kira_md_parse(markdown, strlen(markdown), out_doc);
}

void kira_md_doc_free(kira_md_doc_t *doc) {
    if (!doc) {
        return;
    }
    for (size_t i = 0U; i < doc->block_count; i++) {
        free(doc->blocks[i].text);
        free(doc->blocks[i].spans);
    }
    free(doc->blocks);
    memset(doc, 0, sizeof(*doc));
}

/* =========================================================================
 * Word-Wrap Layout Engine
 * ========================================================================= */

void kira_md_layout_opts_default(kira_md_layout_opts_t *opts, size_t max_cols) {
    if (!opts) {
        return;
    }
    opts->max_cols         = max_cols ? max_cols : 80U;
    opts->tab_width        = 4U;
    opts->bullet_indent    = 2U;
    opts->wrap_code_blocks = true;
    opts->add_blank_lines  = true;
}

static int layout_push_line(kira_md_layout_t *layout,
                            kira_md_block_type_t block_type,
                            size_t block_index,
                            bool is_blank_sep,
                            bool is_first_line,
                            bool is_hard_break,
                            const char *prefix,
                            size_t prefix_len,
                            const char *content,
                            size_t content_len,
                            size_t src_start,
                            const kira_md_span_t *src_spans,
                            size_t src_span_count) {
    if (layout->line_count == layout->line_cap) {
        if (layout->line_cap > SIZE_MAX / 2U) {
            return KIRA_MD_ERR_NOMEM;
        }
        size_t new_cap = layout->line_cap ? layout->line_cap * 2U : 32U;
        if (new_cap > SIZE_MAX / sizeof(kira_md_line_t)) {
            return KIRA_MD_ERR_NOMEM;
        }
        kira_md_line_t *p = (kira_md_line_t *)realloc(
            layout->lines, new_cap * sizeof(kira_md_line_t));
        if (!p) {
            return KIRA_MD_ERR_NOMEM;
        }
        layout->lines    = p;
        layout->line_cap = new_cap;
    }

    if (content_len > SIZE_MAX - 1U || prefix_len > SIZE_MAX - 1U - content_len) {
        return KIRA_MD_ERR_NOMEM;
    }
    size_t total_len = prefix_len + content_len;
    char *buf = (char *)malloc(total_len + 1U);
    if (!buf) {
        return KIRA_MD_ERR_NOMEM;
    }
    if (prefix_len > 0U) {
        memcpy(buf, prefix, prefix_len);
    }
    if (content_len > 0U) {
        memcpy(buf + prefix_len, content, content_len);
    }
    buf[total_len] = '\0';

    /* Project overlapping source spans onto this wrapped line */
    md_span_vec_t line_spans;
    sv_init(&line_spans);
    if (src_spans && src_span_count > 0U && content_len > 0U) {
        size_t src_end = src_start + content_len;
        for (size_t i = 0U; i < src_span_count; i++) {
            size_t sp_s = src_spans[i].start;
            size_t sp_e = sp_s + src_spans[i].length;
            if (sp_e <= src_start || sp_s >= src_end) {
                continue;
            }
            size_t ov_s = (sp_s > src_start) ? sp_s : src_start;
            size_t ov_e = (sp_e < src_end)   ? sp_e : src_end;
            int rc = sv_push(&line_spans,
                             prefix_len + (ov_s - src_start),
                             ov_e - ov_s,
                             src_spans[i].style);
            if (rc != KIRA_MD_OK) {
                free(buf);
                sv_free(&line_spans);
                return rc;
            }
        }
    }

    size_t cols = kira_md_utf8_cols(buf, total_len);
    size_t p_cols = kira_md_utf8_cols(prefix, prefix_len);

    kira_md_line_t *ln = &layout->lines[layout->line_count];
    memset(ln, 0, sizeof(*ln));
    ln->block_type     = block_type;
    ln->block_index    = block_index;
    ln->is_blank_sep   = is_blank_sep;
    ln->is_first_line  = is_first_line;
    ln->is_hard_break  = is_hard_break;
    ln->text           = buf;
    ln->text_len       = total_len;
    ln->col_width      = cols;
    ln->content_offset = prefix_len;
    ln->indent_cols    = (p_cols > 255U) ? 255U : (uint8_t)p_cols;
    ln->spans          = line_spans.items;
    ln->span_count     = line_spans.count;

    if (cols > layout->widest_line_cols) {
        layout->widest_line_cols = cols;
    }

    layout->line_count++;
    return KIRA_MD_OK;
}

/*
 * Advance at most `max_cols` UTF-8 codepoints starting at `s` (length `len`).
 * Always advances at least one UTF-8 character if `len > 0` and `max_cols >= 1`.
 */
static size_t advance_utf8_cols(const char *s, size_t len, size_t max_cols) {
    size_t bytes = 0U;
    size_t cols  = 0U;
    while (bytes < len && cols < max_cols) {
        size_t clen = md_utf8_char_len(s + bytes, len - bytes);
        bytes += clen ? clen : 1U;
        cols++;
    }
    return bytes;
}

/* Build prefix strings (first line & continuation line) for a block */
static void build_block_prefixes(const kira_md_block_t *blk,
                                 const kira_md_layout_opts_t *opts,
                                 char *first_pfx,
                                 size_t *first_len,
                                 char *cont_pfx,
                                 size_t *cont_len,
                                 size_t cap) {
    first_pfx[0] = '\0';
    cont_pfx[0]  = '\0';
    *first_len   = 0U;
    *cont_len    = 0U;

    size_t max_pfx = (opts->max_cols > 1U) ? (opts->max_cols - 1U) : 0U;
    if (max_pfx >= cap) {
        max_pfx = cap - 1U;
    }

    if (blk->type == KIRA_MD_BLOCK_BULLET) {
        size_t spaces = (size_t)blk->indent_level * (size_t)opts->bullet_indent;
        size_t fl = 0U;
        if (spaces + 2U <= max_pfx) {
            memset(first_pfx, ' ', spaces);
            first_pfx[spaces]     = '-';
            first_pfx[spaces + 1] = ' ';
            fl = spaces + 2U;
            memset(cont_pfx, ' ', fl);
            *first_len = fl;
            *cont_len  = fl;
        } else if (max_pfx >= 2U) {
            first_pfx[0] = '-';
            first_pfx[1] = ' ';
            cont_pfx[0]  = ' ';
            cont_pfx[1]  = ' ';
            *first_len   = 2U;
            *cont_len    = 2U;
        }
        first_pfx[*first_len] = '\0';
        cont_pfx[*cont_len]   = '\0';
    } else if (blk->type == KIRA_MD_BLOCK_QUOTE) {
        size_t depth = (size_t)blk->indent_level + 1U;
        size_t ql = 0U;
        for (size_t d = 0U; d < depth && ql + 2U <= max_pfx; d++) {
            first_pfx[ql]     = '>';
            first_pfx[ql + 1] = ' ';
            ql += 2U;
        }
        memcpy(cont_pfx, first_pfx, ql);
        first_pfx[ql] = '\0';
        cont_pfx[ql]  = '\0';
        *first_len    = ql;
        *cont_len     = ql;
    }
}

/* Word-wrap a non-code block cleanly without splitting words mid-token when possible */
static int layout_wrapped_block(const kira_md_block_t *blk,
                                size_t block_index,
                                const kira_md_layout_opts_t *opts,
                                kira_md_layout_t *layout) {
    char first_pfx[64];
    char cont_pfx[64];
    size_t first_pfx_len = 0U;
    size_t cont_pfx_len  = 0U;
    build_block_prefixes(blk, opts, first_pfx, &first_pfx_len,
                         cont_pfx, &cont_pfx_len, sizeof(first_pfx));

    const char *s = blk->text ? blk->text : "";
    size_t len = blk->text_len;

    /* Empty block still emits one line with its prefix (e.g., empty heading/bullet) */
    if (len == 0U) {
        return layout_push_line(layout, blk->type, block_index,
                                false, true, true,
                                first_pfx, first_pfx_len,
                                "", 0U, 0U, blk->spans, blk->span_count);
    }

    size_t pos = 0U;
    bool first = true;

    while (pos < len) {
        /* Skip leading spaces on wrapped continuation lines */
        if (!first) {
            while (pos < len && s[pos] == ' ') {
                pos++;
            }
            if (pos >= len) {
                break;
            }
        }

        const char *pfx = first ? first_pfx : cont_pfx;
        size_t pfx_len  = first ? first_pfx_len : cont_pfx_len;
        size_t pfx_cols = kira_md_utf8_cols(pfx, pfx_len);
        size_t avail = (opts->max_cols > pfx_cols) ? (opts->max_cols - pfx_cols) : 1U;

        /* Find the longest prefix of s[pos..len) that fits in `avail` columns
         * without splitting words mid-token if possible. */
        size_t line_start = pos;
        size_t cur = pos;
        size_t cols = 0U;
        size_t last_good_end = pos;
        bool has_word = false;

        while (cur < len) {
            /* Measure any spaces before the next word */
            size_t sp_start = cur;
            size_t sp_cols = 0U;
            while (cur < len && s[cur] == ' ') {
                cur++;
                sp_cols++;
            }
            if (cur >= len) {
                /* Trailing spaces at end of block: ignore */
                break;
            }

            /* Measure next word token */
            size_t tok_start = cur;
            size_t tok_cols = 0U;
            while (cur < len && s[cur] != ' ') {
                size_t clen = md_utf8_char_len(s + cur, len - cur);
                cur += clen ? clen : 1U;
                tok_cols++;
            }
            size_t tok_end = cur;

            size_t added_cols = (has_word ? sp_cols : 0U) + tok_cols;
            if (cols + added_cols <= avail) {
                if (!has_word) {
                    /* Drop leading spaces if any on first line? Preserve only if sp_start == line_start */
                    if (sp_start == line_start && sp_cols > 0U && sp_cols + tok_cols <= avail) {
                        cols += sp_cols + tok_cols;
                    } else {
                        line_start = tok_start;
                        cols = tok_cols;
                    }
                } else {
                    cols += added_cols;
                }
                last_good_end = tok_end;
                has_word = true;
            } else {
                if (has_word) {
                    /* Current token doesn't fit; wrap cleanly before this token */
                    break;
                } else {
                    /* Single token exceeds `avail` columns: must split mid-token cleanly on UTF-8 boundary */
                    line_start = tok_start;
                    size_t take = advance_utf8_cols(s + tok_start, tok_end - tok_start, avail);
                    last_good_end = tok_start + take;
                    has_word = true;
                    break;
                }
            }
        }

        if (!has_word) {
            break;
        }

        size_t next_pos = last_good_end;
        bool is_end = true;
        size_t probe = next_pos;
        while (probe < len && s[probe] == ' ') {
            probe++;
        }
        if (probe < len) {
            is_end = false;
        }

        int rc = layout_push_line(layout, blk->type, block_index,
                                  false, first, is_end,
                                  pfx, pfx_len,
                                  s + line_start, last_good_end - line_start,
                                  line_start, blk->spans, blk->span_count);
        if (rc != KIRA_MD_OK) {
            return rc;
        }

        pos = next_pos;
        first = false;
    }

    return KIRA_MD_OK;
}

/* Lay out a fenced code block (expanding tabs, preserving newlines, optional wrap) */
static int layout_code_block(const kira_md_block_t *blk,
                             size_t block_index,
                             const kira_md_layout_opts_t *opts,
                             kira_md_layout_t *layout) {
    const char *s = blk->text ? blk->text : "";
    size_t len = blk->text_len;
    uint8_t tab_w = opts->tab_width ? opts->tab_width : 4U;

    if (len == 0U) {
        return layout_push_line(layout, KIRA_MD_BLOCK_CODE_BLOCK, block_index,
                                false, true, true,
                                "", 0U, "", 0U, 0U, NULL, 0U);
    }

    size_t pos = 0U;
    bool first_of_block = true;
    md_strbuf_t expanded;
    sb_init(&expanded);

    while (pos <= len) {
        size_t line_start = pos;
        while (pos < len && s[pos] != '\n') {
            pos++;
        }
        size_t raw_len = pos - line_start;
        bool has_more = (pos < len);
        if (has_more) {
            pos++; /* consume '\n' */
        }

        /* Expand tabs into spaces */
        expanded.len = 0U;
        for (size_t i = 0U; i < raw_len; i++) {
            if (s[line_start + i] == '\t') {
                size_t cur_col = kira_md_utf8_cols(expanded.data, expanded.len);
                size_t spaces = (size_t)tab_w - (cur_col % (size_t)tab_w);
                for (size_t k = 0U; k < spaces; k++) {
                    int rc = sb_append_char(&expanded, ' ');
                    if (rc != KIRA_MD_OK) {
                        sb_free(&expanded);
                        return rc;
                    }
                }
            } else {
                int rc = sb_append_char(&expanded, s[line_start + i]);
                if (rc != KIRA_MD_OK) {
                    sb_free(&expanded);
                    return rc;
                }
            }
        }
        if (sb_ensure_nul(&expanded) != KIRA_MD_OK) {
            sb_free(&expanded);
            return KIRA_MD_ERR_NOMEM;
        }

        const char *el = expanded.data ? expanded.data : "";
        size_t el_len = expanded.len;

        if (!opts->wrap_code_blocks || kira_md_utf8_cols(el, el_len) <= opts->max_cols) {
            int rc = layout_push_line(layout, KIRA_MD_BLOCK_CODE_BLOCK, block_index,
                                      false, first_of_block, true,
                                      "", 0U, el, el_len, 0U, NULL, 0U);
            if (rc != KIRA_MD_OK) {
                sb_free(&expanded);
                return rc;
            }
            first_of_block = false;
        } else {
            size_t off = 0U;
            while (off < el_len) {
                size_t chunk = advance_utf8_cols(el + off, el_len - off, opts->max_cols);
                bool hard = (off + chunk >= el_len);
                int rc = layout_push_line(layout, KIRA_MD_BLOCK_CODE_BLOCK, block_index,
                                          false, first_of_block, hard,
                                          "", 0U, el + off, chunk, 0U, NULL, 0U);
                if (rc != KIRA_MD_OK) {
                    sb_free(&expanded);
                    return rc;
                }
                off += chunk;
                first_of_block = false;
            }
        }

        if (!has_more) {
            break;
        }
    }

    sb_free(&expanded);
    return KIRA_MD_OK;
}

int kira_md_layout(const kira_md_doc_t *doc,
                   const kira_md_layout_opts_t *opts,
                   kira_md_layout_t *out_layout) {
    if (!doc || !opts || !out_layout) {
        return KIRA_MD_ERR_ARGS;
    }
    if (opts->max_cols == 0U) {
        return KIRA_MD_ERR_WIDTH;
    }

    memset(out_layout, 0, sizeof(*out_layout));
    out_layout->max_cols = opts->max_cols;

    for (size_t i = 0U; i < doc->block_count; i++) {
        const kira_md_block_t *blk = &doc->blocks[i];

        /* Add blank separator line between blocks when enabled.
         * Keep consecutive bullets compact (no blank line between sibling bullets). */
        if (opts->add_blank_lines && i > 0U) {
            bool prev_bullet = (doc->blocks[i - 1U].type == KIRA_MD_BLOCK_BULLET);
            bool curr_bullet = (blk->type == KIRA_MD_BLOCK_BULLET);
            if (!(prev_bullet && curr_bullet)) {
                int rc = layout_push_line(out_layout, blk->type, i,
                                          true, false, true,
                                          "", 0U, "", 0U, 0U, NULL, 0U);
                if (rc != KIRA_MD_OK) {
                    kira_md_layout_free(out_layout);
                    return rc;
                }
            }
        }

        int rc = KIRA_MD_OK;
        if (blk->type == KIRA_MD_BLOCK_CODE_BLOCK) {
            rc = layout_code_block(blk, i, opts, out_layout);
        } else {
            rc = layout_wrapped_block(blk, i, opts, out_layout);
        }
        if (rc != KIRA_MD_OK) {
            kira_md_layout_free(out_layout);
            return rc;
        }
    }

    return KIRA_MD_OK;
}

void kira_md_layout_free(kira_md_layout_t *layout) {
    if (!layout) {
        return;
    }
    for (size_t i = 0U; i < layout->line_count; i++) {
        free(layout->lines[i].text);
        free(layout->lines[i].spans);
    }
    free(layout->lines);
    memset(layout, 0, sizeof(*layout));
}

/* =========================================================================
 * Plain-text Rendering & Standalone Word-Wrap Helpers
 * ========================================================================= */

int kira_md_render_plain(const kira_md_layout_t *layout,
                         char *out_buf,
                         size_t out_cap,
                         size_t *out_written) {
    if (!layout || !out_buf || out_cap == 0U) {
        return KIRA_MD_ERR_ARGS;
    }

    size_t needed = 0U;
    for (size_t i = 0U; i < layout->line_count; i++) {
        size_t line_len = layout->lines[i].text_len;
        if (line_len > SIZE_MAX - needed) {
            return KIRA_MD_ERR_NOMEM;
        }
        needed += line_len;
        if (i + 1U < layout->line_count) {
            if (needed == SIZE_MAX) {
                return KIRA_MD_ERR_NOMEM;
            }
            needed += 1U; /* '\n' */
        }
    }

    if (needed > SIZE_MAX - 1U) {
        return KIRA_MD_ERR_NOMEM;
    }
    if (needed + 1U > out_cap) {
        if (out_written) {
            *out_written = needed;
        }
        return KIRA_MD_ERR_BUFFER_TOO_SMALL;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < layout->line_count; i++) {
        size_t l = layout->lines[i].text_len;
        if (l > 0U) {
            memcpy(out_buf + pos, layout->lines[i].text, l);
            pos += l;
        }
        if (i + 1U < layout->line_count) {
            out_buf[pos++] = '\n';
        }
    }
    out_buf[pos] = '\0';

    if (out_written) {
        *out_written = pos;
    }
    return KIRA_MD_OK;
}

int kira_md_wrap_text(const char *text,
                      size_t text_len,
                      size_t max_cols,
                      char *out_buf,
                      size_t out_cap,
                      size_t *out_written) {
    if ((!text && text_len > 0U) || !out_buf || out_cap == 0U) {
        return KIRA_MD_ERR_ARGS;
    }
    if (max_cols == 0U) {
        return KIRA_MD_ERR_WIDTH;
    }
    if (!text || text_len == 0U) {
        out_buf[0] = '\0';
        if (out_written) {
            *out_written = 0U;
        }
        return KIRA_MD_OK;
    }

    /* Split on explicit '\n' lines and wrap each paragraph line independently */
    kira_md_doc_t doc;
    memset(&doc, 0, sizeof(doc));

    size_t pos = 0U;
    int rc = KIRA_MD_OK;
    while (pos <= text_len) {
        size_t start = pos;
        while (pos < text_len && text[pos] != '\n' && text[pos] != '\r') {
            pos++;
        }
        size_t seg_len = pos - start;
        bool has_more = (pos < text_len);
        if (has_more) {
            if (text[pos] == '\r' && pos + 1U < text_len && text[pos + 1U] == '\n') {
                pos += 2U;
            } else {
                pos += 1U;
            }
        }

        rc = doc_push_block(&doc, KIRA_MD_BLOCK_PARAGRAPH,
                            text + start, seg_len, NULL, 0U, false, false);
        if (rc != KIRA_MD_OK) {
            kira_md_doc_free(&doc);
            return rc;
        }
        if (!has_more) {
            break;
        }
    }

    kira_md_layout_opts_t opts;
    kira_md_layout_opts_default(&opts, max_cols);
    opts.add_blank_lines = false;

    kira_md_layout_t layout;
    rc = kira_md_layout(&doc, &opts, &layout);
    kira_md_doc_free(&doc);
    if (rc != KIRA_MD_OK) {
        return rc;
    }

    rc = kira_md_render_plain(&layout, out_buf, out_cap, out_written);
    kira_md_layout_free(&layout);
    return rc;
}

const char *kira_md_block_type_name(kira_md_block_type_t type) {
    switch (type) {
        case KIRA_MD_BLOCK_HEADING_1:  return "HEADING_1";
        case KIRA_MD_BLOCK_HEADING_2:  return "HEADING_2";
        case KIRA_MD_BLOCK_HEADING_3:  return "HEADING_3";
        case KIRA_MD_BLOCK_PARAGRAPH:  return "PARAGRAPH";
        case KIRA_MD_BLOCK_BULLET:     return "BULLET";
        case KIRA_MD_BLOCK_CODE_BLOCK: return "CODE_BLOCK";
        case KIRA_MD_BLOCK_QUOTE:      return "QUOTE";
        default:                       return "UNKNOWN";
    }
}

/* =========================================================================
 * RFC-W21-T4-B: Origin-Bound Dual-Store, Compositor Ed25519 Ack & Sanitizer
 * ========================================================================= */

int kira_md_open_user_facts_ro(const char *path, int *out_fd) {
    if (out_fd) {
        *out_fd = -1;
    }
    if (!path || !out_fd) {
        return KIRA_MD_ERR_ARGS;
    }
    if (path[0] == '\0' || strstr(path, "..") != NULL) {
        return KIRA_MD_ERR_PATH;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_MD_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_MD_ERR_IO;
    }

    *out_fd = fd;
    return KIRA_MD_OK;
}

int kira_md_sanitize_fact(const char *in, size_t len, char *out, size_t cap, size_t *out_len) {
    if ((!in && len > 0U) || !out || cap == 0U) {
        return KIRA_MD_ERR_ARGS;
    }

    size_t w = 0U;
    size_t i = 0U;
    while (i < len) {
        unsigned char u = (unsigned char)in[i];

        /* Strip ANSI ESC sequences (CSI: ESC [ ..., OSC: ESC ] ..., standalone ESC) */
        if (u == 0x1BU) {
            if (i + 1U < len && (unsigned char)in[i + 1U] == (unsigned char)'[') {
                i += 2U;
                while (i < len && (unsigned char)in[i] >= 0x30U && (unsigned char)in[i] <= 0x3FU) {
                    i++;
                }
                while (i < len && (unsigned char)in[i] >= 0x20U && (unsigned char)in[i] <= 0x2FU) {
                    i++;
                }
                if (i < len && (unsigned char)in[i] >= 0x40U && (unsigned char)in[i] <= 0x7EU) {
                    i++;
                }
                continue;
            }
            if (i + 1U < len && (unsigned char)in[i + 1U] == (unsigned char)']') {
                i += 2U;
                while (i < len) {
                    unsigned char c = (unsigned char)in[i];
                    if (c == 0x07U) {
                        i++;
                        break;
                    }
                    if (c == 0x1BU && i + 1U < len && in[i + 1U] == '\\') {
                        i += 2U;
                        break;
                    }
                    i++;
                }
                continue;
            }
            i++;
            continue;
        }

        /* Strip C0 control bytes (0x00-0x1F) and DEL (0x7F); preserve space (0x20) */
        if (u < 0x20U || u == 0x7FU) {
            i++;
            continue;
        }

        /* Strip UTF-8 Unicode BiDi override/mark sequences:
         *   U+200E..U+200F : E2 80 8E..8F
         *   U+202A..U+202E : E2 80 AA..AE
         *   U+2066..U+2069 : E2 81 A6..A9
         */
        if (u == 0xE2U && i + 2U < len) {
            unsigned char b1 = (unsigned char)in[i + 1U];
            unsigned char b2 = (unsigned char)in[i + 2U];
            bool is_bidi =
                (b1 == 0x80U && ((b2 >= 0x8EU && b2 <= 0x8FU) ||
                                 (b2 >= 0xAAU && b2 <= 0xAEU))) ||
                (b1 == 0x81U && (b2 >= 0xA6U && b2 <= 0xA9U));
            if (is_bidi) {
                i += 3U;
                continue;
            }
        }

        if (w + 1U < cap) {
            out[w] = (char)u;
        }
        w++;
        i++;
    }

    if (w + 1U > cap) {
        out[0] = '\0';
        if (out_len) {
            *out_len = w;
        }
        return KIRA_MD_ERR_BUFFER_TOO_SMALL;
    }

    out[w] = '\0';
    if (out_len) {
        *out_len = w;
    }
    return KIRA_MD_OK;
}

static void md_store_le64(uint8_t dst[8], uint64_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
    dst[4] = (uint8_t)((v >> 32) & 0xFFU);
    dst[5] = (uint8_t)((v >> 40) & 0xFFU);
    dst[6] = (uint8_t)((v >> 48) & 0xFFU);
    dst[7] = (uint8_t)((v >> 56) & 0xFFU);
}

int kira_md_verify_ack(const kira_md_ack_t *ack,
                       const uint8_t expected_fact_sha256[32],
                       uint64_t now_ns,
                       int (*ed25519_verify_cb)(const uint8_t *msg,
                                                size_t msg_len,
                                                const uint8_t sig64[64],
                                                void *ud),
                       void *ud) {
    if (!ack || !expected_fact_sha256 || !ed25519_verify_cb) {
        return KIRA_MD_ERR_ARGS;
    }

    /* Reject inverted, over-TTL (> 30s), or expired acknowledgements */
    if (ack->expires_ns < ack->created_ns ||
        (ack->expires_ns - ack->created_ns) > KIRA_MD_ACK_MAX_TTL_NS ||
        now_ns > ack->expires_ns) {
        return KIRA_MD_ERR_EXPIRED;
    }

    /* Reject all-zero nonce (constant-time scan) */
    uint8_t nonce_acc = 0U;
    for (size_t i = 0U; i < sizeof(ack->nonce); i++) {
        nonce_acc |= ack->nonce[i];
    }
    if (nonce_acc == 0U) {
        return KIRA_MD_ERR_NONCE;
    }

    /* Constant-time fact_sha256 comparison */
    uint8_t hash_diff = 0U;
    for (size_t i = 0U; i < 32U; i++) {
        hash_diff |= (uint8_t)(ack->fact_sha256[i] ^ expected_fact_sha256[i]);
    }
    if (hash_diff != 0U) {
        return KIRA_MD_ERR_HASH_MISMATCH;
    }

    /* Canonical domain-separated transcript (78 bytes, no struct padding) */
    static const uint8_t domain[14] = {
        'K', 'I', 'R', 'A', '_', 'M', 'D', '_', 'A', 'C', 'K', '_', 'V', '1'
    };
    uint8_t transcript[14U + 16U + 8U + 8U + 32U];
    size_t off = 0U;
    memcpy(transcript + off, domain, sizeof(domain));
    off += sizeof(domain);
    memcpy(transcript + off, ack->nonce, sizeof(ack->nonce));
    off += sizeof(ack->nonce);
    md_store_le64(transcript + off, ack->created_ns);
    off += 8U;
    md_store_le64(transcript + off, ack->expires_ns);
    off += 8U;
    memcpy(transcript + off, ack->fact_sha256, sizeof(ack->fact_sha256));
    off += sizeof(ack->fact_sha256);

    if (ed25519_verify_cb(transcript, off, ack->ed25519_sig, ud) != 0) {
        return KIRA_MD_ERR_SIG_INVALID;
    }

    return KIRA_MD_OK;
}

/* =========================================================================
 * RFC-W30-T2 J13 Trimmed: Zero-Flicker SSE Markdown Stream & ANSI Stripper
 * ========================================================================= */

static int doc_append_move(kira_md_doc_t *dst, kira_md_doc_t *src) {
    if (!dst || !src) {
        return KIRA_MD_ERR_ARGS;
    }
    if (src->block_count == 0U) {
        kira_md_doc_free(src);
        return KIRA_MD_OK;
    }
    if (src->block_count > SIZE_MAX - dst->block_count) {
        return KIRA_MD_ERR_NOMEM;
    }
    size_t needed = dst->block_count + src->block_count;
    if (needed > dst->block_cap) {
        size_t new_cap = dst->block_cap ? dst->block_cap : 16U;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2U) {
                return KIRA_MD_ERR_NOMEM;
            }
            new_cap *= 2U;
        }
        if (new_cap > SIZE_MAX / sizeof(kira_md_block_t)) {
            return KIRA_MD_ERR_NOMEM;
        }
        kira_md_block_t *p = (kira_md_block_t *)realloc(
            dst->blocks, new_cap * sizeof(kira_md_block_t));
        if (!p) {
            return KIRA_MD_ERR_NOMEM;
        }
        dst->blocks    = p;
        dst->block_cap = new_cap;
    }
    memcpy(dst->blocks + dst->block_count,
           src->blocks,
           src->block_count * sizeof(kira_md_block_t));
    dst->block_count += src->block_count;
    free(src->blocks);
    memset(src, 0, sizeof(*src));
    return KIRA_MD_OK;
}

static int stream_freeze_slice(kira_md_stream_t *s, const char *data, size_t len) {
    if (!data || len == 0U) {
        return KIRA_MD_OK;
    }
    kira_md_doc_t tmp_doc;
    int rc = kira_md_parse_internal(data, len, &tmp_doc, true);
    if (rc != KIRA_MD_OK) {
        return rc;
    }
    rc = doc_append_move(&s->frozen, &tmp_doc);
    if (rc != KIRA_MD_OK) {
        kira_md_doc_free(&tmp_doc);
        return rc;
    }
    return KIRA_MD_OK;
}

static int stream_freeze_completed(kira_md_stream_t *s) {
    if (!s->tail || s->tail_len == 0U) {
        s->in_code_fence = false;
        s->fence_lang[0] = '\0';
        return KIRA_MD_OK;
    }

    bool in_fence = false;
    char f_char = '\0';
    size_t f_cnt = 0U;
    char f_lang[KIRA_MD_LANG_MAX];
    f_lang[0] = '\0';

    size_t freeze_end = 0U;
    size_t pos = 0U;

    while (pos < s->tail_len) {
        size_t line_start = pos;
        while (pos < s->tail_len && s->tail[pos] != '\n') {
            pos++;
        }
        if (pos >= s->tail_len) {
            /* Incomplete trailing line: inspect for fence open state only */
            size_t rem_len = pos - line_start;
            if (rem_len > 0U && s->tail[line_start + rem_len - 1U] == '\r') {
                rem_len--;
            }
            if (!in_fence) {
                char c_char = '\0';
                size_t c_cnt = 0U;
                char c_lang[KIRA_MD_LANG_MAX];
                if (is_fence_line(s->tail + line_start, rem_len,
                                  &c_char, &c_cnt, c_lang, sizeof(c_lang))) {
                    in_fence = true;
                    f_char   = c_char;
                    f_cnt    = c_cnt;
                    memcpy(f_lang, c_lang, sizeof(f_lang));
                }
            }
            break;
        }

        size_t line_len = pos - line_start;
        if (line_len > 0U && s->tail[line_start + line_len - 1U] == '\r') {
            line_len--;
        }
        const char *line = s->tail + line_start;
        pos++; /* consume '\n' */

        if (in_fence) {
            char c_char = '\0';
            size_t c_cnt = 0U;
            if (is_fence_line(line, line_len, &c_char, &c_cnt, NULL, 0U) &&
                c_char == f_char && c_cnt >= f_cnt) {
                in_fence  = false;
                f_char    = '\0';
                f_cnt     = 0U;
                f_lang[0] = '\0';
                freeze_end = pos;
            }
        } else {
            char c_char = '\0';
            size_t c_cnt = 0U;
            char c_lang[KIRA_MD_LANG_MAX];
            if (is_fence_line(line, line_len, &c_char, &c_cnt,
                              c_lang, sizeof(c_lang))) {
                in_fence = true;
                f_char   = c_char;
                f_cnt    = c_cnt;
                memcpy(f_lang, c_lang, sizeof(f_lang));
            } else if (is_blank_line(line, line_len)) {
                freeze_end = pos;
            }
        }
    }

    if (freeze_end > 0U) {
        int rc = stream_freeze_slice(s, s->tail, freeze_end);
        if (rc != KIRA_MD_OK) {
            return rc;
        }
        size_t rem = s->tail_len - freeze_end;
        if (rem > 0U) {
            memmove(s->tail, s->tail + freeze_end, rem);
        }
        s->tail_len = rem;
        s->tail[rem] = '\0';
    }

    s->in_code_fence = in_fence;
    if (in_fence) {
        memcpy(s->fence_lang, f_lang, sizeof(s->fence_lang));
    } else {
        s->fence_lang[0] = '\0';
    }
    return KIRA_MD_OK;
}

static int stream_tail_grow(kira_md_stream_t *s, size_t needed) {
    if (needed > KIRA_MD_STREAM_TAIL_CAP) {
        needed = KIRA_MD_STREAM_TAIL_CAP;
    }
    if (needed <= s->tail_cap) {
        return KIRA_MD_OK;
    }
    size_t new_cap = s->tail_cap ? s->tail_cap : 256U;
    while (new_cap < needed) {
        if (new_cap >= KIRA_MD_STREAM_TAIL_CAP / 2U) {
            new_cap = KIRA_MD_STREAM_TAIL_CAP;
            break;
        }
        new_cap *= 2U;
    }
    char *p = (char *)realloc(s->tail, new_cap + 1U);
    if (!p) {
        return KIRA_MD_ERR_NOMEM;
    }
    s->tail     = p;
    s->tail_cap = new_cap;
    return KIRA_MD_OK;
}

static int stream_tail_append(kira_md_stream_t *s, const char *bytes, size_t n) {
    if (n == 0U) {
        return KIRA_MD_OK;
    }
    if (s->tail_len + n > KIRA_MD_STREAM_TAIL_CAP) {
        int rc = stream_freeze_completed(s);
        if (rc != KIRA_MD_OK) {
            return rc;
        }
    }
    if (s->tail_len + n > KIRA_MD_STREAM_TAIL_CAP) {
        /* Hard 64 KiB cap reached without block boundary: flush current tail safely */
        bool was_fence = s->in_code_fence;
        char saved_lang[KIRA_MD_LANG_MAX];
        memcpy(saved_lang, s->fence_lang, sizeof(saved_lang));

        if (s->tail_len > 0U) {
            int rc = stream_freeze_slice(s, s->tail, s->tail_len);
            if (rc != KIRA_MD_OK) {
                return rc;
            }
            s->tail_len = 0U;
            s->tail[0]  = '\0';
        }
        if (was_fence) {
            /* Re-open fence header in fresh tail so subsequent code stays code */
            char hdr[3U + KIRA_MD_LANG_MAX + 2U];
            size_t hl = 0U;
            hdr[hl++] = '`';
            hdr[hl++] = '`';
            hdr[hl++] = '`';
            size_t ll = strlen(saved_lang);
            if (ll >= KIRA_MD_LANG_MAX) {
                ll = KIRA_MD_LANG_MAX - 1U;
            }
            if (ll > 0U) {
                memcpy(hdr + hl, saved_lang, ll);
                hl += ll;
            }
            hdr[hl++] = '\n';
            int rc = stream_tail_grow(s, hl);
            if (rc != KIRA_MD_OK) {
                return rc;
            }
            memcpy(s->tail, hdr, hl);
            s->tail_len = hl;
            s->tail[hl] = '\0';
            s->in_code_fence = true;
            memcpy(s->fence_lang, saved_lang, sizeof(s->fence_lang));
        }
        if (n > KIRA_MD_STREAM_TAIL_CAP - s->tail_len) {
            n = KIRA_MD_STREAM_TAIL_CAP - s->tail_len;
        }
        if (n == 0U) {
            return KIRA_MD_OK;
        }
    }

    int rc = stream_tail_grow(s, s->tail_len + n);
    if (rc != KIRA_MD_OK) {
        return rc;
    }
    memcpy(s->tail + s->tail_len, bytes, n);
    s->tail_len += n;
    s->tail[s->tail_len] = '\0';
    return KIRA_MD_OK;
}

static size_t stream_utf8_expected_len(uint8_t lead) {
    if ((lead & 0xE0U) == 0xC0U) {
        return 2U;
    }
    if ((lead & 0xF0U) == 0xE0U) {
        return 3U;
    }
    if ((lead & 0xF8U) == 0xF0U) {
        return 4U;
    }
    return 1U;
}

static int stream_emit_clean_byte(kira_md_stream_t *s, uint8_t u) {
    if (s->utf8_carry_len > 0U) {
        if ((u & 0xC0U) == 0x80U) {
            size_t need = stream_utf8_expected_len(s->utf8_carry[0]);
            if (s->utf8_carry_len < 4U) {
                s->utf8_carry[s->utf8_carry_len++] = u;
            }
            if ((size_t)s->utf8_carry_len >= need) {
                uint8_t seq[4];
                size_t seq_len = s->utf8_carry_len;
                memcpy(seq, s->utf8_carry, seq_len);
                s->utf8_carry_len = 0U;
                return stream_tail_append(s, (const char *)seq, seq_len);
            }
            return KIRA_MD_OK;
        }
        /* Malformed incomplete UTF-8 sequence: drop carry and process current byte */
        s->utf8_carry_len = 0U;
    }

    if ((u & 0x80U) == 0x00U) {
        if ((u < 0x20U && u != (uint8_t)'\t' && u != (uint8_t)'\n' && u != (uint8_t)'\r') ||
            u == 0x7FU) {
            return KIRA_MD_OK;
        }
        char c = (char)u;
        return stream_tail_append(s, &c, 1U);
    }

    if ((u & 0xE0U) == 0xC0U || (u & 0xF0U) == 0xE0U || (u & 0xF8U) == 0xF0U) {
        s->utf8_carry[0]  = u;
        s->utf8_carry_len = 1U;
        return KIRA_MD_OK;
    }

    /* Stray continuation or invalid UTF-8 lead byte: discard */
    return KIRA_MD_OK;
}

int kira_md_stream_init(kira_md_stream_t *s, size_t max_cols) {
    if (!s) {
        return KIRA_MD_ERR_ARGS;
    }
    if (max_cols == 0U) {
        return KIRA_MD_ERR_WIDTH;
    }
    memset(s, 0, sizeof(*s));
    s->max_cols = max_cols;
    return KIRA_MD_OK;
}

int kira_md_stream_feed(kira_md_stream_t *s, const char *chunk, size_t len) {
    if (!s || (!chunk && len > 0U)) {
        return KIRA_MD_ERR_ARGS;
    }
    if (len == 0U) {
        return KIRA_MD_OK;
    }

    /* 4-state cross-chunk ANSI/OSC stripper BEFORE appending to tail */
    for (size_t i = 0U; i < len; i++) {
        uint8_t u = (uint8_t)chunk[i];

        switch (s->ansi_state) {
            case KIRA_ANSI_NONE:
                if (u == 0x1BU) {
                    s->ansi_state     = KIRA_ANSI_ESC;
                    s->ansi_discard_n = 1U;
                    continue;
                }
                break;

            case KIRA_ANSI_ESC:
                if (u == (uint8_t)'[') {
                    s->ansi_state = KIRA_ANSI_CSI;
                    if (s->ansi_discard_n < KIRA_MD_ANSI_DISCARD_CAP) {
                        s->ansi_discard_n++;
                    }
                    continue;
                }
                if (u == (uint8_t)']') {
                    s->ansi_state = KIRA_ANSI_OSC;
                    if (s->ansi_discard_n < KIRA_MD_ANSI_DISCARD_CAP) {
                        s->ansi_discard_n++;
                    }
                    continue;
                }
                if (u == 0x1BU) {
                    s->ansi_discard_n = 1U;
                    continue;
                }
                if (u >= 0x40U && u <= 0x7EU) {
                    /* 2-byte ESC sequence or ST ('\\') terminator */
                    s->ansi_state     = KIRA_ANSI_NONE;
                    s->ansi_discard_n = 0U;
                    continue;
                }
                if (u >= 0x20U && u <= 0x2FU) {
                    s->ansi_discard_n++;
                    if (s->ansi_discard_n >= KIRA_MD_ANSI_DISCARD_CAP) {
                        s->ansi_state     = KIRA_ANSI_NONE;
                        s->ansi_discard_n = 0U;
                    }
                    continue;
                }
                /* Unexpected byte after ESC: exit ESC state and emit byte */
                s->ansi_state     = KIRA_ANSI_NONE;
                s->ansi_discard_n = 0U;
                break;

            case KIRA_ANSI_CSI:
                if (u == 0x1BU) {
                    s->ansi_state     = KIRA_ANSI_ESC;
                    s->ansi_discard_n = 1U;
                    continue;
                }
                s->ansi_discard_n++;
                if ((u >= 0x40U && u <= 0x7EU) ||
                    s->ansi_discard_n >= KIRA_MD_ANSI_DISCARD_CAP) {
                    s->ansi_state     = KIRA_ANSI_NONE;
                    s->ansi_discard_n = 0U;
                }
                continue;

            case KIRA_ANSI_OSC:
                if (u == 0x07U) {
                    /* BEL terminates OSC */
                    s->ansi_state     = KIRA_ANSI_NONE;
                    s->ansi_discard_n = 0U;
                    continue;
                }
                if (u == 0x1BU) {
                    /* Possible ST (ESC \) terminator */
                    s->ansi_state     = KIRA_ANSI_ESC;
                    s->ansi_discard_n = 1U;
                    continue;
                }
                s->ansi_discard_n++;
                if (s->ansi_discard_n >= KIRA_MD_ANSI_DISCARD_CAP) {
                    s->ansi_state     = KIRA_ANSI_NONE;
                    s->ansi_discard_n = 0U;
                }
                continue;
        }

        int rc = stream_emit_clean_byte(s, u);
        if (rc != KIRA_MD_OK) {
            return rc;
        }
    }

    return stream_freeze_completed(s);
}

static int stream_build_synthetic_tail(const kira_md_stream_t *s, md_strbuf_t *out) {
    sb_init(out);
    if (!s->tail || s->tail_len == 0U) {
        return sb_ensure_nul(out);
    }
    int rc = sb_append_mem(out, s->tail, s->tail_len);
    if (rc != KIRA_MD_OK) {
        sb_free(out);
        return rc;
    }

    /* 1. Scan lines to detect unclosed fenced code block */
    bool in_fence = false;
    char f_char = '\0';
    size_t f_cnt = 0U;
    size_t inline_scan_start = 0U;
    size_t pos = 0U;

    while (pos < out->len) {
        size_t line_start = pos;
        while (pos < out->len && out->data[pos] != '\n') {
            pos++;
        }
        size_t line_len = pos - line_start;
        if (line_len > 0U && out->data[line_start + line_len - 1U] == '\r') {
            line_len--;
        }
        size_t next_pos = (pos < out->len) ? (pos + 1U) : pos;

        if (in_fence) {
            char c_char = '\0';
            size_t c_cnt = 0U;
            if (is_fence_line(out->data + line_start, line_len,
                              &c_char, &c_cnt, NULL, 0U) &&
                c_char == f_char && c_cnt >= f_cnt) {
                in_fence = false;
                inline_scan_start = next_pos;
            }
        } else {
            char c_char = '\0';
            size_t c_cnt = 0U;
            if (is_fence_line(out->data + line_start, line_len,
                              &c_char, &c_cnt, NULL, 0U)) {
                in_fence = true;
                f_char   = c_char;
                f_cnt    = c_cnt;
            }
        }
        pos = next_pos;
    }

    if (in_fence) {
        if (out->len > 0U && out->data[out->len - 1U] != '\n') {
            rc = sb_append_char(out, '\n');
            if (rc != KIRA_MD_OK) {
                sb_free(out);
                return rc;
            }
        }
        for (size_t k = 0U; k < f_cnt; k++) {
            rc = sb_append_char(out, f_char ? f_char : '`');
            if (rc != KIRA_MD_OK) {
                sb_free(out);
                return rc;
            }
        }
        return KIRA_MD_OK;
    }

    /* 2. Outside code fence: detect unclosed `, **, and * in LIFO order */
    bool in_code = false;
    uint8_t emph_stack[4];
    size_t emph_depth = 0U;
    bool in_bold = false;
    bool in_italic = false;
    bool at_line_start = true;

    for (size_t i = inline_scan_start; i < out->len; ) {
        char c = out->data[i];
        if (c == '\n') {
            at_line_start = true;
            i++;
            continue;
        }
        if (at_line_start && (c == ' ' || c == '\t')) {
            i++;
            continue;
        }
        if (!in_code && c == '\\' && i + 1U < out->len) {
            at_line_start = false;
            i += 2U;
            continue;
        }
        if (c == '`') {
            in_code = !in_code;
            at_line_start = false;
            i++;
            continue;
        }
        if (in_code) {
            at_line_start = false;
            i++;
            continue;
        }
        if (c == '*' && i + 1U < out->len && out->data[i + 1U] == '*') {
            if (in_bold) {
                in_bold = false;
                for (size_t k = emph_depth; k > 0U; k--) {
                    if (emph_stack[k - 1U] == 2U) {
                        memmove(&emph_stack[k - 1U], &emph_stack[k],
                                emph_depth - k);
                        emph_depth--;
                        break;
                    }
                }
            } else {
                in_bold = true;
                if (emph_depth < sizeof(emph_stack)) {
                    emph_stack[emph_depth++] = 2U;
                }
            }
            at_line_start = false;
            i += 2U;
            continue;
        }
        if (c == '*') {
            /* Skip bullet markers "* " at start of line */
            if (at_line_start && i + 1U < out->len && md_is_space(out->data[i + 1U])) {
                at_line_start = false;
                i++;
                continue;
            }
            if (in_italic) {
                in_italic = false;
                for (size_t k = emph_depth; k > 0U; k--) {
                    if (emph_stack[k - 1U] == 1U) {
                        memmove(&emph_stack[k - 1U], &emph_stack[k],
                                emph_depth - k);
                        emph_depth--;
                        break;
                    }
                }
            } else if (i + 1U < out->len && !md_is_space(out->data[i + 1U])) {
                in_italic = true;
                if (emph_depth < sizeof(emph_stack)) {
                    emph_stack[emph_depth++] = 1U;
                }
            }
            at_line_start = false;
            i++;
            continue;
        }
        at_line_start = false;
        i++;
    }

    if (in_code) {
        rc = sb_append_char(out, '`');
        if (rc != KIRA_MD_OK) {
            sb_free(out);
            return rc;
        }
    }
    while (emph_depth > 0U) {
        uint8_t tok = emph_stack[--emph_depth];
        if (tok == 2U) {
            rc = sb_append_mem(out, "**", 2U);
        } else {
            while (out->len > 0U && md_is_space(out->data[out->len - 1U])) {
                out->len--;
                out->data[out->len] = '\0';
            }
            rc = sb_append_char(out, '*');
        }
        if (rc != KIRA_MD_OK) {
            sb_free(out);
            return rc;
        }
    }
    return KIRA_MD_OK;
}

int kira_md_stream_render(const kira_md_stream_t *s, kira_md_layout_t *out_tail) {
    if (!s || !out_tail) {
        return KIRA_MD_ERR_ARGS;
    }
    size_t cols = s->max_cols ? s->max_cols : 80U;
    memset(out_tail, 0, sizeof(*out_tail));
    out_tail->max_cols = cols;

    md_strbuf_t synth;
    int rc = stream_build_synthetic_tail(s, &synth);
    if (rc != KIRA_MD_OK) {
        return rc;
    }

    if (synth.len > 0U) {
        kira_md_doc_t tail_doc;
        rc = kira_md_parse_internal(synth.data, synth.len, &tail_doc, true);
        sb_free(&synth);
        if (rc != KIRA_MD_OK) {
            return rc;
        }
        kira_md_layout_opts_t opts;
        kira_md_layout_opts_default(&opts, cols);
        rc = kira_md_layout(&tail_doc, &opts, out_tail);
        kira_md_doc_free(&tail_doc);
        if (rc != KIRA_MD_OK) {
            return rc;
        }
    } else {
        sb_free(&synth);
    }

    /* Update / enforce monotonically non-decreasing tail_height_floor */
    if (out_tail->line_count > s->tail_height_floor) {
        ((kira_md_stream_t *)s)->tail_height_floor = out_tail->line_count;
    } else {
        while (out_tail->line_count < s->tail_height_floor) {
            rc = layout_push_line(out_tail, KIRA_MD_BLOCK_PARAGRAPH, 0U,
                                  true, false, true,
                                  "", 0U, "", 0U, 0U, NULL, 0U);
            if (rc != KIRA_MD_OK) {
                kira_md_layout_free(out_tail);
                return rc;
            }
        }
    }

    return KIRA_MD_OK;
}

int kira_md_stream_rewrap(kira_md_stream_t *s, size_t new_cols) {
    if (!s) {
        return KIRA_MD_ERR_ARGS;
    }
    if (new_cols == 0U) {
        return KIRA_MD_ERR_WIDTH;
    }
    s->max_cols          = new_cols;
    s->tail_height_floor = 0U;
    return KIRA_MD_OK;
}

int kira_md_stream_finish(kira_md_stream_t *s) {
    if (!s) {
        return KIRA_MD_ERR_ARGS;
    }
    s->ansi_state     = KIRA_ANSI_NONE;
    s->ansi_discard_n = 0U;
    s->utf8_carry_len = 0U;

    if (s->tail && s->tail_len > 0U) {
        int rc = stream_freeze_slice(s, s->tail, s->tail_len);
        if (rc != KIRA_MD_OK) {
            return rc;
        }
        s->tail_len  = 0U;
        s->tail[0]   = '\0';
    }
    s->in_code_fence = false;
    s->fence_lang[0] = '\0';
    return KIRA_MD_OK;
}

void kira_md_stream_free(kira_md_stream_t *s) {
    if (!s) {
        return;
    }
    kira_md_doc_free(&s->frozen);
    free(s->tail);
    memset(s, 0, sizeof(*s));
}

static bool layout_has_style(const kira_md_layout_t *layout, uint8_t style_bit) {
    if (!layout) {
        return false;
    }
    for (size_t i = 0U; i < layout->line_count; i++) {
        const kira_md_line_t *ln = &layout->lines[i];
        for (size_t j = 0U; j < ln->span_count; j++) {
            if ((ln->spans[j].style & style_bit) != 0U) {
                return true;
            }
        }
    }
    return false;
}

int kira_md_stream_w30_selftest(void) {
    kira_md_stream_t s;
    kira_md_layout_t lay;
    char plain[512];
    int rc;

    /* 1. Split-chunk OSC-52 ("\x1b]" + "52;c;...\x07"), CSI, ST, and <=64 B discard cap */
    rc = kira_md_stream_init(&s, 80U);
    if (rc != KIRA_MD_OK) {
        return -1;
    }
    rc = kira_md_stream_feed(&s, "Hello \x1b]", 8U);
    if (rc != KIRA_MD_OK || s.ansi_state != KIRA_ANSI_OSC) {
        kira_md_stream_free(&s);
        return -2;
    }
    rc = kira_md_stream_feed(&s, "52;c;SGVsbG8=\x07World", 19U);
    if (rc != KIRA_MD_OK || s.ansi_state != KIRA_ANSI_NONE) {
        kira_md_stream_free(&s);
        return -3;
    }
    rc = kira_md_stream_feed(&s, " \x1b[", 3U);
    if (rc != KIRA_MD_OK || s.ansi_state != KIRA_ANSI_CSI) {
        kira_md_stream_free(&s);
        return -4;
    }
    rc = kira_md_stream_feed(&s, "31mOK\x1b]52;c;xyz\x1b", 16U);
    if (rc != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -5;
    }
    rc = kira_md_stream_feed(&s, "\\!", 2U);
    if (rc != KIRA_MD_OK || s.ansi_state != KIRA_ANSI_NONE) {
        kira_md_stream_free(&s);
        return -6;
    }
    rc = kira_md_stream_render(&s, &lay);
    if (rc != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -7;
    }
    rc = kira_md_render_plain(&lay, plain, sizeof(plain), NULL);
    kira_md_layout_free(&lay);
    if (rc != KIRA_MD_OK || strcmp(plain, "Hello World OK!") != 0) {
        kira_md_stream_free(&s);
        return -8;
    }
    /* Bounded <=64 B discard cap on malformed unterminated OSC */
    char mal[80];
    mal[0] = '\x1b';
    mal[1] = ']';
    memset(mal + 2, 'A', 70U);
    mal[72] = 'Z';
    rc = kira_md_stream_feed(&s, mal, 73U);
    if (rc != KIRA_MD_OK || s.ansi_state != KIRA_ANSI_NONE ||
        !s.tail || strchr(s.tail, 'Z') == NULL) {
        kira_md_stream_free(&s);
        return -9;
    }
    kira_md_stream_free(&s);

    /* 2. Strict URL scheme filter: reject javascript:/file:/data:/partial */
    if (kira_md_stream_init(&s, 80U) != KIRA_MD_OK) {
        return -10;
    }
    const char *bad_links =
        "[x](javascript:alert(1)) [y](file:///etc/passwd) "
        "[z](data:text/html,hi) [p](https://partial";
    if (kira_md_stream_feed(&s, bad_links, strlen(bad_links)) != KIRA_MD_OK ||
        kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -11;
    }
    if (layout_has_style(&lay, KIRA_MD_STYLE_LINK)) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -12;
    }
    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    /* 3. Strict URL allowlist: https:// and case-insensitive HTTP:// */
    if (kira_md_stream_init(&s, 80U) != KIRA_MD_OK) {
        return -13;
    }
    const char *good_links = "[Kira](https://kiraos.dev) and [Docs](HTTP://docs.kiraos.dev)";
    if (kira_md_stream_feed(&s, good_links, strlen(good_links)) != KIRA_MD_OK ||
        kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -14;
    }
    if (!layout_has_style(&lay, KIRA_MD_STYLE_LINK)) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -15;
    }
    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    /* 4. 4-construct synthetic closing: ``` / ** / * / ` */
    /* 4a. Unclosed code fence ``` */
    if (kira_md_stream_init(&s, 80U) != KIRA_MD_OK) {
        return -16;
    }
    const char *unclosed_fence = "```c\nint x = 1;";
    if (kira_md_stream_feed(&s, unclosed_fence, strlen(unclosed_fence)) != KIRA_MD_OK ||
        !s.in_code_fence || strcmp(s.fence_lang, "c") != 0 ||
        kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -17;
    }
    if (lay.line_count == 0U || lay.lines[0].block_type != KIRA_MD_BLOCK_CODE_BLOCK) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -18;
    }
    kira_md_layout_free(&lay);
    /* Closing the fence freezes into s.frozen */
    if (kira_md_stream_feed(&s, "\n```\n", 5U) != KIRA_MD_OK ||
        s.in_code_fence || s.frozen.block_count != 1U ||
        s.frozen.blocks[0].type != KIRA_MD_BLOCK_CODE_BLOCK) {
        kira_md_stream_free(&s);
        return -19;
    }
    kira_md_stream_free(&s);

    /* 4b. Unclosed ** bold */
    if (kira_md_stream_init(&s, 80U) != KIRA_MD_OK) {
        return -20;
    }
    if (kira_md_stream_feed(&s, "Hello **bold", 12U) != KIRA_MD_OK ||
        kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -21;
    }
    if (!layout_has_style(&lay, KIRA_MD_STYLE_BOLD)) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -22;
    }
    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    /* 4c. Unclosed * italic */
    if (kira_md_stream_init(&s, 80U) != KIRA_MD_OK) {
        return -23;
    }
    if (kira_md_stream_feed(&s, "Hello *italic", 13U) != KIRA_MD_OK ||
        kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -24;
    }
    if (!layout_has_style(&lay, KIRA_MD_STYLE_ITALIC)) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -25;
    }
    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    /* 4d. Unclosed ` inline code */
    if (kira_md_stream_init(&s, 80U) != KIRA_MD_OK) {
        return -26;
    }
    if (kira_md_stream_feed(&s, "Run `kira_md", 12U) != KIRA_MD_OK ||
        kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -27;
    }
    if (!layout_has_style(&lay, KIRA_MD_STYLE_CODE)) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -28;
    }
    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    /* 5. <= 64 KiB hard tail cap */
    if (kira_md_stream_init(&s, 80U) != KIRA_MD_OK) {
        return -29;
    }
    char blk[4096];
    memset(blk, 'a', sizeof(blk));
    for (size_t k = 0U; k < 20U; k++) { /* 80 KiB total */
        if (kira_md_stream_feed(&s, blk, sizeof(blk)) != KIRA_MD_OK) {
            kira_md_stream_free(&s);
            return -30;
        }
        if (s.tail_len > KIRA_MD_STREAM_TAIL_CAP ||
            s.tail_cap > KIRA_MD_STREAM_TAIL_CAP) {
            kira_md_stream_free(&s);
            return -31;
        }
    }
    kira_md_stream_free(&s);

    /* 6. tail_height_floor monotonicity and reset on rewrap */
    if (kira_md_stream_init(&s, 20U) != KIRA_MD_OK) {
        return -32;
    }
    const char *long_para =
        "Zero flicker streaming markdown layout engine test paragraph";
    if (kira_md_stream_feed(&s, long_para, strlen(long_para)) != KIRA_MD_OK ||
        kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -33;
    }
    size_t floor1 = s.tail_height_floor;
    if (floor1 < 3U || lay.line_count != floor1) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -34;
    }
    kira_md_layout_free(&lay);

    /* Freeze paragraph via \n\n and leave a 1-line tail: height must stay >= floor1 */
    if (kira_md_stream_feed(&s, "\n\nhi", 4U) != KIRA_MD_OK ||
        s.frozen.block_count != 1U ||
        kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -35;
    }
    if (lay.line_count != floor1 || s.tail_height_floor != floor1) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -36;
    }
    kira_md_layout_free(&lay);

    /* Rewrap resets tail_height_floor to 0 */
    if (kira_md_stream_rewrap(&s, 80U) != KIRA_MD_OK ||
        s.tail_height_floor != 0U || s.max_cols != 80U) {
        kira_md_stream_free(&s);
        return -37;
    }
    if (kira_md_stream_render(&s, &lay) != KIRA_MD_OK) {
        kira_md_stream_free(&s);
        return -38;
    }
    if (lay.line_count != 1U || s.tail_height_floor != 1U) {
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
        return -39;
    }
    kira_md_layout_free(&lay);

    /* Finish freezes remaining tail */
    if (kira_md_stream_finish(&s) != KIRA_MD_OK ||
        s.tail_len != 0U || s.frozen.block_count != 2U) {
        kira_md_stream_free(&s);
        return -40;
    }
    kira_md_stream_free(&s);

    return 0;
}
