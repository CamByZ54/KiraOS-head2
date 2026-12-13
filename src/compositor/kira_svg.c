/*
 * KiraOS v1.7.0 Lightweight SVG Vector Icon Parser
 * Pure C11, 100% self-contained, zero external libraries.
 */

#include "kira_svg.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_SVG_MAX_FILE_BYTES (16U * 1024U * 1024U)
#define KIRA_SVG_TAG_NAME_MAX   32U

/* ---- Internal helpers ---- */

static float svg_clampf(float v, float lo, float hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static bool svg_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f';
}

static bool svg_is_name_start(char c) {
    unsigned char uc = (unsigned char)c;
    return isalpha(uc) || c == '_' || c == ':';
}

static bool svg_is_name_char(char c) {
    unsigned char uc = (unsigned char)c;
    return isalnum(uc) || c == '_' || c == '-' || c == '.' || c == ':';
}

static int svg_tolower_ascii(char c) {
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return (unsigned char)c;
}

static bool svg_ieq_n(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) {
        return false;
    }
    for (size_t i = 0; i < alen; ++i) {
        if (svg_tolower_ascii(a[i]) != svg_tolower_ascii(b[i])) {
            return false;
        }
    }
    return true;
}

static int svg_hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static void svg_trim(const char **ptr, size_t *len) {
    const char *p = *ptr;
    size_t n = *len;
    while (n > 0 && svg_is_space(*p)) {
        p++;
        n--;
    }
    while (n > 0 && svg_is_space(p[n - 1])) {
        n--;
    }
    *ptr = p;
    *len = n;
}

/* Parse a finite float from [s, s + len). Optionally allow trailing "px" unit. */
static bool svg_parse_float_n(const char *s, size_t len, bool allow_px, float *out_val) {
    svg_trim(&s, &len);
    if (len == 0 || len >= 64) {
        return false;
    }

    char buf[64];
    for (size_t i = 0; i < len; ++i) {
        if (s[i] == '\0') {
            return false;
        }
        buf[i] = s[i];
    }
    buf[len] = '\0';

    /* Reject nan / inf / hex-float forms by requiring leading [+-]?[0-9.] */
    const char *p = buf;
    if (*p == '+' || *p == '-') {
        p++;
    }
    if (!((*p >= '0' && *p <= '9') || *p == '.')) {
        return false;
    }
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        return false;
    }

    errno = 0;
    char *end = NULL;
    float val = strtof(buf, &end);
    if (end == buf || errno == ERANGE) {
        return false;
    }
    /* Reject NaN / Inf without <math.h> */
    if (val != val || val > 3.402823466e38f || val < -3.402823466e38f) {
        return false;
    }

    size_t rem = (size_t)((buf + len) - end);
    if (rem > 0) {
        if (allow_px && svg_ieq_n(end, rem, "px")) {
            /* Allowed pixel unit */
        } else {
            return false;
        }
    }

    *out_val = val;
    return true;
}

/* Parse viewBox="minx miny width height" (whitespace and/or single comma separators). */
static int svg_parse_viewbox(const char *s, size_t len, kira_svg_viewbox_t *out_vb) {
    svg_trim(&s, &len);
    if (len == 0) {
        return KIRA_SVG_ERR_NUMBER;
    }

    float vals[4];
    size_t pos = 0;
    for (int i = 0; i < 4; ++i) {
        while (pos < len && svg_is_space(s[pos])) {
            pos++;
        }
        if (i > 0 && pos < len && s[pos] == ',') {
            pos++;
            while (pos < len && svg_is_space(s[pos])) {
                pos++;
            }
        }
        if (pos >= len) {
            return KIRA_SVG_ERR_NUMBER;
        }
        size_t start = pos;
        while (pos < len && !svg_is_space(s[pos]) && s[pos] != ',') {
            pos++;
        }
        if (!svg_parse_float_n(s + start, pos - start, false, &vals[i])) {
            return KIRA_SVG_ERR_NUMBER;
        }
    }

    while (pos < len && svg_is_space(s[pos])) {
        pos++;
    }
    if (pos != len) {
        return KIRA_SVG_ERR_NUMBER;
    }
    if (vals[2] <= 0.0f || vals[3] <= 0.0f) {
        return KIRA_SVG_ERR_RANGE;
    }

    out_vb->x      = vals[0];
    out_vb->y      = vals[1];
    out_vb->width  = vals[2];
    out_vb->height = vals[3];
    return KIRA_SVG_OK;
}

/* ---- Named color table ---- */

typedef struct {
    const char *name;
    uint8_t     r;
    uint8_t     g;
    uint8_t     b;
} svg_named_color_t;

static const svg_named_color_t k_named_colors[] = {
    { "black",   0x00, 0x00, 0x00 },
    { "white",   0xFF, 0xFF, 0xFF },
    { "red",     0xFF, 0x00, 0x00 },
    { "green",   0x00, 0x80, 0x00 },
    { "lime",    0x00, 0xFF, 0x00 },
    { "blue",    0x00, 0x00, 0xFF },
    { "yellow",  0xFF, 0xFF, 0x00 },
    { "cyan",    0x00, 0xFF, 0xFF },
    { "aqua",    0x00, 0xFF, 0xFF },
    { "magenta", 0xFF, 0x00, 0xFF },
    { "fuchsia", 0xFF, 0x00, 0xFF },
    { "gray",    0x80, 0x80, 0x80 },
    { "grey",    0x80, 0x80, 0x80 },
    { "silver",  0xC0, 0xC0, 0xC0 },
    { "orange",  0xFF, 0xA5, 0x00 },
    { "purple",  0x80, 0x00, 0x80 },
    { "navy",    0x00, 0x00, 0x80 },
    { "teal",    0x00, 0x80, 0x80 },
    { "maroon",  0x80, 0x00, 0x00 },
    { "olive",   0x80, 0x80, 0x00 }
};

int kira_svg_parse_color(const char *str,
                         size_t len,
                         kira_svg_color_t *out_color,
                         bool *out_is_none) {
    if (!str || !out_color || !out_is_none) {
        return KIRA_SVG_ERR_ARGS;
    }

    svg_trim(&str, &len);
    if (len == 0) {
        return KIRA_SVG_ERR_COLOR;
    }

    if (svg_ieq_n(str, len, "none")) {
        out_color->r = 0;
        out_color->g = 0;
        out_color->b = 0;
        out_color->a = 0;
        *out_is_none = true;
        return KIRA_SVG_OK;
    }

    if (svg_ieq_n(str, len, "transparent")) {
        out_color->r = 0;
        out_color->g = 0;
        out_color->b = 0;
        out_color->a = 0;
        *out_is_none = false;
        return KIRA_SVG_OK;
    }

    if (str[0] == '#') {
        if (len == 4 || len == 5) {
            int r = svg_hex_val(str[1]);
            int g = svg_hex_val(str[2]);
            int b = svg_hex_val(str[3]);
            int a = (len == 5) ? svg_hex_val(str[4]) : 15;
            if (r < 0 || g < 0 || b < 0 || a < 0) {
                return KIRA_SVG_ERR_COLOR;
            }
            out_color->r = (uint8_t)((r << 4) | r);
            out_color->g = (uint8_t)((g << 4) | g);
            out_color->b = (uint8_t)((b << 4) | b);
            out_color->a = (uint8_t)((a << 4) | a);
            *out_is_none = false;
            return KIRA_SVG_OK;
        }
        if (len == 7 || len == 9) {
            int nibs[8];
            size_t count = len - 1;
            for (size_t i = 0; i < count; ++i) {
                nibs[i] = svg_hex_val(str[1 + i]);
                if (nibs[i] < 0) {
                    return KIRA_SVG_ERR_COLOR;
                }
            }
            out_color->r = (uint8_t)((nibs[0] << 4) | nibs[1]);
            out_color->g = (uint8_t)((nibs[2] << 4) | nibs[3]);
            out_color->b = (uint8_t)((nibs[4] << 4) | nibs[5]);
            out_color->a = (len == 9) ? (uint8_t)((nibs[6] << 4) | nibs[7]) : 0xFF;
            *out_is_none = false;
            return KIRA_SVG_OK;
        }
        return KIRA_SVG_ERR_COLOR;
    }

    size_t num_named = sizeof(k_named_colors) / sizeof(k_named_colors[0]);
    for (size_t i = 0; i < num_named; ++i) {
        if (svg_ieq_n(str, len, k_named_colors[i].name)) {
            out_color->r = k_named_colors[i].r;
            out_color->g = k_named_colors[i].g;
            out_color->b = k_named_colors[i].b;
            out_color->a = 0xFF;
            *out_is_none = false;
            return KIRA_SVG_OK;
        }
    }

    return KIRA_SVG_ERR_COLOR;
}

/* ---- Parser state ---- */

typedef struct {
    char             tag[KIRA_SVG_TAG_NAME_MAX];
    kira_svg_style_t style;
    bool             skip_render;
} svg_stack_frame_t;

typedef struct {
    const char       *src;
    size_t            len;
    size_t            pos;
    size_t            line;
    size_t            col;
    kira_svg_doc_t   *doc;
    svg_stack_frame_t stack[KIRA_SVG_MAX_DEPTH];
    size_t            depth;
    bool              saw_svg;
} svg_parser_t;

static void svg_set_error(svg_parser_t *p, int code, const char *msg) {
    if (!p || !p->doc) {
        return;
    }
    p->doc->err.code = code;
    p->doc->err.line = p->line;
    p->doc->err.col  = p->col;
    if (msg) {
        snprintf(p->doc->err.msg, sizeof(p->doc->err.msg), "%s", msg);
    } else {
        snprintf(p->doc->err.msg, sizeof(p->doc->err.msg), "%s", kira_svg_strerror(code));
    }
}

static char svg_peek(const svg_parser_t *p) {
    return (p->pos < p->len) ? p->src[p->pos] : '\0';
}

static char svg_advance(svg_parser_t *p) {
    if (p->pos >= p->len) {
        return '\0';
    }
    char c = p->src[p->pos++];
    if (c == '\n') {
        p->line++;
        p->col = 1;
    } else {
        p->col++;
    }
    return c;
}

static bool svg_starts_with(const svg_parser_t *p, const char *lit) {
    size_t n = strlen(lit);
    if (p->pos + n > p->len) {
        return false;
    }
    return memcmp(p->src + p->pos, lit, n) == 0;
}

static void svg_skip_ws(svg_parser_t *p) {
    while (p->pos < p->len && svg_is_space(p->src[p->pos])) {
        svg_advance(p);
    }
}

static kira_svg_style_t svg_default_style(void) {
    kira_svg_style_t st;
    st.fill.r         = 0x00;
    st.fill.g         = 0x00;
    st.fill.b         = 0x00;
    st.fill.a         = 0xFF;
    st.stroke.r       = 0x00;
    st.stroke.g       = 0x00;
    st.stroke.b       = 0x00;
    st.stroke.a       = 0x00;
    st.stroke_width   = 1.0f;
    st.opacity        = 1.0f;
    st.fill_opacity   = 1.0f;
    st.stroke_opacity = 1.0f;
    st.has_fill       = true;
    st.has_stroke     = false;
    return st;
}

static int svg_append_shape(kira_svg_doc_t *doc, const kira_svg_shape_t *shape) {
    if (doc->shape_count == doc->shape_cap) {
        size_t new_cap = (doc->shape_cap == 0) ? 16U : (doc->shape_cap * 2U);
        if (new_cap < doc->shape_cap || new_cap > SIZE_MAX / sizeof(kira_svg_shape_t)) {
            return KIRA_SVG_ERR_NOMEM;
        }
        kira_svg_shape_t *grown =
            (kira_svg_shape_t *)realloc(doc->shapes, new_cap * sizeof(kira_svg_shape_t));
        if (!grown) {
            return KIRA_SVG_ERR_NOMEM;
        }
        doc->shapes    = grown;
        doc->shape_cap = new_cap;
    }
    doc->shapes[doc->shape_count++] = *shape;
    return KIRA_SVG_OK;
}

/* Apply a single presentation property (from XML attribute or CSS style="..."). */
static int svg_apply_style_prop(svg_parser_t *p,
                                kira_svg_style_t *st,
                                float *elem_opacity,
                                const char *name,
                                size_t name_len,
                                const char *val,
                                size_t val_len) {
    if (svg_ieq_n(name, name_len, "fill")) {
        kira_svg_color_t c;
        bool is_none = false;
        int rc = kira_svg_parse_color(val, val_len, &c, &is_none);
        if (rc != KIRA_SVG_OK) {
            svg_set_error(p, KIRA_SVG_ERR_COLOR, "invalid fill color");
            return rc;
        }
        st->fill     = c;
        st->has_fill = !is_none;
        return KIRA_SVG_OK;
    }

    if (svg_ieq_n(name, name_len, "stroke")) {
        kira_svg_color_t c;
        bool is_none = false;
        int rc = kira_svg_parse_color(val, val_len, &c, &is_none);
        if (rc != KIRA_SVG_OK) {
            svg_set_error(p, KIRA_SVG_ERR_COLOR, "invalid stroke color");
            return rc;
        }
        st->stroke     = c;
        st->has_stroke = !is_none;
        return KIRA_SVG_OK;
    }

    if (svg_ieq_n(name, name_len, "stroke-width")) {
        float sw = 0.0f;
        if (!svg_parse_float_n(val, val_len, true, &sw)) {
            svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid stroke-width");
            return KIRA_SVG_ERR_NUMBER;
        }
        if (sw < 0.0f) {
            svg_set_error(p, KIRA_SVG_ERR_RANGE, "negative stroke-width");
            return KIRA_SVG_ERR_RANGE;
        }
        st->stroke_width = sw;
        return KIRA_SVG_OK;
    }

    if (svg_ieq_n(name, name_len, "opacity")) {
        float op = 1.0f;
        if (!svg_parse_float_n(val, val_len, false, &op)) {
            svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid opacity");
            return KIRA_SVG_ERR_NUMBER;
        }
        *elem_opacity = svg_clampf(op, 0.0f, 1.0f);
        return KIRA_SVG_OK;
    }

    if (svg_ieq_n(name, name_len, "fill-opacity")) {
        float op = 1.0f;
        if (!svg_parse_float_n(val, val_len, false, &op)) {
            svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid fill-opacity");
            return KIRA_SVG_ERR_NUMBER;
        }
        st->fill_opacity = svg_clampf(op, 0.0f, 1.0f);
        return KIRA_SVG_OK;
    }

    if (svg_ieq_n(name, name_len, "stroke-opacity")) {
        float op = 1.0f;
        if (!svg_parse_float_n(val, val_len, false, &op)) {
            svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid stroke-opacity");
            return KIRA_SVG_ERR_NUMBER;
        }
        st->stroke_opacity = svg_clampf(op, 0.0f, 1.0f);
        return KIRA_SVG_OK;
    }

    return KIRA_SVG_OK;
}

/* Parse inline CSS style="key:val; key2:val2" attribute */
static int svg_parse_inline_style(svg_parser_t *p,
                                  kira_svg_style_t *st,
                                  float *elem_opacity,
                                  const char *s,
                                  size_t len) {
    size_t pos = 0;
    while (pos < len) {
        size_t semi = pos;
        while (semi < len && s[semi] != ';') {
            semi++;
        }
        const char *decl = s + pos;
        size_t decl_len  = semi - pos;
        svg_trim(&decl, &decl_len);
        if (decl_len > 0) {
            const char *colon = (const char *)memchr(decl, ':', decl_len);
            if (colon) {
                const char *k = decl;
                size_t klen   = (size_t)(colon - decl);
                const char *v = colon + 1;
                size_t vlen   = (size_t)((decl + decl_len) - v);
                svg_trim(&k, &klen);
                svg_trim(&v, &vlen);
                if (klen > 0 && vlen > 0) {
                    int rc = svg_apply_style_prop(p, st, elem_opacity, k, klen, v, vlen);
                    if (rc != KIRA_SVG_OK) {
                        return rc;
                    }
                }
            }
        }
        pos = (semi < len) ? (semi + 1) : len;
    }
    return KIRA_SVG_OK;
}

/* Element attributes parsed into a small stack struct */
typedef struct {
    const char *name;
    size_t      name_len;
    const char *val;
    size_t      val_len;
} svg_attr_t;

#define KIRA_SVG_MAX_ATTRS 32U

static int svg_parse_open_tag(svg_parser_t *p,
                              char *out_tag,
                              size_t out_tag_cap,
                              svg_attr_t *attrs,
                              size_t *out_attr_count,
                              bool *out_self_closing) {
    /* Current char is just after '<' */
    if (p->pos >= p->len || !svg_is_name_start(svg_peek(p))) {
        svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "expected element tag name");
        return KIRA_SVG_ERR_SYNTAX;
    }

    size_t tag_start = p->pos;
    while (p->pos < p->len && svg_is_name_char(svg_peek(p))) {
        svg_advance(p);
    }
    size_t tag_len = p->pos - tag_start;
    if (tag_len == 0 || tag_len >= out_tag_cap) {
        svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "invalid or overly long tag name");
        return KIRA_SVG_ERR_SYNTAX;
    }
    memcpy(out_tag, p->src + tag_start, tag_len);
    out_tag[tag_len] = '\0';

    size_t nattrs = 0;
    *out_self_closing = false;

    for (;;) {
        svg_skip_ws(p);
        if (p->pos >= p->len) {
            svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "unterminated start tag");
            return KIRA_SVG_ERR_SYNTAX;
        }
        char c = svg_peek(p);
        if (c == '>') {
            svg_advance(p);
            break;
        }
        if (c == '/') {
            svg_advance(p);
            if (svg_peek(p) != '>') {
                svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "expected '>' after '/'");
                return KIRA_SVG_ERR_SYNTAX;
            }
            svg_advance(p);
            *out_self_closing = true;
            break;
        }
        if (!svg_is_name_start(c)) {
            svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "expected attribute name");
            return KIRA_SVG_ERR_SYNTAX;
        }

        size_t a_start = p->pos;
        while (p->pos < p->len && svg_is_name_char(svg_peek(p))) {
            svg_advance(p);
        }
        size_t a_len = p->pos - a_start;

        svg_skip_ws(p);
        if (svg_peek(p) != '=') {
            svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "expected '=' after attribute name");
            return KIRA_SVG_ERR_SYNTAX;
        }
        svg_advance(p);
        svg_skip_ws(p);

        char quote = svg_peek(p);
        if (quote != '"' && quote != '\'') {
            svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "expected quoted attribute value");
            return KIRA_SVG_ERR_SYNTAX;
        }
        svg_advance(p);

        size_t v_start = p->pos;
        while (p->pos < p->len && svg_peek(p) != quote) {
            svg_advance(p);
        }
        if (p->pos >= p->len) {
            svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "unterminated attribute string");
            return KIRA_SVG_ERR_SYNTAX;
        }
        size_t v_len = p->pos - v_start;
        svg_advance(p); /* consume closing quote */

        if (nattrs < KIRA_SVG_MAX_ATTRS) {
            attrs[nattrs].name     = p->src + a_start;
            attrs[nattrs].name_len = a_len;
            attrs[nattrs].val      = p->src + v_start;
            attrs[nattrs].val_len  = v_len;
            nattrs++;
        }
    }

    *out_attr_count = nattrs;
    return KIRA_SVG_OK;
}

static bool svg_is_non_rendering_container(const char *tag) {
    return strcmp(tag, "defs") == 0 ||
           strcmp(tag, "title") == 0 ||
           strcmp(tag, "desc") == 0 ||
           strcmp(tag, "metadata") == 0 ||
           strcmp(tag, "style") == 0 ||
           strcmp(tag, "clipPath") == 0 ||
           strcmp(tag, "mask") == 0;
}

static int svg_handle_element(svg_parser_t *p,
                              const char *tag,
                              const svg_attr_t *attrs,
                              size_t nattrs,
                              bool self_closing) {
    kira_svg_style_t inherited =
        (p->depth > 0) ? p->stack[p->depth - 1].style : svg_default_style();
    bool parent_skip = (p->depth > 0) ? p->stack[p->depth - 1].skip_render : false;

    kira_svg_style_t st = inherited;
    float elem_opacity  = 1.0f;

    /* First pass: direct presentation attributes */
    const svg_attr_t *inline_style_attr = NULL;
    for (size_t i = 0; i < nattrs; ++i) {
        if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "style")) {
            inline_style_attr = &attrs[i];
            continue;
        }
        int rc = svg_apply_style_prop(p, &st, &elem_opacity,
                                      attrs[i].name, attrs[i].name_len,
                                      attrs[i].val, attrs[i].val_len);
        if (rc != KIRA_SVG_OK) {
            return rc;
        }
    }
    /* Inline style="" overrides direct presentation attributes per SVG spec */
    if (inline_style_attr) {
        int rc = svg_parse_inline_style(p, &st, &elem_opacity,
                                        inline_style_attr->val, inline_style_attr->val_len);
        if (rc != KIRA_SVG_OK) {
            return rc;
        }
    }
    st.opacity = svg_clampf(inherited.opacity * elem_opacity, 0.0f, 1.0f);

    if (strcmp(tag, "svg") == 0) {
        if (!p->saw_svg) {
            p->saw_svg = true;
            float explicit_w = 0.0f;
            float explicit_h = 0.0f;
            bool has_w = false;
            bool has_h = false;

            for (size_t i = 0; i < nattrs; ++i) {
                if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "viewBox")) {
                    int rc = svg_parse_viewbox(attrs[i].val, attrs[i].val_len, &p->doc->viewbox);
                    if (rc != KIRA_SVG_OK) {
                        svg_set_error(p, rc, "invalid viewBox attribute");
                        return rc;
                    }
                    p->doc->has_viewbox = true;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "width")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &explicit_w)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid svg width");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    if (explicit_w < 0.0f) {
                        svg_set_error(p, KIRA_SVG_ERR_RANGE, "negative svg width");
                        return KIRA_SVG_ERR_RANGE;
                    }
                    has_w = true;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "height")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &explicit_h)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid svg height");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    if (explicit_h < 0.0f) {
                        svg_set_error(p, KIRA_SVG_ERR_RANGE, "negative svg height");
                        return KIRA_SVG_ERR_RANGE;
                    }
                    has_h = true;
                }
            }

            if (p->doc->has_viewbox) {
                p->doc->width  = has_w ? explicit_w : p->doc->viewbox.width;
                p->doc->height = has_h ? explicit_h : p->doc->viewbox.height;
            } else if (has_w && has_h && explicit_w > 0.0f && explicit_h > 0.0f) {
                p->doc->viewbox.x      = 0.0f;
                p->doc->viewbox.y      = 0.0f;
                p->doc->viewbox.width  = explicit_w;
                p->doc->viewbox.height = explicit_h;
                p->doc->has_viewbox    = true;
                p->doc->width          = explicit_w;
                p->doc->height         = explicit_h;
            } else {
                p->doc->width  = explicit_w;
                p->doc->height = explicit_h;
            }
        }
    } else if (!p->saw_svg) {
        svg_set_error(p, KIRA_SVG_ERR_NO_SVG, "root element must be <svg>");
        return KIRA_SVG_ERR_NO_SVG;
    } else if (!parent_skip) {
        if (strcmp(tag, "rect") == 0) {
            kira_svg_shape_t shape;
            memset(&shape, 0, sizeof(shape));
            shape.type  = KIRA_SVG_SHAPE_RECT;
            shape.style = st;

            bool has_rx = false;
            bool has_ry = false;

            for (size_t i = 0; i < nattrs; ++i) {
                float v = 0.0f;
                if (strcmp(attrs[i].name_len == 1 ? (attrs[i].name[0] == 'x' ? "x" : "") : "", "x") == 0 &&
                    attrs[i].name_len == 1) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid rect x");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    shape.geom.rect.x = v;
                } else if (attrs[i].name_len == 1 && attrs[i].name[0] == 'y') {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid rect y");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    shape.geom.rect.y = v;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "width")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid rect width");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    if (v < 0.0f) {
                        svg_set_error(p, KIRA_SVG_ERR_RANGE, "negative rect width");
                        return KIRA_SVG_ERR_RANGE;
                    }
                    shape.geom.rect.width = v;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "height")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid rect height");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    if (v < 0.0f) {
                        svg_set_error(p, KIRA_SVG_ERR_RANGE, "negative rect height");
                        return KIRA_SVG_ERR_RANGE;
                    }
                    shape.geom.rect.height = v;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "rx")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid rect rx");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    if (v < 0.0f) {
                        svg_set_error(p, KIRA_SVG_ERR_RANGE, "negative rect rx");
                        return KIRA_SVG_ERR_RANGE;
                    }
                    shape.geom.rect.rx = v;
                    has_rx = true;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "ry")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid rect ry");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    if (v < 0.0f) {
                        svg_set_error(p, KIRA_SVG_ERR_RANGE, "negative rect ry");
                        return KIRA_SVG_ERR_RANGE;
                    }
                    shape.geom.rect.ry = v;
                    has_ry = true;
                }
            }

            if (has_rx && !has_ry) {
                shape.geom.rect.ry = shape.geom.rect.rx;
            } else if (has_ry && !has_rx) {
                shape.geom.rect.rx = shape.geom.rect.ry;
            }
            if (shape.geom.rect.width > 0.0f && shape.geom.rect.rx > shape.geom.rect.width * 0.5f) {
                shape.geom.rect.rx = shape.geom.rect.width * 0.5f;
            }
            if (shape.geom.rect.height > 0.0f && shape.geom.rect.ry > shape.geom.rect.height * 0.5f) {
                shape.geom.rect.ry = shape.geom.rect.height * 0.5f;
            }

            int rc = svg_append_shape(p->doc, &shape);
            if (rc != KIRA_SVG_OK) {
                svg_set_error(p, rc, "out of memory");
                return rc;
            }
        } else if (strcmp(tag, "circle") == 0) {
            kira_svg_shape_t shape;
            memset(&shape, 0, sizeof(shape));
            shape.type  = KIRA_SVG_SHAPE_CIRCLE;
            shape.style = st;

            for (size_t i = 0; i < nattrs; ++i) {
                float v = 0.0f;
                if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "cx")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid circle cx");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    shape.geom.circle.cx = v;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "cy")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid circle cy");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    shape.geom.circle.cy = v;
                } else if (attrs[i].name_len == 1 && attrs[i].name[0] == 'r') {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid circle r");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    if (v < 0.0f) {
                        svg_set_error(p, KIRA_SVG_ERR_RANGE, "negative circle radius");
                        return KIRA_SVG_ERR_RANGE;
                    }
                    shape.geom.circle.r = v;
                }
            }

            int rc = svg_append_shape(p->doc, &shape);
            if (rc != KIRA_SVG_OK) {
                svg_set_error(p, rc, "out of memory");
                return rc;
            }
        } else if (strcmp(tag, "line") == 0) {
            kira_svg_shape_t shape;
            memset(&shape, 0, sizeof(shape));
            shape.type           = KIRA_SVG_SHAPE_LINE;
            shape.style          = st;
            shape.style.has_fill = false; /* Lines have no interior fill area */

            for (size_t i = 0; i < nattrs; ++i) {
                float v = 0.0f;
                if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "x1")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid line x1");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    shape.geom.line.x1 = v;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "y1")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid line y1");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    shape.geom.line.y1 = v;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "x2")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid line x2");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    shape.geom.line.x2 = v;
                } else if (svg_ieq_n(attrs[i].name, attrs[i].name_len, "y2")) {
                    if (!svg_parse_float_n(attrs[i].val, attrs[i].val_len, true, &v)) {
                        svg_set_error(p, KIRA_SVG_ERR_NUMBER, "invalid line y2");
                        return KIRA_SVG_ERR_NUMBER;
                    }
                    shape.geom.line.y2 = v;
                }
            }

            int rc = svg_append_shape(p->doc, &shape);
            if (rc != KIRA_SVG_OK) {
                svg_set_error(p, rc, "out of memory");
                return rc;
            }
        }
    }

    if (!self_closing) {
        if (p->depth >= KIRA_SVG_MAX_DEPTH) {
            svg_set_error(p, KIRA_SVG_ERR_DEPTH, "maximum element nesting depth exceeded");
            return KIRA_SVG_ERR_DEPTH;
        }
        svg_stack_frame_t *frame = &p->stack[p->depth++];
        snprintf(frame->tag, sizeof(frame->tag), "%s", tag);
        frame->style       = st;
        frame->skip_render = parent_skip || svg_is_non_rendering_container(tag);
    }

    return KIRA_SVG_OK;
}

static int svg_parse_close_tag(svg_parser_t *p) {
    /* Current char is just after "</" */
    svg_skip_ws(p);
    if (p->pos >= p->len || !svg_is_name_start(svg_peek(p))) {
        svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "expected closing tag name");
        return KIRA_SVG_ERR_SYNTAX;
    }
    size_t start = p->pos;
    while (p->pos < p->len && svg_is_name_char(svg_peek(p))) {
        svg_advance(p);
    }
    size_t tlen = p->pos - start;
    svg_skip_ws(p);
    if (svg_peek(p) != '>') {
        svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "expected '>' in closing tag");
        return KIRA_SVG_ERR_SYNTAX;
    }
    svg_advance(p);

    if (p->depth == 0) {
        svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "unexpected closing tag");
        return KIRA_SVG_ERR_SYNTAX;
    }

    const char *expected = p->stack[p->depth - 1].tag;
    if (strlen(expected) != tlen || memcmp(expected, p->src + start, tlen) != 0) {
        svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "mismatched closing tag");
        return KIRA_SVG_ERR_SYNTAX;
    }
    p->depth--;
    return KIRA_SVG_OK;
}

static int svg_skip_comment(svg_parser_t *p) {
    /* Consume "<!--" */
    for (int i = 0; i < 4; ++i) {
        svg_advance(p);
    }
    while (p->pos < p->len) {
        if (svg_starts_with(p, "-->")) {
            svg_advance(p);
            svg_advance(p);
            svg_advance(p);
            return KIRA_SVG_OK;
        }
        svg_advance(p);
    }
    svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "unterminated XML comment");
    return KIRA_SVG_ERR_SYNTAX;
}

static int svg_skip_pi(svg_parser_t *p) {
    /* Consume "<?" */
    svg_advance(p);
    svg_advance(p);
    while (p->pos < p->len) {
        if (svg_starts_with(p, "?>")) {
            svg_advance(p);
            svg_advance(p);
            return KIRA_SVG_OK;
        }
        svg_advance(p);
    }
    svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "unterminated processing instruction");
    return KIRA_SVG_ERR_SYNTAX;
}

static int svg_skip_decl(svg_parser_t *p) {
    /* Consume "<!" (e.g., <!DOCTYPE ...> or <![CDATA[...]]>) */
    if (svg_starts_with(p, "<![CDATA[")) {
        for (int i = 0; i < 9; ++i) {
            svg_advance(p);
        }
        while (p->pos < p->len) {
            if (svg_starts_with(p, "]]>")) {
                svg_advance(p);
                svg_advance(p);
                svg_advance(p);
                return KIRA_SVG_OK;
            }
            svg_advance(p);
        }
        svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "unterminated CDATA section");
        return KIRA_SVG_ERR_SYNTAX;
    }

    svg_advance(p);
    svg_advance(p);
    int bracket_depth = 0;
    while (p->pos < p->len) {
        char c = svg_advance(p);
        if (c == '[') {
            bracket_depth++;
        } else if (c == ']' && bracket_depth > 0) {
            bracket_depth--;
        } else if (c == '>' && bracket_depth == 0) {
            return KIRA_SVG_OK;
        }
    }
    svg_set_error(p, KIRA_SVG_ERR_SYNTAX, "unterminated XML declaration");
    return KIRA_SVG_ERR_SYNTAX;
}

/* ---- Public API ---- */

void kira_svg_doc_init(kira_svg_doc_t *doc) {
    if (!doc) {
        return;
    }
    memset(doc, 0, sizeof(*doc));
}

void kira_svg_doc_free(kira_svg_doc_t *doc) {
    if (!doc) {
        return;
    }
    free(doc->shapes);
    memset(doc, 0, sizeof(*doc));
}

int kira_svg_parse(kira_svg_doc_t *doc, const char *src, size_t len) {
    if (!doc || (!src && len > 0)) {
        return KIRA_SVG_ERR_ARGS;
    }

    kira_svg_doc_free(doc);

    if (!src || len == 0) {
        doc->err.code = KIRA_SVG_ERR_NO_SVG;
        doc->err.line = 1;
        doc->err.col  = 1;
        snprintf(doc->err.msg, sizeof(doc->err.msg), "empty SVG input");
        return KIRA_SVG_ERR_NO_SVG;
    }

    svg_parser_t p;
    memset(&p, 0, sizeof(p));
    p.src  = src;
    p.len  = len;
    p.pos  = 0;
    p.line = 1;
    p.col  = 1;
    p.doc  = doc;

    /* Skip optional UTF-8 BOM */
    if (p.len >= 3 &&
        (unsigned char)p.src[0] == 0xEF &&
        (unsigned char)p.src[1] == 0xBB &&
        (unsigned char)p.src[2] == 0xBF) {
        p.pos = 3;
    }

    int rc = KIRA_SVG_OK;
    while (p.pos < p.len) {
        if (svg_peek(&p) != '<') {
            svg_advance(&p);
            continue;
        }

        if (svg_starts_with(&p, "<!--")) {
            rc = svg_skip_comment(&p);
        } else if (svg_starts_with(&p, "<?")) {
            rc = svg_skip_pi(&p);
        } else if (svg_starts_with(&p, "<!")) {
            rc = svg_skip_decl(&p);
        } else if (svg_starts_with(&p, "</")) {
            svg_advance(&p);
            svg_advance(&p);
            rc = svg_parse_close_tag(&p);
        } else {
            svg_advance(&p); /* consume '<' */
            char tag[KIRA_SVG_TAG_NAME_MAX];
            svg_attr_t attrs[KIRA_SVG_MAX_ATTRS];
            size_t nattrs     = 0;
            bool self_closing = false;

            rc = svg_parse_open_tag(&p, tag, sizeof(tag), attrs, &nattrs, &self_closing);
            if (rc == KIRA_SVG_OK) {
                rc = svg_handle_element(&p, tag, attrs, nattrs, self_closing);
            }
        }

        if (rc != KIRA_SVG_OK) {
            kira_svg_error_t saved_err = doc->err;
            kira_svg_doc_free(doc);
            doc->err = saved_err;
            return rc;
        }
    }

    if (!p.saw_svg) {
        svg_set_error(&p, KIRA_SVG_ERR_NO_SVG, "missing <svg> root element");
        kira_svg_error_t saved_err = doc->err;
        kira_svg_doc_free(doc);
        doc->err = saved_err;
        return KIRA_SVG_ERR_NO_SVG;
    }

    if (p.depth != 0) {
        svg_set_error(&p, KIRA_SVG_ERR_SYNTAX, "unclosed XML element");
        kira_svg_error_t saved_err = doc->err;
        kira_svg_doc_free(doc);
        doc->err = saved_err;
        return KIRA_SVG_ERR_SYNTAX;
    }

    doc->err.code   = KIRA_SVG_OK;
    doc->err.line   = 0;
    doc->err.col    = 0;
    doc->err.msg[0] = '\0';
    return KIRA_SVG_OK;
}

int kira_svg_parse_str(kira_svg_doc_t *doc, const char *src) {
    if (!doc || !src) {
        return KIRA_SVG_ERR_ARGS;
    }
    return kira_svg_parse(doc, src, strlen(src));
}

int kira_svg_parse_file(kira_svg_doc_t *doc, const char *path) {
    if (!doc || !path) {
        return KIRA_SVG_ERR_ARGS;
    }

    kira_svg_doc_free(doc);

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        doc->err.code = KIRA_SVG_ERR_IO;
        snprintf(doc->err.msg, sizeof(doc->err.msg), "failed to open SVG file");
        return KIRA_SVG_ERR_IO;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        doc->err.code = KIRA_SVG_ERR_IO;
        snprintf(doc->err.msg, sizeof(doc->err.msg), "failed to seek SVG file");
        return KIRA_SVG_ERR_IO;
    }
    long fsize = ftell(fp);
    if (fsize < 0 || (unsigned long)fsize > KIRA_SVG_MAX_FILE_BYTES) {
        fclose(fp);
        doc->err.code = KIRA_SVG_ERR_IO;
        snprintf(doc->err.msg, sizeof(doc->err.msg), "invalid or oversized SVG file");
        return KIRA_SVG_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        doc->err.code = KIRA_SVG_ERR_IO;
        snprintf(doc->err.msg, sizeof(doc->err.msg), "failed to rewind SVG file");
        return KIRA_SVG_ERR_IO;
    }

    size_t len = (size_t)fsize;
    char *buf = (char *)malloc(len + 1U);
    if (!buf) {
        fclose(fp);
        doc->err.code = KIRA_SVG_ERR_NOMEM;
        snprintf(doc->err.msg, sizeof(doc->err.msg), "out of memory reading SVG file");
        return KIRA_SVG_ERR_NOMEM;
    }

    size_t nread = (len > 0) ? fread(buf, 1, len, fp) : 0;
    fclose(fp);
    if (nread != len) {
        free(buf);
        doc->err.code = KIRA_SVG_ERR_IO;
        snprintf(doc->err.msg, sizeof(doc->err.msg), "short read on SVG file");
        return KIRA_SVG_ERR_IO;
    }
    buf[len] = '\0';

    int rc = kira_svg_parse(doc, buf, len);
    free(buf);
    return rc;
}

size_t kira_svg_shape_count(const kira_svg_doc_t *doc) {
    return doc ? doc->shape_count : 0U;
}

const kira_svg_shape_t *kira_svg_shape_get(const kira_svg_doc_t *doc, size_t index) {
    if (!doc || index >= doc->shape_count) {
        return NULL;
    }
    return &doc->shapes[index];
}

const char *kira_svg_strerror(int err_code) {
    switch (err_code) {
        case KIRA_SVG_OK:         return "ok";
        case KIRA_SVG_ERR_ARGS:   return "invalid arguments";
        case KIRA_SVG_ERR_NOMEM:  return "out of memory";
        case KIRA_SVG_ERR_SYNTAX: return "XML/SVG syntax error";
        case KIRA_SVG_ERR_NO_SVG: return "missing <svg> root element";
        case KIRA_SVG_ERR_COLOR:  return "invalid color specification";
        case KIRA_SVG_ERR_NUMBER: return "invalid numeric attribute";
        case KIRA_SVG_ERR_RANGE:  return "attribute value out of range";
        case KIRA_SVG_ERR_DEPTH:  return "maximum nesting depth exceeded";
        case KIRA_SVG_ERR_IO:     return "file I/O error";
        default:                  return "unknown error";
    }
}

/* ---- Compositor Helpers ---- */

int kira_svg_compute_fit_transform(const kira_svg_doc_t *doc,
                                   float dst_x,
                                   float dst_y,
                                   float dst_w,
                                   float dst_h,
                                   kira_svg_transform_t *out_xform) {
    if (!doc || !out_xform) {
        return KIRA_SVG_ERR_ARGS;
    }
    if (!doc->has_viewbox || doc->viewbox.width <= 0.0f || doc->viewbox.height <= 0.0f ||
        dst_w <= 0.0f || dst_h <= 0.0f) {
        return KIRA_SVG_ERR_RANGE;
    }

    float sx = dst_w / doc->viewbox.width;
    float sy = dst_h / doc->viewbox.height;
    float s  = (sx < sy) ? sx : sy;

    float scaled_w = doc->viewbox.width * s;
    float scaled_h = doc->viewbox.height * s;

    out_xform->scale    = s;
    out_xform->offset_x = dst_x + (dst_w - scaled_w) * 0.5f - doc->viewbox.x * s;
    out_xform->offset_y = dst_y + (dst_h - scaled_h) * 0.5f - doc->viewbox.y * s;
    return KIRA_SVG_OK;
}

void kira_svg_map_point(const kira_svg_transform_t *xform,
                        float sx,
                        float sy,
                        float *out_dx,
                        float *out_dy) {
    if (!xform) {
        return;
    }
    if (out_dx) {
        *out_dx = sx * xform->scale + xform->offset_x;
    }
    if (out_dy) {
        *out_dy = sy * xform->scale + xform->offset_y;
    }
}

uint32_t kira_svg_pack_argb(kira_svg_color_t color, float opacity) {
    float op = svg_clampf(opacity, 0.0f, 1.0f);
    uint32_t a = (uint32_t)((float)color.a * op + 0.5f);
    if (a > 255U) {
        a = 255U;
    }
    return (a << 24) |
           ((uint32_t)color.r << 16) |
           ((uint32_t)color.g << 8) |
           (uint32_t)color.b;
}

uint32_t kira_svg_pack_premul_argb(kira_svg_color_t color, float opacity) {
    float op = svg_clampf(opacity, 0.0f, 1.0f);
    uint32_t a = (uint32_t)((float)color.a * op + 0.5f);
    if (a > 255U) {
        a = 255U;
    }
    uint32_t pr = ((uint32_t)color.r * a + 127U) / 255U;
    uint32_t pg = ((uint32_t)color.g * a + 127U) / 255U;
    uint32_t pb = ((uint32_t)color.b * a + 127U) / 255U;
    return (a << 24) | (pr << 16) | (pg << 8) | pb;
}
