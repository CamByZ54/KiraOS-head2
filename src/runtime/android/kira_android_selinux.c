#include "kira_android_selinux.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/*
 * Contract: kira_android_selinux_module
 *   requires:   non-NULL security context string.
 *   ensures:    validates SELinux domain/type labels without control-byte smuggling.
 *   terminates: linear scan of bounded context string.
 *   effects:    none (pure validation).
 */

/* ---- Internal helpers ---- */

static bool is_ident_start(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static bool is_ident_char(char c) {
    return is_ident_start(c) || (c >= '0' && c <= '9') || c == '-' || c == '.';
}

static int parse_uint_bounded(const char *s, size_t len, uint32_t max_val, uint32_t *out) {
    if (!s || len == 0 || !out) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    uint32_t val = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return KIRA_SELINUX_ERR_SYNTAX;
        }
        uint32_t digit = (uint32_t)(s[i] - '0');
        if (val > (max_val - digit) / 10U) {
            return KIRA_SELINUX_ERR_RANGE;
        }
        val = val * 10U + digit;
    }
    *out = val;
    return KIRA_SELINUX_OK;
}

static int copy_ident(const char *src, size_t len, char *dst, size_t dst_size) {
    if (!src || !dst || len == 0) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    if (len >= dst_size) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (!is_ident_start(src[0])) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    for (size_t i = 1; i < len; i++) {
        if (!is_ident_char(src[i])) {
            return KIRA_SELINUX_ERR_SYNTAX;
        }
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
    return KIRA_SELINUX_OK;
}

/* ---- Category bitset helpers ---- */

void kira_selinux_mls_init(kira_selinux_mls_level_t *lvl, uint8_t sens) {
    if (!lvl) {
        return;
    }
    memset(lvl, 0, sizeof(*lvl));
    lvl->sens = sens;
}

int kira_selinux_cat_set(kira_selinux_mls_level_t *lvl, uint16_t cat) {
    if (!lvl) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (cat > KIRA_SELINUX_MAX_CAT) {
        return KIRA_SELINUX_ERR_RANGE;
    }
    lvl->cats[cat / 64U] |= (1ULL << (cat % 64U));
    return KIRA_SELINUX_OK;
}

int kira_selinux_cat_set_range(kira_selinux_mls_level_t *lvl, uint16_t start, uint16_t end) {
    if (!lvl) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (start > end || end > KIRA_SELINUX_MAX_CAT) {
        return KIRA_SELINUX_ERR_RANGE;
    }
    for (uint32_t c = start; c <= end; c++) {
        lvl->cats[c / 64U] |= (1ULL << (c % 64U));
    }
    return KIRA_SELINUX_OK;
}

int kira_selinux_cat_clear(kira_selinux_mls_level_t *lvl, uint16_t cat) {
    if (!lvl) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (cat > KIRA_SELINUX_MAX_CAT) {
        return KIRA_SELINUX_ERR_RANGE;
    }
    lvl->cats[cat / 64U] &= ~(1ULL << (cat % 64U));
    return KIRA_SELINUX_OK;
}

bool kira_selinux_cat_has(const kira_selinux_mls_level_t *lvl, uint16_t cat) {
    if (!lvl || cat > KIRA_SELINUX_MAX_CAT) {
        return false;
    }
    return (lvl->cats[cat / 64U] & (1ULL << (cat % 64U))) != 0ULL;
}

size_t kira_selinux_cat_count(const kira_selinux_mls_level_t *lvl) {
    if (!lvl) {
        return 0;
    }
    size_t total = 0;
    for (size_t i = 0; i < KIRA_SELINUX_CAT_WORDS; i++) {
        uint64_t w = lvl->cats[i];
        while (w != 0ULL) {
            w &= (w - 1ULL);
            total++;
        }
    }
    return total;
}

/* ---- MLS level & context parser ---- */

static int parse_mls_level_span(const char *str, size_t len, kira_selinux_mls_level_t *out) {
    if (!str || !out || len < 2) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    if (str[0] != 's') {
        return KIRA_SELINUX_ERR_SYNTAX;
    }

    const char *colon = memchr(str, ':', len);
    size_t sens_len = colon ? (size_t)(colon - str) : len;
    if (sens_len < 2) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }

    uint32_t sens_val = 0;
    int rc = parse_uint_bounded(str + 1, sens_len - 1, KIRA_SELINUX_MAX_SENS, &sens_val);
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }

    kira_selinux_mls_level_t tmp;
    kira_selinux_mls_init(&tmp, (uint8_t)sens_val);

    if (colon) {
        const char *p = colon + 1;
        const char *end = str + len;
        if (p >= end) {
            return KIRA_SELINUX_ERR_SYNTAX;
        }
        while (p < end) {
            const char *comma = memchr(p, ',', (size_t)(end - p));
            const char *tok_end = comma ? comma : end;
            size_t tok_len = (size_t)(tok_end - p);
            if (tok_len < 2 || p[0] != 'c') {
                return KIRA_SELINUX_ERR_SYNTAX;
            }

            const char *dot = memchr(p, '.', tok_len);
            if (dot) {
                /* Range: cA.cB */
                size_t left_len = (size_t)(dot - p);
                const char *right = dot + 1;
                size_t right_len = (size_t)(tok_end - right);
                if (left_len < 2 || right_len < 2 || right[0] != 'c') {
                    return KIRA_SELINUX_ERR_SYNTAX;
                }
                uint32_t c_start = 0, c_end = 0;
                rc = parse_uint_bounded(p + 1, left_len - 1, KIRA_SELINUX_MAX_CAT, &c_start);
                if (rc != KIRA_SELINUX_OK) {
                    return rc;
                }
                rc = parse_uint_bounded(right + 1, right_len - 1, KIRA_SELINUX_MAX_CAT, &c_end);
                if (rc != KIRA_SELINUX_OK) {
                    return rc;
                }
                if (c_start > c_end) {
                    return KIRA_SELINUX_ERR_RANGE;
                }
                rc = kira_selinux_cat_set_range(&tmp, (uint16_t)c_start, (uint16_t)c_end);
                if (rc != KIRA_SELINUX_OK) {
                    return rc;
                }
            } else {
                uint32_t c_val = 0;
                rc = parse_uint_bounded(p + 1, tok_len - 1, KIRA_SELINUX_MAX_CAT, &c_val);
                if (rc != KIRA_SELINUX_OK) {
                    return rc;
                }
                rc = kira_selinux_cat_set(&tmp, (uint16_t)c_val);
                if (rc != KIRA_SELINUX_OK) {
                    return rc;
                }
            }

            if (comma) {
                p = comma + 1;
                if (p >= end) {
                    return KIRA_SELINUX_ERR_SYNTAX; /* trailing comma */
                }
            } else {
                break;
            }
        }
    }

    *out = tmp;
    return KIRA_SELINUX_OK;
}

int kira_selinux_parse_mls_level(const char *str, kira_selinux_mls_level_t *out) {
    if (!str || !out) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    return parse_mls_level_span(str, strlen(str), out);
}

int kira_selinux_parse_ctx(const char *str, kira_selinux_ctx_t *out) {
    if (!str || !out) {
        return KIRA_SELINUX_ERR_INVAL;
    }

    const char *c1 = strchr(str, ':');
    if (!c1) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    const char *c3 = strchr(c2 + 1, ':');
    if (!c3) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }

    kira_selinux_ctx_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    int rc = copy_ident(str, (size_t)(c1 - str), tmp.user, sizeof(tmp.user));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    rc = copy_ident(c1 + 1, (size_t)(c2 - (c1 + 1)), tmp.role, sizeof(tmp.role));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    rc = copy_ident(c2 + 1, (size_t)(c3 - (c2 + 1)), tmp.type, sizeof(tmp.type));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }

    const char *mls = c3 + 1;
    size_t mls_len = strlen(mls);
    if (mls_len == 0) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }

    const char *dash = memchr(mls, '-', mls_len);
    if (dash) {
        size_t low_len = (size_t)(dash - mls);
        const char *high_str = dash + 1;
        size_t high_len = (size_t)((mls + mls_len) - high_str);
        if (memchr(high_str, '-', high_len) != NULL) {
            return KIRA_SELINUX_ERR_SYNTAX;
        }
        rc = parse_mls_level_span(mls, low_len, &tmp.low);
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
        rc = parse_mls_level_span(high_str, high_len, &tmp.high);
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
        /* Valid SELinux MLS range requires high to dominate low */
        if (!kira_selinux_mls_dominates(&tmp.high, &tmp.low)) {
            return KIRA_SELINUX_ERR_RANGE;
        }
        tmp.has_range = true;
    } else {
        rc = parse_mls_level_span(mls, mls_len, &tmp.low);
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
        tmp.high = tmp.low;
        tmp.has_range = false;
    }

    *out = tmp;
    return KIRA_SELINUX_OK;
}

/* ---- Canonical formatting ---- */

static int append_fmt(char *buf, size_t buf_size, size_t *pos, const char *str) {
    size_t n = strlen(str);
    if (n >= buf_size || *pos >= buf_size - n) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    memcpy(buf + *pos, str, n);
    *pos += n;
    buf[*pos] = '\0';
    return KIRA_SELINUX_OK;
}

int kira_selinux_format_mls_level(const kira_selinux_mls_level_t *lvl,
                                  char *buf, size_t buf_size) {
    if (!lvl || !buf || buf_size == 0) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (lvl->sens > KIRA_SELINUX_MAX_SENS) {
        return KIRA_SELINUX_ERR_RANGE;
    }

    size_t pos = 0;
    buf[0] = '\0';

    char tmp[32];
    snprintf(tmp, sizeof(tmp), "s%u", (unsigned)lvl->sens);
    int rc = append_fmt(buf, buf_size, &pos, tmp);
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }

    bool first_cat = true;
    uint32_t c = 0;
    while (c <= KIRA_SELINUX_MAX_CAT) {
        if (!kira_selinux_cat_has(lvl, (uint16_t)c)) {
            c++;
            continue;
        }
        uint32_t run_start = c;
        while (c + 1U <= KIRA_SELINUX_MAX_CAT &&
               kira_selinux_cat_has(lvl, (uint16_t)(c + 1U))) {
            c++;
        }
        uint32_t run_end = c;

        rc = append_fmt(buf, buf_size, &pos, first_cat ? ":" : ",");
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
        first_cat = false;

        if (run_end > run_start + 1U) {
            /* 3+ consecutive categories: compact range cA.cB (matches Linux mls.c) */
            snprintf(tmp, sizeof(tmp), "c%u.c%u", run_start, run_end);
            rc = append_fmt(buf, buf_size, &pos, tmp);
        } else if (run_end == run_start + 1U) {
            /* 2 adjacent categories: cA,cB */
            snprintf(tmp, sizeof(tmp), "c%u,c%u", run_start, run_end);
            rc = append_fmt(buf, buf_size, &pos, tmp);
        } else {
            snprintf(tmp, sizeof(tmp), "c%u", run_start);
            rc = append_fmt(buf, buf_size, &pos, tmp);
        }
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
        c++;
    }

    return (int)pos;
}

int kira_selinux_format_ctx(const kira_selinux_ctx_t *ctx,
                            char *buf, size_t buf_size) {
    if (!ctx || !buf || buf_size == 0) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (ctx->user[0] == '\0' || ctx->role[0] == '\0' || ctx->type[0] == '\0') {
        return KIRA_SELINUX_ERR_INVAL;
    }

    size_t pos = 0;
    buf[0] = '\0';

    int rc;
    if ((rc = append_fmt(buf, buf_size, &pos, ctx->user)) != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ":"))       != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ctx->role)) != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ":"))       != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ctx->type)) != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ":"))       != KIRA_SELINUX_OK) {
        return rc;
    }

    int low_n = kira_selinux_format_mls_level(&ctx->low, buf + pos, buf_size - pos);
    if (low_n < 0) {
        return low_n;
    }
    pos += (size_t)low_n;

    if (ctx->has_range && !kira_selinux_mls_equals(&ctx->low, &ctx->high)) {
        rc = append_fmt(buf, buf_size, &pos, "-");
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
        int high_n = kira_selinux_format_mls_level(&ctx->high, buf + pos, buf_size - pos);
        if (high_n < 0) {
            return high_n;
        }
        pos += (size_t)high_n;
    }

    return (int)pos;
}

/* ---- Bell-LaPadula MLS dominance ---- */

bool kira_selinux_mls_dominates(const kira_selinux_mls_level_t *a,
                                const kira_selinux_mls_level_t *b) {
    if (!a || !b) {
        return false;
    }
    if (a->sens < b->sens) {
        return false;
    }
    for (size_t i = 0; i < KIRA_SELINUX_CAT_WORDS; i++) {
        /* b.cats must be a subset of a.cats: (b & ~a) == 0 */
        if ((b->cats[i] & ~a->cats[i]) != 0ULL) {
            return false;
        }
    }
    return true;
}

bool kira_selinux_mls_equals(const kira_selinux_mls_level_t *a,
                             const kira_selinux_mls_level_t *b) {
    if (!a || !b) {
        return false;
    }
    if (a->sens != b->sens) {
        return false;
    }
    for (size_t i = 0; i < KIRA_SELINUX_CAT_WORDS; i++) {
        if (a->cats[i] != b->cats[i]) {
            return false;
        }
    }
    return true;
}

bool kira_selinux_mls_incomparable(const kira_selinux_mls_level_t *a,
                                   const kira_selinux_mls_level_t *b) {
    if (!a || !b) {
        return false;
    }
    return !kira_selinux_mls_dominates(a, b) && !kira_selinux_mls_dominates(b, a);
}

bool kira_selinux_ctx_dominates(const kira_selinux_ctx_t *a,
                                const kira_selinux_ctx_t *b) {
    if (!a || !b) {
        return false;
    }
    return kira_selinux_mls_dominates(&a->low, &b->low);
}

bool kira_selinux_mls_range_contains(const kira_selinux_ctx_t *clearance,
                                     const kira_selinux_ctx_t *target) {
    if (!clearance || !target) {
        return false;
    }
    const kira_selinux_mls_level_t *c_high = clearance->has_range ? &clearance->high : &clearance->low;
    const kira_selinux_mls_level_t *t_high = target->has_range ? &target->high : &target->low;
    return kira_selinux_mls_dominates(c_high, t_high) &&
           kira_selinux_mls_dominates(&target->low, &clearance->low);
}

/* ---- Path normalization & file_contexts pattern matching ---- */

static int normalize_path(const char *in, char *out, size_t out_size) {
    if (!in || !out || out_size < 2 || in[0] != '/') {
        return KIRA_SELINUX_ERR_INVAL;
    }

    size_t w = 0;
    const char *p = in;
    out[w++] = '/';

    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            unsigned char uc = (unsigned char)*p;
            if (uc < 0x20U || uc == 0x7FU) {
                return KIRA_SELINUX_ERR_INVAL;
            }
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);

        if (seg_len == 1 && seg_start[0] == '.') {
            continue;
        }
        if (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.') {
            return KIRA_SELINUX_ERR_INVAL; /* reject path traversal */
        }

        if (w > 1) {
            if (w + 1 >= out_size) {
                return KIRA_SELINUX_ERR_OVERFLOW;
            }
            out[w++] = '/';
        }
        if (w + seg_len >= out_size) {
            return KIRA_SELINUX_ERR_OVERFLOW;
        }
        memcpy(out + w, seg_start, seg_len);
        w += seg_len;
    }

    out[w] = '\0';
    return KIRA_SELINUX_OK;
}

static bool is_meta_char(char c) {
    return c == '*' || c == '?' || c == '[' || c == '(' || c == '+' || c == '^' || c == '$';
}

/*
 * Analyze an Android file_contexts pattern:
 *   - Exact:    "/system/bin/sh" (no unescaped regex/glob metacharacters)
 *   - Prefix:   "/system(/.*)?", "/system/.*", "/system/ *", or "/data/app(/.*)?"
 *   - Wildcard: general glob/regex-subset pattern (e.g. "/data/app/[^/]+/base\.apk", "/dev/tty*")
 */
static void classify_pattern(const char *pat,
                             kira_selinux_match_kind_t *out_kind,
                             uint16_t *out_stem_len,
                             uint16_t *out_literal_len) {
    size_t len = strlen(pat);
    size_t stem = 0;
    size_t literal = 0;
    bool has_meta = false;

    for (size_t i = 0; i < len; i++) {
        if (pat[i] == '\\' && i + 1 < len) {
            i++;
            literal++;
            if (!has_meta) {
                stem++;
            }
            continue;
        }
        if (is_meta_char(pat[i]) || (pat[i] == '.' && i + 1 < len && pat[i + 1] == '*')) {
            has_meta = true;
        } else {
            literal++;
            if (!has_meta) {
                stem++;
            }
        }
    }

    *out_stem_len = (uint16_t)stem;
    *out_literal_len = (uint16_t)literal;

    if (!has_meta) {
        *out_kind = KIRA_SELINUX_MATCH_EXACT;
        return;
    }

    /* Check if pattern is a pure prefix form: <literal_stem>(/.*)? | <literal_stem>/.* | <literal_stem>/ + * */
    bool is_prefix = false;
    if (len >= 6 && strcmp(pat + len - 6, "(/.*)?") == 0) {
        is_prefix = true;
        for (size_t i = 0; i < len - 6; i++) {
            if (pat[i] == '\\' && i + 1 < len - 6) {
                i++;
                continue;
            }
            if (is_meta_char(pat[i])) {
                is_prefix = false;
                break;
            }
        }
    } else if (len >= 3 && (strcmp(pat + len - 3, "/.*") == 0)) {
        is_prefix = true;
        for (size_t i = 0; i < len - 3; i++) {
            if (pat[i] == '\\' && i + 1 < len - 3) {
                i++;
                continue;
            }
            if (is_meta_char(pat[i])) {
                is_prefix = false;
                break;
            }
        }
    } else if (len >= 2 && strcmp(pat + len - 2, "/*") == 0) {
        is_prefix = true;
        for (size_t i = 0; i < len - 2; i++) {
            if (pat[i] == '\\' && i + 1 < len - 2) {
                i++;
                continue;
            }
            if (is_meta_char(pat[i])) {
                is_prefix = false;
                break;
            }
        }
    } else if (strcmp(pat, "/.*") == 0 || strcmp(pat, "/*") == 0) {
        is_prefix = true;
    }

    *out_kind = is_prefix ? KIRA_SELINUX_MATCH_PREFIX : KIRA_SELINUX_MATCH_WILDCARD;
}

static bool match_char_class(const char *pat, size_t *pidx, char ch) {
    size_t i = *pidx;
    if (pat[i] != '[') {
        return false;
    }
    i++;
    bool negate = false;
    if (pat[i] == '^' || pat[i] == '!') {
        negate = true;
        i++;
    }
    bool matched = false;
    while (pat[i] != '\0' && pat[i] != ']') {
        if (pat[i + 1] == '-' && pat[i + 2] != '\0' && pat[i + 2] != ']') {
            if ((unsigned char)ch >= (unsigned char)pat[i] &&
                (unsigned char)ch <= (unsigned char)pat[i + 2]) {
                matched = true;
            }
            i += 3;
        } else {
            if (ch == pat[i]) {
                matched = true;
            }
            i++;
        }
    }
    if (pat[i] == ']') {
        i++;
    }
    *pidx = i;
    return negate ? !matched : matched;
}

/* Recursive matcher supporting Android file_contexts subset:
 *   - (/.*)? optional subtree suffix
 *   - .* and * wildcards
 *   - ? single-char wildcard
 *   - [abc], [a-z], [^/] character classes with optional + quantifier
 *   - \. escaped literals
 */
static bool match_pattern_rec(const char *pat, const char *str,
                              unsigned int depth, unsigned int *steps) {
    if (depth >= KIRA_SELINUX_MAX_MATCH_DEPTH || !steps ||
        *steps >= KIRA_SELINUX_MAX_MATCH_STEPS) {
        return false;
    }
    (*steps)++;

    while (*pat != '\0') {
        if (*steps >= KIRA_SELINUX_MAX_MATCH_STEPS) {
            return false;
        }
        if (strncmp(pat, "(/.*)?", 6) == 0 && pat[6] == '\0') {
            return (*str == '\0' || *str == '/');
        }
        if (pat[0] == '.' && pat[1] == '*') {
            pat += 2;
            if (*pat == '\0') {
                return true;
            }
            for (const char *s = str; ; s++) {
                if (*steps >= KIRA_SELINUX_MAX_MATCH_STEPS) {
                    return false;
                }
                if (match_pattern_rec(pat, s, depth + 1U, steps)) {
                    return true;
                }
                if (*s == '\0') {
                    return false;
                }
            }
        }
        if (pat[0] == '*') {
            while (pat[0] == '*') {
                pat++;
            }
            if (*pat == '\0') {
                return true;
            }
            for (const char *s = str; ; s++) {
                if (*steps >= KIRA_SELINUX_MAX_MATCH_STEPS) {
                    return false;
                }
                if (match_pattern_rec(pat, s, depth + 1U, steps)) {
                    return true;
                }
                if (*s == '\0') {
                    return false;
                }
            }
        }
        if (pat[0] == '?') {
            if (*str == '\0') {
                return false;
            }
            pat++;
            str++;
            continue;
        }
        if (pat[0] == '[') {
            size_t end_idx = 0;
            /* Find end of class to check for '+' or '*' quantifier */
            size_t scan = 1;
            if (pat[scan] == '^' || pat[scan] == '!') {
                scan++;
            }
            while (pat[scan] != '\0' && pat[scan] != ']') {
                scan++;
            }
            if (pat[scan] == ']') {
                scan++;
            }
            char quant = pat[scan];
            if (quant == '+' || quant == '*') {
                const char *after = pat + scan + 1;
                size_t count = 0;
                const char *s = str;
                for (;;) {
                    if (*steps >= KIRA_SELINUX_MAX_MATCH_STEPS) {
                        return false;
                    }
                    if ((quant == '*' || count >= 1) &&
                        match_pattern_rec(after, s, depth + 1U, steps)) {
                        return true;
                    }
                    if (*s == '\0') {
                        return false;
                    }
                    end_idx = 0;
                    if (!match_char_class(pat, &end_idx, *s)) {
                        return false;
                    }
                    (*steps)++;
                    s++;
                    count++;
                }
            } else {
                if (*str == '\0') {
                    return false;
                }
                end_idx = 0;
                if (!match_char_class(pat, &end_idx, *str)) {
                    return false;
                }
                pat += end_idx;
                str++;
                continue;
            }
        }
        if (pat[0] == '\\' && pat[1] != '\0') {
            pat++;
            if (*str != *pat) {
                return false;
            }
            pat++;
            str++;
            continue;
        }
        if (*str != *pat) {
            return false;
        }
        pat++;
        str++;
    }
    return *str == '\0';
}

static bool match_escaped_prefix(const char *pat, size_t base_len,
                                 const char *path, size_t *out_matched_len) {
    size_t pi = 0;
    size_t si = 0;
    while (pi < base_len) {
        char expected = pat[pi];
        if (expected == '\\' && pi + 1 < base_len) {
            pi++;
            expected = pat[pi];
        }
        if (path[si] == '\0' || path[si] != expected) {
            return false;
        }
        pi++;
        si++;
    }
    *out_matched_len = si;
    return true;
}

static bool rule_matches_path(const kira_selinux_fc_rule_t *rule, const char *norm_path) {
    if (rule->kind == KIRA_SELINUX_MATCH_EXACT) {
        /* Unescape pattern if it contains escaped literals */
        const char *p = rule->pattern;
        const char *s = norm_path;
        while (*p != '\0' && *s != '\0') {
            if (*p == '\\' && p[1] != '\0') {
                p++;
            }
            if (*p != *s) {
                return false;
            }
            p++;
            s++;
        }
        return (*p == '\0' && *s == '\0');
    }

    if (rule->kind == KIRA_SELINUX_MATCH_PREFIX) {
        size_t plen = strlen(rule->pattern);
        if (strcmp(rule->pattern, "/.*") == 0 || strcmp(rule->pattern, "/*") == 0) {
            return norm_path[0] == '/';
        }
        if (plen >= 6 && strcmp(rule->pattern + plen - 6, "(/.*)?") == 0) {
            size_t base_len = plen - 6;
            if (base_len == 0) {
                return norm_path[0] == '/';
            }
            size_t matched_len = 0;
            if (match_escaped_prefix(rule->pattern, base_len, norm_path, &matched_len)) {
                char next = norm_path[matched_len];
                return (next == '\0' || next == '/');
            }
            return false;
        }
        if (plen >= 3 && strcmp(rule->pattern + plen - 3, "/.*") == 0) {
            size_t base_len = plen - 3;
            size_t matched_len = 0;
            return match_escaped_prefix(rule->pattern, base_len, norm_path, &matched_len) &&
                   norm_path[matched_len] == '/';
        }
        if (plen >= 2 && strcmp(rule->pattern + plen - 2, "/*") == 0) {
            size_t base_len = plen - 2;
            size_t matched_len = 0;
            return match_escaped_prefix(rule->pattern, base_len, norm_path, &matched_len) &&
                   norm_path[matched_len] == '/';
        }
    }

    unsigned int steps = 0U;
    return match_pattern_rec(rule->pattern, norm_path, 0U, &steps);
}

/*
 * Specificity comparator: returns true if `cand` is strictly more specific than `best`.
 *   1. Exact match beats Prefix/Wildcard.
 *   2. Longer literal stem wins (e.g., /system/bin beats /system beats /).
 *   3. More total literal characters wins.
 *   4. Specific file type beats FTYPE_ANY.
 *   5. Higher rule order (later rule in file_contexts) wins ties.
 */
static bool rule_is_better(const kira_selinux_fc_rule_t *cand,
                           const kira_selinux_fc_rule_t *best) {
    bool cand_exact = (cand->kind == KIRA_SELINUX_MATCH_EXACT);
    bool best_exact = (best->kind == KIRA_SELINUX_MATCH_EXACT);
    if (cand_exact != best_exact) {
        return cand_exact;
    }
    if (cand->stem_len != best->stem_len) {
        return cand->stem_len > best->stem_len;
    }
    if (cand->literal_len != best->literal_len) {
        return cand->literal_len > best->literal_len;
    }
    bool cand_typed = (cand->ftype != KIRA_SELINUX_FTYPE_ANY);
    bool best_typed = (best->ftype != KIRA_SELINUX_FTYPE_ANY);
    if (cand_typed != best_typed) {
        return cand_typed;
    }
    return cand->order > best->order;
}

/* ---- file_contexts public API ---- */

void kira_selinux_fc_init(kira_selinux_fc_db_t *db) {
    if (!db) {
        return;
    }
    memset(db, 0, sizeof(*db));
}

static bool validate_fc_pattern(const char *pattern, size_t plen) {
    for (size_t i = 0; i < plen; i++) {
        unsigned char uc = (unsigned char)pattern[i];
        if (uc < 0x20U || uc == 0x7FU) {
            return false;
        }
        if (pattern[i] == '\\') {
            if (i + 1 >= plen) {
                return false; /* trailing dangling backslash */
            }
            i++;
            continue;
        }
        if (pattern[i] == '[') {
            i++;
            if (i < plen && (pattern[i] == '^' || pattern[i] == '!')) {
                i++;
            }
            while (i < plen && pattern[i] != ']') {
                i++;
            }
            if (i >= plen || pattern[i] != ']') {
                return false; /* unclosed character class */
            }
        }
    }
    return true;
}

int kira_selinux_fc_add_rule(kira_selinux_fc_db_t *db,
                             const char *pattern,
                             kira_selinux_ftype_t ftype,
                             const char *ctx_str) {
    if (!db || !pattern || !ctx_str || pattern[0] != '/') {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (db->count >= KIRA_SELINUX_MAX_RULES) {
        return KIRA_SELINUX_ERR_FULL;
    }
    size_t plen = strlen(pattern);
    if (plen == 0 || plen >= KIRA_SELINUX_MAX_PATTERN) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (!validate_fc_pattern(pattern, plen)) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }

    kira_selinux_ctx_t parsed;
    int rc = kira_selinux_parse_ctx(ctx_str, &parsed);
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }

    kira_selinux_fc_rule_t *rule = &db->rules[db->count];
    memset(rule, 0, sizeof(*rule));
    memcpy(rule->pattern, pattern, plen + 1);
    rule->ftype = ftype;
    rule->ctx = parsed;
    classify_pattern(rule->pattern, &rule->kind, &rule->stem_len, &rule->literal_len);
    rule->order = (uint32_t)db->count;
    db->count++;
    return KIRA_SELINUX_OK;
}

static bool parse_ftype_token(const char *tok, kira_selinux_ftype_t *out) {
    if (strcmp(tok, "--") == 0) { *out = KIRA_SELINUX_FTYPE_REG;  return true; }
    if (strcmp(tok, "-d") == 0) { *out = KIRA_SELINUX_FTYPE_DIR;  return true; }
    if (strcmp(tok, "-l") == 0) { *out = KIRA_SELINUX_FTYPE_LNK;  return true; }
    if (strcmp(tok, "-c") == 0) { *out = KIRA_SELINUX_FTYPE_CHR;  return true; }
    if (strcmp(tok, "-b") == 0) { *out = KIRA_SELINUX_FTYPE_BLK;  return true; }
    if (strcmp(tok, "-s") == 0) { *out = KIRA_SELINUX_FTYPE_SOCK; return true; }
    if (strcmp(tok, "-p") == 0) { *out = KIRA_SELINUX_FTYPE_FIFO; return true; }
    return false;
}

int kira_selinux_fc_load_text(kira_selinux_fc_db_t *db, const char *text) {
    if (!db || !text) {
        return KIRA_SELINUX_ERR_INVAL;
    }

    const char *p = text;
    while (*p != '\0') {
        const char *line_end = strchr(p, '\n');
        size_t line_len = line_end ? (size_t)(line_end - p) : strlen(p);

        /* Trim leading whitespace */
        size_t start = 0;
        while (start < line_len && (p[start] == ' ' || p[start] == '\t' || p[start] == '\r')) {
            start++;
        }
        /* Skip blank lines and comments */
        if (start < line_len && p[start] != '#') {
            char line_buf[512];
            size_t copy_len = line_len - start;
            if (copy_len >= sizeof(line_buf)) {
                return KIRA_SELINUX_ERR_OVERFLOW;
            }
            memcpy(line_buf, p + start, copy_len);
            line_buf[copy_len] = '\0';

            /* Strip trailing whitespace / inline comment */
            char *hash = strchr(line_buf, '#');
            if (hash) {
                *hash = '\0';
            }

            /* Tokenize into 2 or 3 whitespace-separated tokens */
            char *tokens[4] = {NULL, NULL, NULL, NULL};
            size_t ntok = 0;
            char *cur = line_buf;
            while (*cur != '\0' && ntok < 4) {
                while (*cur == ' ' || *cur == '\t' || *cur == '\r') {
                    cur++;
                }
                if (*cur == '\0') {
                    break;
                }
                tokens[ntok++] = cur;
                while (*cur != '\0' && *cur != ' ' && *cur != '\t' && *cur != '\r') {
                    cur++;
                }
                if (*cur != '\0') {
                    *cur++ = '\0';
                }
            }

            if (ntok == 2) {
                int rc = kira_selinux_fc_add_rule(db, tokens[0], KIRA_SELINUX_FTYPE_ANY, tokens[1]);
                if (rc != KIRA_SELINUX_OK) {
                    return rc;
                }
            } else if (ntok == 3) {
                kira_selinux_ftype_t ft = KIRA_SELINUX_FTYPE_ANY;
                if (!parse_ftype_token(tokens[1], &ft)) {
                    return KIRA_SELINUX_ERR_SYNTAX;
                }
                int rc = kira_selinux_fc_add_rule(db, tokens[0], ft, tokens[2]);
                if (rc != KIRA_SELINUX_OK) {
                    return rc;
                }
            } else if (ntok > 0) {
                return KIRA_SELINUX_ERR_SYNTAX;
            }
        }

        if (!line_end) {
            break;
        }
        p = line_end + 1;
    }

    return KIRA_SELINUX_OK;
}

int kira_selinux_fc_load_waydroid_defaults(kira_selinux_fc_db_t *db) {
    if (!db) {
        return KIRA_SELINUX_ERR_INVAL;
    }

    static const char *waydroid_fc =
        "# KiraOS v2.9.0 Waydroid AOSP SELinux file_contexts\n"
        "/.*                               u:object_r:rootfs:s0\n"
        "/system(/.*)?                     u:object_r:system_file:s0\n"
        "/system/bin(/.*)?                 u:object_r:system_file:s0\n"
        "/system/bin/sh                 -- u:object_r:shell_exec:s0\n"
        "/system/bin/app_process64      -- u:object_r:zygote_exec:s0\n"
        "/system/bin/servicemanager     -- u:object_r:servicemanager_exec:s0\n"
        "/system/lib64(/.*)?               u:object_r:system_lib_file:s0\n"
        "/vendor(/.*)?                     u:object_r:vendor_file:s0\n"
        "/vendor/bin(/.*)?                 u:object_r:vendor_file:s0\n"
        "/vendor/bin/hw/android\\.hardware\\..* -- u:object_r:hal_exec:s0\n"
        "/vendor/lib64(/.*)?               u:object_r:same_process_hal_file:s0\n"
        "/data(/.*)?                       u:object_r:system_data_file:s0\n"
        "/data/app(/.*)?                   u:object_r:apk_data_file:s0\n"
        "/data/app/[^/]+/base\\.apk     -- u:object_r:apk_data_file:s0:c512,c768\n"
        "/data/data(/.*)?                  u:object_r:app_data_file:s0\n"
        "/data/local/tmp(/.*)?             u:object_r:shell_data_file:s0\n"
        "/dev/binder                    -c u:object_r:binder_device:s0\n"
        "/dev/hwbinder                  -c u:object_r:hwbinder_device:s0\n"
        "/dev/ashmem                    -c u:object_r:ashmem_device:s0\n";

    return kira_selinux_fc_load_text(db, waydroid_fc);
}

int kira_selinux_match_file_context(const kira_selinux_fc_db_t *db,
                                    const char *path,
                                    kira_selinux_ftype_t ftype,
                                    kira_selinux_ctx_t *out_ctx) {
    if (!db || !path || !out_ctx) {
        return KIRA_SELINUX_ERR_INVAL;
    }

    char norm[KIRA_SELINUX_MAX_PATTERN];
    int rc = normalize_path(path, norm, sizeof(norm));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }

    size_t rule_count = db->count;
    if (rule_count > KIRA_SELINUX_MAX_RULES) {
        rule_count = KIRA_SELINUX_MAX_RULES;
    }

    const kira_selinux_fc_rule_t *best = NULL;
    for (size_t i = 0; i < rule_count; i++) {
        const kira_selinux_fc_rule_t *rule = &db->rules[i];
        if (rule->ftype != KIRA_SELINUX_FTYPE_ANY &&
            ftype != KIRA_SELINUX_FTYPE_ANY &&
            rule->ftype != ftype) {
            continue;
        }
        if (rule->ftype != KIRA_SELINUX_FTYPE_ANY &&
            ftype == KIRA_SELINUX_FTYPE_ANY) {
            /* If caller didn't specify a file type, only untyped rules match?
             * Standard libselinux matches typed rules only when mode matches;
             * allow untyped caller to still match any rule only if mode == 0?
             * In libselinux selabel_lookup(mode=0), typed rules ARE skipped unless
             * mode matches. Keep that faithful behavior! */
            continue;
        }
        if (!rule_matches_path(rule, norm)) {
            continue;
        }
        if (!best || rule_is_better(rule, best)) {
            best = rule;
        }
    }

    if (!best) {
        return KIRA_SELINUX_ERR_NO_MATCH;
    }

    *out_ctx = best->ctx;
    return KIRA_SELINUX_OK;
}
