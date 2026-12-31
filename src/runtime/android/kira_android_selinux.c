#include "kira_android_selinux.h"

#include <ctype.h>
#include <stdio.h>
#include <limits.h>
#include <string.h>

/*
 * Contract: kira_android_selinux_module
 *   requires:   valid pointers/lengths per function contract; pure ISO C11, 0 B .bss.
 *   ensures:    deterministic SELinux context parsing, Bell-LaPadula MLS dominance,
 *               Waydroid file_contexts matching, 2 MiB MADV_HUGEPAGE policy arenas,
 *               and 0-float INT8 LSM/neverallow anomaly scoring.
 *   terminates: all loops and recursive matchers are strictly bounded.
 *   effects:    pure except explicit output-struct writes and arena mmap/munmap.
 */

/* Stack-safety _Static_assert guards: ensure zero >=64 KiB stack frames */
_Static_assert(sizeof(kira_selinux_fc_rule_t) < 2048U,
               "kira_selinux_fc_rule_t must stay < 2 KiB");
_Static_assert(sizeof(kira_selinux_sid_entry_t) < 1024U,
               "kira_selinux_sid_entry_t must stay < 1 KiB");
_Static_assert(sizeof(kira_selinux_lsm_eval_t) < 256U,
               "kira_selinux_lsm_eval_t must stay < 256 B");
_Static_assert((KIRA_SELINUX_MAX_PATTERN + KIRA_SELINUX_MAX_CTX_STR + 512U) < 65536U,
               "local string buffers must stay well below 64 KiB");
_Static_assert((sizeof(kira_selinux_ctx_t) * 6U +
                KIRA_SELINUX_MAX_CTX_STR +
                sizeof(kira_selinux_fc_arena_t) +
                sizeof(kira_selinux_te_arena_t) +
                sizeof(kira_selinux_sidtab_t) +
                sizeof(kira_selinux_avc_arena_t) +
                sizeof(kira_selinux_te_decision_t) +
                sizeof(kira_selinux_lsm_eval_t) * 3U) < 65536U,
               "selftest stack frame must stay strictly < 64 KiB");

/* ---- Internal helpers ---- */

/*
 * Contract: is_ident_start
 *   requires:   none.
 *   ensures:    returns true iff c is ASCII [A-Za-z_].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_ident_start(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

/*
 * Contract: is_ident_char
 *   requires:   none.
 *   ensures:    returns true iff c is valid after the first char of an SELinux ident.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_ident_char(char c) {
    return is_ident_start(c) || (c >= '0' && c <= '9') || c == '-' || c == '.';
}

/*
 * Contract: parse_uint_bounded
 *   requires:   s != NULL, len > 0, out != NULL.
 *   ensures:    parses decimal unsigned integer <= max_val into *out, or returns
 *               KIRA_SELINUX_ERR_SYNTAX / KIRA_SELINUX_ERR_RANGE.
 *   terminates: O(len).
 *   effects:    writes *out on KIRA_SELINUX_OK.
 */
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
        if (digit > max_val || val > (max_val - digit) / 10U) {
            return KIRA_SELINUX_ERR_RANGE;
        }
        val = val * 10U + digit;
    }
    *out = val;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: copy_ident
 *   requires:   src != NULL, dst != NULL, dst_size > 0.
 *   ensures:    validates SELinux identifier syntax and NUL-terminated copy into dst.
 *   terminates: O(len).
 *   effects:    writes dst[0..len] on KIRA_SELINUX_OK.
 */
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

static size_t bounded_strnlen(const char *s, size_t max_len);

/*
 * Contract: copy_te_ident
 *   requires:   src != NULL, dst != NULL, dst_size >= 2.
 *   ensures:    accepts "*" wildcard or valid SELinux identifier and copies to dst;
 *               fails closed with KIRA_SELINUX_ERR_OVERFLOW if len >= dst_size.
 *   terminates: O(dst_size).
 *   effects:    writes dst on KIRA_SELINUX_OK.
 */
static int copy_te_ident(const char *src, char *dst, size_t dst_size) {
    if (!src || !dst || dst_size < 2U) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (src[0] == '*' && src[1] == '\0') {
        dst[0] = '*';
        dst[1] = '\0';
        return KIRA_SELINUX_OK;
    }
    size_t len = bounded_strnlen(src, dst_size);
    return copy_ident(src, len, dst, dst_size);
}

/* ---- Category bitset helpers ---- */

/*
 * Contract: kira_selinux_mls_init
 *   requires:   lvl may be NULL (no-op) or point to writable kira_selinux_mls_level_t.
 *   ensures:    zeros category bitset and sets lvl->sens = sens.
 *   terminates: O(1).
 *   effects:    writes *lvl when non-NULL.
 */
void kira_selinux_mls_init(kira_selinux_mls_level_t *lvl, uint8_t sens) {
    if (!lvl) {
        return;
    }
    memset(lvl, 0, sizeof(*lvl));
    lvl->sens = sens;
}

/*
 * Contract: kira_selinux_cat_set
 *   requires:   lvl != NULL, cat <= KIRA_SELINUX_MAX_CAT.
 *   ensures:    sets category bit `cat` in lvl->cats; returns error code otherwise.
 *   terminates: O(1).
 *   effects:    mutates lvl->cats on KIRA_SELINUX_OK.
 */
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

/*
 * Contract: kira_selinux_cat_set_range
 *   requires:   lvl != NULL, start <= end <= KIRA_SELINUX_MAX_CAT.
 *   ensures:    sets all category bits in [start, end].
 *   terminates: O(end - start + 1), bounded by 1024 iterations.
 *   effects:    mutates lvl->cats on KIRA_SELINUX_OK.
 */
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

/*
 * Contract: kira_selinux_cat_clear
 *   requires:   lvl != NULL, cat <= KIRA_SELINUX_MAX_CAT.
 *   ensures:    clears category bit `cat` in lvl->cats.
 *   terminates: O(1).
 *   effects:    mutates lvl->cats on KIRA_SELINUX_OK.
 */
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

/*
 * Contract: kira_selinux_cat_has
 *   requires:   none (NULL lvl or out-of-range cat returns false).
 *   ensures:    returns true iff bit `cat` is set in lvl->cats.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_selinux_cat_has(const kira_selinux_mls_level_t *lvl, uint16_t cat) {
    if (!lvl || cat > KIRA_SELINUX_MAX_CAT) {
        return false;
    }
    return (lvl->cats[cat / 64U] & (1ULL << (cat % 64U))) != 0ULL;
}

/*
 * Contract: kira_selinux_cat_count
 *   requires:   none (NULL lvl returns 0).
 *   ensures:    returns exact popcount across all 1024 category bits.
 *   terminates: bounded by 16 words * 64 bits.
 *   effects:    none (pure).
 */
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

/*
 * Contract: parse_mls_level_span
 *   requires:   str != NULL, out != NULL, len >= 2.
 *   ensures:    parses "sN[:cA[,cB|cA.cB]*]" into *out on KIRA_SELINUX_OK.
 *   terminates: O(len).
 *   effects:    writes *out on KIRA_SELINUX_OK.
 */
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

/*
 * Contract: kira_selinux_parse_mls_level
 *   requires:   str != NULL, out != NULL, str is NUL-terminated.
 *   ensures:    parses MLS level string into *out or returns negative error code.
 *   terminates: O(strlen(str)).
 *   effects:    writes *out on KIRA_SELINUX_OK.
 */
#define KIRA_SELINUX_MAX_MLS_STR 8192U

int kira_selinux_parse_mls_level(const char *str, kira_selinux_mls_level_t *out) {
    if (!str || !out) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    size_t len = bounded_strnlen(str, KIRA_SELINUX_MAX_MLS_STR + 1U);
    if (len > KIRA_SELINUX_MAX_MLS_STR) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    return parse_mls_level_span(str, len, out);
}

/*
 * Contract: kira_selinux_parse_ctx
 *   requires:   str != NULL, out != NULL, str is NUL-terminated.
 *   ensures:    parses "user:role:type:low[-high]" enforcing high dominates low.
 *   terminates: O(strlen(str)).
 *   effects:    writes *out on KIRA_SELINUX_OK.
 */
int kira_selinux_parse_ctx(const char *str, kira_selinux_ctx_t *out) {
    if (!str || !out) {
        return KIRA_SELINUX_ERR_INVAL;
    }

    size_t u_scan = bounded_strnlen(str, KIRA_SELINUX_MAX_IDENT + 1U);
    const char *c1 = memchr(str, ':', u_scan);
    if (!c1) {
        return (u_scan > KIRA_SELINUX_MAX_IDENT)
                   ? KIRA_SELINUX_ERR_OVERFLOW
                   : KIRA_SELINUX_ERR_SYNTAX;
    }
    size_t r_scan = bounded_strnlen(c1 + 1, KIRA_SELINUX_MAX_IDENT + 1U);
    const char *c2 = memchr(c1 + 1, ':', r_scan);
    if (!c2) {
        return (r_scan > KIRA_SELINUX_MAX_IDENT)
                   ? KIRA_SELINUX_ERR_OVERFLOW
                   : KIRA_SELINUX_ERR_SYNTAX;
    }
    size_t t_scan = bounded_strnlen(c2 + 1, KIRA_SELINUX_MAX_IDENT + 1U);
    const char *c3 = memchr(c2 + 1, ':', t_scan);
    if (!c3) {
        return (t_scan > KIRA_SELINUX_MAX_IDENT)
                   ? KIRA_SELINUX_ERR_OVERFLOW
                   : KIRA_SELINUX_ERR_SYNTAX;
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
    size_t mls_len = bounded_strnlen(mls, KIRA_SELINUX_MAX_MLS_STR + 1U);
    if (mls_len == 0) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    if (mls_len > KIRA_SELINUX_MAX_MLS_STR) {
        return KIRA_SELINUX_ERR_OVERFLOW;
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

/*
 * Contract: append_fmt
 *   requires:   buf != NULL, pos != NULL, str != NULL, *pos <= buf_size.
 *   ensures:    appends NUL-terminated str into buf without buffer overflow.
 *   terminates: O(strlen(str)).
 *   effects:    mutates buf and *pos on KIRA_SELINUX_OK.
 */
static int append_fmt(char *buf, size_t buf_size, size_t *pos, const char *str) {
    if (!buf || !pos || !str || buf_size == 0U || *pos >= buf_size) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    size_t rem = buf_size - *pos;
    size_t n = bounded_strnlen(str, rem);
    if (n >= rem) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    memcpy(buf + *pos, str, n);
    *pos += n;
    buf[*pos] = '\0';
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_format_mls_level
 *   requires:   lvl != NULL, buf != NULL, buf_size > 0, lvl->sens <= KIRA_SELINUX_MAX_SENS.
 *   ensures:    writes canonical MLS level string and returns byte length or negative error.
 *   terminates: bounded by 1024 category bits.
 *   effects:    writes buf[0..buf_size-1].
 */
int kira_selinux_format_mls_level(const kira_selinux_mls_level_t *lvl,
                                  char *buf, size_t buf_size) {
    if (!lvl || !buf || buf_size == 0) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    buf[0] = '\0';
    if (lvl->sens > KIRA_SELINUX_MAX_SENS) {
        return KIRA_SELINUX_ERR_RANGE;
    }

    size_t pos = 0;

    char tmp[32];
    snprintf(tmp, sizeof(tmp), "s%u", (unsigned)lvl->sens);
    int rc = append_fmt(buf, buf_size, &pos, tmp);
    if (rc != KIRA_SELINUX_OK) {
        buf[0] = '\0';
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
            buf[0] = '\0';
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
            buf[0] = '\0';
            return rc;
        }
        c++;
    }

    if (pos > (size_t)INT_MAX) {
        buf[0] = '\0';
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    return (int)pos;
}

static bool validate_ctx_struct(const kira_selinux_ctx_t *ctx);

/*
 * Contract: kira_selinux_format_ctx
 *   requires:   ctx != NULL, buf != NULL, buf_size > 0, valid NUL-terminated ctx fields.
 *   ensures:    writes canonical "user:role:type:low[-high]" and returns byte length or error;
 *               clears buf[0] on failure when buf != NULL && buf_size > 0.
 *   terminates: bounded by 2 * 1024 category bits.
 *   effects:    writes buf[0..buf_size-1].
 */
int kira_selinux_format_ctx(const kira_selinux_ctx_t *ctx,
                            char *buf, size_t buf_size) {
    if (!ctx || !buf || buf_size == 0) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    buf[0] = '\0';
    if (!validate_ctx_struct(ctx)) {
        return KIRA_SELINUX_ERR_INVAL;
    }

    size_t pos = 0;

    int rc;
    if ((rc = append_fmt(buf, buf_size, &pos, ctx->user)) != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ":"))       != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ctx->role)) != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ":"))       != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ctx->type)) != KIRA_SELINUX_OK ||
        (rc = append_fmt(buf, buf_size, &pos, ":"))       != KIRA_SELINUX_OK) {
        buf[0] = '\0';
        return rc;
    }

    int low_n = kira_selinux_format_mls_level(&ctx->low, buf + pos, buf_size - pos);
    if (low_n < 0) {
        buf[0] = '\0';
        return low_n;
    }
    pos += (size_t)low_n;

    if (ctx->has_range && !kira_selinux_mls_equals(&ctx->low, &ctx->high)) {
        rc = append_fmt(buf, buf_size, &pos, "-");
        if (rc != KIRA_SELINUX_OK) {
            buf[0] = '\0';
            return rc;
        }
        int high_n = kira_selinux_format_mls_level(&ctx->high, buf + pos, buf_size - pos);
        if (high_n < 0) {
            buf[0] = '\0';
            return high_n;
        }
        pos += (size_t)high_n;
    }

    if (pos > (size_t)INT_MAX) {
        buf[0] = '\0';
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    return (int)pos;
}

/* ---- Bell-LaPadula MLS dominance ---- */

/*
 * Contract: kira_selinux_mls_dominates
 *   requires:   none (returns false if a == NULL or b == NULL).
 *   ensures:    returns true iff a->sens >= b->sens and b->cats subset of a->cats.
 *   terminates: O(KIRA_SELINUX_CAT_WORDS).
 *   effects:    none (pure).
 */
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

/*
 * Contract: kira_selinux_mls_equals
 *   requires:   none (returns false if a == NULL or b == NULL).
 *   ensures:    returns true iff a->sens == b->sens and all 1024 category bits match.
 *   terminates: O(KIRA_SELINUX_CAT_WORDS).
 *   effects:    none (pure).
 */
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

/*
 * Contract: kira_selinux_mls_incomparable
 *   requires:   none (returns false if a == NULL or b == NULL).
 *   ensures:    returns true iff neither a dominates b nor b dominates a.
 *   terminates: O(KIRA_SELINUX_CAT_WORDS).
 *   effects:    none (pure).
 */
bool kira_selinux_mls_incomparable(const kira_selinux_mls_level_t *a,
                                   const kira_selinux_mls_level_t *b) {
    if (!a || !b) {
        return false;
    }
    return !kira_selinux_mls_dominates(a, b) && !kira_selinux_mls_dominates(b, a);
}

/*
 * Contract: kira_selinux_ctx_dominates
 *   requires:   none (returns false if a == NULL or b == NULL).
 *   ensures:    returns true iff a->low dominates b->low.
 *   terminates: O(KIRA_SELINUX_CAT_WORDS).
 *   effects:    none (pure).
 */
bool kira_selinux_ctx_dominates(const kira_selinux_ctx_t *a,
                                const kira_selinux_ctx_t *b) {
    if (!a || !b) {
        return false;
    }
    return kira_selinux_mls_dominates(&a->low, &b->low);
}

/*
 * Contract: kira_selinux_mls_range_contains
 *   requires:   none (returns false if clearance == NULL or target == NULL).
 *   ensures:    returns true iff target's [low, high] lies within clearance's [low, high].
 *   terminates: O(KIRA_SELINUX_CAT_WORDS).
 *   effects:    none (pure).
 */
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

/*
 * Contract: normalize_path
 *   requires:   in != NULL, out != NULL, out_size >= 2, in[0] == '/'.
 *   ensures:    collapses redundant slashes and ".", rejects control bytes and "..".
 *   terminates: O(strlen(in)).
 *   effects:    writes out[0..out_size-1] on KIRA_SELINUX_OK.
 */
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
            if (w >= out_size - 1U) {
                return KIRA_SELINUX_ERR_OVERFLOW;
            }
            out[w++] = '/';
        }
        if (seg_len >= out_size - w) {
            return KIRA_SELINUX_ERR_OVERFLOW;
        }
        memcpy(out + w, seg_start, seg_len);
        w += seg_len;
    }

    out[w] = '\0';
    return KIRA_SELINUX_OK;
}

/*
 * Contract: is_meta_char
 *   requires:   none.
 *   ensures:    returns true iff c is a supported regex/glob metacharacter.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_meta_char(char c) {
    return c == '*' || c == '?' || c == '[' || c == '(' || c == '+' || c == '^' || c == '$';
}

/*
 * Contract: trailing_backslashes_odd
 *   requires:   pat != NULL.
 *   ensures:    returns true iff pat[0..base_len) ends with an odd number of '\' bytes,
 *               meaning pat[base_len] is escaped and not a standalone metacharacter.
 *   terminates: O(base_len).
 *   effects:    none (pure).
 */
static bool trailing_backslashes_odd(const char *pat, size_t base_len) {
    size_t count = 0U;
    while (base_len > 0U && pat[base_len - 1U] == '\\') {
        count++;
        base_len--;
    }
    return (count & 1U) != 0U;
}

/*
 * Contract: classify_pattern
 *   requires:   pat != NULL, out_kind != NULL, out_stem_len != NULL, out_literal_len != NULL.
 *   ensures:    classifies pattern into EXACT, PREFIX, or WILDCARD with stem & literal lengths;
 *               does not classify escaped trailing suffixes as PREFIX.
 *   terminates: O(strlen(pat)).
 *   effects:    writes *out_kind, *out_stem_len, *out_literal_len.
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

    *out_stem_len = (stem > (size_t)UINT16_MAX) ? UINT16_MAX : (uint16_t)stem;
    *out_literal_len = (literal > (size_t)UINT16_MAX) ? UINT16_MAX : (uint16_t)literal;

    if (!has_meta) {
        *out_kind = KIRA_SELINUX_MATCH_EXACT;
        return;
    }

    /* Check if pattern is a pure prefix form: <literal_stem>(/.*)? | <literal_stem>/.* | <literal_stem>/ + * */
    bool is_prefix = false;
    if (len >= 6 && strcmp(pat + len - 6, "(/.*)?") == 0 &&
        !trailing_backslashes_odd(pat, len - 6)) {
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
    } else if (len >= 3 && (strcmp(pat + len - 3, "/.*") == 0) &&
               !trailing_backslashes_odd(pat, len - 3)) {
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
    } else if (len >= 2 && strcmp(pat + len - 2, "/*") == 0 &&
               !trailing_backslashes_odd(pat, len - 2)) {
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

/*
 * Contract: match_char_class
 *   requires:   pat != NULL, pidx != NULL, pat[*pidx] == '[' on entry.
 *   ensures:    advances *pidx past closing ']' and returns whether ch matches class.
 *   terminates: O(strlen(pat + *pidx)).
 *   effects:    mutates *pidx.
 */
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
        char c1 = pat[i];
        size_t adv1 = 1U;
        if (c1 == '\\' && pat[i + 1] != '\0') {
            c1 = pat[i + 1];
            adv1 = 2U;
        }
        if (pat[i + adv1] == '-' && pat[i + adv1 + 1] != '\0' && pat[i + adv1 + 1] != ']') {
            char c2 = pat[i + adv1 + 1];
            size_t adv2 = 1U;
            if (c2 == '\\' && pat[i + adv1 + 2] != '\0') {
                c2 = pat[i + adv1 + 2];
                adv2 = 2U;
            }
            if ((unsigned char)ch >= (unsigned char)c1 &&
                (unsigned char)ch <= (unsigned char)c2) {
                matched = true;
            }
            i += adv1 + 1U + adv2;
        } else {
            if (ch == c1) {
                matched = true;
            }
            i += adv1;
        }
    }
    if (pat[i] == ']') {
        i++;
    }
    *pidx = i;
    return negate ? !matched : matched;
}

/*
 * Contract: match_pattern_rec
 *   requires:   pat != NULL, str != NULL, steps != NULL.
 *   ensures:    matches file_contexts regex/glob subset; fails closed on ReDoS cap.
 *   terminates: depth < KIRA_SELINUX_MAX_MATCH_DEPTH and *steps <= KIRA_SELINUX_MAX_MATCH_STEPS.
 *   effects:    increments *steps.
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
                if (pat[scan] == '\\' && pat[scan + 1] != '\0') {
                    scan += 2;
                } else {
                    scan++;
                }
            }
            if (pat[scan] != ']') {
                return false;
            }
            scan++;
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

/*
 * Contract: match_escaped_prefix
 *   requires:   pat != NULL, path != NULL, out_matched_len != NULL.
 *   ensures:    compares unescaped pat[0..base_len) against path prefix.
 *   terminates: O(base_len).
 *   effects:    writes *out_matched_len on true return.
 */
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

/*
 * Contract: rule_matches_path
 *   requires:   rule != NULL, norm_path != NULL.
 *   ensures:    validates rule->pattern is non-empty and NUL-terminated within
 *               sizeof(rule->pattern) (failing closed with false otherwise), and
 *               returns true iff normalized path matches compiled rule pattern.
 *   terminates: bounded by sizeof(rule->pattern) + KIRA_SELINUX_MAX_MATCH_STEPS.
 *   effects:    none (pure).
 */
static bool rule_matches_path(const kira_selinux_fc_rule_t *rule, const char *norm_path) {
    if (!rule || !norm_path) {
        return false;
    }
    size_t plen = bounded_strnlen(rule->pattern, sizeof(rule->pattern));
    if (plen == 0U || plen >= sizeof(rule->pattern)) {
        return false;
    }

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
 * Contract: rule_is_better
 *   requires:   cand != NULL, best != NULL.
 *   ensures:    returns true iff cand is strictly more specific than best
 *               (exact > stem_len > literal_len > typed > later order).
 *   terminates: O(1).
 *   effects:    none (pure).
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

/*
 * Contract: validate_fc_pattern
 *   requires:   pattern != NULL.
 *   ensures:    returns true iff pattern has no control chars, dangling '\', or unclosed '['.
 *   terminates: O(plen).
 *   effects:    none (pure).
 */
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
            unsigned char esc = (unsigned char)pattern[i + 1];
            if (esc < 0x20U || esc == 0x7FU) {
                return false;
            }
            i++;
            continue;
        }
        if (pattern[i] == '[') {
            i++;
            if (i < plen && (pattern[i] == '^' || pattern[i] == '!')) {
                i++;
            }
            size_t cls_start = i;
            while (i < plen && pattern[i] != ']') {
                unsigned char cc = (unsigned char)pattern[i];
                if (cc < 0x20U || cc == 0x7FU) {
                    return false;
                }
                if (pattern[i] == '\\' && i + 1 < plen) {
                    unsigned char esc = (unsigned char)pattern[i + 1];
                    if (esc < 0x20U || esc == 0x7FU) {
                        return false;
                    }
                    i += 2;
                } else {
                    i++;
                }
            }
            if (i >= plen || pattern[i] != ']' || i == cls_start) {
                return false; /* unclosed or empty character class */
            }
        }
    }
    return true;
}

/*
 * Contract: compile_fc_rule
 *   requires:   pattern != NULL, ctx_str != NULL, out_rule != NULL.
 *   ensures:    validates pattern & context and populates *out_rule with given order;
 *               fails closed with KIRA_SELINUX_ERR_OVERFLOW if pattern len >= KIRA_SELINUX_MAX_PATTERN.
 *   terminates: O(KIRA_SELINUX_MAX_PATTERN + strlen(ctx_str)).
 *   effects:    writes *out_rule on KIRA_SELINUX_OK.
 */
static int compile_fc_rule(const char *pattern,
                           kira_selinux_ftype_t ftype,
                           const char *ctx_str,
                           uint32_t order,
                           kira_selinux_fc_rule_t *out_rule) {
    if (!pattern || !ctx_str || !out_rule || pattern[0] != '/' ||
        ftype < KIRA_SELINUX_FTYPE_ANY || ftype > KIRA_SELINUX_FTYPE_FIFO) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    size_t plen = bounded_strnlen(pattern, KIRA_SELINUX_MAX_PATTERN);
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

    memset(out_rule, 0, sizeof(*out_rule));
    memcpy(out_rule->pattern, pattern, plen);
    out_rule->pattern[plen] = '\0';
    out_rule->ftype = ftype;
    out_rule->ctx = parsed;
    classify_pattern(out_rule->pattern, &out_rule->kind,
                     &out_rule->stem_len, &out_rule->literal_len);
    out_rule->order = order;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: parse_ftype_token
 *   requires:   tok != NULL, out != NULL.
 *   ensures:    maps "--", "-d", "-l", "-c", "-b", "-s", "-p" to kira_selinux_ftype_t.
 *   terminates: O(1).
 *   effects:    writes *out on true return.
 */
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

/*
 * Contract: match_fc_rules_slice
 *   requires:   rules != NULL (when rule_count > 0), path != NULL, out_ctx != NULL,
 *               ftype in [KIRA_SELINUX_FTYPE_ANY, KIRA_SELINUX_FTYPE_FIFO].
 *   ensures:    normalizes path and returns most specific matching rule's context;
 *               fails closed with KIRA_SELINUX_ERR_INVAL on invalid ftype.
 *   terminates: O(rule_count * KIRA_SELINUX_MAX_MATCH_STEPS).
 *   effects:    writes *out_ctx on KIRA_SELINUX_OK.
 */
static int match_fc_rules_slice(const kira_selinux_fc_rule_t *rules,
                                size_t rule_count,
                                const char *path,
                                kira_selinux_ftype_t ftype,
                                kira_selinux_ctx_t *out_ctx) {
    if (!path || !out_ctx || (rule_count > 0U && !rules) ||
        ftype < KIRA_SELINUX_FTYPE_ANY || ftype > KIRA_SELINUX_FTYPE_FIFO) {
        return KIRA_SELINUX_ERR_INVAL;
    }

    char norm[KIRA_SELINUX_MAX_PATTERN];
    int rc = normalize_path(path, norm, sizeof(norm));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }

    const kira_selinux_fc_rule_t *best = NULL;
    for (size_t i = 0; i < rule_count; i++) {
        const kira_selinux_fc_rule_t *rule = &rules[i];
        if (rule->ftype != KIRA_SELINUX_FTYPE_ANY &&
            ftype != KIRA_SELINUX_FTYPE_ANY &&
            rule->ftype != ftype) {
            continue;
        }
        if (rule->ftype != KIRA_SELINUX_FTYPE_ANY &&
            ftype == KIRA_SELINUX_FTYPE_ANY) {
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

typedef int (*fc_add_fn_t)(void *ctx, const char *pattern,
                           kira_selinux_ftype_t ftype, const char *ctx_str);

/*
 * Contract: fc_load_text_generic
 *   requires:   add_fn != NULL, ctx != NULL, text != NULL.
 *   ensures:    parses non-empty non-comment lines and dispatches each rule to add_fn.
 *   terminates: O(strlen(text)).
 *   effects:    invokes add_fn for each parsed rule.
 */
static int fc_load_text_generic(fc_add_fn_t add_fn, void *ctx, const char *text) {
    if (!add_fn || !ctx || !text) {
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
            char line_buf[1024];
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
                int rc = add_fn(ctx, tokens[0], KIRA_SELINUX_FTYPE_ANY, tokens[1]);
                if (rc != KIRA_SELINUX_OK) {
                    return rc;
                }
            } else if (ntok == 3) {
                kira_selinux_ftype_t ft = KIRA_SELINUX_FTYPE_ANY;
                if (!parse_ftype_token(tokens[1], &ft)) {
                    return KIRA_SELINUX_ERR_SYNTAX;
                }
                int rc = add_fn(ctx, tokens[0], ft, tokens[2]);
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

/*
 * Contract: waydroid_default_fc_text
 *   requires:   none.
 *   ensures:    returns static immutable Waydroid AOSP file_contexts text.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static const char *waydroid_default_fc_text(void) {
    static const char *const waydroid_fc =
        "# KiraOS Waydroid AOSP SELinux file_contexts\n"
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
    return waydroid_fc;
}

/* ---- Fixed-capacity file_contexts public API ---- */

/*
 * Contract: kira_selinux_fc_init
 *   requires:   db may be NULL (no-op) or writable kira_selinux_fc_db_t.
 *   ensures:    zeros db and sets db->count = 0.
 *   terminates: O(1).
 *   effects:    writes *db when non-NULL.
 */
void kira_selinux_fc_init(kira_selinux_fc_db_t *db) {
    if (!db) {
        return;
    }
    memset(db, 0, sizeof(*db));
}

/*
 * Contract: kira_selinux_fc_add_rule
 *   requires:   db != NULL, pattern != NULL, ctx_str != NULL.
 *   ensures:    compiles rule and appends to db->rules if db->count < KIRA_SELINUX_MAX_RULES.
 *   terminates: O(strlen(pattern) + strlen(ctx_str)).
 *   effects:    mutates db->rules and increments db->count on KIRA_SELINUX_OK.
 */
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

    kira_selinux_fc_rule_t *rule = &db->rules[db->count];
    int rc = compile_fc_rule(pattern, ftype, ctx_str, (uint32_t)db->count, rule);
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    db->count++;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: fc_db_add_adapter
 *   requires:   ctx points to kira_selinux_fc_db_t.
 *   ensures:    forwards rule addition to kira_selinux_fc_add_rule.
 *   terminates: O(strlen(pattern) + strlen(ctx_str)).
 *   effects:    mutates db via kira_selinux_fc_add_rule.
 */
static int fc_db_add_adapter(void *ctx, const char *pattern,
                             kira_selinux_ftype_t ftype, const char *ctx_str) {
    return kira_selinux_fc_add_rule((kira_selinux_fc_db_t *)ctx, pattern, ftype, ctx_str);
}

/*
 * Contract: kira_selinux_fc_load_text
 *   requires:   db != NULL, text != NULL.
 *   ensures:    loads all rules from text into db.
 *   terminates: O(strlen(text)).
 *   effects:    mutates db.
 */
int kira_selinux_fc_load_text(kira_selinux_fc_db_t *db, const char *text) {
    if (!db || !text) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    return fc_load_text_generic(fc_db_add_adapter, db, text);
}

/*
 * Contract: kira_selinux_fc_load_waydroid_defaults
 *   requires:   db != NULL.
 *   ensures:    loads built-in Waydroid AOSP file_contexts rules into db.
 *   terminates: O(1) bounded rule count.
 *   effects:    mutates db.
 */
int kira_selinux_fc_load_waydroid_defaults(kira_selinux_fc_db_t *db) {
    if (!db) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    return kira_selinux_fc_load_text(db, waydroid_default_fc_text());
}

/*
 * Contract: kira_selinux_match_file_context
 *   requires:   db != NULL, path != NULL, out_ctx != NULL.
 *   ensures:    matches path against db->rules (clamped to KIRA_SELINUX_MAX_RULES).
 *   terminates: bounded by KIRA_SELINUX_MAX_RULES * KIRA_SELINUX_MAX_MATCH_STEPS.
 *   effects:    writes *out_ctx on KIRA_SELINUX_OK.
 */
int kira_selinux_match_file_context(const kira_selinux_fc_db_t *db,
                                    const char *path,
                                    kira_selinux_ftype_t ftype,
                                    kira_selinux_ctx_t *out_ctx) {
    if (!db || !path || !out_ctx) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    size_t rule_count = db->count;
    if (rule_count > KIRA_SELINUX_MAX_RULES) {
        rule_count = KIRA_SELINUX_MAX_RULES;
    }
    return match_fc_rules_slice(db->rules, rule_count, path, ftype, out_ctx);
}

/* ---- 2 MiB HugePage-backed file_contexts arena ---- */

/*
 * Contract: compute_arena_bytes
 *   requires:   elem_size > 0, min_elems > 0.
 *   ensures:    returns byte size >= KIRA_HUGEPAGE_SIZE (2 MiB) aligned up to
 *               KIRA_HUGEPAGE_SIZE with unbounded growth, or 0 on size_t overflow.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static size_t compute_arena_bytes(size_t elem_size, size_t min_elems) {
    if (elem_size == 0U) {
        return 0U;
    }
    size_t count = (min_elems == 0U) ? 1U : min_elems;
    if (count > SIZE_MAX / elem_size) {
        return 0U;
    }
    size_t raw = count * elem_size;
    if (raw < KIRA_HUGEPAGE_SIZE) {
        return KIRA_HUGEPAGE_SIZE;
    }
    if (raw > SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U)) {
        return 0U;
    }
    return kira_huge_align_up(raw, KIRA_HUGEPAGE_SIZE);
}

/*
 * Contract: kira_selinux_fc_arena_init
 *   requires:   arena != NULL.
 *   ensures:    allocates >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc.
 *   terminates: O(1) syscall.
 *   effects:    allocates backing memory via kira_huge_alloc and initializes *arena.
 */
int kira_selinux_fc_arena_init(kira_selinux_fc_arena_t *arena, size_t min_rules) {
    if (!arena) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    memset(arena, 0, sizeof(*arena));

    size_t alloc_bytes = compute_arena_bytes(sizeof(kira_selinux_fc_rule_t), min_rules);
    if (alloc_bytes == 0U) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (!kira_huge_alloc(alloc_bytes, true, &arena->backing) ||
        !kira_huge_truss_buf_valid(&arena->backing, alloc_bytes)) {
        kira_huge_free(&arena->backing);
        return KIRA_SELINUX_ERR_NOMEM;
    }
    size_t usable_bytes = (arena->backing.mapped_len > 0U) ? arena->backing.mapped_len : alloc_bytes;
    arena->rules = (kira_selinux_fc_rule_t *)arena->backing.ptr;
    arena->count = 0U;
    arena->capacity = usable_bytes / sizeof(kira_selinux_fc_rule_t);
    arena->hugepage_backed = arena->backing.hugepage_hint;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_fc_arena_destroy
 *   requires:   arena may be NULL or initialized kira_selinux_fc_arena_t.
 *   ensures:    releases HugePage/heap backing and zeros *arena.
 *   terminates: O(1) syscall.
 *   effects:    calls kira_huge_free and clears *arena.
 */
void kira_selinux_fc_arena_destroy(kira_selinux_fc_arena_t *arena) {
    if (!arena) {
        return;
    }
    kira_huge_free(&arena->backing);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_selinux_fc_arena_reserve
 *   requires:   arena != NULL.
 *   ensures:    ensures arena->capacity >= min_rules using 2 MiB-aligned kira_huge_alloc
 *               with unbounded growth, preserving existing rules.
 *   terminates: O(arena->count).
 *   effects:    may allocate new HugePage arena and free old backing.
 */
int kira_selinux_fc_arena_reserve(kira_selinux_fc_arena_t *arena, size_t min_rules) {
    if (!arena) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->rules == NULL) {
        return kira_selinux_fc_arena_init(arena, min_rules);
    }
    if (min_rules <= arena->capacity) {
        return KIRA_SELINUX_OK;
    }

    size_t target_rules = min_rules;
    if (arena->capacity <= SIZE_MAX / 2U && arena->capacity * 2U > target_rules) {
        target_rules = arena->capacity * 2U;
    }
    size_t alloc_bytes = compute_arena_bytes(sizeof(kira_selinux_fc_rule_t), target_rules);
    if (alloc_bytes == 0U) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }

    kira_huge_buf_t next_buf = {0};
    if (!kira_huge_alloc(alloc_bytes, true, &next_buf) ||
        !kira_huge_truss_buf_valid(&next_buf, alloc_bytes)) {
        kira_huge_free(&next_buf);
        return KIRA_SELINUX_ERR_NOMEM;
    }
    if (arena->count > 0U) {
        memcpy(next_buf.ptr, arena->rules, arena->count * sizeof(kira_selinux_fc_rule_t));
    }
    kira_huge_free(&arena->backing);

    size_t usable_bytes = (next_buf.mapped_len > 0U) ? next_buf.mapped_len : alloc_bytes;
    arena->backing = next_buf;
    arena->rules = (kira_selinux_fc_rule_t *)next_buf.ptr;
    arena->capacity = usable_bytes / sizeof(kira_selinux_fc_rule_t);
    arena->hugepage_backed = next_buf.hugepage_hint;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_fc_arena_add_rule
 *   requires:   arena != NULL, pattern != NULL, ctx_str != NULL.
 *   ensures:    compiles and appends rule, auto-growing HugePage arena if needed.
 *   terminates: O(arena->count) on growth, O(strlen(pattern) + strlen(ctx_str)) otherwise.
 *   effects:    mutates arena->rules and arena->count; may reallocate backing.
 */
int kira_selinux_fc_arena_add_rule(kira_selinux_fc_arena_t *arena,
                                   const char *pattern,
                                   kira_selinux_ftype_t ftype,
                                   const char *ctx_str) {
    if (!arena || !pattern || !ctx_str || pattern[0] != '/') {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count >= (size_t)UINT32_MAX) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (arena->rules == NULL || arena->count >= arena->capacity) {
        if (arena->capacity == SIZE_MAX) {
            return KIRA_SELINUX_ERR_OVERFLOW;
        }
        size_t next_min = (arena->capacity == 0U) ? 1U : (arena->capacity + 1U);
        int rc = kira_selinux_fc_arena_reserve(arena, next_min);
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
    }

    kira_selinux_fc_rule_t *rule = &arena->rules[arena->count];
    int rc = compile_fc_rule(pattern, ftype, ctx_str, (uint32_t)arena->count, rule);
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    arena->count++;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: fc_arena_add_adapter
 *   requires:   ctx points to kira_selinux_fc_arena_t.
 *   ensures:    forwards rule addition to kira_selinux_fc_arena_add_rule.
 *   terminates: O(strlen(pattern) + strlen(ctx_str)) amortized.
 *   effects:    mutates arena via kira_selinux_fc_arena_add_rule.
 */
static int fc_arena_add_adapter(void *ctx, const char *pattern,
                                kira_selinux_ftype_t ftype, const char *ctx_str) {
    return kira_selinux_fc_arena_add_rule((kira_selinux_fc_arena_t *)ctx, pattern, ftype, ctx_str);
}

/*
 * Contract: kira_selinux_fc_arena_load_text
 *   requires:   arena != NULL, text != NULL.
 *   ensures:    loads all file_contexts rules from text into HugePage arena.
 *   terminates: O(strlen(text)).
 *   effects:    mutates *arena.
 */
int kira_selinux_fc_arena_load_text(kira_selinux_fc_arena_t *arena, const char *text) {
    if (!arena || !text) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    return fc_load_text_generic(fc_arena_add_adapter, arena, text);
}

/*
 * Contract: kira_selinux_fc_arena_load_waydroid_defaults
 *   requires:   arena != NULL.
 *   ensures:    loads built-in Waydroid AOSP file_contexts rules into HugePage arena.
 *   terminates: O(1) bounded rule count.
 *   effects:    mutates *arena.
 */
int kira_selinux_fc_arena_load_waydroid_defaults(kira_selinux_fc_arena_t *arena) {
    if (!arena) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    return kira_selinux_fc_arena_load_text(arena, waydroid_default_fc_text());
}

/*
 * Contract: kira_selinux_fc_arena_match
 *   requires:   arena != NULL, path != NULL, out_ctx != NULL.
 *   ensures:    matches path against arena->rules[0..count) and writes *out_ctx.
 *   terminates: O(arena->count * KIRA_SELINUX_MAX_MATCH_STEPS).
 *   effects:    writes *out_ctx on KIRA_SELINUX_OK.
 */
int kira_selinux_fc_arena_match(const kira_selinux_fc_arena_t *arena,
                                const char *path,
                                kira_selinux_ftype_t ftype,
                                kira_selinux_ctx_t *out_ctx) {
    if (!arena || !path || !out_ctx) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL) ||
        (arena->count > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    return match_fc_rules_slice(arena->rules, arena->count, path, ftype, out_ctx);
}

/* ---- 2 MiB HugePage-backed SID <-> context table ---- */

/*
 * Contract: bounded_strnlen
 *   requires:   s != NULL when max_len > 0.
 *   ensures:    returns length of s up to max_len without reading past max_len bytes.
 *   terminates: O(max_len).
 *   effects:    none (pure).
 */
static size_t bounded_strnlen(const char *s, size_t max_len) {
    if (!s) {
        return 0U;
    }
    size_t n = 0U;
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

/*
 * Contract: hash_fnv1a_bytes
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns deterministic 64-bit FNV-1a hash of data[0..len).
 *   terminates: O(len).
 *   effects:    none (pure).
 */
static uint64_t hash_fnv1a_bytes(uint64_t h, const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)bytes[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: hash_selinux_ctx
 *   requires:   ctx != NULL.
 *   ensures:    returns deterministic 64-bit hash over canonical context fields.
 *   terminates: O(KIRA_SELINUX_MAX_IDENT + KIRA_SELINUX_CAT_WORDS).
 *   effects:    none (pure).
 */
static uint64_t hash_selinux_ctx(const kira_selinux_ctx_t *ctx) {
    uint64_t h = 14695981039346656037ULL;
    h = hash_fnv1a_bytes(h, ctx->user, bounded_strnlen(ctx->user, KIRA_SELINUX_MAX_IDENT));
    h = hash_fnv1a_bytes(h, ":", 1U);
    h = hash_fnv1a_bytes(h, ctx->role, bounded_strnlen(ctx->role, KIRA_SELINUX_MAX_IDENT));
    h = hash_fnv1a_bytes(h, ":", 1U);
    h = hash_fnv1a_bytes(h, ctx->type, bounded_strnlen(ctx->type, KIRA_SELINUX_MAX_IDENT));
    h = hash_fnv1a_bytes(h, &ctx->low.sens, sizeof(ctx->low.sens));
    h = hash_fnv1a_bytes(h, ctx->low.cats, sizeof(ctx->low.cats));
    uint8_t hr = ctx->has_range ? 1U : 0U;
    h = hash_fnv1a_bytes(h, &hr, sizeof(hr));
    if (ctx->has_range) {
        h = hash_fnv1a_bytes(h, &ctx->high.sens, sizeof(ctx->high.sens));
        h = hash_fnv1a_bytes(h, ctx->high.cats, sizeof(ctx->high.cats));
    }
    return h;
}

/*
 * Contract: ctx_equals
 *   requires:   a != NULL, b != NULL.
 *   ensures:    returns true iff all context fields and MLS ranges are identical.
 *   terminates: O(KIRA_SELINUX_MAX_IDENT + KIRA_SELINUX_CAT_WORDS).
 *   effects:    none (pure).
 */
static bool ctx_equals(const kira_selinux_ctx_t *a, const kira_selinux_ctx_t *b) {
    if (strncmp(a->user, b->user, KIRA_SELINUX_MAX_IDENT) != 0 ||
        strncmp(a->role, b->role, KIRA_SELINUX_MAX_IDENT) != 0 ||
        strncmp(a->type, b->type, KIRA_SELINUX_MAX_IDENT) != 0) {
        return false;
    }
    if (!kira_selinux_mls_equals(&a->low, &b->low)) {
        return false;
    }
    if (a->has_range != b->has_range) {
        return false;
    }
    if (a->has_range && !kira_selinux_mls_equals(&a->high, &b->high)) {
        return false;
    }
    return true;
}

/*
 * Contract: validate_ctx_struct
 *   requires:   ctx != NULL.
 *   ensures:    returns true iff ctx has valid NUL-terminated idents and valid MLS range.
 *   terminates: O(KIRA_SELINUX_MAX_IDENT).
 *   effects:    none (pure).
 */
static bool validate_ctx_struct(const kira_selinux_ctx_t *ctx) {
    if (!ctx) {
        return false;
    }
    size_t ulen = bounded_strnlen(ctx->user, KIRA_SELINUX_MAX_IDENT);
    size_t rlen = bounded_strnlen(ctx->role, KIRA_SELINUX_MAX_IDENT);
    size_t tlen = bounded_strnlen(ctx->type, KIRA_SELINUX_MAX_IDENT);
    if (ulen == 0U || ulen >= KIRA_SELINUX_MAX_IDENT ||
        rlen == 0U || rlen >= KIRA_SELINUX_MAX_IDENT ||
        tlen == 0U || tlen >= KIRA_SELINUX_MAX_IDENT) {
        return false;
    }
    if (!is_ident_start(ctx->user[0]) || !is_ident_start(ctx->role[0]) || !is_ident_start(ctx->type[0])) {
        return false;
    }
    for (size_t i = 1U; i < ulen; i++) {
        if (!is_ident_char(ctx->user[i])) {
            return false;
        }
    }
    for (size_t i = 1U; i < rlen; i++) {
        if (!is_ident_char(ctx->role[i])) {
            return false;
        }
    }
    for (size_t i = 1U; i < tlen; i++) {
        if (!is_ident_char(ctx->type[i])) {
            return false;
        }
    }
    if (ctx->low.sens > KIRA_SELINUX_MAX_SENS) {
        return false;
    }
    if (ctx->has_range) {
        if (ctx->high.sens > KIRA_SELINUX_MAX_SENS ||
            !kira_selinux_mls_dominates(&ctx->high, &ctx->low)) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: sidtab_insert_initsid
 *   requires:   tab != NULL, tab->count < tab->capacity, ctx_str != NULL, sid > 0.
 *   ensures:    inserts well-known initial SID mapping into tab.
 *   terminates: O(strlen(ctx_str)).
 *   effects:    mutates tab->entries and increments tab->count.
 */
static int sidtab_insert_initsid(kira_selinux_sidtab_t *tab, uint32_t sid, const char *ctx_str) {
    if (!tab || !ctx_str || sid == KIRA_SELINUX_SID_INVALID || tab->count >= tab->capacity) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    kira_selinux_ctx_t parsed;
    int rc = kira_selinux_parse_ctx(ctx_str, &parsed);
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    kira_selinux_sid_entry_t *e = &tab->entries[tab->count];
    e->sid = sid;
    e->ctx = parsed;
    e->ctx_hash = hash_selinux_ctx(&parsed);
    e->in_use = true;
    tab->count++;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_sidtab_init
 *   requires:   tab != NULL.
 *   ensures:    allocates >= 2 MiB MADV_HUGEPAGE SID table via kira_huge_alloc
 *               with unbounded growth and populates well-known initial SIDs.
 *   terminates: O(1) bounded initial SID insertions.
 *   effects:    allocates HugePage backing and initializes *tab.
 */
int kira_selinux_sidtab_init(kira_selinux_sidtab_t *tab, size_t min_entries) {
    if (!tab) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    memset(tab, 0, sizeof(*tab));

    size_t target = (min_entries < KIRA_SELINUX_SID_FIRST_DYNAMIC)
                        ? (size_t)KIRA_SELINUX_SID_FIRST_DYNAMIC
                        : min_entries;
    size_t alloc_bytes = compute_arena_bytes(sizeof(kira_selinux_sid_entry_t), target);
    if (alloc_bytes == 0U) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (!kira_huge_alloc(alloc_bytes, true, &tab->backing) ||
        !kira_huge_truss_buf_valid(&tab->backing, alloc_bytes)) {
        kira_huge_free(&tab->backing);
        return KIRA_SELINUX_ERR_NOMEM;
    }

    size_t usable_bytes = (tab->backing.mapped_len > 0U) ? tab->backing.mapped_len : alloc_bytes;
    tab->entries = (kira_selinux_sid_entry_t *)tab->backing.ptr;
    tab->count = 0U;
    tab->capacity = usable_bytes / sizeof(kira_selinux_sid_entry_t);
    tab->next_sid = KIRA_SELINUX_SID_FIRST_DYNAMIC;
    tab->hugepage_backed = tab->backing.hugepage_hint;

    int rc;
    if ((rc = sidtab_insert_initsid(tab, KIRA_SELINUX_SECINITSID_KERNEL,     "u:r:kernel:s0")) != KIRA_SELINUX_OK ||
        (rc = sidtab_insert_initsid(tab, KIRA_SELINUX_SECINITSID_SECURITY,   "u:object_r:security_t:s0")) != KIRA_SELINUX_OK ||
        (rc = sidtab_insert_initsid(tab, KIRA_SELINUX_SECINITSID_UNLABELED,  "u:object_r:unlabeled:s0")) != KIRA_SELINUX_OK ||
        (rc = sidtab_insert_initsid(tab, KIRA_SELINUX_SECINITSID_INIT,       "u:r:init:s0")) != KIRA_SELINUX_OK ||
        (rc = sidtab_insert_initsid(tab, KIRA_SELINUX_SECINITSID_ANY_SOCKET, "u:object_r:socket_t:s0")) != KIRA_SELINUX_OK ||
        (rc = sidtab_insert_initsid(tab, KIRA_SELINUX_SECINITSID_FILE,       "u:object_r:file_t:s0")) != KIRA_SELINUX_OK) {
        kira_selinux_sidtab_destroy(tab);
        return rc;
    }
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_sidtab_destroy
 *   requires:   tab may be NULL or initialized kira_selinux_sidtab_t.
 *   ensures:    frees HugePage/heap backing and zeros *tab.
 *   terminates: O(1) syscall.
 *   effects:    calls kira_huge_free and clears *tab.
 */
void kira_selinux_sidtab_destroy(kira_selinux_sidtab_t *tab) {
    if (!tab) {
        return;
    }
    kira_huge_free(&tab->backing);
    memset(tab, 0, sizeof(*tab));
}

/*
 * Contract: kira_selinux_sidtab_reserve
 *   requires:   tab != NULL.
 *   ensures:    ensures tab->capacity >= min_entries using 2 MiB-aligned kira_huge_alloc
 *               with unbounded growth, preserving existing SID mappings.
 *   terminates: O(tab->count).
 *   effects:    may allocate new HugePage backing and free old backing.
 */
int kira_selinux_sidtab_reserve(kira_selinux_sidtab_t *tab, size_t min_entries) {
    if (!tab) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (tab->count > tab->capacity || (tab->capacity > 0U && tab->entries == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (tab->entries == NULL) {
        return kira_selinux_sidtab_init(tab, min_entries);
    }
    if (min_entries <= tab->capacity) {
        return KIRA_SELINUX_OK;
    }

    size_t target = min_entries;
    if (tab->capacity <= SIZE_MAX / 2U && tab->capacity * 2U > target) {
        target = tab->capacity * 2U;
    }
    size_t alloc_bytes = compute_arena_bytes(sizeof(kira_selinux_sid_entry_t), target);
    if (alloc_bytes == 0U) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }

    kira_huge_buf_t next_buf = {0};
    if (!kira_huge_alloc(alloc_bytes, true, &next_buf) ||
        !kira_huge_truss_buf_valid(&next_buf, alloc_bytes)) {
        kira_huge_free(&next_buf);
        return KIRA_SELINUX_ERR_NOMEM;
    }
    if (tab->count > 0U) {
        memcpy(next_buf.ptr, tab->entries, tab->count * sizeof(kira_selinux_sid_entry_t));
    }
    kira_huge_free(&tab->backing);

    size_t usable_bytes = (next_buf.mapped_len > 0U) ? next_buf.mapped_len : alloc_bytes;
    tab->backing = next_buf;
    tab->entries = (kira_selinux_sid_entry_t *)next_buf.ptr;
    tab->capacity = usable_bytes / sizeof(kira_selinux_sid_entry_t);
    tab->hugepage_backed = next_buf.hugepage_hint;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_sid_from_ctx
 *   requires:   tab != NULL, ctx != NULL, out_sid != NULL.
 *   ensures:    returns existing deduplicated SID or allocates new SID in *out_sid.
 *   terminates: O(tab->count).
 *   effects:    may insert entry into tab and write *out_sid on KIRA_SELINUX_OK.
 */
int kira_selinux_sid_from_ctx(kira_selinux_sidtab_t *tab,
                               const kira_selinux_ctx_t *ctx,
                               uint32_t *out_sid) {
    if (!tab || !ctx || !out_sid) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (tab->count > tab->capacity || (tab->capacity > 0U && tab->entries == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (!validate_ctx_struct(ctx)) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }

    uint64_t h = hash_selinux_ctx(ctx);
    for (size_t i = 0; i < tab->count; i++) {
        const kira_selinux_sid_entry_t *e = &tab->entries[i];
        if (e->in_use && e->ctx_hash == h && ctx_equals(&e->ctx, ctx)) {
            *out_sid = e->sid;
            return KIRA_SELINUX_OK;
        }
    }

    if (tab->next_sid == UINT32_MAX || tab->next_sid < KIRA_SELINUX_SID_FIRST_DYNAMIC) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (tab->entries == NULL || tab->count >= tab->capacity) {
        if (tab->capacity == SIZE_MAX) {
            return KIRA_SELINUX_ERR_OVERFLOW;
        }
        size_t next_min = (tab->capacity == 0U) ? 1U : (tab->capacity + 1U);
        int rc = kira_selinux_sidtab_reserve(tab, next_min);
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
    }

    uint32_t assigned = tab->next_sid;
    tab->next_sid++;
    kira_selinux_sid_entry_t *slot = &tab->entries[tab->count];
    slot->sid = assigned;
    slot->ctx_hash = h;
    slot->ctx = *ctx;
    slot->in_use = true;
    tab->count++;
    *out_sid = assigned;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_sid_from_str
 *   requires:   tab != NULL, ctx_str != NULL, out_sid != NULL.
 *   ensures:    parses ctx_str and maps to deduplicated or newly allocated SID.
 *   terminates: O(strlen(ctx_str) + tab->count).
 *   effects:    may mutate tab and writes *out_sid on KIRA_SELINUX_OK.
 */
int kira_selinux_sid_from_str(kira_selinux_sidtab_t *tab,
                               const char *ctx_str,
                               uint32_t *out_sid) {
    if (!tab || !ctx_str || !out_sid) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    kira_selinux_ctx_t parsed;
    int rc = kira_selinux_parse_ctx(ctx_str, &parsed);
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    return kira_selinux_sid_from_ctx(tab, &parsed, out_sid);
}

/*
 * Contract: kira_selinux_sid_to_ctx
 *   requires:   tab != NULL, out_ctx != NULL, sid != KIRA_SELINUX_SID_INVALID.
 *   ensures:    copies mapped context for sid into *out_ctx or returns ERR_NO_MATCH.
 *   terminates: O(tab->count).
 *   effects:    writes *out_ctx on KIRA_SELINUX_OK.
 */
int kira_selinux_sid_to_ctx(const kira_selinux_sidtab_t *tab,
                             uint32_t sid,
                             kira_selinux_ctx_t *out_ctx) {
    if (!tab || !out_ctx || sid == KIRA_SELINUX_SID_INVALID) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (tab->count > tab->capacity || (tab->capacity > 0U && tab->entries == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    for (size_t i = 0; i < tab->count; i++) {
        const kira_selinux_sid_entry_t *e = &tab->entries[i];
        if (e->in_use && e->sid == sid) {
            *out_ctx = e->ctx;
            return KIRA_SELINUX_OK;
        }
    }
    return KIRA_SELINUX_ERR_NO_MATCH;
}

/*
 * Contract: kira_selinux_sid_to_str
 *   requires:   tab != NULL, buf != NULL, buf_size > 0, sid != KIRA_SELINUX_SID_INVALID.
 *   ensures:    formats context mapped to sid into buf or returns negative error.
 *   terminates: O(tab->count + 2 * 1024).
 *   effects:    writes buf[0..buf_size-1].
 */
int kira_selinux_sid_to_str(const kira_selinux_sidtab_t *tab,
                             uint32_t sid,
                             char *buf,
                             size_t buf_size) {
    if (buf && buf_size > 0U) {
        buf[0] = '\0';
    }
    if (!tab || !buf || buf_size == 0U || sid == KIRA_SELINUX_SID_INVALID) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    kira_selinux_ctx_t ctx;
    int rc = kira_selinux_sid_to_ctx(tab, sid, &ctx);
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    return kira_selinux_format_ctx(&ctx, buf, buf_size);
}

/* ---- 2 MiB HugePage-backed TE policy, neverallow & permissive-domain arena ---- */

/*
 * Contract: kira_selinux_te_arena_init
 *   requires:   arena != NULL.
 *   ensures:    allocates >= 2 MiB MADV_HUGEPAGE TE policy arena via kira_huge_alloc.
 *   terminates: O(1) syscall.
 *   effects:    allocates backing memory via kira_huge_alloc and initializes *arena.
 */
int kira_selinux_te_arena_init(kira_selinux_te_arena_t *arena, size_t min_rules) {
    if (!arena) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    memset(arena, 0, sizeof(*arena));

    size_t alloc_bytes = compute_arena_bytes(sizeof(kira_selinux_te_rule_t), min_rules);
    if (alloc_bytes == 0U) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (!kira_huge_alloc(alloc_bytes, true, &arena->backing) ||
        !kira_huge_truss_buf_valid(&arena->backing, alloc_bytes)) {
        kira_huge_free(&arena->backing);
        return KIRA_SELINUX_ERR_NOMEM;
    }
    size_t usable_bytes = (arena->backing.mapped_len > 0U) ? arena->backing.mapped_len : alloc_bytes;
    arena->rules = (kira_selinux_te_rule_t *)arena->backing.ptr;
    arena->count = 0U;
    arena->capacity = usable_bytes / sizeof(kira_selinux_te_rule_t);
    arena->policy_seqno = 1ULL;
    arena->hugepage_backed = arena->backing.hugepage_hint;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_te_arena_destroy
 *   requires:   arena may be NULL or initialized kira_selinux_te_arena_t.
 *   ensures:    releases HugePage/heap backing and zeros *arena.
 *   terminates: O(1) syscall.
 *   effects:    calls kira_huge_free and clears *arena.
 */
void kira_selinux_te_arena_destroy(kira_selinux_te_arena_t *arena) {
    if (!arena) {
        return;
    }
    kira_huge_free(&arena->backing);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_selinux_te_arena_reserve
 *   requires:   arena != NULL.
 *   ensures:    ensures arena->capacity >= min_rules with 2 MiB HugePage alignment
 *               and unbounded growth, preserving existing TE rules.
 *   terminates: O(arena->count).
 *   effects:    may allocate new HugePage arena and free old backing.
 */
int kira_selinux_te_arena_reserve(kira_selinux_te_arena_t *arena, size_t min_rules) {
    if (!arena) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->rules == NULL) {
        return kira_selinux_te_arena_init(arena, min_rules);
    }
    if (min_rules <= arena->capacity) {
        return KIRA_SELINUX_OK;
    }

    size_t target_rules = min_rules;
    if (arena->capacity <= SIZE_MAX / 2U && arena->capacity * 2U > target_rules) {
        target_rules = arena->capacity * 2U;
    }
    size_t alloc_bytes = compute_arena_bytes(sizeof(kira_selinux_te_rule_t), target_rules);
    if (alloc_bytes == 0U) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }

    kira_huge_buf_t next_buf = {0};
    if (!kira_huge_alloc(alloc_bytes, true, &next_buf) ||
        !kira_huge_truss_buf_valid(&next_buf, alloc_bytes)) {
        kira_huge_free(&next_buf);
        return KIRA_SELINUX_ERR_NOMEM;
    }
    if (arena->count > 0U) {
        memcpy(next_buf.ptr, arena->rules, arena->count * sizeof(kira_selinux_te_rule_t));
    }
    kira_huge_free(&arena->backing);

    size_t usable_bytes = (next_buf.mapped_len > 0U) ? next_buf.mapped_len : alloc_bytes;
    arena->backing = next_buf;
    arena->rules = (kira_selinux_te_rule_t *)next_buf.ptr;
    arena->capacity = usable_bytes / sizeof(kira_selinux_te_rule_t);
    arena->hugepage_backed = next_buf.hugepage_hint;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_te_arena_add_rule
 *   requires:   arena != NULL, source_type != NULL, target_type != NULL,
 *               tclass != NULL, perms_mask != 0.
 *   ensures:    validates identifiers and appends TE rule, growing arena if needed.
 *   terminates: O(arena->count) on growth, O(MAX_IDENT) otherwise.
 *   effects:    mutates arena->rules, arena->count, and increments policy_seqno.
 */
int kira_selinux_te_arena_add_rule(kira_selinux_te_arena_t *arena,
                                   kira_selinux_te_kind_t kind,
                                   const char *source_type,
                                   const char *target_type,
                                   const char *tclass,
                                   uint32_t perms_mask) {
    if (!arena || !source_type || !target_type || !tclass || perms_mask == 0U) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count >= (size_t)UINT32_MAX || arena->policy_seqno == UINT64_MAX) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (kind < KIRA_SELINUX_TE_ALLOW || kind > KIRA_SELINUX_TE_NEVERALLOW) {
        return KIRA_SELINUX_ERR_INVAL;
    }

    kira_selinux_te_rule_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    int rc = copy_te_ident(source_type, tmp.source_type, sizeof(tmp.source_type));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    rc = copy_te_ident(target_type, tmp.target_type, sizeof(tmp.target_type));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    rc = copy_te_ident(tclass, tmp.tclass, sizeof(tmp.tclass));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    tmp.kind = kind;
    tmp.perms_mask = perms_mask;

    if (arena->rules == NULL || arena->count >= arena->capacity) {
        if (arena->capacity == SIZE_MAX) {
            return KIRA_SELINUX_ERR_OVERFLOW;
        }
        size_t next_min = (arena->capacity == 0U) ? 1U : (arena->capacity + 1U);
        rc = kira_selinux_te_arena_reserve(arena, next_min);
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
    }

    tmp.order = (uint32_t)arena->count;
    arena->rules[arena->count] = tmp;
    arena->count++;
    arena->policy_seqno++;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_te_arena_add_permissive
 *   requires:   arena != NULL, domain != NULL (valid non-wildcard SELinux identifier).
 *   ensures:    marks domain as permissive in arena (idempotent) and bumps policy_seqno.
 *   terminates: O(arena->count).
 *   effects:    may append KIRA_SELINUX_TE_PERMISSIVE entry to arena->rules.
 */
int kira_selinux_te_arena_add_permissive(kira_selinux_te_arena_t *arena,
                                         const char *domain) {
    if (!arena || !domain) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count >= (size_t)UINT32_MAX || arena->policy_seqno == UINT64_MAX) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }

    kira_selinux_te_rule_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    int rc = copy_ident(domain, bounded_strnlen(domain, sizeof(tmp.source_type)),
                        tmp.source_type, sizeof(tmp.source_type));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    if (kira_selinux_te_is_permissive(arena, tmp.source_type)) {
        return KIRA_SELINUX_OK;
    }

    tmp.target_type[0] = '*';
    tmp.target_type[1] = '\0';
    tmp.tclass[0] = '*';
    tmp.tclass[1] = '\0';
    tmp.kind = KIRA_SELINUX_TE_PERMISSIVE;
    tmp.perms_mask = 0U;

    if (arena->rules == NULL || arena->count >= arena->capacity) {
        if (arena->capacity == SIZE_MAX) {
            return KIRA_SELINUX_ERR_OVERFLOW;
        }
        size_t next_min = (arena->capacity == 0U) ? 1U : (arena->capacity + 1U);
        rc = kira_selinux_te_arena_reserve(arena, next_min);
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
    }

    tmp.order = (uint32_t)arena->count;
    arena->rules[arena->count] = tmp;
    arena->count++;
    arena->policy_seqno++;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_te_is_permissive
 *   requires:   none (returns false on NULL or invalid arena/domain).
 *   ensures:    returns true iff domain is registered as KIRA_SELINUX_TE_PERMISSIVE.
 *   terminates: O(arena->count).
 *   effects:    none (pure).
 */
bool kira_selinux_te_is_permissive(const kira_selinux_te_arena_t *arena,
                                  const char *domain) {
    if (!arena || !arena->rules || arena->count > arena->capacity ||
        !domain || domain[0] == '\0') {
        return false;
    }
    for (size_t i = 0; i < arena->count; i++) {
        const kira_selinux_te_rule_t *r = &arena->rules[i];
        if (r->kind == KIRA_SELINUX_TE_PERMISSIVE &&
            strncmp(r->source_type, domain, KIRA_SELINUX_MAX_IDENT) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: te_ident_matches
 *   requires:   rule_pat != NULL, actual != NULL.
 *   ensures:    returns true iff rule_pat is "*" or exact string match with actual.
 *   terminates: O(KIRA_SELINUX_MAX_IDENT).
 *   effects:    none (pure).
 */
static bool te_ident_matches(const char *rule_pat, const char *actual) {
    if (rule_pat[0] == '*' && rule_pat[1] == '\0') {
        return true;
    }
    return strncmp(rule_pat, actual, KIRA_SELINUX_MAX_IDENT) == 0;
}

/*
 * Contract: is_unconfined_type_name
 *   requires:   type_name != NULL.
 *   ensures:    returns true iff type_name is a known unconfined/su/magisk domain.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_unconfined_type_name(const char *type_name) {
    return strncmp(type_name, "unconfined", 10U) == 0 ||
           strcmp(type_name, "su") == 0 ||
           strncmp(type_name, "su_", 3U) == 0 ||
           strcmp(type_name, "magisk") == 0 ||
           strncmp(type_name, "magisk_", 7U) == 0;
}

/*
 * Contract: te_collect_masks
 *   requires:   arena != NULL, source_type != NULL, target_type != NULL, tclass != NULL,
 *               all output mask pointers != NULL.
 *   ensures:    scans arena->rules[0..count) and computes union of ALLOW, AUDITALLOW,
 *               DONTAUDIT, and NEVERALLOW masks plus first neverallow rule index.
 *   terminates: O(arena->count).
 *   effects:    writes *out_allow, *out_auditallow, *out_dontaudit, *out_neverallow,
 *               and *out_first_na_idx.
 */
static void te_collect_masks(const kira_selinux_te_arena_t *arena,
                             const char *source_type,
                             const char *target_type,
                             const char *tclass,
                             uint32_t *out_allow,
                             uint32_t *out_auditallow,
                             uint32_t *out_dontaudit,
                             uint32_t *out_neverallow,
                             size_t *out_first_na_idx) {
    uint32_t allow_m = 0U;
    uint32_t audit_m = 0U;
    uint32_t dont_m = 0U;
    uint32_t never_m = 0U;
    size_t first_na = 0U;
    bool has_na = false;

    for (size_t i = 0; i < arena->count; i++) {
        const kira_selinux_te_rule_t *r = &arena->rules[i];
        if (r->kind == KIRA_SELINUX_TE_PERMISSIVE ||
            r->kind == KIRA_SELINUX_TE_TYPE_TRANSITION) {
            continue;
        }
        if (!te_ident_matches(r->source_type, source_type) ||
            !te_ident_matches(r->target_type, target_type) ||
            !te_ident_matches(r->tclass, tclass)) {
            continue;
        }
        switch (r->kind) {
        case KIRA_SELINUX_TE_ALLOW:
            allow_m |= r->perms_mask;
            break;
        case KIRA_SELINUX_TE_AUDITALLOW:
            audit_m |= r->perms_mask;
            break;
        case KIRA_SELINUX_TE_DONTAUDIT:
            dont_m |= r->perms_mask;
            break;
        case KIRA_SELINUX_TE_NEVERALLOW:
            never_m |= r->perms_mask;
            if (!has_na) {
                first_na = i;
                has_na = true;
            }
            break;
        default:
            break;
        }
    }

    *out_allow = allow_m;
    *out_auditallow = audit_m;
    *out_dontaudit = dont_m;
    *out_neverallow = never_m;
    *out_first_na_idx = first_na;
}

/*
 * Contract: te_evaluate_masks
 *   requires:   subject != NULL, object != NULL, out_decision != NULL, requested_perms != 0.
 *   ensures:    evaluates permissive rejection, neverallow, Bell-LaPadula MLS dominance,
 *               and allow-mask coverage in fail-closed order.
 *   terminates: O(KIRA_SELINUX_CAT_WORDS).
 *   effects:    writes *out_decision.
 */
static int te_evaluate_masks(const kira_selinux_te_arena_t *arena,
                             const kira_selinux_ctx_t *subject,
                             const kira_selinux_ctx_t *object,
                             uint32_t requested_perms,
                             bool reject_permissive,
                             uint32_t allow_m,
                             uint32_t audit_m,
                             uint32_t dont_m,
                             uint32_t never_m,
                             size_t na_idx,
                             kira_selinux_te_decision_t *out_decision) {
    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->allowed_mask = allow_m;
    out_decision->auditallow_mask = audit_m;
    out_decision->dontaudit_mask = dont_m;
    out_decision->denied_mask = requested_perms;

    if (reject_permissive &&
        (kira_selinux_te_is_permissive(arena, subject->type) ||
         is_unconfined_type_name(subject->type))) {
        out_decision->permissive_rejected = true;
        out_decision->err = KIRA_SELINUX_ERR_PERMISSIVE;
        return KIRA_SELINUX_ERR_PERMISSIVE;
    }

    if ((never_m & requested_perms) != 0U) {
        out_decision->neverallow_hit = true;
        out_decision->violation_rule_idx = na_idx;
        out_decision->err = KIRA_SELINUX_ERR_NEVERALLOW;
        return KIRA_SELINUX_ERR_NEVERALLOW;
    }

    const uint32_t write_perms = KIRA_SELINUX_PERM_WRITE |
                                 KIRA_SELINUX_PERM_RELABELTO |
                                 KIRA_SELINUX_PERM_SETENFORCE;
    const uint32_t read_perms = KIRA_SELINUX_PERM_READ |
                                KIRA_SELINUX_PERM_EXECUTE |
                                KIRA_SELINUX_PERM_PTRACE;

    if (((requested_perms & write_perms) != 0U &&
         !kira_selinux_mls_dominates(&object->low, &subject->low)) ||
        ((requested_perms & read_perms) != 0U &&
         !kira_selinux_mls_dominates(&subject->low, &object->low))) {
        out_decision->mls_denied = true;
        out_decision->err = KIRA_SELINUX_ERR_MLS;
        return KIRA_SELINUX_ERR_MLS;
    }

    if ((allow_m & requested_perms) != requested_perms) {
        out_decision->denied_mask = requested_perms & ~allow_m;
        out_decision->err = KIRA_SELINUX_ERR_DENIED;
        return KIRA_SELINUX_ERR_DENIED;
    }

    out_decision->allowed = true;
    out_decision->denied_mask = 0U;
    out_decision->err = KIRA_SELINUX_OK;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_te_check_neverallow
 *   requires:   arena != NULL, source_type != NULL, target_type != NULL, tclass != NULL.
 *   ensures:    returns true iff any NEVERALLOW rule matches (source, target, tclass)
 *               with overlapping perms_mask; writes first matching index if non-NULL.
 *   terminates: O(arena->count).
 *   effects:    writes *out_violation_idx when non-NULL and violation found.
 */
bool kira_selinux_te_check_neverallow(const kira_selinux_te_arena_t *arena,
                                      const char *source_type,
                                      const char *target_type,
                                      const char *tclass,
                                      uint32_t perms_mask,
                                      size_t *out_violation_idx) {
    if (!arena || !arena->rules || arena->count > arena->capacity ||
        !source_type || !target_type || !tclass || perms_mask == 0U) {
        return false;
    }

    for (size_t i = 0; i < arena->count; i++) {
        const kira_selinux_te_rule_t *r = &arena->rules[i];
        if (r->kind != KIRA_SELINUX_TE_NEVERALLOW) {
            continue;
        }
        if ((r->perms_mask & perms_mask) == 0U) {
            continue;
        }
        if (te_ident_matches(r->source_type, source_type) &&
            te_ident_matches(r->target_type, target_type) &&
            te_ident_matches(r->tclass, tclass)) {
            if (out_violation_idx) {
                *out_violation_idx = i;
            }
            return true;
        }
    }
    return false;
}

/*
 * Contract: validate_te_tclass
 *   requires:   tclass may be NULL; out_len != NULL.
 *   ensures:    validates non-empty SELinux tclass identifier syntax and returns length.
 *   terminates: O(KIRA_SELINUX_MAX_IDENT).
 *   effects:    writes *out_len on true return.
 */
static bool validate_te_tclass(const char *tclass, size_t *out_len) {
    if (!tclass || !out_len) {
        return false;
    }
    size_t len = bounded_strnlen(tclass, KIRA_SELINUX_MAX_IDENT);
    if (len == 0U || len >= KIRA_SELINUX_MAX_IDENT || !is_ident_start(tclass[0])) {
        return false;
    }
    for (size_t i = 1U; i < len; i++) {
        if (!is_ident_char(tclass[i])) {
            return false;
        }
    }
    *out_len = len;
    return true;
}

/*
 * Contract: kira_selinux_te_enforce
 *   requires:   arena != NULL, subject != NULL, object != NULL, tclass != NULL,
 *               requested_perms != 0, out_decision != NULL.
 *   ensures:    performs fail-closed TE + permissive-domain + neverallow + MLS check;
 *               returns KIRA_SELINUX_OK iff all checks pass and all perms are allowed.
 *   terminates: O(arena->count).
 *   effects:    writes *out_decision.
 */
int kira_selinux_te_enforce(const kira_selinux_te_arena_t *arena,
                             const kira_selinux_ctx_t *subject,
                             const kira_selinux_ctx_t *object,
                             const char *tclass,
                             uint32_t requested_perms,
                             bool reject_permissive,
                             kira_selinux_te_decision_t *out_decision) {
    if (out_decision) {
        memset(out_decision, 0, sizeof(*out_decision));
        out_decision->denied_mask = requested_perms;
        out_decision->err = KIRA_SELINUX_ERR_INVAL;
    }
    if (!arena || !subject || !object || !tclass || !out_decision ||
        requested_perms == 0U) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL) ||
        (arena->count > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (!validate_ctx_struct(subject) || !validate_ctx_struct(object)) {
        out_decision->err = KIRA_SELINUX_ERR_SYNTAX;
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    size_t tclen = 0U;
    if (!validate_te_tclass(tclass, &tclen)) {
        out_decision->err = KIRA_SELINUX_ERR_SYNTAX;
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    (void)tclen;

    uint32_t allow_m = 0U, audit_m = 0U, dont_m = 0U, never_m = 0U;
    size_t na_idx = 0U;
    te_collect_masks(arena, subject->type, object->type, tclass,
                     &allow_m, &audit_m, &dont_m, &never_m, &na_idx);

    return te_evaluate_masks(arena, subject, object, requested_perms, reject_permissive,
                             allow_m, audit_m, dont_m, never_m, na_idx, out_decision);
}

/*
 * Contract: kira_selinux_te_arena_add_transition
 *   requires:   arena != NULL, source_type != NULL, target_type != NULL,
 *               tclass != NULL, default_type != NULL (non-wildcard ident).
 *   ensures:    registers KIRA_SELINUX_TE_TYPE_TRANSITION rule in arena and bumps policy_seqno.
 *   terminates: O(arena->count) on growth, O(MAX_IDENT) otherwise.
 *   effects:    mutates arena->rules, arena->count, arena->policy_seqno.
 */
int kira_selinux_te_arena_add_transition(kira_selinux_te_arena_t *arena,
                                         const char *source_type,
                                         const char *target_type,
                                         const char *tclass,
                                         const char *default_type) {
    if (!arena || !source_type || !target_type || !tclass || !default_type) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count >= (size_t)UINT32_MAX || arena->policy_seqno == UINT64_MAX) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }

    kira_selinux_te_rule_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    int rc = copy_te_ident(source_type, tmp.source_type, sizeof(tmp.source_type));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    rc = copy_te_ident(target_type, tmp.target_type, sizeof(tmp.target_type));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    rc = copy_te_ident(tclass, tmp.tclass, sizeof(tmp.tclass));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    rc = copy_ident(default_type, bounded_strnlen(default_type, sizeof(tmp.default_type)),
                    tmp.default_type, sizeof(tmp.default_type));
    if (rc != KIRA_SELINUX_OK) {
        return rc;
    }
    tmp.kind = KIRA_SELINUX_TE_TYPE_TRANSITION;
    tmp.perms_mask = KIRA_SELINUX_PERM_TRANSITION;

    if (arena->rules == NULL || arena->count >= arena->capacity) {
        if (arena->capacity == SIZE_MAX) {
            return KIRA_SELINUX_ERR_OVERFLOW;
        }
        size_t next_min = (arena->capacity == 0U) ? 1U : (arena->capacity + 1U);
        rc = kira_selinux_te_arena_reserve(arena, next_min);
        if (rc != KIRA_SELINUX_OK) {
            return rc;
        }
    }

    tmp.order = (uint32_t)arena->count;
    arena->rules[arena->count] = tmp;
    arena->count++;
    arena->policy_seqno++;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_te_compute_transition
 *   requires:   arena != NULL, subject != NULL, target != NULL, tclass != NULL, out_new_ctx != NULL.
 *   ensures:    computes fail-closed domain transition into *out_new_ctx, enforcing:
 *               (1) permissive/unconfined rejection on both source and target domains,
 *               (2) neverallow check on (subject -> new_domain : tclass [TRANSITION]) and
 *                   (new_domain -> target : file [ENTRYPOINT]),
 *               (3) explicit ALLOW for TRANSITION and ENTRYPOINT,
 *               (4) Bell-LaPadula MLS dominance for reading/executing target.
 *   terminates: O(arena->count).
 *   effects:    writes *out_new_ctx on KIRA_SELINUX_OK.
 */
int kira_selinux_te_compute_transition(const kira_selinux_te_arena_t *arena,
                                       const kira_selinux_ctx_t *subject,
                                       const kira_selinux_ctx_t *target,
                                       const char *tclass,
                                       bool reject_permissive,
                                       kira_selinux_ctx_t *out_new_ctx) {
    if (out_new_ctx) {
        memset(out_new_ctx, 0, sizeof(*out_new_ctx));
    }
    if (!arena || !subject || !target || !tclass || !out_new_ctx) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (arena->count > arena->capacity ||
        (arena->capacity > 0U && arena->rules == NULL) ||
        (arena->count > 0U && arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (!validate_ctx_struct(subject) || !validate_ctx_struct(target)) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    size_t tclen = 0U;
    if (!validate_te_tclass(tclass, &tclen)) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    (void)tclen;

    if (reject_permissive &&
        (kira_selinux_te_is_permissive(arena, subject->type) ||
         is_unconfined_type_name(subject->type))) {
        return KIRA_SELINUX_ERR_PERMISSIVE;
    }

    const kira_selinux_te_rule_t *matched_tr = NULL;
    for (size_t i = 0U; i < arena->count; i++) {
        const kira_selinux_te_rule_t *r = &arena->rules[i];
        if (r->kind != KIRA_SELINUX_TE_TYPE_TRANSITION) {
            continue;
        }
        if (te_ident_matches(r->source_type, subject->type) &&
            te_ident_matches(r->target_type, target->type) &&
            te_ident_matches(r->tclass, tclass)) {
            matched_tr = r;
        }
    }
    if (!matched_tr || matched_tr->default_type[0] == '\0') {
        return KIRA_SELINUX_ERR_NO_MATCH;
    }

    if (reject_permissive &&
        (kira_selinux_te_is_permissive(arena, matched_tr->default_type) ||
         is_unconfined_type_name(matched_tr->default_type))) {
        return KIRA_SELINUX_ERR_PERMISSIVE;
    }

    /* Check neverallow on source -> new_domain : tclass [TRANSITION] */
    if (kira_selinux_te_check_neverallow(arena, subject->type, matched_tr->default_type,
                                         tclass, KIRA_SELINUX_PERM_TRANSITION, NULL)) {
        return KIRA_SELINUX_ERR_NEVERALLOW;
    }
    /* Check neverallow on new_domain -> target : file [ENTRYPOINT] */
    if (kira_selinux_te_check_neverallow(arena, matched_tr->default_type, target->type,
                                         "file", KIRA_SELINUX_PERM_ENTRYPOINT, NULL)) {
        return KIRA_SELINUX_ERR_NEVERALLOW;
    }

    /* Bell-LaPadula MLS read/execute dominance against target entrypoint */
    if (!kira_selinux_mls_dominates(&subject->low, &target->low)) {
        return KIRA_SELINUX_ERR_MLS;
    }

    /* Verify ALLOW for TRANSITION and ENTRYPOINT */
    uint32_t allow_tr = 0U, audit_m = 0U, dont_m = 0U, never_tr = 0U;
    size_t na_idx = 0U;
    te_collect_masks(arena, subject->type, matched_tr->default_type, tclass,
                     &allow_tr, &audit_m, &dont_m, &never_tr, &na_idx);
    if ((allow_tr & KIRA_SELINUX_PERM_TRANSITION) == 0U) {
        return KIRA_SELINUX_ERR_DENIED;
    }

    uint32_t allow_ep = 0U, never_ep = 0U;
    te_collect_masks(arena, matched_tr->default_type, target->type, "file",
                     &allow_ep, &audit_m, &dont_m, &never_ep, &na_idx);
    if ((allow_ep & KIRA_SELINUX_PERM_ENTRYPOINT) == 0U) {
        return KIRA_SELINUX_ERR_DENIED;
    }

    kira_selinux_ctx_t next_ctx = *subject;
    size_t dlen = bounded_strnlen(matched_tr->default_type, KIRA_SELINUX_MAX_IDENT);
    if (dlen == 0U || dlen >= KIRA_SELINUX_MAX_IDENT) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    memcpy(next_ctx.type, matched_tr->default_type, dlen + 1U);
    if (!validate_ctx_struct(&next_ctx)) {
        return KIRA_SELINUX_ERR_SYNTAX;
    }
    *out_new_ctx = next_ctx;
    return KIRA_SELINUX_OK;
}

/* ---- 2 MiB HugePage-backed Access Vector Cache (AVC) arena ---- */

/*
 * Contract: hash_avc_key
 *   requires:   tclass != NULL.
 *   ensures:    returns deterministic 64-bit FNV-1a hash of (ssid, tsid, tclass).
 *   terminates: O(KIRA_SELINUX_MAX_IDENT).
 *   effects:    none (pure).
 */
static uint64_t hash_avc_key(uint32_t ssid, uint32_t tsid, const char *tclass) {
    uint64_t h = 14695981039346656037ULL;
    h = hash_fnv1a_bytes(h, &ssid, sizeof(ssid));
    h = hash_fnv1a_bytes(h, &tsid, sizeof(tsid));
    h = hash_fnv1a_bytes(h, tclass, bounded_strnlen(tclass, KIRA_SELINUX_MAX_IDENT));
    return h;
}

/*
 * Contract: kira_selinux_avc_arena_init
 *   requires:   avc != NULL.
 *   ensures:    allocates >= 2 MiB MADV_HUGEPAGE AVC arena via kira_huge_alloc.
 *   terminates: O(1) syscall.
 *   effects:    allocates backing memory and initializes *avc.
 */
int kira_selinux_avc_arena_init(kira_selinux_avc_arena_t *avc, size_t min_entries) {
    if (!avc) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    memset(avc, 0, sizeof(*avc));

    size_t alloc_bytes = compute_arena_bytes(sizeof(kira_selinux_avc_entry_t), min_entries);
    if (alloc_bytes == 0U) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }
    if (!kira_huge_alloc(alloc_bytes, true, &avc->backing) ||
        !kira_huge_truss_buf_valid(&avc->backing, alloc_bytes)) {
        kira_huge_free(&avc->backing);
        return KIRA_SELINUX_ERR_NOMEM;
    }
    size_t usable_bytes = (avc->backing.mapped_len > 0U) ? avc->backing.mapped_len : alloc_bytes;
    avc->entries = (kira_selinux_avc_entry_t *)avc->backing.ptr;
    avc->capacity = usable_bytes / sizeof(kira_selinux_avc_entry_t);
    avc->count = 0U;
    avc->hugepage_backed = avc->backing.hugepage_hint;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_avc_arena_destroy
 *   requires:   avc may be NULL or initialized kira_selinux_avc_arena_t.
 *   ensures:    releases HugePage/heap backing and zeros *avc.
 *   terminates: O(1) syscall.
 *   effects:    calls kira_huge_free and clears *avc.
 */
void kira_selinux_avc_arena_destroy(kira_selinux_avc_arena_t *avc) {
    if (!avc) {
        return;
    }
    kira_huge_free(&avc->backing);
    memset(avc, 0, sizeof(*avc));
}

/*
 * Contract: kira_selinux_avc_arena_reserve
 *   requires:   avc != NULL.
 *   ensures:    ensures avc->capacity >= min_entries with 2 MiB HugePage alignment
 *               and unbounded growth, clearing stale hash slots on rehash.
 *   terminates: O(1) syscall.
 *   effects:    may reallocate HugePage backing and reset avc->count = 0.
 */
int kira_selinux_avc_arena_reserve(kira_selinux_avc_arena_t *avc, size_t min_entries) {
    if (!avc) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (avc->count > avc->capacity ||
        (avc->capacity > 0U && avc->entries == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (avc->entries == NULL) {
        return kira_selinux_avc_arena_init(avc, min_entries);
    }
    if (min_entries <= avc->capacity) {
        return KIRA_SELINUX_OK;
    }

    size_t target = min_entries;
    if (avc->capacity <= SIZE_MAX / 2U && avc->capacity * 2U > target) {
        target = avc->capacity * 2U;
    }
    size_t alloc_bytes = compute_arena_bytes(sizeof(kira_selinux_avc_entry_t), target);
    if (alloc_bytes == 0U) {
        return KIRA_SELINUX_ERR_OVERFLOW;
    }

    kira_huge_buf_t next_buf = {0};
    if (!kira_huge_alloc(alloc_bytes, true, &next_buf) ||
        !kira_huge_truss_buf_valid(&next_buf, alloc_bytes)) {
        kira_huge_free(&next_buf);
        return KIRA_SELINUX_ERR_NOMEM;
    }
    kira_huge_free(&avc->backing);

    size_t usable_bytes = (next_buf.mapped_len > 0U) ? next_buf.mapped_len : alloc_bytes;
    avc->backing = next_buf;
    avc->entries = (kira_selinux_avc_entry_t *)next_buf.ptr;
    avc->capacity = usable_bytes / sizeof(kira_selinux_avc_entry_t);
    avc->count = 0U;
    avc->cached_seqno = 0ULL;
    avc->invalidations++;
    avc->hugepage_backed = next_buf.hugepage_hint;
    return KIRA_SELINUX_OK;
}

/*
 * Contract: kira_selinux_avc_invalidate
 *   requires:   avc may be NULL (no-op) or valid kira_selinux_avc_arena_t.
 *   ensures:    zeros all cached AVC entries and increments avc->invalidations.
 *   terminates: O(avc->capacity).
 *   effects:    mutates avc->entries, avc->count, avc->invalidations.
 */
void kira_selinux_avc_invalidate(kira_selinux_avc_arena_t *avc) {
    if (!avc || !avc->entries || avc->capacity == 0U) {
        return;
    }
    memset(avc->entries, 0, avc->capacity * sizeof(kira_selinux_avc_entry_t));
    avc->count = 0U;
    avc->invalidations++;
}

/*
 * Contract: kira_selinux_avc_has_perm
 *   requires:   avc != NULL, te_arena != NULL, sidtab != NULL, tclass != NULL,
 *               requested_perms != 0, out_decision != NULL.
 *   ensures:    resolves ssid/tsid, checks sequence-stamped HugePage AVC cache
 *               (invalidating automatically on policy_seqno change), or computes and
 *               caches TE decision on miss.
 *   terminates: O(KIRA_SELINUX_AVC_PROBE_LIMIT + sidtab->count) on hit,
 *               plus O(te_arena->count) on miss.
 *   effects:    mutates avc->entries/hits/misses/invalidations and writes *out_decision.
 */
int kira_selinux_avc_has_perm(kira_selinux_avc_arena_t *avc,
                               const kira_selinux_te_arena_t *te_arena,
                               const kira_selinux_sidtab_t *sidtab,
                               uint32_t ssid,
                               uint32_t tsid,
                               const char *tclass,
                               uint32_t requested_perms,
                               bool reject_permissive,
                               kira_selinux_te_decision_t *out_decision) {
    if (out_decision) {
        memset(out_decision, 0, sizeof(*out_decision));
        out_decision->denied_mask = requested_perms;
        out_decision->err = KIRA_SELINUX_ERR_INVAL;
    }
    if (!avc || !te_arena || !sidtab || !tclass || !out_decision ||
        requested_perms == 0U || ssid == KIRA_SELINUX_SID_INVALID ||
        tsid == KIRA_SELINUX_SID_INVALID) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    if (avc->capacity == 0U || avc->entries == NULL || avc->count > avc->capacity ||
        te_arena->count > te_arena->capacity ||
        (te_arena->capacity > 0U && te_arena->rules == NULL)) {
        return KIRA_SELINUX_ERR_INVAL;
    }
    size_t tclen = 0U;
    if (!validate_te_tclass(tclass, &tclen)) {
        out_decision->err = KIRA_SELINUX_ERR_SYNTAX;
        return KIRA_SELINUX_ERR_SYNTAX;
    }

    kira_selinux_ctx_t subj;
    kira_selinux_ctx_t obj;
    int rc = kira_selinux_sid_to_ctx(sidtab, ssid, &subj);
    if (rc != KIRA_SELINUX_OK) {
        out_decision->err = rc;
        return rc;
    }
    rc = kira_selinux_sid_to_ctx(sidtab, tsid, &obj);
    if (rc != KIRA_SELINUX_OK) {
        out_decision->err = rc;
        return rc;
    }
    if (!validate_ctx_struct(&subj) || !validate_ctx_struct(&obj)) {
        out_decision->err = KIRA_SELINUX_ERR_SYNTAX;
        return KIRA_SELINUX_ERR_SYNTAX;
    }

    if (te_arena->policy_seqno == 0ULL || avc->cached_seqno != te_arena->policy_seqno) {
        if (avc->cached_seqno != 0ULL || avc->count > 0U) {
            kira_selinux_avc_invalidate(avc);
        }
        avc->cached_seqno = te_arena->policy_seqno;
    }

    uint64_t key_hash = hash_avc_key(ssid, tsid, tclass);
    size_t base = (size_t)(key_hash % (uint64_t)avc->capacity);
    size_t probe_max = (avc->capacity < KIRA_SELINUX_AVC_PROBE_LIMIT)
                           ? avc->capacity
                           : KIRA_SELINUX_AVC_PROBE_LIMIT;
    size_t free_idx = SIZE_MAX;

    for (size_t p = 0; p < probe_max; p++) {
        size_t idx = (base + p) % avc->capacity;
        const kira_selinux_avc_entry_t *e = &avc->entries[idx];
        if (!e->valid) {
            if (free_idx == SIZE_MAX) {
                free_idx = idx;
            }
            continue;
        }
        if (e->tag_hash == key_hash &&
            e->ssid == ssid &&
            e->tsid == tsid &&
            e->policy_seqno == te_arena->policy_seqno &&
            strncmp(e->tclass, tclass, KIRA_SELINUX_MAX_IDENT) == 0) {
            avc->hits++;
            return te_evaluate_masks(te_arena, &subj, &obj, requested_perms,
                                     reject_permissive, e->allowed_mask,
                                     e->auditallow_mask, e->dontaudit_mask,
                                     e->neverallow_mask, e->neverallow_rule_idx,
                                     out_decision);
        }
    }

    avc->misses++;
    uint32_t allow_m = 0U, audit_m = 0U, dont_m = 0U, never_m = 0U;
    size_t na_idx = 0U;
    te_collect_masks(te_arena, subj.type, obj.type, tclass,
                     &allow_m, &audit_m, &dont_m, &never_m, &na_idx);

    size_t target_idx = (free_idx != SIZE_MAX) ? free_idx : base;
    bool was_valid = avc->entries[target_idx].valid;
    kira_selinux_avc_entry_t *slot = &avc->entries[target_idx];
    memset(slot, 0, sizeof(*slot));
    slot->ssid = ssid;
    slot->tsid = tsid;
    memcpy(slot->tclass, tclass, tclen + 1U);
    slot->allowed_mask = allow_m;
    slot->auditallow_mask = audit_m;
    slot->dontaudit_mask = dont_m;
    slot->neverallow_mask = never_m;
    slot->neverallow_rule_idx = na_idx;
    slot->policy_seqno = te_arena->policy_seqno;
    slot->tag_hash = key_hash;
    slot->valid = true;
    if (!was_valid) {
        avc->count++;
    }

    return te_evaluate_masks(te_arena, &subj, &obj, requested_perms,
                             reject_permissive, allow_m, audit_m, dont_m,
                             never_m, na_idx, out_decision);
}

/* ---- 0-float INT8 LSM/SELinux policy anomaly & neverallow scorer ---- */

/*
 * Contract: str_starts_with
 *   requires:   str != NULL, prefix != NULL.
 *   ensures:    returns true iff str begins with prefix.
 *   terminates: O(strlen(prefix)).
 *   effects:    none (pure).
 */
static bool str_starts_with(const char *str, const char *prefix) {
    size_t plen = strlen(prefix);
    return strncmp(str, prefix, plen) == 0;
}

/*
 * Contract: kira_selinux_score_policy_anomaly_i8
 *   requires:   te_arena may be NULL or valid; eval may be NULL or valid.
 *   ensures:    0-float deterministic INT8 anomaly scorer returning [0, 126] on valid
 *               inputs (fail-closed 127 strictly on NULL/invalid inputs or corrupted te_arena).
 *               Returns 0 for a clean, enforcing, confined request matching MLS
 *               dominance with zero neverallow violations and valid allow rule.
 *   terminates: O(te_arena->count) when te_arena != NULL, O(1) otherwise.
 *   effects:    pure; zero floating-point operations, zero mutations.
 */
int8_t kira_selinux_score_policy_anomaly_i8(const kira_selinux_te_arena_t *te_arena,
                                            const kira_selinux_lsm_eval_t *eval) {
    if (!eval || !eval->subject || !eval->object ||
        !eval->tclass || eval->tclass[0] == '\0' ||
        eval->requested_perms == 0U ||
        !validate_ctx_struct(eval->subject) ||
        !validate_ctx_struct(eval->object)) {
        return (int8_t)127;
    }

    size_t tclen = 0U;
    if (!validate_te_tclass(eval->tclass, &tclen)) {
        return (int8_t)127;
    }
    (void)tclen;

    if (te_arena != NULL) {
        if (te_arena->count > te_arena->capacity ||
            (te_arena->capacity > 0U && te_arena->rules == NULL) ||
            (te_arena->count > 0U && te_arena->rules == NULL)) {
            return (int8_t)127;
        }
    }

    int32_t score = 0;

    if (te_arena != NULL) {
        if (kira_selinux_te_is_permissive(te_arena, eval->subject->type)) {
            score += 32;
        }
        uint32_t allow_m = 0U, audit_m = 0U, dont_m = 0U, never_m = 0U;
        size_t na_idx = 0U;
        te_collect_masks(te_arena, eval->subject->type, eval->object->type,
                         eval->tclass, &allow_m, &audit_m, &dont_m, &never_m, &na_idx);
        if ((never_m & eval->requested_perms) != 0U) {
            score += 64;
        }
        if ((allow_m & eval->requested_perms) != eval->requested_perms) {
            score += 32;
        }
    }

    if (!eval->enforcing) {
        score += 24;
    }

    if (eval->is_unconfined_domain || is_unconfined_type_name(eval->subject->type)) {
        score += 32;
    }

    const uint32_t wx_perms = KIRA_SELINUX_PERM_EXECMEM |
                              KIRA_SELINUX_PERM_EXECSTACK |
                              KIRA_SELINUX_PERM_EXECHEAP |
                              KIRA_SELINUX_PERM_EXECMOD;
    if ((eval->requested_perms & wx_perms) != 0U) {
        score += 32;
    }

    const uint32_t lsm_bypass_perms = KIRA_SELINUX_PERM_SETENFORCE |
                                      KIRA_SELINUX_PERM_LOAD_POLICY |
                                      KIRA_SELINUX_PERM_MODULE_LOAD |
                                      KIRA_SELINUX_PERM_PTRACE;
    if ((eval->requested_perms & lsm_bypass_perms) != 0U) {
        score += 32;
    }

    const uint32_t relabel_perms = KIRA_SELINUX_PERM_RELABELFROM |
                                   KIRA_SELINUX_PERM_RELABELTO;
    if ((eval->requested_perms & relabel_perms) != 0U && !eval->has_type_transition) {
        score += 16;
    }

    /* Bell-LaPadula MLS simple security & *-property checks */
    const uint32_t write_perms = KIRA_SELINUX_PERM_WRITE |
                                 KIRA_SELINUX_PERM_RELABELTO |
                                 KIRA_SELINUX_PERM_SETENFORCE;
    const uint32_t read_perms = KIRA_SELINUX_PERM_READ |
                                KIRA_SELINUX_PERM_EXECUTE |
                                KIRA_SELINUX_PERM_PTRACE;
    if ((eval->requested_perms & write_perms) != 0U &&
        !kira_selinux_mls_dominates(&eval->object->low, &eval->subject->low)) {
        score += 24;
    }
    if ((eval->requested_perms & read_perms) != 0U &&
        !kira_selinux_mls_dominates(&eval->subject->low, &eval->object->low)) {
        score += 24;
    }

    /* Untrusted/isolated app domains accessing sensitive kernel/binder/system targets */
    if ((str_starts_with(eval->subject->type, "untrusted_app") ||
         str_starts_with(eval->subject->type, "isolated_app")) &&
        (strcmp(eval->object->type, "kernel") == 0 ||
         strcmp(eval->object->type, "init") == 0 ||
         strcmp(eval->object->type, "system_data_file") == 0 ||
         strcmp(eval->object->type, "binder_device") == 0)) {
        score += 24;
    }

    if (score < 0) {
        score = 0;
    }
    if (score > 126) {
        score = 126;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_selinux_lsm_syscall_guard_i8
 *   requires:   te_arena != NULL, eval != NULL, out_decision != NULL.
 *   ensures:    enforces TE + neverallow + permissive + MLS and evaluates 0-float INT8
 *               anomaly score; fails closed in *out_decision if TE denies, !enforcing,
 *               score >= 127 (fail-closed sentinel), or score > max_anomaly_score.
 *               Returns clamped INT8 score in [0, 126] or 127 fail-closed.
 *   terminates: O(te_arena->count).
 *   effects:    writes *out_decision.
 */
int8_t kira_selinux_lsm_syscall_guard_i8(const kira_selinux_te_arena_t *te_arena,
                                         const kira_selinux_lsm_eval_t *eval,
                                         int8_t max_anomaly_score,
                                         kira_selinux_te_decision_t *out_decision) {
    if (out_decision) {
        memset(out_decision, 0, sizeof(*out_decision));
        out_decision->allowed = false;
        out_decision->err = KIRA_SELINUX_ERR_INVAL;
    }
    if (!te_arena || !eval || !out_decision) {
        return (int8_t)127;
    }

    int8_t score = kira_selinux_score_policy_anomaly_i8(te_arena, eval);
    int rc = kira_selinux_te_enforce(te_arena,
                                     eval->subject,
                                     eval->object,
                                     eval->tclass,
                                     eval->requested_perms,
                                     true,
                                     out_decision);
    if (rc != KIRA_SELINUX_OK) {
        out_decision->allowed = false;
        return score;
    }

    if (eval->is_unconfined_domain) {
        out_decision->allowed = false;
        out_decision->permissive_rejected = true;
        out_decision->denied_mask = eval->requested_perms;
        out_decision->err = KIRA_SELINUX_ERR_PERMISSIVE;
        return score;
    }

    if (!eval->enforcing || max_anomaly_score < 0 ||
        score >= (int8_t)127 || score > max_anomaly_score) {
        out_decision->allowed = false;
        out_decision->denied_mask = eval->requested_perms;
        out_decision->err = KIRA_SELINUX_ERR_DENIED;
    }
    return score;
}

/*
 * Contract: kira_selinux_stage_policy_table_2m
 *   requires:   out != NULL, requested_bytes > 0, no size_t overflow rounding up to 2 MiB.
 *   ensures:    allocates a zero-initialized 2 MiB-aligned MADV_HUGEPAGE policy-table
 *               staging buffer via kira_huge_alloc_tier with no 4 MiB ceiling, and
 *               verifies kira_huge_truss_buf_valid postconditions. Returns false
 *               (leaving *out cleared when non-NULL) on invalid size or allocation failure.
 *   terminates: O(1) bounded syscall/allocation path.
 *   effects:    allocates backing memory in *out on true return (caller frees with kira_huge_free).
 */
static bool kira_selinux_stage_policy_table_2m(size_t requested_bytes,
                                               kira_huge_buf_t *out) {
    if (out != NULL) {
        out->ptr = NULL;
        out->mapped_len = 0U;
        out->hugepage_hint = false;
    }
    if (out == NULL || requested_bytes == 0U) {
        return false;
    }
    size_t aligned_bytes = kira_huge_align_up(requested_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned_bytes == 0U) {
        return false;
    }
    if (!kira_huge_alloc_tier(aligned_bytes, KIRA_HUGE_TIER_2M, true, out) ||
        !kira_huge_truss_buf_valid(out, aligned_bytes)) {
        kira_huge_free(out);
        return false;
    }
    if (out->mapped_len > 0U &&
        !kira_huge_truss_is_aligned(out->ptr, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(out);
        return false;
    }
    return true;
}

/*
 * Contract: kira_selinux_avc_denial_anomaly_guard_i8
 *   requires:   consistent counters (avc_denials <= syscall_total,
 *               neverallow_hits <= avc_denials, permissive_hits <= avc_denials).
 *   ensures:    zero-float deterministic INT8 LSM syscall/SELinux AVC denial anomaly
 *               guard returning [0..126] on valid inputs, or 127 fail-closed on
 *               inconsistent/invalid counters. Returns 0 for clean enforcing traffic.
 *   terminates: O(1).
 *   effects:    none (pure); zero floating-point operations.
 */
static int8_t kira_selinux_avc_denial_anomaly_guard_i8(uint32_t avc_denials,
                                                       uint32_t syscall_total,
                                                       uint32_t neverallow_hits,
                                                       uint32_t permissive_hits,
                                                       bool enforcing) {
    if (avc_denials > syscall_total ||
        neverallow_hits > avc_denials ||
        permissive_hits > avc_denials) {
        return (int8_t)127;
    }

    uint32_t score = 0U;
    if (!enforcing) {
        score += 24U;
    }
    if (syscall_total > 0U && avc_denials > 0U) {
        score += (uint32_t)(((uint64_t)avc_denials * 40ULL) / (uint64_t)syscall_total);
    }
    if (neverallow_hits > 0U) {
        score += (neverallow_hits >= 2U) ? 48U : 36U;
    }
    if (permissive_hits > 0U) {
        score += (permissive_hits >= 4U) ? 24U : (permissive_hits * 6U);
    }
    if (score > 126U) {
        score = 126U;
    }
    return (int8_t)score;
}

/* ---- Self-contained deterministic selftest ---- */

/*
 * Contract: kira_selinux_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all SELinux context, SID table, MLS, HugePage
 *               file_contexts/TE/AVC arenas (including 6 MiB multi-page allocation),
 *               permissive-domain/neverallow enforcement, and 0-float INT8 anomaly
 *               scorer checks pass; returns negative error code on failure.
 *   terminates: bounded finite test suite.
 *   effects:    allocates and frees temporary HugePage arenas; stack < 64 KiB.
 */
int kira_selinux_selftest(void) {
    /* 1. Context parsing, canonical formatting & Bell-LaPadula MLS checks */
    kira_selinux_ctx_t subj;
    kira_selinux_ctx_t obj;
    kira_selinux_ctx_t hi_obj;
    char buf[KIRA_SELINUX_MAX_CTX_STR];

    if (kira_selinux_parse_ctx("u:r:system_server:s0:c512,c768", &subj) != KIRA_SELINUX_OK) {
        return -1;
    }
    if (kira_selinux_format_ctx(&subj, buf, sizeof(buf)) <= 0 ||
        strcmp(buf, "u:r:system_server:s0:c512,c768") != 0) {
        return -2;
    }
    if (kira_selinux_parse_ctx("u:object_r:system_file:s0:c512", &obj) != KIRA_SELINUX_OK) {
        return -3;
    }
    if (!kira_selinux_ctx_dominates(&subj, &obj)) {
        return -4;
    }
    if (kira_selinux_parse_ctx("u:object_r:secret_file:s3:c0.c255", &hi_obj) != KIRA_SELINUX_OK) {
        return -5;
    }
    if (kira_selinux_ctx_dominates(&subj, &hi_obj)) {
        return -6;
    }

    /* 2. 2 MiB MADV_HUGEPAGE file_contexts arena + Waydroid defaults + 6 MiB scaling */
    kira_selinux_fc_arena_t fc_arena;
    if (kira_selinux_fc_arena_init(&fc_arena, 64U) != KIRA_SELINUX_OK) {
        return -7;
    }
    if (fc_arena.capacity < 2048U) {
        kira_selinux_fc_arena_destroy(&fc_arena);
        return -8;
    }
    if (kira_selinux_fc_arena_load_waydroid_defaults(&fc_arena) != KIRA_SELINUX_OK) {
        kira_selinux_fc_arena_destroy(&fc_arena);
        return -9;
    }

    kira_selinux_ctx_t matched;
    if (kira_selinux_fc_arena_match(&fc_arena, "/data/app/com.demo/base.apk",
                                    KIRA_SELINUX_FTYPE_REG, &matched) != KIRA_SELINUX_OK ||
        strcmp(matched.type, "apk_data_file") != 0 ||
        !kira_selinux_cat_has(&matched.low, 512U)) {
        kira_selinux_fc_arena_destroy(&fc_arena);
        return -10;
    }

    /* Verify unbounded HugePage growth: reserve 6 MiB worth of file_contexts rules */
    size_t multi_mib_rules = ((size_t)6U * 1024U * 1024U) / sizeof(kira_selinux_fc_rule_t) + 16U;
    if (kira_selinux_fc_arena_reserve(&fc_arena, multi_mib_rules) != KIRA_SELINUX_OK ||
        fc_arena.capacity < multi_mib_rules) {
        kira_selinux_fc_arena_destroy(&fc_arena);
        return -11;
    }
    /* Existing rule must survive HugePage arena growth */
    if (kira_selinux_fc_arena_match(&fc_arena, "/system/bin/sh",
                                    KIRA_SELINUX_FTYPE_REG, &matched) != KIRA_SELINUX_OK ||
        strcmp(matched.type, "shell_exec") != 0) {
        kira_selinux_fc_arena_destroy(&fc_arena);
        return -12;
    }
    kira_selinux_fc_arena_destroy(&fc_arena);

    /* 3. 2 MiB MADV_HUGEPAGE TE policy arena + neverallow + permissive enforcement */
    kira_selinux_te_arena_t te_arena;
    if (kira_selinux_te_arena_init(&te_arena, 128U) != KIRA_SELINUX_OK) {
        return -13;
    }
    if (kira_selinux_te_arena_add_rule(&te_arena,
                                       KIRA_SELINUX_TE_ALLOW,
                                       "system_server",
                                       "system_file",
                                       "file",
                                       KIRA_SELINUX_PERM_READ) != KIRA_SELINUX_OK) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -14;
    }
    if (kira_selinux_te_arena_add_rule(&te_arena,
                                       KIRA_SELINUX_TE_NEVERALLOW,
                                       "untrusted_app",
                                       "kernel",
                                       "security",
                                       KIRA_SELINUX_PERM_SETENFORCE |
                                       KIRA_SELINUX_PERM_LOAD_POLICY) != KIRA_SELINUX_OK) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -15;
    }

    size_t viol_idx = 0U;
    if (!kira_selinux_te_check_neverallow(&te_arena, "untrusted_app", "kernel",
                                          "security", KIRA_SELINUX_PERM_SETENFORCE,
                                          &viol_idx) ||
        viol_idx != 1U) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -16;
    }
    if (kira_selinux_te_check_neverallow(&te_arena, "system_server", "system_file",
                                         "file", KIRA_SELINUX_PERM_READ, NULL)) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -17;
    }

    /* 4. 0-float INT8 LSM/SELinux policy anomaly & neverallow scorer */
    kira_selinux_lsm_eval_t clean_eval;
    clean_eval.subject = &subj;
    clean_eval.object = &obj;
    clean_eval.tclass = "file";
    clean_eval.requested_perms = KIRA_SELINUX_PERM_READ;
    clean_eval.enforcing = true;
    clean_eval.is_unconfined_domain = false;
    clean_eval.has_type_transition = false;

    if (kira_selinux_score_policy_anomaly_i8(&te_arena, &clean_eval) != 0) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -18;
    }

    kira_selinux_lsm_eval_t perm_eval = clean_eval;
    perm_eval.enforcing = false;
    if (kira_selinux_score_policy_anomaly_i8(&te_arena, &perm_eval) < 24) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -19;
    }

    kira_selinux_ctx_t app_subj;
    kira_selinux_ctx_t kern_obj;
    if (kira_selinux_parse_ctx("u:r:untrusted_app:s0:c512", &app_subj) != KIRA_SELINUX_OK ||
        kira_selinux_parse_ctx("u:object_r:kernel:s0", &kern_obj) != KIRA_SELINUX_OK) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -20;
    }

    kira_selinux_lsm_eval_t neverallow_eval;
    neverallow_eval.subject = &app_subj;
    neverallow_eval.object = &kern_obj;
    neverallow_eval.tclass = "security";
    neverallow_eval.requested_perms = KIRA_SELINUX_PERM_SETENFORCE | KIRA_SELINUX_PERM_EXECMEM;
    neverallow_eval.enforcing = true;
    neverallow_eval.is_unconfined_domain = false;
    neverallow_eval.has_type_transition = false;

    int8_t na_score = kira_selinux_score_policy_anomaly_i8(&te_arena, &neverallow_eval);
    if (na_score < 96 || na_score > 126) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -21;
    }

    if (kira_selinux_score_policy_anomaly_i8(&te_arena, NULL) != (int8_t)127) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -22;
    }

    /* 5. SID table + TE enforcement + permissive-domain rejection + 2 MiB AVC arena */
    kira_selinux_sidtab_t sidtab;
    if (kira_selinux_sidtab_init(&sidtab, 64U) != KIRA_SELINUX_OK) {
        kira_selinux_te_arena_destroy(&te_arena);
        return -23;
    }
    uint32_t sid_subj = 0U, sid_subj_dup = 0U, sid_obj = 0U, sid_app = 0U;
    if (kira_selinux_sid_from_ctx(&sidtab, &subj, &sid_subj) != KIRA_SELINUX_OK ||
        kira_selinux_sid_from_str(&sidtab, "u:r:system_server:s0:c512,c768", &sid_subj_dup) != KIRA_SELINUX_OK ||
        sid_subj != sid_subj_dup ||
        kira_selinux_sid_from_ctx(&sidtab, &obj, &sid_obj) != KIRA_SELINUX_OK ||
        kira_selinux_sid_from_ctx(&sidtab, &app_subj, &sid_app) != KIRA_SELINUX_OK) {
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -24;
    }

    kira_selinux_avc_arena_t avc;
    if (kira_selinux_avc_arena_init(&avc, 256U) != KIRA_SELINUX_OK) {
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -25;
    }

    kira_selinux_te_decision_t dec;
    /* Miss then hit for allowed system_server -> system_file read */
    if (kira_selinux_avc_has_perm(&avc, &te_arena, &sidtab, sid_subj, sid_obj,
                                  "file", KIRA_SELINUX_PERM_READ, true, &dec) != KIRA_SELINUX_OK ||
        !dec.allowed || avc.misses != 1ULL) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -26;
    }
    if (kira_selinux_avc_has_perm(&avc, &te_arena, &sidtab, sid_subj, sid_obj,
                                  "file", KIRA_SELINUX_PERM_READ, true, &dec) != KIRA_SELINUX_OK ||
        !dec.allowed || avc.hits != 1ULL) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -27;
    }

    /* MLS *-property denial when writing down from s0:c512,c768 to s0:c512 */
    if (kira_selinux_avc_has_perm(&avc, &te_arena, &sidtab, sid_subj, sid_obj,
                                  "file", KIRA_SELINUX_PERM_WRITE, true, &dec) != KIRA_SELINUX_ERR_MLS ||
        !dec.mls_denied || dec.allowed) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -28;
    }

    /* Default-deny when requesting ungranted EXECUTE (MLS dominates) */
    if (kira_selinux_avc_has_perm(&avc, &te_arena, &sidtab, sid_subj, sid_obj,
                                  "file", KIRA_SELINUX_PERM_EXECUTE, true, &dec) != KIRA_SELINUX_ERR_DENIED ||
        dec.allowed) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -33;
    }

    /* Neverallow rejection even if an ALLOW rule is also present */
    if (kira_selinux_te_arena_add_rule(&te_arena, KIRA_SELINUX_TE_ALLOW,
                                       "untrusted_app", "kernel", "security",
                                       KIRA_SELINUX_PERM_SETENFORCE) != KIRA_SELINUX_OK ||
        kira_selinux_avc_has_perm(&avc, &te_arena, &sidtab, sid_app,
                                  KIRA_SELINUX_SECINITSID_KERNEL, "security",
                                  KIRA_SELINUX_PERM_SETENFORCE, true, &dec) != KIRA_SELINUX_ERR_NEVERALLOW ||
        !dec.neverallow_hit) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -29;
    }

    /* Permissive-domain rejection */
    if (kira_selinux_te_arena_add_permissive(&te_arena, "debug_domain") != KIRA_SELINUX_OK ||
        !kira_selinux_te_is_permissive(&te_arena, "debug_domain")) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -30;
    }
    kira_selinux_ctx_t dbg_subj;
    if (kira_selinux_parse_ctx("u:r:debug_domain:s0", &dbg_subj) != KIRA_SELINUX_OK ||
        kira_selinux_te_enforce(&te_arena, &dbg_subj, &obj, "file",
                                KIRA_SELINUX_PERM_READ, true, &dec) != KIRA_SELINUX_ERR_PERMISSIVE ||
        !dec.permissive_rejected) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -31;
    }

    /* Verify AVC arena 6 MiB multi-page growth */
    size_t multi_mib_avc = ((size_t)6U * 1024U * 1024U) / sizeof(kira_selinux_avc_entry_t) + 16U;
    if (kira_selinux_avc_arena_reserve(&avc, multi_mib_avc) != KIRA_SELINUX_OK ||
        avc.capacity < multi_mib_avc) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -32;
    }

    /* 6. Domain transitions, strict tclass syntax & 0-float INT8 LSM syscall guard */
    if (kira_selinux_te_enforce(&te_arena, &subj, &obj, "file;bad",
                                KIRA_SELINUX_PERM_READ, true, &dec) != KIRA_SELINUX_ERR_SYNTAX ||
        dec.allowed) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -37;
    }
    if (kira_selinux_te_arena_add_transition(&te_arena, "system_server", "system_file",
                                             "process", "zygote") != KIRA_SELINUX_OK ||
        kira_selinux_te_arena_add_rule(&te_arena, KIRA_SELINUX_TE_ALLOW,
                                       "system_server", "zygote", "process",
                                       KIRA_SELINUX_PERM_TRANSITION) != KIRA_SELINUX_OK ||
        kira_selinux_te_arena_add_rule(&te_arena, KIRA_SELINUX_TE_ALLOW,
                                       "zygote", "system_file", "file",
                                       KIRA_SELINUX_PERM_ENTRYPOINT) != KIRA_SELINUX_OK ||
        kira_selinux_te_compute_transition(&te_arena, &subj, &obj, "process",
                                           true, &matched) != KIRA_SELINUX_OK ||
        strcmp(matched.type, "zygote") != 0) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -34;
    }
    if (kira_selinux_te_arena_add_transition(&te_arena, "system_server", "system_file",
                                             "process", "debug_domain") != KIRA_SELINUX_OK ||
        kira_selinux_te_compute_transition(&te_arena, &subj, &obj, "process",
                                           true, &matched) != KIRA_SELINUX_ERR_PERMISSIVE) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -35;
    }
    if (kira_selinux_lsm_syscall_guard_i8(&te_arena, &clean_eval, 16, &dec) != 0 ||
        !dec.allowed ||
        kira_selinux_lsm_syscall_guard_i8(&te_arena, &neverallow_eval, 16, &dec) < 96 ||
        dec.allowed) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -36;
    }

    /* 7. Negative & regression checks (parsing, truncation, traversal, fail-closed guards) */
    if (kira_selinux_parse_ctx(NULL, &matched) != KIRA_SELINUX_ERR_INVAL ||
        kira_selinux_parse_ctx("u:r:t:s0", NULL) != KIRA_SELINUX_ERR_INVAL ||
        kira_selinux_parse_ctx("", &matched) != KIRA_SELINUX_ERR_SYNTAX ||
        kira_selinux_parse_ctx("u::t:s0", &matched) != KIRA_SELINUX_ERR_SYNTAX ||
        kira_selinux_parse_ctx("u:r:bad\x01type:s0", &matched) != KIRA_SELINUX_ERR_SYNTAX ||
        kira_selinux_parse_ctx("u:r:t:s3-s1", &matched) != KIRA_SELINUX_ERR_RANGE ||
        kira_selinux_parse_ctx("u:r:t:s0:c5.c2", &matched) != KIRA_SELINUX_ERR_RANGE ||
        kira_selinux_parse_ctx("u:r:t:s16", &matched) != KIRA_SELINUX_ERR_RANGE ||
        kira_selinux_parse_ctx("u:r:t:s0:c1024", &matched) != KIRA_SELINUX_ERR_RANGE) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -38;
    }

    buf[0] = 'X';
    if (kira_selinux_format_ctx(&subj, buf, 8U) != KIRA_SELINUX_ERR_OVERFLOW ||
        buf[0] != '\0') {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -39;
    }

    if (kira_selinux_te_enforce(&te_arena, &subj, &obj, "file", 0U, true, &dec) != KIRA_SELINUX_ERR_INVAL ||
        dec.allowed ||
        kira_selinux_avc_has_perm(&avc, &te_arena, &sidtab, KIRA_SELINUX_SID_INVALID,
                                  sid_obj, "file", KIRA_SELINUX_PERM_READ, true, &dec) != KIRA_SELINUX_ERR_INVAL ||
        dec.allowed) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -40;
    }

    if (kira_selinux_lsm_syscall_guard_i8(&te_arena, &perm_eval, 127, &dec) < 24 ||
        dec.allowed ||
        kira_selinux_lsm_syscall_guard_i8(&te_arena, &clean_eval, -1, &dec) != 0 ||
        dec.allowed) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -41;
    }

    kira_selinux_lsm_eval_t unconf_eval = clean_eval;
    unconf_eval.is_unconfined_domain = true;
    if (kira_selinux_lsm_syscall_guard_i8(&te_arena, &unconf_eval, 127, &dec) < 32 ||
        dec.allowed || !dec.permissive_rejected || dec.err != KIRA_SELINUX_ERR_PERMISSIVE) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -49;
    }

    {
        char big_mls[KIRA_SELINUX_MAX_MLS_STR + 8U];
        memset(big_mls, '0', sizeof(big_mls) - 1U);
        big_mls[0] = 's';
        big_mls[sizeof(big_mls) - 1U] = '\0';
        kira_selinux_mls_level_t tmp_lvl;
        if (kira_selinux_parse_mls_level(big_mls, &tmp_lvl) != KIRA_SELINUX_ERR_OVERFLOW) {
            kira_selinux_avc_arena_destroy(&avc);
            kira_selinux_sidtab_destroy(&sidtab);
            kira_selinux_te_arena_destroy(&te_arena);
            return -50;
        }
    }

    if (kira_selinux_fc_arena_init(&fc_arena, 16U) != KIRA_SELINUX_OK) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -42;
    }
    if (kira_selinux_fc_arena_add_rule(&fc_arena, "/data/a[\\]]b",
                                       KIRA_SELINUX_FTYPE_REG,
                                       "u:object_r:app_data_file:s0") != KIRA_SELINUX_OK ||
        kira_selinux_fc_arena_match(&fc_arena, "/data/a]b",
                                    KIRA_SELINUX_FTYPE_REG, &matched) != KIRA_SELINUX_OK ||
        strcmp(matched.type, "app_data_file") != 0) {
        kira_selinux_fc_arena_destroy(&fc_arena);
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -43;
    }
    if (kira_selinux_fc_arena_add_rule(&fc_arena, "/bad", (kira_selinux_ftype_t)99,
                                       "u:object_r:system_file:s0") != KIRA_SELINUX_ERR_INVAL ||
        kira_selinux_fc_arena_match(&fc_arena, "/data/a]b",
                                    (kira_selinux_ftype_t)99, &matched) != KIRA_SELINUX_ERR_INVAL ||
        kira_selinux_fc_arena_match(&fc_arena, "/data/../etc/passwd",
                                    KIRA_SELINUX_FTYPE_REG, &matched) != KIRA_SELINUX_ERR_INVAL ||
        kira_selinux_fc_arena_match(&fc_arena, "/data/\x01test",
                                    KIRA_SELINUX_FTYPE_REG, &matched) != KIRA_SELINUX_ERR_INVAL) {
        kira_selinux_fc_arena_destroy(&fc_arena);
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -44;
    }
    kira_selinux_fc_arena_destroy(&fc_arena);

    /* Fail-closed contract checks for corrupted arenas and NULL LSM eval */
    kira_selinux_fc_arena_t bad_fc;
    memset(&bad_fc, 0, sizeof(bad_fc));
    bad_fc.capacity = 4U;
    bad_fc.count = 1U;
    kira_selinux_te_arena_t bad_te;
    memset(&bad_te, 0, sizeof(bad_te));
    bad_te.capacity = 4U;
    bad_te.count = 1U;
    if (kira_selinux_fc_arena_match(&bad_fc, "/system/bin/sh",
                                    KIRA_SELINUX_FTYPE_REG, &matched) != KIRA_SELINUX_ERR_INVAL ||
        kira_selinux_score_policy_anomaly_i8(&bad_te, &clean_eval) != (int8_t)127 ||
        kira_selinux_lsm_syscall_guard_i8(&te_arena, NULL, 16, &dec) != (int8_t)127 ||
        dec.allowed) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -45;
    }

    /* Bounded length, wildcard rejection & TE rule-kind checks */
    char long_id[KIRA_SELINUX_MAX_IDENT + 4U];
    memset(long_id, 'a', sizeof(long_id) - 1U);
    long_id[sizeof(long_id) - 1U] = '\0';
    char long_pat[KIRA_SELINUX_MAX_PATTERN + 4U];
    memset(long_pat, 'a', sizeof(long_pat) - 1U);
    long_pat[0] = '/';
    long_pat[sizeof(long_pat) - 1U] = '\0';
    if (kira_selinux_te_arena_add_rule(&te_arena, KIRA_SELINUX_TE_ALLOW,
                                       long_id, "system_file", "file",
                                       KIRA_SELINUX_PERM_READ) != KIRA_SELINUX_ERR_OVERFLOW ||
        kira_selinux_te_arena_add_permissive(&te_arena, long_id) != KIRA_SELINUX_ERR_OVERFLOW ||
        kira_selinux_te_arena_add_permissive(&te_arena, "*") != KIRA_SELINUX_ERR_SYNTAX ||
        kira_selinux_te_arena_add_transition(&te_arena, "system_server", "system_file",
                                             "process", long_id) != KIRA_SELINUX_ERR_OVERFLOW ||
        kira_selinux_te_arena_add_transition(&te_arena, "system_server", "system_file",
                                             "process", "*") != KIRA_SELINUX_ERR_SYNTAX ||
        kira_selinux_te_arena_add_rule(&te_arena, KIRA_SELINUX_TE_PERMISSIVE,
                                       "system_server", "system_file", "file",
                                       KIRA_SELINUX_PERM_READ) != KIRA_SELINUX_ERR_INVAL ||
        kira_selinux_te_arena_add_rule(&te_arena, KIRA_SELINUX_TE_TYPE_TRANSITION,
                                       "system_server", "system_file", "process",
                                       KIRA_SELINUX_PERM_TRANSITION) != KIRA_SELINUX_ERR_INVAL) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -46;
    }
    if (kira_selinux_fc_arena_init(&fc_arena, 16U) != KIRA_SELINUX_OK) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -47;
    }
    if (kira_selinux_fc_arena_add_rule(&fc_arena, long_pat, KIRA_SELINUX_FTYPE_REG,
                                       "u:object_r:system_file:s0") != KIRA_SELINUX_ERR_OVERFLOW ||
        kira_selinux_fc_arena_add_rule(&fc_arena, "/data/esc\\(/.*)?",
                                       KIRA_SELINUX_FTYPE_ANY,
                                       "u:object_r:app_data_file:s0") != KIRA_SELINUX_OK ||
        kira_selinux_fc_arena_match(&fc_arena, "/data/esc/child",
                                    KIRA_SELINUX_FTYPE_ANY, &matched) != KIRA_SELINUX_ERR_NO_MATCH ||
        kira_selinux_parse_ctx(long_id, &matched) != KIRA_SELINUX_ERR_OVERFLOW) {
        kira_selinux_fc_arena_destroy(&fc_arena);
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -48;
    }
    kira_selinux_fc_arena_destroy(&fc_arena);

    /* 8. 2 MiB policy-table staging helper (no 4 MiB cap) & INT8 AVC denial guard */
    kira_huge_buf_t staged = {0};
    if (kira_selinux_stage_policy_table_2m(0U, &staged) ||
        kira_selinux_stage_policy_table_2m(SIZE_MAX, &staged) ||
        kira_selinux_stage_policy_table_2m(KIRA_HUGEPAGE_SIZE, NULL) ||
        !kira_selinux_stage_policy_table_2m(6U * 1024U * 1024U, &staged) ||
        !kira_huge_truss_buf_valid(&staged, 6U * 1024U * 1024U)) {
        kira_huge_free(&staged);
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -51;
    }
    kira_huge_free(&staged);

    if (kira_selinux_avc_denial_anomaly_guard_i8(0U, 100U, 0U, 0U, true) != (int8_t)0 ||
        kira_selinux_avc_denial_anomaly_guard_i8(1U, 0U, 0U, 0U, true) != (int8_t)127 ||
        kira_selinux_avc_denial_anomaly_guard_i8(10U, 5U, 0U, 0U, true) != (int8_t)127 ||
        kira_selinux_avc_denial_anomaly_guard_i8(2U, 10U, 3U, 0U, true) != (int8_t)127 ||
        kira_selinux_avc_denial_anomaly_guard_i8(2U, 10U, 0U, 3U, true) != (int8_t)127 ||
        kira_selinux_avc_denial_anomaly_guard_i8(5U, 100U, 0U, 1U, false) <= (int8_t)0 ||
        kira_selinux_avc_denial_anomaly_guard_i8(100U, 100U, 5U, 10U, false) > (int8_t)126) {
        kira_selinux_avc_arena_destroy(&avc);
        kira_selinux_sidtab_destroy(&sidtab);
        kira_selinux_te_arena_destroy(&te_arena);
        return -52;
    }

    kira_selinux_avc_arena_destroy(&avc);
    kira_selinux_sidtab_destroy(&sidtab);
    kira_selinux_te_arena_destroy(&te_arena);
    return 0;
}
