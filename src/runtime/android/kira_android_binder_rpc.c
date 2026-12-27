#include "kira_android_binder_rpc.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Contract: kira_android_binder_rpc_module
 *   requires:   non-NULL intent/registry/buffer pointers and valid buffer capacities.
 *   ensures:    parses, formats, and resolves Android intents without NUL smuggling or overflow.
 *   terminates: bounded linear scan over URI tokens and fixed-size filter registry.
 *   effects:    updates caller-provided intent, registry, or output buffer only.
 */

/* --------------------------------------------------------------------------
 * Internal Pure-C11 String & Parsing Helpers
 * -------------------------------------------------------------------------- */

static unsigned char ascii_tolower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c - 'A' + 'a');
    }
    return c;
}

static bool str_eq_nocase(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (ascii_tolower((unsigned char)*a) != ascii_tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static bool str_eq_nocase_n(const char *a, size_t a_len, const char *b, size_t b_len) {
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0; i < a_len; i++) {
        if (ascii_tolower((unsigned char)a[i]) != ascii_tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

static bool starts_with_nocase(const char *s, const char *prefix) {
    if (!s || !prefix) {
        return false;
    }
    while (*prefix) {
        if (*s == '\0') {
            return false;
        }
        if (ascii_tolower((unsigned char)*s) != ascii_tolower((unsigned char)*prefix)) {
            return false;
        }
        s++;
        prefix++;
    }
    return true;
}

static kira_intent_err_t copy_str(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0 || !src) {
        return KIRA_INTENT_ERR_INVAL;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        return KIRA_INTENT_ERR_OVERFLOW;
    }
    memcpy(dst, src, len + 1U);
    return KIRA_INTENT_OK;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

/*
 * Contract: url_decode_n
 *   requires:   dst != NULL, dst_size > 0; src != NULL when src_len > 0.
 *   ensures:    percent-decodes src[0..src_len-1] into dst, rejecting truncated %XX,
 *               non-hex escapes, %00 NUL smuggling, ASCII control bytes, and dst overflow.
 *   terminates: O(src_len).
 *   effects:    writes dst[0..dst_size-1].
 */
static kira_intent_err_t url_decode_n(
    const char *src,
    size_t src_len,
    char *dst,
    size_t dst_size) {
    if (!dst || dst_size == 0 || (!src && src_len > 0)) {
        return KIRA_INTENT_ERR_INVAL;
    }
    size_t out = 0;
    for (size_t i = 0; i < src_len; i++) {
        unsigned char uch = (unsigned char)src[i];
        if (uch == '%') {
            if (src_len - i <= 2U) {
                return KIRA_INTENT_ERR_SYNTAX;
            }
            int hi = hex_val(src[i + 1U]);
            int lo = hex_val(src[i + 2U]);
            if (hi < 0 || lo < 0) {
                return KIRA_INTENT_ERR_SYNTAX;
            }
            uch = (unsigned char)((hi << 4) | lo);
            i += 2U;
        }
        if (uch < 0x20U || uch == 0x7FU) {
            return KIRA_INTENT_ERR_SYNTAX;
        }
        if (out >= dst_size - 1U) {
            return KIRA_INTENT_ERR_OVERFLOW;
        }
        dst[out++] = (char)uch;
    }
    dst[out] = '\0';
    return KIRA_INTENT_OK;
}

/*
 * Contract: path_has_dotdot
 *   requires:   none (returns false if path == NULL).
 *   ensures:    returns true iff path contains '\\' or a ".." path segment.
 *   terminates: O(strlen(path)).
 *   effects:    none (pure).
 */
static bool path_has_dotdot(const char *path) {
    if (!path) {
        return false;
    }
    size_t len = strlen(path);
    size_t pos = 0U;
    while (pos < len) {
        if (path[pos] == '\\') {
            return true;
        }
        while (pos < len && path[pos] == '/') {
            ++pos;
        }
        size_t start = pos;
        while (pos < len && path[pos] != '/') {
            if (path[pos] == '\\') {
                return true;
            }
            ++pos;
        }
        size_t seg_len = pos - start;
        if (seg_len == 2U && path[start] == '.' && path[start + 1U] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: has_path_sep_or_dotdot
 *   requires:   none (returns false if s == NULL).
 *   ensures:    returns true iff s contains '/', '\\', or "..".
 *   terminates: O(strlen(s)).
 *   effects:    none (pure).
 */
static bool has_path_sep_or_dotdot(const char *s) {
    if (!s) {
        return false;
    }
    for (size_t i = 0U; s[i] != '\0'; ++i) {
        if (s[i] == '/' || s[i] == '\\') {
            return true;
        }
        if (s[i] == '.' && s[i + 1U] == '.') {
            return true;
        }
    }
    return false;
}

static kira_intent_err_t append_str(char *buf, size_t buf_size, size_t *pos, const char *s) {
    size_t len = strlen(s);
    if (len >= buf_size || *pos >= buf_size - len) {
        return KIRA_INTENT_ERR_OVERFLOW;
    }
    memcpy(buf + *pos, s, len);
    *pos += len;
    buf[*pos] = '\0';
    return KIRA_INTENT_OK;
}

static kira_intent_err_t append_encoded_component(
    char *buf,
    size_t buf_size,
    size_t *pos,
    const char *s,
    const char *extra_safe) {
    static const char hex_digits[] = "0123456789ABCDEF";
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        bool is_alnum = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9');
        bool safe = is_alnum || c == '-' || c == '_' || c == '.' || c == '~' ||
                    (extra_safe != NULL && strchr(extra_safe, (int)c) != NULL);
        if (safe) {
            if (buf_size <= 1U || *pos >= buf_size - 1U) {
                return KIRA_INTENT_ERR_OVERFLOW;
            }
            buf[(*pos)++] = (char)c;
        } else {
            if (buf_size <= 3U || *pos >= buf_size - 3U) {
                return KIRA_INTENT_ERR_OVERFLOW;
            }
            buf[(*pos)++] = '%';
            buf[(*pos)++] = hex_digits[(c >> 4) & 0x0FU];
            buf[(*pos)++] = hex_digits[c & 0x0FU];
        }
    }
    buf[*pos] = '\0';
    return KIRA_INTENT_OK;
}

static kira_intent_err_t append_encoded(char *buf, size_t buf_size, size_t *pos, const char *s) {
    return append_encoded_component(buf, buf_size, pos, s, "/:");
}

/*
 * Contract: parse_int64_n
 *   requires:   s != NULL, 0 < len < 64, out_val != NULL.
 *   ensures:    parses base-10 int64 without leading whitespace or trailing garbage.
 *   terminates: O(len).
 *   effects:    writes *out_val on KIRA_INTENT_OK.
 */
static kira_intent_err_t parse_int64_n(const char *s, size_t len, int64_t *out_val) {
    if (!s || len == 0 || len >= 64U || !out_val) {
        return KIRA_INTENT_ERR_SYNTAX;
    }
    char tmp[64];
    memcpy(tmp, s, len);
    tmp[len] = '\0';

    /* Reject leading whitespace */
    if (isspace((unsigned char)tmp[0]) != 0) {
        return KIRA_INTENT_ERR_SYNTAX;
    }

    errno = 0;
    char *endptr = NULL;
    long long val = strtoll(tmp, &endptr, 10);
    if (errno == ERANGE || endptr != tmp + len) {
        return KIRA_INTENT_ERR_SYNTAX;
    }
    *out_val = (int64_t)val;
    return KIRA_INTENT_OK;
}

/*
 * Contract: parse_uint32_n
 *   requires:   s != NULL, 0 < len < 64, out_val != NULL.
 *   ensures:    parses unsigned uint32 (rejecting '-' and leading space) <= UINT32_MAX.
 *   terminates: O(len).
 *   effects:    writes *out_val on KIRA_INTENT_OK.
 */
static kira_intent_err_t parse_uint32_n(const char *s, size_t len, uint32_t *out_val) {
    if (!s || len == 0 || len >= 64U || !out_val) {
        return KIRA_INTENT_ERR_SYNTAX;
    }
    char tmp[64];
    memcpy(tmp, s, len);
    tmp[len] = '\0';

    if (isspace((unsigned char)tmp[0]) != 0 || tmp[0] == '-') {
        return KIRA_INTENT_ERR_SYNTAX;
    }

    errno = 0;
    char *endptr = NULL;
    unsigned long long val = strtoull(tmp, &endptr, 0);
    if (errno == ERANGE || endptr != tmp + len || val > UINT32_MAX) {
        return KIRA_INTENT_ERR_SYNTAX;
    }
    *out_val = (uint32_t)val;
    return KIRA_INTENT_OK;
}

/*
 * Contract: parse_bool_n
 *   requires:   s != NULL, len > 0, out_val != NULL.
 *   ensures:    parses case-insensitive "true"/"1" or "false"/"0".
 *   terminates: O(len).
 *   effects:    writes *out_val on KIRA_INTENT_OK.
 */
static kira_intent_err_t parse_bool_n(const char *s, size_t len, bool *out_val) {
    if (!s || len == 0 || !out_val) {
        return KIRA_INTENT_ERR_SYNTAX;
    }
    if (str_eq_nocase_n(s, len, "true", 4U) || str_eq_nocase_n(s, len, "1", 1U)) {
        *out_val = true;
        return KIRA_INTENT_OK;
    }
    if (str_eq_nocase_n(s, len, "false", 5U) || str_eq_nocase_n(s, len, "0", 1U)) {
        *out_val = false;
        return KIRA_INTENT_OK;
    }
    return KIRA_INTENT_ERR_SYNTAX;
}

/* --------------------------------------------------------------------------
 * Intent Lifecycle, Accessors & Mutators
 * -------------------------------------------------------------------------- */

void kira_intent_init(kira_intent_t *intent) {
    if (!intent) {
        return;
    }
    memset(intent, 0, sizeof(*intent));
}

kira_intent_err_t kira_intent_add_category(kira_intent_t *intent, const char *category) {
    if (!intent || !category || category[0] == '\0') {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (kira_intent_has_category(intent, category)) {
        return KIRA_INTENT_OK;
    }
    if (intent->category_count >= KIRA_INTENT_MAX_CATEGORIES) {
        return KIRA_INTENT_ERR_FULL;
    }
    kira_intent_err_t err = copy_str(
        intent->categories[intent->category_count],
        KIRA_INTENT_MAX_CAT_LEN,
        category);
    if (err != KIRA_INTENT_OK) {
        return err;
    }
    intent->category_count++;
    return KIRA_INTENT_OK;
}

bool kira_intent_has_category(const kira_intent_t *intent, const char *category) {
    if (!intent || !category || category[0] == '\0') {
        return false;
    }
    size_t count = (intent->category_count <= KIRA_INTENT_MAX_CATEGORIES)
        ? intent->category_count
        : KIRA_INTENT_MAX_CATEGORIES;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(intent->categories[i], category) == 0) {
            return true;
        }
    }
    return false;
}

static kira_intent_extra_t *find_or_alloc_extra(
    kira_intent_t *intent,
    const char *key,
    kira_intent_err_t *out_err) {
    if (!intent || !key || key[0] == '\0') {
        *out_err = KIRA_INTENT_ERR_INVAL;
        return NULL;
    }
    if (intent->extra_count > KIRA_INTENT_MAX_EXTRAS) {
        *out_err = KIRA_INTENT_ERR_INVAL;
        return NULL;
    }
    for (size_t i = 0; i < intent->extra_count; i++) {
        if (strcmp(intent->extras[i].key, key) == 0) {
            *out_err = KIRA_INTENT_OK;
            return &intent->extras[i];
        }
    }
    if (intent->extra_count >= KIRA_INTENT_MAX_EXTRAS) {
        *out_err = KIRA_INTENT_ERR_FULL;
        return NULL;
    }
    kira_intent_extra_t *slot = &intent->extras[intent->extra_count];
    memset(slot, 0, sizeof(*slot));
    kira_intent_err_t err = copy_str(slot->key, KIRA_INTENT_MAX_EXTRA_KEY_LEN, key);
    if (err != KIRA_INTENT_OK) {
        *out_err = err;
        return NULL;
    }
    intent->extra_count++;
    *out_err = KIRA_INTENT_OK;
    return slot;
}

kira_intent_err_t kira_intent_put_string_extra(
    kira_intent_t *intent,
    const char *key,
    const char *value) {
    if (!intent || !key || key[0] == '\0' || !value) {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (strlen(value) >= KIRA_INTENT_MAX_EXTRA_VAL_LEN) {
        return KIRA_INTENT_ERR_OVERFLOW;
    }
    kira_intent_err_t err = KIRA_INTENT_OK;
    kira_intent_extra_t *slot = find_or_alloc_extra(intent, key, &err);
    if (!slot) {
        return err;
    }
    err = copy_str(slot->str_val, KIRA_INTENT_MAX_EXTRA_VAL_LEN, value);
    if (err != KIRA_INTENT_OK) {
        return err;
    }
    slot->type = KIRA_INTENT_EXTRA_STRING;
    slot->int_val = 0;
    slot->long_val = 0;
    slot->bool_val = false;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_put_int_extra(
    kira_intent_t *intent,
    const char *key,
    int32_t value) {
    kira_intent_err_t err = KIRA_INTENT_OK;
    kira_intent_extra_t *slot = find_or_alloc_extra(intent, key, &err);
    if (!slot) {
        return err;
    }
    slot->type = KIRA_INTENT_EXTRA_INT;
    slot->str_val[0] = '\0';
    slot->int_val = value;
    slot->long_val = (int64_t)value;
    slot->bool_val = (value != 0);
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_put_long_extra(
    kira_intent_t *intent,
    const char *key,
    int64_t value) {
    kira_intent_err_t err = KIRA_INTENT_OK;
    kira_intent_extra_t *slot = find_or_alloc_extra(intent, key, &err);
    if (!slot) {
        return err;
    }
    slot->type = KIRA_INTENT_EXTRA_LONG;
    slot->str_val[0] = '\0';
    slot->int_val = 0;
    slot->long_val = value;
    slot->bool_val = (value != 0);
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_put_bool_extra(
    kira_intent_t *intent,
    const char *key,
    bool value) {
    kira_intent_err_t err = KIRA_INTENT_OK;
    kira_intent_extra_t *slot = find_or_alloc_extra(intent, key, &err);
    if (!slot) {
        return err;
    }
    slot->type = KIRA_INTENT_EXTRA_BOOL;
    slot->str_val[0] = '\0';
    slot->int_val = value ? 1 : 0;
    slot->long_val = value ? 1 : 0;
    slot->bool_val = value;
    return KIRA_INTENT_OK;
}

const kira_intent_extra_t *kira_intent_get_extra(
    const kira_intent_t *intent,
    const char *key) {
    if (!intent || !key || key[0] == '\0') {
        return NULL;
    }
    size_t count = (intent->extra_count <= KIRA_INTENT_MAX_EXTRAS)
        ? intent->extra_count
        : KIRA_INTENT_MAX_EXTRAS;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(intent->extras[i].key, key) == 0) {
            return &intent->extras[i];
        }
    }
    return NULL;
}

kira_intent_err_t kira_intent_get_string_extra(
    const kira_intent_t *intent,
    const char *key,
    const char **out_val) {
    if (!out_val) {
        return KIRA_INTENT_ERR_INVAL;
    }
    const kira_intent_extra_t *ex = kira_intent_get_extra(intent, key);
    if (!ex) {
        return KIRA_INTENT_ERR_NOT_FOUND;
    }
    if (ex->type != KIRA_INTENT_EXTRA_STRING) {
        return KIRA_INTENT_ERR_TYPE;
    }
    *out_val = ex->str_val;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_get_int_extra(
    const kira_intent_t *intent,
    const char *key,
    int32_t *out_val) {
    if (!out_val) {
        return KIRA_INTENT_ERR_INVAL;
    }
    const kira_intent_extra_t *ex = kira_intent_get_extra(intent, key);
    if (!ex) {
        return KIRA_INTENT_ERR_NOT_FOUND;
    }
    if (ex->type != KIRA_INTENT_EXTRA_INT) {
        return KIRA_INTENT_ERR_TYPE;
    }
    *out_val = ex->int_val;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_get_long_extra(
    const kira_intent_t *intent,
    const char *key,
    int64_t *out_val) {
    if (!out_val) {
        return KIRA_INTENT_ERR_INVAL;
    }
    const kira_intent_extra_t *ex = kira_intent_get_extra(intent, key);
    if (!ex) {
        return KIRA_INTENT_ERR_NOT_FOUND;
    }
    if (ex->type != KIRA_INTENT_EXTRA_LONG) {
        return KIRA_INTENT_ERR_TYPE;
    }
    *out_val = ex->long_val;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_get_bool_extra(
    const kira_intent_t *intent,
    const char *key,
    bool *out_val) {
    if (!out_val) {
        return KIRA_INTENT_ERR_INVAL;
    }
    const kira_intent_extra_t *ex = kira_intent_get_extra(intent, key);
    if (!ex) {
        return KIRA_INTENT_ERR_NOT_FOUND;
    }
    if (ex->type != KIRA_INTENT_EXTRA_BOOL) {
        return KIRA_INTENT_ERR_TYPE;
    }
    *out_val = ex->bool_val;
    return KIRA_INTENT_OK;
}

/* --------------------------------------------------------------------------
 * Android `intent:` URI Parser & Formatter
 * -------------------------------------------------------------------------- */

/*
 * Contract: parse_authority
 *   requires:   out_intent != NULL; auth != NULL when auth_len > 0.
 *   ensures:    parses optional IPv6/hostname and port in [0, 65535] without NUL smuggling.
 *   terminates: O(auth_len).
 *   effects:    writes out_intent->host and out_intent->port.
 */
static kira_intent_err_t parse_authority(
    const char *auth,
    size_t auth_len,
    kira_intent_t *out_intent) {
    if (auth_len == 0) {
        return KIRA_INTENT_OK;
    }

    /* Locate optional :port (handling bracketed IPv6 literals) */
    size_t host_len = auth_len;
    const char *colon = NULL;
    if (auth[0] == '[') {
        const char *rbracket = (const char *)memchr(auth, ']', auth_len);
        if (!rbracket) {
            return KIRA_INTENT_ERR_SYNTAX;
        }
        size_t after = (size_t)(rbracket - auth) + 1U;
        if (after < auth_len) {
            if (auth[after] != ':') {
                return KIRA_INTENT_ERR_SYNTAX;
            }
            colon = auth + after;
            host_len = after;
        }
    } else {
        for (size_t i = auth_len; i > 0; i--) {
            if (auth[i - 1U] == ':') {
                colon = auth + (i - 1U);
                host_len = i - 1U;
                break;
            }
        }
    }

    if (colon) {
        const char *port_s = colon + 1;
        size_t port_len = auth_len - (size_t)(port_s - auth);
        if (port_len == 0) {
            return KIRA_INTENT_ERR_SYNTAX;
        }
        for (size_t i = 0; i < port_len; i++) {
            if (!isdigit((unsigned char)port_s[i])) {
                return KIRA_INTENT_ERR_SYNTAX;
            }
        }
        uint32_t port_val = 0;
        kira_intent_err_t perr = parse_uint32_n(port_s, port_len, &port_val);
        if (perr != KIRA_INTENT_OK || port_val > 65535U) {
            return KIRA_INTENT_ERR_SYNTAX;
        }
        out_intent->port = (uint16_t)port_val;
    }

    return url_decode_n(auth, host_len, out_intent->host, KIRA_INTENT_MAX_HOST_LEN);
}

/*
 * Contract: kira_intent_parse_uri
 *   requires:   uri != NULL, out_intent != NULL.
 *   ensures:    parses intent: URI and #Intent;...;end directives without NUL smuggling or overflow.
 *   terminates: O(strlen(uri)).
 *   effects:    writes *out_intent.
 */
kira_intent_err_t kira_intent_parse_uri(const char *uri, kira_intent_t *out_intent) {
    if (!uri || !out_intent) {
        return KIRA_INTENT_ERR_INVAL;
    }
    kira_intent_init(out_intent);

    if (!starts_with_nocase(uri, "intent:")) {
        return KIRA_INTENT_ERR_SYNTAX;
    }

    const char *body = uri + 7;
    const char *frag = strstr(body, "#Intent;");
    if (!frag) {
        return KIRA_INTENT_ERR_SYNTAX;
    }

    /* Parse URI authority/path/query between "intent:" and "#Intent;" */
    const char *p = body;
    kira_intent_err_t err = KIRA_INTENT_OK;
    if ((size_t)(frag - p) >= 2U && p[0] == '/' && p[1] == '/') {
        p += 2;
        const char *auth_end = p;
        while (auth_end < frag && *auth_end != '/' && *auth_end != '?') {
            auth_end++;
        }
        err = parse_authority(p, (size_t)(auth_end - p), out_intent);
        if (err != KIRA_INTENT_OK) {
            return err;
        }
        p = auth_end;
    }

    if (p < frag && *p != '?') {
        const char *path_end = p;
        while (path_end < frag && *path_end != '?') {
            path_end++;
        }
        err = url_decode_n(p, (size_t)(path_end - p), out_intent->path, KIRA_INTENT_MAX_PATH_LEN);
        if (err != KIRA_INTENT_OK) {
            return err;
        }
        if (path_has_dotdot(out_intent->path)) {
            return KIRA_INTENT_ERR_SYNTAX;
        }
        p = path_end;
    }

    if (p < frag && *p == '?') {
        p++;
        err = url_decode_n(p, (size_t)(frag - p), out_intent->query, KIRA_INTENT_MAX_QUERY_LEN);
        if (err != KIRA_INTENT_OK) {
            return err;
        }
    }

    /* Parse semicolon-delimited directives after "#Intent;" until "end" */
    const char *cur = frag + 8; /* skip "#Intent;" */
    bool saw_end = false;
    bool saw_action = false;

    while (*cur != '\0') {
        const char *semi = strchr(cur, ';');
        const char *tok_end = semi ? semi : (cur + strlen(cur));
        size_t tok_len = (size_t)(tok_end - cur);

        if (tok_len == 0) {
            cur = semi ? (semi + 1) : tok_end;
            continue;
        }

        if (tok_len == 3U && memcmp(cur, "end", 3U) == 0) {
            if (semi != NULL && semi[1] != '\0') {
                return KIRA_INTENT_ERR_SYNTAX;
            }
            saw_end = true;
            break;
        }

        const char *eq = (const char *)memchr(cur, '=', tok_len);
        if (!eq || eq == cur) {
            return KIRA_INTENT_ERR_SYNTAX;
        }

        const char *key = cur;
        size_t key_len = (size_t)(eq - cur);
        const char *val = eq + 1;
        size_t val_len = (size_t)(tok_end - val);

        if (key_len == 6U && memcmp(key, "scheme", 6U) == 0) {
            err = url_decode_n(val, val_len, out_intent->scheme, KIRA_INTENT_MAX_SCHEME_LEN);
            if (err != KIRA_INTENT_OK) {
                return err;
            }
        } else if (key_len == 6U && memcmp(key, "action", 6U) == 0) {
            err = url_decode_n(val, val_len, out_intent->action, KIRA_INTENT_MAX_ACTION_LEN);
            if (err != KIRA_INTENT_OK) {
                return err;
            }
            saw_action = true;
        } else if (key_len == 7U && memcmp(key, "package", 7U) == 0) {
            err = url_decode_n(val, val_len, out_intent->package_name, KIRA_INTENT_MAX_PKG_LEN);
            if (err != KIRA_INTENT_OK) {
                return err;
            }
            if (has_path_sep_or_dotdot(out_intent->package_name)) {
                return KIRA_INTENT_ERR_SYNTAX;
            }
        } else if (key_len == 9U && memcmp(key, "component", 9U) == 0) {
            err = url_decode_n(val, val_len, out_intent->component, KIRA_INTENT_MAX_COMP_LEN);
            if (err != KIRA_INTENT_OK) {
                return err;
            }
            if (path_has_dotdot(out_intent->component)) {
                return KIRA_INTENT_ERR_SYNTAX;
            }
            /* Derive package_name from component "pkg/class" if not explicitly set */
            if (out_intent->package_name[0] == '\0') {
                const char *slash = strchr(out_intent->component, '/');
                if (slash && slash > out_intent->component) {
                    size_t plen = (size_t)(slash - out_intent->component);
                    if (plen >= KIRA_INTENT_MAX_PKG_LEN) {
                        return KIRA_INTENT_ERR_OVERFLOW;
                    }
                    memcpy(out_intent->package_name, out_intent->component, plen);
                    out_intent->package_name[plen] = '\0';
                    if (has_path_sep_or_dotdot(out_intent->package_name)) {
                        return KIRA_INTENT_ERR_SYNTAX;
                    }
                }
            }
        } else if (key_len == 8U && memcmp(key, "category", 8U) == 0) {
            char cat_buf[KIRA_INTENT_MAX_CAT_LEN];
            err = url_decode_n(val, val_len, cat_buf, sizeof(cat_buf));
            if (err != KIRA_INTENT_OK) {
                return err;
            }
            err = kira_intent_add_category(out_intent, cat_buf);
            if (err != KIRA_INTENT_OK) {
                return err;
            }
        } else if (key_len == 4U && memcmp(key, "type", 4U) == 0) {
            err = url_decode_n(val, val_len, out_intent->mime_type, KIRA_INTENT_MAX_MIME_LEN);
            if (err != KIRA_INTENT_OK) {
                return err;
            }
        } else if (key_len == 11U && memcmp(key, "launchFlags", 11U) == 0) {
            err = parse_uint32_n(val, val_len, &out_intent->launch_flags);
            if (err != KIRA_INTENT_OK) {
                return err;
            }
        } else if (key_len >= 3U && key[1] == '.') {
            char extra_key[KIRA_INTENT_MAX_EXTRA_KEY_LEN];
            err = url_decode_n(key + 2, key_len - 2U, extra_key, sizeof(extra_key));
            if (err != KIRA_INTENT_OK) {
                return err;
            }

            if (key[0] == 'S') {
                char extra_val[KIRA_INTENT_MAX_EXTRA_VAL_LEN];
                err = url_decode_n(val, val_len, extra_val, sizeof(extra_val));
                if (err != KIRA_INTENT_OK) {
                    return err;
                }
                err = kira_intent_put_string_extra(out_intent, extra_key, extra_val);
                if (err != KIRA_INTENT_OK) {
                    return err;
                }
            } else if (key[0] == 'i') {
                int64_t iv = 0;
                err = parse_int64_n(val, val_len, &iv);
                if (err != KIRA_INTENT_OK || iv < INT32_MIN || iv > INT32_MAX) {
                    return KIRA_INTENT_ERR_SYNTAX;
                }
                err = kira_intent_put_int_extra(out_intent, extra_key, (int32_t)iv);
                if (err != KIRA_INTENT_OK) {
                    return err;
                }
            } else if (key[0] == 'l') {
                int64_t lv = 0;
                err = parse_int64_n(val, val_len, &lv);
                if (err != KIRA_INTENT_OK) {
                    return err;
                }
                err = kira_intent_put_long_extra(out_intent, extra_key, lv);
                if (err != KIRA_INTENT_OK) {
                    return err;
                }
            } else if (key[0] == 'B') {
                bool bv = false;
                err = parse_bool_n(val, val_len, &bv);
                if (err != KIRA_INTENT_OK) {
                    return err;
                }
                err = kira_intent_put_bool_extra(out_intent, extra_key, bv);
                if (err != KIRA_INTENT_OK) {
                    return err;
                }
            } else {
                return KIRA_INTENT_ERR_SYNTAX;
            }
        } else {
            return KIRA_INTENT_ERR_SYNTAX;
        }

        if (!semi) {
            break;
        }
        cur = semi + 1;
    }

    if (!saw_end) {
        return KIRA_INTENT_ERR_SYNTAX;
    }

    if (!saw_action) {
        err = copy_str(
            out_intent->action,
            KIRA_INTENT_MAX_ACTION_LEN,
            "android.intent.action.VIEW");
        if (err != KIRA_INTENT_OK) {
            return err;
        }
    }

    return KIRA_INTENT_OK;
}

/*
 * Contract: kira_intent_format_uri
 *   requires:   intent != NULL, out_buf != NULL, buf_size > 0.
 *   ensures:    serializes canonical intent: URI into out_buf without buffer overflow.
 *   terminates: bounded by intent->category_count and intent->extra_count.
 *   effects:    writes out_buf[0..buf_size-1].
 */
kira_intent_err_t kira_intent_format_uri(
    const kira_intent_t *intent,
    char *out_buf,
    size_t buf_size) {
    if (!intent || !out_buf || buf_size == 0) {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (intent->category_count > KIRA_INTENT_MAX_CATEGORIES ||
        intent->extra_count > KIRA_INTENT_MAX_EXTRAS) {
        return KIRA_INTENT_ERR_INVAL;
    }

    size_t pos = 0;
    out_buf[0] = '\0';
    kira_intent_err_t err = append_str(out_buf, buf_size, &pos, "intent:");
    if (err != KIRA_INTENT_OK) {
        return err;
    }

    if (intent->host[0] != '\0') {
        size_t host_len = strlen(intent->host);
        const char *host_safe =
            (host_len >= 2U && intent->host[0] == '[' && intent->host[host_len - 1U] == ']')
                ? "[]:"
                : "";
        err = append_str(out_buf, buf_size, &pos, "//");
        if (err != KIRA_INTENT_OK) return err;
        err = append_encoded_component(out_buf, buf_size, &pos, intent->host, host_safe);
        if (err != KIRA_INTENT_OK) return err;
        if (intent->port != 0) {
            char pbuf[16];
            snprintf(pbuf, sizeof(pbuf), ":%u", (unsigned)intent->port);
            err = append_str(out_buf, buf_size, &pos, pbuf);
            if (err != KIRA_INTENT_OK) return err;
        }
    }

    if (intent->path[0] != '\0') {
        err = append_encoded_component(out_buf, buf_size, &pos, intent->path, "/");
        if (err != KIRA_INTENT_OK) return err;
    }

    if (intent->query[0] != '\0') {
        err = append_str(out_buf, buf_size, &pos, "?");
        if (err != KIRA_INTENT_OK) return err;
        err = append_encoded_component(out_buf, buf_size, &pos, intent->query, "=&");
        if (err != KIRA_INTENT_OK) return err;
    }

    err = append_str(out_buf, buf_size, &pos, "#Intent;");
    if (err != KIRA_INTENT_OK) return err;

    if (intent->scheme[0] != '\0') {
        err = append_str(out_buf, buf_size, &pos, "scheme=");
        if (err != KIRA_INTENT_OK) return err;
        err = append_encoded(out_buf, buf_size, &pos, intent->scheme);
        if (err != KIRA_INTENT_OK) return err;
        err = append_str(out_buf, buf_size, &pos, ";");
        if (err != KIRA_INTENT_OK) return err;
    }

    if (intent->action[0] != '\0') {
        err = append_str(out_buf, buf_size, &pos, "action=");
        if (err != KIRA_INTENT_OK) return err;
        err = append_encoded(out_buf, buf_size, &pos, intent->action);
        if (err != KIRA_INTENT_OK) return err;
        err = append_str(out_buf, buf_size, &pos, ";");
        if (err != KIRA_INTENT_OK) return err;
    }

    if (intent->package_name[0] != '\0') {
        err = append_str(out_buf, buf_size, &pos, "package=");
        if (err != KIRA_INTENT_OK) return err;
        err = append_encoded(out_buf, buf_size, &pos, intent->package_name);
        if (err != KIRA_INTENT_OK) return err;
        err = append_str(out_buf, buf_size, &pos, ";");
        if (err != KIRA_INTENT_OK) return err;
    }

    if (intent->component[0] != '\0') {
        err = append_str(out_buf, buf_size, &pos, "component=");
        if (err != KIRA_INTENT_OK) return err;
        err = append_encoded(out_buf, buf_size, &pos, intent->component);
        if (err != KIRA_INTENT_OK) return err;
        err = append_str(out_buf, buf_size, &pos, ";");
        if (err != KIRA_INTENT_OK) return err;
    }

    if (intent->mime_type[0] != '\0') {
        err = append_str(out_buf, buf_size, &pos, "type=");
        if (err != KIRA_INTENT_OK) return err;
        err = append_encoded(out_buf, buf_size, &pos, intent->mime_type);
        if (err != KIRA_INTENT_OK) return err;
        err = append_str(out_buf, buf_size, &pos, ";");
        if (err != KIRA_INTENT_OK) return err;
    }

    if (intent->launch_flags != 0) {
        char fbuf[32];
        snprintf(fbuf, sizeof(fbuf), "launchFlags=0x%x;", (unsigned)intent->launch_flags);
        err = append_str(out_buf, buf_size, &pos, fbuf);
        if (err != KIRA_INTENT_OK) return err;
    }

    for (size_t i = 0; i < intent->category_count; i++) {
        err = append_str(out_buf, buf_size, &pos, "category=");
        if (err != KIRA_INTENT_OK) return err;
        err = append_encoded(out_buf, buf_size, &pos, intent->categories[i]);
        if (err != KIRA_INTENT_OK) return err;
        err = append_str(out_buf, buf_size, &pos, ";");
        if (err != KIRA_INTENT_OK) return err;
    }

    for (size_t i = 0; i < intent->extra_count; i++) {
        const kira_intent_extra_t *ex = &intent->extras[i];
        char num_buf[64];
        switch (ex->type) {
            case KIRA_INTENT_EXTRA_STRING:
                err = append_str(out_buf, buf_size, &pos, "S.");
                if (err != KIRA_INTENT_OK) return err;
                err = append_encoded(out_buf, buf_size, &pos, ex->key);
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, "=");
                if (err != KIRA_INTENT_OK) return err;
                err = append_encoded(out_buf, buf_size, &pos, ex->str_val);
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, ";");
                if (err != KIRA_INTENT_OK) return err;
                break;
            case KIRA_INTENT_EXTRA_INT:
                snprintf(num_buf, sizeof(num_buf), "%ld", (long)ex->int_val);
                err = append_str(out_buf, buf_size, &pos, "i.");
                if (err != KIRA_INTENT_OK) return err;
                err = append_encoded(out_buf, buf_size, &pos, ex->key);
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, "=");
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, num_buf);
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, ";");
                if (err != KIRA_INTENT_OK) return err;
                break;
            case KIRA_INTENT_EXTRA_LONG:
                snprintf(num_buf, sizeof(num_buf), "%lld", (long long)ex->long_val);
                err = append_str(out_buf, buf_size, &pos, "l.");
                if (err != KIRA_INTENT_OK) return err;
                err = append_encoded(out_buf, buf_size, &pos, ex->key);
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, "=");
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, num_buf);
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, ";");
                if (err != KIRA_INTENT_OK) return err;
                break;
            case KIRA_INTENT_EXTRA_BOOL:
                err = append_str(out_buf, buf_size, &pos, "B.");
                if (err != KIRA_INTENT_OK) return err;
                err = append_encoded(out_buf, buf_size, &pos, ex->key);
                if (err != KIRA_INTENT_OK) return err;
                err = append_str(out_buf, buf_size, &pos, ex->bool_val ? "=true;" : "=false;");
                if (err != KIRA_INTENT_OK) return err;
                break;
            case KIRA_INTENT_EXTRA_NONE:
            default:
                break;
        }
    }

    return append_str(out_buf, buf_size, &pos, "end");
}

/* --------------------------------------------------------------------------
 * Activity Intent-Filter Registry & Resolver
 * -------------------------------------------------------------------------- */

void kira_intent_registry_init(kira_intent_registry_t *reg) {
    if (!reg) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
}

void kira_intent_filter_init(
    kira_intent_filter_t *filter,
    const char *handler_name,
    const char *package_name,
    kira_intent_target_os_t target_os,
    int32_t priority) {
    if (!filter) {
        return;
    }
    memset(filter, 0, sizeof(*filter));
    if (handler_name) {
        (void)copy_str(filter->handler_name, KIRA_INTENT_MAX_HANDLER_LEN, handler_name);
    }
    if (package_name) {
        (void)copy_str(filter->package_name, KIRA_INTENT_MAX_PKG_LEN, package_name);
    }
    filter->target_os = target_os;
    filter->priority = priority;
    filter->enabled = true;
}

kira_intent_err_t kira_intent_filter_add_action(kira_intent_filter_t *filter, const char *action) {
    if (!filter || !action || action[0] == '\0') {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (filter->action_count >= KIRA_INTENT_FILTER_MAX_ACTIONS) {
        return KIRA_INTENT_ERR_FULL;
    }
    kira_intent_err_t err = copy_str(
        filter->actions[filter->action_count],
        KIRA_INTENT_MAX_ACTION_LEN,
        action);
    if (err != KIRA_INTENT_OK) {
        return err;
    }
    filter->action_count++;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_filter_add_category(kira_intent_filter_t *filter, const char *category) {
    if (!filter || !category || category[0] == '\0') {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (filter->category_count >= KIRA_INTENT_FILTER_MAX_CATS) {
        return KIRA_INTENT_ERR_FULL;
    }
    kira_intent_err_t err = copy_str(
        filter->categories[filter->category_count],
        KIRA_INTENT_MAX_CAT_LEN,
        category);
    if (err != KIRA_INTENT_OK) {
        return err;
    }
    filter->category_count++;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_filter_add_scheme(kira_intent_filter_t *filter, const char *scheme) {
    if (!filter || !scheme || scheme[0] == '\0') {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (filter->scheme_count >= KIRA_INTENT_FILTER_MAX_SCHEMES) {
        return KIRA_INTENT_ERR_FULL;
    }
    kira_intent_err_t err = copy_str(
        filter->schemes[filter->scheme_count],
        KIRA_INTENT_MAX_SCHEME_LEN,
        scheme);
    if (err != KIRA_INTENT_OK) {
        return err;
    }
    filter->scheme_count++;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_filter_add_host(kira_intent_filter_t *filter, const char *host) {
    if (!filter || !host || host[0] == '\0') {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (filter->host_count >= KIRA_INTENT_FILTER_MAX_HOSTS) {
        return KIRA_INTENT_ERR_FULL;
    }
    kira_intent_err_t err = copy_str(
        filter->hosts[filter->host_count],
        KIRA_INTENT_MAX_HOST_LEN,
        host);
    if (err != KIRA_INTENT_OK) {
        return err;
    }
    filter->host_count++;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_filter_add_mime_type(kira_intent_filter_t *filter, const char *mime_type) {
    if (!filter || !mime_type || mime_type[0] == '\0') {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (filter->mime_type_count >= KIRA_INTENT_FILTER_MAX_MIMES) {
        return KIRA_INTENT_ERR_FULL;
    }
    kira_intent_err_t err = copy_str(
        filter->mime_types[filter->mime_type_count],
        KIRA_INTENT_MAX_MIME_LEN,
        mime_type);
    if (err != KIRA_INTENT_OK) {
        return err;
    }
    filter->mime_type_count++;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_register_filter(
    kira_intent_registry_t *reg,
    const kira_intent_filter_t *filter) {
    if (!reg || !filter || filter->handler_name[0] == '\0' || filter->package_name[0] == '\0') {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (filter->action_count > KIRA_INTENT_FILTER_MAX_ACTIONS ||
        filter->category_count > KIRA_INTENT_FILTER_MAX_CATS ||
        filter->scheme_count > KIRA_INTENT_FILTER_MAX_SCHEMES ||
        filter->host_count > KIRA_INTENT_FILTER_MAX_HOSTS ||
        filter->mime_type_count > KIRA_INTENT_FILTER_MAX_MIMES) {
        return KIRA_INTENT_ERR_INVAL;
    }
    if (reg->count >= KIRA_INTENT_MAX_FILTERS) {
        return KIRA_INTENT_ERR_FULL;
    }
    reg->filters[reg->count] = *filter;
    reg->count++;
    return KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_unregister_filter(
    kira_intent_registry_t *reg,
    const char *handler_name) {
    if (!reg || !handler_name || handler_name[0] == '\0' ||
        reg->count > KIRA_INTENT_MAX_FILTERS) {
        return KIRA_INTENT_ERR_INVAL;
    }
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp(reg->filters[i].handler_name, handler_name) == 0) {
            for (size_t j = i; j + 1U < reg->count; j++) {
                reg->filters[j] = reg->filters[j + 1U];
            }
            reg->count--;
            memset(&reg->filters[reg->count], 0, sizeof(reg->filters[reg->count]));
            return KIRA_INTENT_OK;
        }
    }
    return KIRA_INTENT_ERR_NOT_FOUND;
}

static uint32_t mime_match_score(const char *filter_mime, const char *intent_mime) {
    if (!filter_mime || !intent_mime || filter_mime[0] == '\0' || intent_mime[0] == '\0') {
        return 0U;
    }

    /* Strip optional ";param=..." suffix and trailing whitespace */
    const char *f_semi = strchr(filter_mime, ';');
    size_t f_len = f_semi ? (size_t)(f_semi - filter_mime) : strlen(filter_mime);
    while (f_len > 0 && isspace((unsigned char)filter_mime[f_len - 1U])) {
        f_len--;
    }

    const char *i_semi = strchr(intent_mime, ';');
    size_t i_len = i_semi ? (size_t)(i_semi - intent_mime) : strlen(intent_mime);
    while (i_len > 0 && isspace((unsigned char)intent_mime[i_len - 1U])) {
        i_len--;
    }

    const char *f_slash = (const char *)memchr(filter_mime, '/', f_len);
    const char *i_slash = (const char *)memchr(intent_mime, '/', i_len);
    if (!f_slash || !i_slash) {
        return 0U;
    }

    size_t f_type_len = (size_t)(f_slash - filter_mime);
    const char *f_sub = f_slash + 1;
    size_t f_sub_len = f_len - f_type_len - 1U;

    size_t i_type_len = (size_t)(i_slash - intent_mime);
    const char *i_sub = i_slash + 1;
    size_t i_sub_len = i_len - i_type_len - 1U;

    if (f_type_len == 0 || f_sub_len == 0 || i_type_len == 0 || i_sub_len == 0) {
        return 0U;
    }
    /* Reject malformed extra slashes */
    if (memchr(f_sub, '/', f_sub_len) != NULL || memchr(i_sub, '/', i_sub_len) != NULL) {
        return 0U;
    }

    if (f_type_len == 1U && filter_mime[0] == '*' && f_sub_len == 1U && f_sub[0] == '*') {
        return 10U; /* Full wildcard match */
    }

    if (!str_eq_nocase_n(filter_mime, f_type_len, intent_mime, i_type_len)) {
        return 0U;
    }

    if (f_sub_len == 1U && f_sub[0] == '*') {
        return 30U; // Subtype wildcard match, e.g. image/*
    }

    if (str_eq_nocase_n(f_sub, f_sub_len, i_sub, i_sub_len)) {
        return 60U; /* Exact type/subtype match */
    }

    return 0U;
}

bool kira_intent_mime_matches(const char *filter_mime, const char *intent_mime) {
    return mime_match_score(filter_mime, intent_mime) > 0U;
}

static uint32_t host_match_score(const char *filter_host, const char *intent_host) {
    if (!filter_host || !intent_host || filter_host[0] == '\0' || intent_host[0] == '\0') {
        return 0U;
    }
    if (strcmp(filter_host, "*") == 0) {
        return 5U;
    }
    if (filter_host[0] == '*' && filter_host[1] == '.' && filter_host[2] != '\0') {
        const char *base = filter_host + 2;
        size_t base_len = strlen(base);
        size_t ih_len = strlen(intent_host);
        if (str_eq_nocase(intent_host, base)) {
            return 20U;
        }
        if (ih_len > base_len + 1U &&
            intent_host[ih_len - base_len - 1U] == '.' &&
            str_eq_nocase(intent_host + ih_len - base_len, base)) {
            return 20U;
        }
        return 0U;
    }
    if (str_eq_nocase(filter_host, intent_host)) {
        return 30U;
    }
    return 0U;
}

/*
 * Contract: match_single_filter
 *   requires:   filter != NULL, intent != NULL, out_specificity != NULL, out_explicit_pkg != NULL.
 *   ensures:    bounds filter/intent array counts and returns true iff filter matches intent.
 *   terminates: O(filter->action_count + intent->category_count * filter->category_count).
 *   effects:    writes *out_specificity and *out_explicit_pkg on true.
 */
static bool match_single_filter(
    const kira_intent_filter_t *filter,
    const kira_intent_t *intent,
    uint32_t *out_specificity,
    bool *out_explicit_pkg) {
    if (!filter->enabled ||
        filter->action_count > KIRA_INTENT_FILTER_MAX_ACTIONS ||
        filter->category_count > KIRA_INTENT_FILTER_MAX_CATS ||
        filter->scheme_count > KIRA_INTENT_FILTER_MAX_SCHEMES ||
        filter->host_count > KIRA_INTENT_FILTER_MAX_HOSTS ||
        filter->mime_type_count > KIRA_INTENT_FILTER_MAX_MIMES ||
        intent->category_count > KIRA_INTENT_MAX_CATEGORIES) {
        return false;
    }

    uint32_t spec = 0U;
    bool explicit_pkg = false;

    /* 1. Explicit package constraint */
    if (intent->package_name[0] != '\0') {
        if (strcmp(filter->package_name, intent->package_name) != 0) {
            return false;
        }
        explicit_pkg = true;
        spec += 1000U;
    }

    /* 2. Action constraint */
    if (intent->action[0] != '\0') {
        uint32_t best_act = 0U;
        for (size_t i = 0; i < filter->action_count; i++) {
            if (strcmp(filter->actions[i], intent->action) == 0) {
                best_act = 100U;
                break;
            }
            if (strcmp(filter->actions[i], "*") == 0 && best_act < 10U) {
                best_act = 10U;
            }
        }
        if (best_act == 0U) {
            return false;
        }
        spec += best_act;
    }

    /* 3. Category constraint: every category on the intent must be supported */
    for (size_t ic = 0; ic < intent->category_count; ic++) {
        bool found = false;
        for (size_t fc = 0; fc < filter->category_count; fc++) {
            if (strcmp(filter->categories[fc], intent->categories[ic]) == 0) {
                found = true;
                break;
            }
        }
        if (!found) {
            return false;
        }
        spec += 20U;
    }

    /* 4. Scheme constraint */
    if (filter->scheme_count > 0) {
        if (intent->scheme[0] == '\0') {
            return false;
        }
        bool scheme_ok = false;
        for (size_t i = 0; i < filter->scheme_count; i++) {
            if (str_eq_nocase(filter->schemes[i], intent->scheme)) {
                scheme_ok = true;
                break;
            }
        }
        if (!scheme_ok) {
            return false;
        }
        spec += 50U;
    } else if (intent->scheme[0] != '\0') {
        /*
         * Android rule: a filter declaring MIME types with no explicit schemes
         * implicitly accepts content: and file: URIs carrying a matching MIME type.
         */
        bool implicit_mime_scheme =
            (filter->mime_type_count > 0 &&
             intent->mime_type[0] != '\0' &&
             (str_eq_nocase(intent->scheme, "content") ||
              str_eq_nocase(intent->scheme, "file")));
        if (!implicit_mime_scheme) {
            return false;
        }
    }

    /* 5. Host constraint */
    if (filter->host_count > 0) {
        if (intent->host[0] == '\0') {
            return false;
        }
        uint32_t best_host = 0U;
        for (size_t i = 0; i < filter->host_count; i++) {
            uint32_t hs = host_match_score(filter->hosts[i], intent->host);
            if (hs > best_host) {
                best_host = hs;
            }
        }
        if (best_host == 0U) {
            return false;
        }
        spec += best_host;
    }

    /* 6. MIME type constraint */
    if (intent->mime_type[0] != '\0') {
        if (filter->mime_type_count == 0) {
            return false;
        }
        uint32_t best_mime = 0U;
        for (size_t i = 0; i < filter->mime_type_count; i++) {
            uint32_t ms = mime_match_score(filter->mime_types[i], intent->mime_type);
            if (ms > best_mime) {
                best_mime = ms;
            }
        }
        if (best_mime == 0U) {
            return false;
        }
        spec += best_mime;
    } else if (filter->mime_type_count > 0) {
        return false;
    }

    *out_specificity = spec;
    *out_explicit_pkg = explicit_pkg;
    return true;
}

static bool resolution_outranks(
    const kira_intent_resolution_t *a,
    const kira_intent_resolution_t *b) {
    if (a->priority != b->priority) {
        return a->priority > b->priority;
    }
    if (a->specificity != b->specificity) {
        return a->specificity > b->specificity;
    }
    return a->filter_index < b->filter_index;
}

/*
 * Contract: kira_intent_resolve_all
 *   requires:   reg != NULL, intent != NULL, out_count != NULL.
 *   ensures:    returns all matching filters sorted by priority/specificity/order up to max_results.
 *   terminates: bounded by KIRA_INTENT_MAX_FILTERS (64).
 *   effects:    writes out_list and *out_count.
 */
kira_intent_err_t kira_intent_resolve_all(
    const kira_intent_registry_t *reg,
    const kira_intent_t *intent,
    kira_intent_resolution_t *out_list,
    size_t max_results,
    size_t *out_count) {
    if (!reg || !intent || !out_count || (max_results > 0 && !out_list)) {
        return KIRA_INTENT_ERR_INVAL;
    }

    kira_intent_resolution_t matches[KIRA_INTENT_MAX_FILTERS];
    size_t mcount = 0;
    size_t filter_count = (reg->count <= KIRA_INTENT_MAX_FILTERS)
        ? reg->count
        : KIRA_INTENT_MAX_FILTERS;

    for (size_t i = 0; i < filter_count; i++) {
        uint32_t spec = 0U;
        bool explicit_pkg = false;
        if (match_single_filter(&reg->filters[i], intent, &spec, &explicit_pkg)) {
            matches[mcount].filter = &reg->filters[i];
            matches[mcount].filter_index = i;
            matches[mcount].priority = reg->filters[i].priority;
            matches[mcount].specificity = spec;
            matches[mcount].explicit_package_match = explicit_pkg;
            mcount++;
        }
    }

    if (mcount == 0) {
        *out_count = 0;
        return KIRA_INTENT_ERR_NO_MATCH;
    }

    /* Stable insertion sort by priority desc, specificity desc, filter_index asc */
    for (size_t i = 1; i < mcount; i++) {
        kira_intent_resolution_t key = matches[i];
        size_t j = i;
        while (j > 0 && resolution_outranks(&key, &matches[j - 1U])) {
            matches[j] = matches[j - 1U];
            j--;
        }
        matches[j] = key;
    }

    size_t to_copy = (mcount < max_results) ? mcount : max_results;
    for (size_t i = 0; i < to_copy; i++) {
        out_list[i] = matches[i];
    }
    *out_count = mcount;
    return KIRA_INTENT_OK;
}

/*
 * Contract: kira_intent_resolve
 *   requires:   reg != NULL, intent != NULL, out_res != NULL.
 *   ensures:    selects highest-priority, highest-specificity matching filter deterministically.
 *   terminates: bounded by KIRA_INTENT_MAX_FILTERS (64).
 *   effects:    writes *out_res on KIRA_INTENT_OK.
 */
kira_intent_err_t kira_intent_resolve(
    const kira_intent_registry_t *reg,
    const kira_intent_t *intent,
    kira_intent_resolution_t *out_res) {
    if (!reg || !intent || !out_res) {
        return KIRA_INTENT_ERR_INVAL;
    }
    size_t count = 0;
    return kira_intent_resolve_all(reg, intent, out_res, 1U, &count);
}

int kira_intent_dispatch(
    const kira_intent_registry_t *reg,
    const kira_intent_t *intent,
    kira_intent_resolution_t *out_res) {
    kira_intent_resolution_t local_res;
    memset(&local_res, 0, sizeof(local_res));

    kira_intent_err_t err = kira_intent_resolve(reg, intent, &local_res);
    if (err != KIRA_INTENT_OK) {
        return (int)err;
    }
    if (out_res) {
        *out_res = local_res;
    }
    if (local_res.filter && local_res.filter->dispatch_cb) {
        return local_res.filter->dispatch_cb(intent, local_res.filter, local_res.filter->user_data);
    }
    return (int)KIRA_INTENT_OK;
}

kira_intent_err_t kira_intent_register_defaults(kira_intent_registry_t *reg) {
    if (!reg) {
        return KIRA_INTENT_ERR_INVAL;
    }
    kira_intent_filter_t f;
    kira_intent_err_t err;

    /* 1. Native KiraOS Web Browser (http/https) */
    kira_intent_filter_init(
        &f,
        "org.kiraos.browser/.BrowserActivity",
        "org.kiraos.browser",
        KIRA_INTENT_TARGET_NATIVE,
        100);
    kira_intent_filter_add_action(&f, "android.intent.action.VIEW");
    kira_intent_filter_add_category(&f, "android.intent.category.DEFAULT");
    kira_intent_filter_add_category(&f, "android.intent.category.BROWSABLE");
    kira_intent_filter_add_scheme(&f, "https");
    kira_intent_filter_add_scheme(&f, "http");
    err = kira_intent_register_filter(reg, &f);
    if (err != KIRA_INTENT_OK) return err;

    // 2. Native KiraOS Gallery (image/*)
    kira_intent_filter_init(
        &f,
        "org.kiraos.gallery/.ImageViewerActivity",
        "org.kiraos.gallery",
        KIRA_INTENT_TARGET_NATIVE,
        80);
    kira_intent_filter_add_action(&f, "android.intent.action.VIEW");
    kira_intent_filter_add_category(&f, "android.intent.category.DEFAULT");
    kira_intent_filter_add_mime_type(&f, "image/*");
    err = kira_intent_register_filter(reg, &f);
    if (err != KIRA_INTENT_OK) return err;

    /* 3. Native KiraOS Text Editor (text/plain) */
    kira_intent_filter_init(
        &f,
        "org.kiraos.editor/.TextEditorActivity",
        "org.kiraos.editor",
        KIRA_INTENT_TARGET_NATIVE,
        80);
    kira_intent_filter_add_action(&f, "android.intent.action.VIEW");
    kira_intent_filter_add_action(&f, "android.intent.action.EDIT");
    kira_intent_filter_add_category(&f, "android.intent.category.DEFAULT");
    kira_intent_filter_add_mime_type(&f, "text/plain");
    err = kira_intent_register_filter(reg, &f);
    if (err != KIRA_INTENT_OK) return err;

    // 4. Waydroid Fallback Generic Viewer (*/*)
    kira_intent_filter_init(
        &f,
        "id.waydro.android/.GenericActivityProxy",
        "id.waydro.android",
        KIRA_INTENT_TARGET_WAYDROID,
        10);
    kira_intent_filter_add_action(&f, "android.intent.action.VIEW");
    kira_intent_filter_add_category(&f, "android.intent.category.DEFAULT");
    kira_intent_filter_add_mime_type(&f, "*/*");
    err = kira_intent_register_filter(reg, &f);
    if (err != KIRA_INTENT_OK) return err;

    return KIRA_INTENT_OK;
}

const char *kira_intent_err_str(kira_intent_err_t err) {
    switch (err) {
        case KIRA_INTENT_OK:            return "OK";
        case KIRA_INTENT_ERR_INVAL:     return "INVALID_ARGUMENT";
        case KIRA_INTENT_ERR_SYNTAX:    return "SYNTAX_ERROR";
        case KIRA_INTENT_ERR_OVERFLOW:  return "BUFFER_OVERFLOW";
        case KIRA_INTENT_ERR_NO_MATCH:  return "NO_MATCHING_ACTIVITY";
        case KIRA_INTENT_ERR_FULL:      return "REGISTRY_OR_LIST_FULL";
        case KIRA_INTENT_ERR_NOT_FOUND: return "NOT_FOUND";
        case KIRA_INTENT_ERR_TYPE:      return "EXTRA_TYPE_MISMATCH";
        default:                        return "UNKNOWN_ERROR";
    }
}

const char *kira_intent_target_os_str(kira_intent_target_os_t target_os) {
    switch (target_os) {
        case KIRA_INTENT_TARGET_NATIVE:   return "KiraOS-Native";
        case KIRA_INTENT_TARGET_WAYDROID: return "Waydroid-Android";
        default:                          return "Unknown";
    }
}
