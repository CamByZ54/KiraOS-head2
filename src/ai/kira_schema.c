#include "kira_schema.h"

#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal constants & helpers
 * ------------------------------------------------------------------------- */

#define KIRA_SCHEMA_MAX_SKIP_DEPTH   32U
#define KIRA_SCHEMA_MAX_UNKNOWN_KEYS 256U

static size_t bounded_strlen(const char *s, size_t max_len) {
    size_t n = 0U;
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static void copy_cstr(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void set_result(kira_schema_result_t *res,
                       kira_schema_status_t status,
                       size_t offset,
                       const char *field,
                       const char *fmt,
                       ...) {
    if (res == NULL) {
        return;
    }
    res->status = status;
    res->error_offset = offset;
    copy_cstr(res->error_field, sizeof(res->error_field), field);

    if (fmt != NULL) {
        va_list ap;
        va_start(ap, fmt);
        (void)vsnprintf(res->error_msg, sizeof(res->error_msg), fmt, ap);
        va_end(ap);
    } else {
        res->error_msg[0] = '\0';
    }
}

static const char *tool_label(const kira_schema_t *schema) {
    if (schema != NULL && schema->tool_name[0] != '\0') {
        return schema->tool_name;
    }
    return "<unnamed>";
}

/* -------------------------------------------------------------------------
 * Utilities
 * ------------------------------------------------------------------------- */

const char *kira_schema_status_str(kira_schema_status_t status) {
    switch (status) {
        case KIRA_SCHEMA_OK:                     return "OK";
        case KIRA_SCHEMA_ERR_ARGS:               return "ERR_ARGS";
        case KIRA_SCHEMA_ERR_INVALID_SCHEMA:     return "ERR_INVALID_SCHEMA";
        case KIRA_SCHEMA_ERR_CAPACITY:           return "ERR_CAPACITY";
        case KIRA_SCHEMA_ERR_NOMEM:              return "ERR_NOMEM";
        case KIRA_SCHEMA_ERR_SYNTAX:             return "ERR_SYNTAX";
        case KIRA_SCHEMA_ERR_NOT_OBJECT:         return "ERR_NOT_OBJECT";
        case KIRA_SCHEMA_ERR_DUPLICATE_KEY:      return "ERR_DUPLICATE_KEY";
        case KIRA_SCHEMA_ERR_UNKNOWN_FIELD:      return "ERR_UNKNOWN_FIELD";
        case KIRA_SCHEMA_ERR_MISSING_REQUIRED:   return "ERR_MISSING_REQUIRED";
        case KIRA_SCHEMA_ERR_TYPE_MISMATCH:      return "ERR_TYPE_MISMATCH";
        case KIRA_SCHEMA_ERR_INT_OVERFLOW:       return "ERR_INT_OVERFLOW";
        case KIRA_SCHEMA_ERR_INT_RANGE:          return "ERR_INT_RANGE";
        case KIRA_SCHEMA_ERR_STRING_TOO_LONG:    return "ERR_STRING_TOO_LONG";
        case KIRA_SCHEMA_ERR_STRING_TOO_SHORT:   return "ERR_STRING_TOO_SHORT";
        case KIRA_SCHEMA_ERR_NESTED_UNSUPPORTED: return "ERR_NESTED_UNSUPPORTED";
        default:                                 return "ERR_UNKNOWN";
    }
}

const char *kira_schema_type_str(kira_schema_type_t type) {
    switch (type) {
        case KIRA_SCHEMA_STRING: return "string";
        case KIRA_SCHEMA_INT:    return "integer";
        case KIRA_SCHEMA_BOOL:   return "boolean";
        default:                 return "invalid";
    }
}

/* -------------------------------------------------------------------------
 * Schema Construction & Verification
 * ------------------------------------------------------------------------- */

kira_schema_status_t kira_schema_init(kira_schema_t *schema,
                                      const char *tool_name,
                                      const char *description) {
    if (schema == NULL || tool_name == NULL || tool_name[0] == '\0') {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (strlen(tool_name) >= KIRA_SCHEMA_MAX_TOOL_LEN) {
        return KIRA_SCHEMA_ERR_CAPACITY;
    }
    memset(schema, 0, sizeof(*schema));
    copy_cstr(schema->tool_name, sizeof(schema->tool_name), tool_name);
    copy_cstr(schema->description, sizeof(schema->description), description);
    schema->allow_unknown = false;
    return KIRA_SCHEMA_OK;
}

static kira_schema_status_t check_param(const kira_schema_param_t *p,
                                        kira_schema_result_t *res) {
    if (p == NULL) {
        set_result(res, KIRA_SCHEMA_ERR_ARGS, 0U, NULL, "parameter pointer is NULL");
        return KIRA_SCHEMA_ERR_ARGS;
    }
    size_t name_len = bounded_strlen(p->name, KIRA_SCHEMA_MAX_NAME_LEN);
    if (name_len == 0U || name_len == KIRA_SCHEMA_MAX_NAME_LEN) {
        set_result(res, KIRA_SCHEMA_ERR_INVALID_SCHEMA, 0U, NULL,
                   "parameter name must be non-empty and shorter than %u bytes",
                   (unsigned)KIRA_SCHEMA_MAX_NAME_LEN);
        return KIRA_SCHEMA_ERR_INVALID_SCHEMA;
    }
    if (p->type != KIRA_SCHEMA_STRING &&
        p->type != KIRA_SCHEMA_INT &&
        p->type != KIRA_SCHEMA_BOOL) {
        set_result(res, KIRA_SCHEMA_ERR_INVALID_SCHEMA, 0U, p->name,
                   "parameter '%s' has invalid schema type (%d)", p->name, (int)p->type);
        return KIRA_SCHEMA_ERR_INVALID_SCHEMA;
    }
    if (p->type == KIRA_SCHEMA_INT && p->has_min && p->has_max && p->min_val > p->max_val) {
        set_result(res, KIRA_SCHEMA_ERR_INVALID_SCHEMA, 0U, p->name,
                   "parameter '%s' has invalid int bounds: min (%" PRId64 ") > max (%" PRId64 ")",
                   p->name, p->min_val, p->max_val);
        return KIRA_SCHEMA_ERR_INVALID_SCHEMA;
    }
    if (p->type == KIRA_SCHEMA_STRING && p->max_len > 0U && p->min_len > p->max_len) {
        set_result(res, KIRA_SCHEMA_ERR_INVALID_SCHEMA, 0U, p->name,
                   "parameter '%s' has invalid string length bounds: min_len (%zu) > max_len (%zu)",
                   p->name, p->min_len, p->max_len);
        return KIRA_SCHEMA_ERR_INVALID_SCHEMA;
    }
    return KIRA_SCHEMA_OK;
}

kira_schema_status_t kira_schema_add_param(kira_schema_t *schema,
                                           const kira_schema_param_t *param) {
    if (schema == NULL || param == NULL) {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (schema->param_count >= KIRA_SCHEMA_MAX_PARAMS) {
        return KIRA_SCHEMA_ERR_CAPACITY;
    }
    kira_schema_status_t st = check_param(param, NULL);
    if (st != KIRA_SCHEMA_OK) {
        return st;
    }
    for (size_t i = 0U; i < schema->param_count; i++) {
        if (strcmp(schema->params[i].name, param->name) == 0) {
            return KIRA_SCHEMA_ERR_INVALID_SCHEMA;
        }
    }
    schema->params[schema->param_count] = *param;
    schema->param_count++;
    return KIRA_SCHEMA_OK;
}

kira_schema_status_t kira_schema_add_string(kira_schema_t *schema,
                                            const char *name,
                                            bool required,
                                            size_t max_len) {
    return kira_schema_add_string_bounded(schema, name, required, 0U, max_len);
}

kira_schema_status_t kira_schema_add_string_bounded(kira_schema_t *schema,
                                                    const char *name,
                                                    bool required,
                                                    size_t min_len,
                                                    size_t max_len) {
    if (schema == NULL || name == NULL || name[0] == '\0') {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (strlen(name) >= KIRA_SCHEMA_MAX_NAME_LEN) {
        return KIRA_SCHEMA_ERR_CAPACITY;
    }
    kira_schema_param_t p;
    memset(&p, 0, sizeof(p));
    copy_cstr(p.name, sizeof(p.name), name);
    p.type = KIRA_SCHEMA_STRING;
    p.required = required;
    p.min_len = min_len;
    p.max_len = max_len;
    return kira_schema_add_param(schema, &p);
}

kira_schema_status_t kira_schema_add_int(kira_schema_t *schema,
                                         const char *name,
                                         bool required,
                                         bool has_min,
                                         int64_t min_val,
                                         bool has_max,
                                         int64_t max_val) {
    if (schema == NULL || name == NULL || name[0] == '\0') {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (strlen(name) >= KIRA_SCHEMA_MAX_NAME_LEN) {
        return KIRA_SCHEMA_ERR_CAPACITY;
    }
    kira_schema_param_t p;
    memset(&p, 0, sizeof(p));
    copy_cstr(p.name, sizeof(p.name), name);
    p.type = KIRA_SCHEMA_INT;
    p.required = required;
    p.has_min = has_min;
    p.min_val = min_val;
    p.has_max = has_max;
    p.max_val = max_val;
    return kira_schema_add_param(schema, &p);
}

kira_schema_status_t kira_schema_add_bool(kira_schema_t *schema,
                                          const char *name,
                                          bool required) {
    if (schema == NULL || name == NULL || name[0] == '\0') {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (strlen(name) >= KIRA_SCHEMA_MAX_NAME_LEN) {
        return KIRA_SCHEMA_ERR_CAPACITY;
    }
    kira_schema_param_t p;
    memset(&p, 0, sizeof(p));
    copy_cstr(p.name, sizeof(p.name), name);
    p.type = KIRA_SCHEMA_BOOL;
    p.required = required;
    return kira_schema_add_param(schema, &p);
}

kira_schema_status_t kira_schema_check(const kira_schema_t *schema,
                                       kira_schema_result_t *result) {
    if (result != NULL) {
        memset(result, 0, sizeof(*result));
    }
    if (schema == NULL) {
        set_result(result, KIRA_SCHEMA_ERR_ARGS, 0U, NULL, "schema pointer is NULL");
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (schema->param_count > KIRA_SCHEMA_MAX_PARAMS) {
        set_result(result, KIRA_SCHEMA_ERR_CAPACITY, 0U, NULL,
                   "schema param_count (%zu) exceeds maximum (%u)",
                   schema->param_count, (unsigned)KIRA_SCHEMA_MAX_PARAMS);
        return KIRA_SCHEMA_ERR_CAPACITY;
    }
    for (size_t i = 0U; i < schema->param_count; i++) {
        kira_schema_status_t st = check_param(&schema->params[i], result);
        if (st != KIRA_SCHEMA_OK) {
            return st;
        }
        for (size_t j = 0U; j < i; j++) {
            if (strcmp(schema->params[i].name, schema->params[j].name) == 0) {
                set_result(result, KIRA_SCHEMA_ERR_INVALID_SCHEMA, 0U,
                           schema->params[i].name,
                           "duplicate parameter '%s' in schema for tool '%s'",
                           schema->params[i].name, tool_label(schema));
                return KIRA_SCHEMA_ERR_INVALID_SCHEMA;
            }
        }
    }
    set_result(result, KIRA_SCHEMA_OK, 0U, NULL, "");
    return KIRA_SCHEMA_OK;
}

/* -------------------------------------------------------------------------
 * Growable string buffer for JSON string unescaping
 * ------------------------------------------------------------------------- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} str_buf_t;

static void sb_init(str_buf_t *sb) {
    sb->data = NULL;
    sb->len = 0U;
    sb->cap = 0U;
}

static void sb_free(str_buf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0U;
    sb->cap = 0U;
}

static bool sb_reserve(str_buf_t *sb, size_t extra) {
    if (extra > SIZE_MAX - sb->len - 1U) {
        return false;
    }
    size_t needed = sb->len + extra + 1U;
    if (needed <= sb->cap) {
        return true;
    }
    size_t new_cap = (sb->cap == 0U) ? 64U : sb->cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = needed;
            break;
        }
        new_cap *= 2U;
    }
    char *next = (char *)realloc(sb->data, new_cap);
    if (next == NULL) {
        return false;
    }
    sb->data = next;
    sb->cap = new_cap;
    return true;
}

static bool sb_push_byte(str_buf_t *sb, char c) {
    if (!sb_reserve(sb, 1U)) {
        return false;
    }
    sb->data[sb->len++] = c;
    sb->data[sb->len] = '\0';
    return true;
}

static bool sb_push_utf8(str_buf_t *sb, uint32_t cp) {
    if (cp <= 0x7FU) {
        return sb_push_byte(sb, (char)cp);
    }
    if (cp <= 0x7FFU) {
        if (!sb_reserve(sb, 2U)) {
            return false;
        }
        sb->data[sb->len++] = (char)(0xC0U | (cp >> 6));
        sb->data[sb->len++] = (char)(0x80U | (cp & 0x3FU));
        sb->data[sb->len] = '\0';
        return true;
    }
    if (cp <= 0xFFFFU) {
        if (!sb_reserve(sb, 3U)) {
            return false;
        }
        sb->data[sb->len++] = (char)(0xE0U | (cp >> 12));
        sb->data[sb->len++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        sb->data[sb->len++] = (char)(0x80U | (cp & 0x3FU));
        sb->data[sb->len] = '\0';
        return true;
    }
    if (cp <= 0x10FFFFU) {
        if (!sb_reserve(sb, 4U)) {
            return false;
        }
        sb->data[sb->len++] = (char)(0xF0U | (cp >> 18));
        sb->data[sb->len++] = (char)(0x80U | ((cp >> 12) & 0x3FU));
        sb->data[sb->len++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        sb->data[sb->len++] = (char)(0x80U | (cp & 0x3FU));
        sb->data[sb->len] = '\0';
        return true;
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Unknown key set (tracks duplicate keys when schema->allow_unknown == true)
 * ------------------------------------------------------------------------- */

typedef struct {
    char **keys;
    size_t count;
    size_t cap;
} key_set_t;

static void ks_free(key_set_t *ks) {
    for (size_t i = 0U; i < ks->count; i++) {
        free(ks->keys[i]);
    }
    free(ks->keys);
    ks->keys = NULL;
    ks->count = 0U;
    ks->cap = 0U;
}

static bool ks_contains(const key_set_t *ks, const char *key) {
    for (size_t i = 0U; i < ks->count; i++) {
        if (strcmp(ks->keys[i], key) == 0) {
            return true;
        }
    }
    return false;
}

static bool ks_add(key_set_t *ks, const char *key, size_t len) {
    if (ks->count >= KIRA_SCHEMA_MAX_UNKNOWN_KEYS) {
        return false;
    }
    if (ks->count == ks->cap) {
        if (ks->cap > SIZE_MAX / 2U) {
            return false;
        }
        size_t new_cap = (ks->cap == 0U) ? 8U : ks->cap * 2U;
        if (new_cap > KIRA_SCHEMA_MAX_UNKNOWN_KEYS) {
            new_cap = KIRA_SCHEMA_MAX_UNKNOWN_KEYS;
        }
        if (new_cap > SIZE_MAX / sizeof(char *)) {
            return false;
        }
        char **next = (char **)realloc(ks->keys, new_cap * sizeof(char *));
        if (next == NULL) {
            return false;
        }
        ks->keys = next;
        ks->cap = new_cap;
    }
    if (len == SIZE_MAX) {
        return false;
    }
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        return false;
    }
    memcpy(copy, key, len);
    copy[len] = '\0';
    ks->keys[ks->count++] = copy;
    return true;
}

/* -------------------------------------------------------------------------
 * RFC 8259 JSON Lexer / Parser Helpers
 * ------------------------------------------------------------------------- */

typedef struct {
    const char *src;
    size_t      len;
    size_t      pos;
} json_parser_t;

static bool is_json_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool is_json_delim(char c) {
    return is_json_ws(c) || c == ',' || c == '}' || c == ']';
}

static void skip_ws(json_parser_t *p) {
    while (p->pos < p->len && is_json_ws(p->src[p->pos])) {
        p->pos++;
    }
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool parse_hex4(json_parser_t *p, uint32_t *out) {
    if (p->pos + 4U > p->len) {
        return false;
    }
    uint32_t v = 0U;
    for (size_t i = 0U; i < 4U; i++) {
        int d = hex_digit(p->src[p->pos + i]);
        if (d < 0) {
            return false;
        }
        v = (v << 4) | (uint32_t)d;
    }
    p->pos += 4U;
    *out = v;
    return true;
}

static size_t utf8_encoded_len(uint32_t cp) {
    if (cp <= 0x7FU) {
        return 1U;
    }
    if (cp <= 0x7FFU) {
        return 2U;
    }
    if (cp <= 0xFFFFU) {
        return 3U;
    }
    if (cp <= 0x10FFFFU) {
        return 4U;
    }
    return 0U;
}

static kira_schema_status_t check_decoded_limit(size_t decoded_len,
                                                size_t add_bytes,
                                                size_t max_decoded_len,
                                                size_t offset,
                                                const char *field,
                                                kira_schema_result_t *res) {
    if (max_decoded_len > 0U &&
        (add_bytes > max_decoded_len || decoded_len > max_decoded_len - add_bytes)) {
        if (field != NULL) {
            set_result(res, KIRA_SCHEMA_ERR_STRING_TOO_LONG, offset, field,
                       "field '%s' exceeds maximum length %zu",
                       field, max_decoded_len);
        } else {
            set_result(res, KIRA_SCHEMA_ERR_STRING_TOO_LONG, offset, NULL,
                       "string exceeds maximum length %zu", max_decoded_len);
        }
        return KIRA_SCHEMA_ERR_STRING_TOO_LONG;
    }
    return KIRA_SCHEMA_OK;
}

/*
 * Parse a JSON string starting at '"'.
 * If `out` is non-NULL, unescaped UTF-8 bytes are appended to `out` (guaranteed NUL-terminated).
 * If `max_decoded_len` > 0, aborts immediately with KIRA_SCHEMA_ERR_STRING_TOO_LONG as soon as
 * decoded UTF-8 bytes would exceed `max_decoded_len`.
 * Rejects unescaped control chars (< 0x20), invalid escapes, unpaired surrogates, and \u0000.
 */
static kira_schema_status_t parse_json_string(json_parser_t *p,
                                              str_buf_t *out,
                                              size_t max_decoded_len,
                                              const char *field,
                                              kira_schema_result_t *res) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                   "expected '\"' to start JSON string at offset %zu", p->pos);
        return KIRA_SCHEMA_ERR_SYNTAX;
    }
    p->pos++; /* consume opening '"' */

    if (out != NULL) {
        if (!sb_reserve(out, 0U)) {
            set_result(res, KIRA_SCHEMA_ERR_NOMEM, p->pos, field, "out of memory decoding string");
            return KIRA_SCHEMA_ERR_NOMEM;
        }
        out->data[out->len] = '\0';
    }

    size_t decoded_len = 0U;

    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos];
        if (c == '"') {
            p->pos++; /* consume closing '"' */
            return KIRA_SCHEMA_OK;
        }
        if (c < 0x20U) {
            set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                       "unescaped control character (0x%02X) in JSON string at offset %zu",
                       (unsigned)c, p->pos);
            return KIRA_SCHEMA_ERR_SYNTAX;
        }
        if (c != '\\') {
            kira_schema_status_t lim_st =
                check_decoded_limit(decoded_len, 1U, max_decoded_len, p->pos, field, res);
            if (lim_st != KIRA_SCHEMA_OK) {
                return lim_st;
            }
            p->pos++;
            decoded_len++;
            if (out != NULL && !sb_push_byte(out, (char)c)) {
                set_result(res, KIRA_SCHEMA_ERR_NOMEM, p->pos, field, "out of memory decoding string");
                return KIRA_SCHEMA_ERR_NOMEM;
            }
            continue;
        }

        /* Escape sequence */
        size_t esc_off = p->pos;
        p->pos++;
        if (p->pos >= p->len) {
            set_result(res, KIRA_SCHEMA_ERR_SYNTAX, esc_off, field,
                       "unterminated escape sequence in JSON string at offset %zu", esc_off);
            return KIRA_SCHEMA_ERR_SYNTAX;
        }
        char esc = p->src[p->pos++];
        char decoded = '\0';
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
                uint32_t cp = 0U;
                if (!parse_hex4(p, &cp)) {
                    set_result(res, KIRA_SCHEMA_ERR_SYNTAX, esc_off, field,
                               "invalid \\uXXXX unicode escape at offset %zu", esc_off);
                    return KIRA_SCHEMA_ERR_SYNTAX;
                }
                if (cp == 0U) {
                    set_result(res, KIRA_SCHEMA_ERR_SYNTAX, esc_off, field,
                               "embedded NUL (\\u0000) is not allowed in JSON string at offset %zu",
                               esc_off);
                    return KIRA_SCHEMA_ERR_SYNTAX;
                }
                if (cp >= 0xD800U && cp <= 0xDBFFU) {
                    /* High surrogate: must be followed by \uDC00..\uDFFF */
                    if (p->pos + 2U > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1U] != 'u') {
                        set_result(res, KIRA_SCHEMA_ERR_SYNTAX, esc_off, field,
                                   "unpaired UTF-16 high surrogate at offset %zu", esc_off);
                        return KIRA_SCHEMA_ERR_SYNTAX;
                    }
                    p->pos += 2U;
                    uint32_t low = 0U;
                    if (!parse_hex4(p, &low) || low < 0xDC00U || low > 0xDFFFU) {
                        set_result(res, KIRA_SCHEMA_ERR_SYNTAX, esc_off, field,
                                   "invalid UTF-16 low surrogate at offset %zu", esc_off);
                        return KIRA_SCHEMA_ERR_SYNTAX;
                    }
                    cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
                    set_result(res, KIRA_SCHEMA_ERR_SYNTAX, esc_off, field,
                               "unexpected unpaired UTF-16 low surrogate at offset %zu", esc_off);
                    return KIRA_SCHEMA_ERR_SYNTAX;
                }
                size_t utf8_bytes = utf8_encoded_len(cp);
                kira_schema_status_t lim_st =
                    check_decoded_limit(decoded_len, utf8_bytes, max_decoded_len, esc_off, field, res);
                if (lim_st != KIRA_SCHEMA_OK) {
                    return lim_st;
                }
                decoded_len += utf8_bytes;
                if (out != NULL && !sb_push_utf8(out, cp)) {
                    set_result(res, KIRA_SCHEMA_ERR_NOMEM, p->pos, field,
                               "out of memory decoding unicode escape");
                    return KIRA_SCHEMA_ERR_NOMEM;
                }
                continue;
            }
            default:
                set_result(res, KIRA_SCHEMA_ERR_SYNTAX, esc_off, field,
                           "invalid escape sequence '\\%c' in JSON string at offset %zu",
                           esc, esc_off);
                return KIRA_SCHEMA_ERR_SYNTAX;
        }
        kira_schema_status_t lim_st =
            check_decoded_limit(decoded_len, 1U, max_decoded_len, esc_off, field, res);
        if (lim_st != KIRA_SCHEMA_OK) {
            return lim_st;
        }
        decoded_len++;
        if (out != NULL && !sb_push_byte(out, decoded)) {
            set_result(res, KIRA_SCHEMA_ERR_NOMEM, p->pos, field, "out of memory decoding string");
            return KIRA_SCHEMA_ERR_NOMEM;
        }
    }

    set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
               "unterminated JSON string (reached end of input at offset %zu)", p->pos);
    return KIRA_SCHEMA_ERR_SYNTAX;
}

typedef struct {
    bool    is_float;
    bool    overflow;
    int64_t int_val;
} parsed_number_t;

/*
 * Parse a strict RFC 8259 JSON number.
 * Advances p->pos past the full number token on success.
 */
static kira_schema_status_t parse_json_number(json_parser_t *p,
                                              parsed_number_t *num,
                                              const char *field,
                                              kira_schema_result_t *res) {
    memset(num, 0, sizeof(*num));
    size_t start = p->pos;
    bool negative = false;

    if (p->pos < p->len && p->src[p->pos] == '-') {
        negative = true;
        p->pos++;
    }
    if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
        set_result(res, KIRA_SCHEMA_ERR_SYNTAX, start, field,
                   "malformed JSON number at offset %zu", start);
        return KIRA_SCHEMA_ERR_SYNTAX;
    }

    uint64_t acc = 0U;
    uint64_t limit = negative ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    bool overflow = false;

    if (p->src[p->pos] == '0') {
        p->pos++;
        if (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            set_result(res, KIRA_SCHEMA_ERR_SYNTAX, start, field,
                       "invalid leading zero in JSON number at offset %zu", start);
            return KIRA_SCHEMA_ERR_SYNTAX;
        }
    } else {
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            uint64_t digit = (uint64_t)(p->src[p->pos] - '0');
            if (!overflow) {
                if (acc > (limit - digit) / 10ULL) {
                    overflow = true;
                } else {
                    acc = acc * 10ULL + digit;
                }
            }
            p->pos++;
        }
    }

    /* Optional fraction */
    if (p->pos < p->len && p->src[p->pos] == '.') {
        num->is_float = true;
        p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            set_result(res, KIRA_SCHEMA_ERR_SYNTAX, start, field,
                       "malformed fractional JSON number at offset %zu", start);
            return KIRA_SCHEMA_ERR_SYNTAX;
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    /* Optional exponent */
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        num->is_float = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            set_result(res, KIRA_SCHEMA_ERR_SYNTAX, start, field,
                       "malformed exponent in JSON number at offset %zu", start);
            return KIRA_SCHEMA_ERR_SYNTAX;
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    /* Ensure token ends on a valid JSON delimiter or EOF */
    if (p->pos < p->len && !is_json_delim(p->src[p->pos])) {
        set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                   "unexpected character '%c' after JSON number at offset %zu",
                   p->src[p->pos], p->pos);
        return KIRA_SCHEMA_ERR_SYNTAX;
    }

    if (!num->is_float) {
        num->overflow = overflow;
        if (!overflow) {
            if (negative) {
                if (acc == ((uint64_t)INT64_MAX + 1ULL)) {
                    num->int_val = INT64_MIN;
                } else {
                    num->int_val = -(int64_t)acc;
                }
            } else {
                num->int_val = (int64_t)acc;
            }
        }
    }
    return KIRA_SCHEMA_OK;
}

static bool match_literal(json_parser_t *p, const char *lit, size_t lit_len) {
    if (p->pos + lit_len > p->len) {
        return false;
    }
    if (memcmp(p->src + p->pos, lit, lit_len) != 0) {
        return false;
    }
    if (p->pos + lit_len < p->len && !is_json_delim(p->src[p->pos + lit_len])) {
        return false;
    }
    p->pos += lit_len;
    return true;
}

/* Skip any syntactically valid JSON value (used only when schema->allow_unknown == true). */
static kira_schema_status_t skip_json_value(json_parser_t *p,
                                            unsigned depth,
                                            const char *field,
                                            kira_schema_result_t *res) {
    if (depth > KIRA_SCHEMA_MAX_SKIP_DEPTH) {
        set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                   "JSON nesting depth exceeded maximum (%u) at offset %zu",
                   KIRA_SCHEMA_MAX_SKIP_DEPTH, p->pos);
        return KIRA_SCHEMA_ERR_SYNTAX;
    }
    skip_ws(p);
    if (p->pos >= p->len) {
        set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                   "unexpected end of JSON input at offset %zu", p->pos);
        return KIRA_SCHEMA_ERR_SYNTAX;
    }
    char c = p->src[p->pos];
    if (c == '"') {
        return parse_json_string(p, NULL, 0U, field, res);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        parsed_number_t dummy;
        return parse_json_number(p, &dummy, field, res);
    }
    if (match_literal(p, "true", 4U) ||
        match_literal(p, "false", 5U) ||
        match_literal(p, "null", 4U)) {
        return KIRA_SCHEMA_OK;
    }
    if (c == '[') {
        p->pos++;
        skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ']') {
            p->pos++;
            return KIRA_SCHEMA_OK;
        }
        for (;;) {
            kira_schema_status_t st = skip_json_value(p, depth + 1U, field, res);
            if (st != KIRA_SCHEMA_OK) {
                return st;
            }
            skip_ws(p);
            if (p->pos >= p->len) {
                set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                           "unterminated JSON array at offset %zu", p->pos);
                return KIRA_SCHEMA_ERR_SYNTAX;
            }
            if (p->src[p->pos] == ']') {
                p->pos++;
                return KIRA_SCHEMA_OK;
            }
            if (p->src[p->pos] != ',') {
                set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                           "expected ',' or ']' in JSON array at offset %zu", p->pos);
                return KIRA_SCHEMA_ERR_SYNTAX;
            }
            p->pos++;
        }
    }
    if (c == '{') {
        p->pos++;
        skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == '}') {
            p->pos++;
            return KIRA_SCHEMA_OK;
        }
        for (;;) {
            skip_ws(p);
            kira_schema_status_t st = parse_json_string(p, NULL, 0U, field, res);
            if (st != KIRA_SCHEMA_OK) {
                return st;
            }
            skip_ws(p);
            if (p->pos >= p->len || p->src[p->pos] != ':') {
                set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                           "expected ':' in JSON object at offset %zu", p->pos);
                return KIRA_SCHEMA_ERR_SYNTAX;
            }
            p->pos++;
            st = skip_json_value(p, depth + 1U, field, res);
            if (st != KIRA_SCHEMA_OK) {
                return st;
            }
            skip_ws(p);
            if (p->pos >= p->len) {
                set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                           "unterminated JSON object at offset %zu", p->pos);
                return KIRA_SCHEMA_ERR_SYNTAX;
            }
            if (p->src[p->pos] == '}') {
                p->pos++;
                return KIRA_SCHEMA_OK;
            }
            if (p->src[p->pos] != ',') {
                set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
                           "expected ',' or '}' in JSON object at offset %zu", p->pos);
                return KIRA_SCHEMA_ERR_SYNTAX;
            }
            p->pos++;
        }
    }

    set_result(res, KIRA_SCHEMA_ERR_SYNTAX, p->pos, field,
               "unexpected token '%c' in JSON value at offset %zu", c, p->pos);
    return KIRA_SCHEMA_ERR_SYNTAX;
}

/* -------------------------------------------------------------------------
 * Core Schema Validation
 * ------------------------------------------------------------------------- */

static int find_param_index(const kira_schema_t *schema, const char *name) {
    for (size_t i = 0U; i < schema->param_count; i++) {
        if (strcmp(schema->params[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

kira_schema_status_t kira_schema_validate(const kira_schema_t *schema,
                                          const char *json,
                                          size_t json_len,
                                          kira_schema_values_t *values_out,
                                          kira_schema_result_t *result_out) {
    if (values_out != NULL) {
        memset(values_out, 0, sizeof(*values_out));
    }
    if (result_out != NULL) {
        memset(result_out, 0, sizeof(*result_out));
    }
    if (schema == NULL || json == NULL) {
        set_result(result_out, KIRA_SCHEMA_ERR_ARGS, 0U, NULL,
                   "schema and json input must be non-NULL");
        return KIRA_SCHEMA_ERR_ARGS;
    }

    kira_schema_status_t st = kira_schema_check(schema, result_out);
    if (st != KIRA_SCHEMA_OK) {
        return st;
    }

    /* Pre-populate value slots in schema order if caller wants extracted values */
    if (values_out != NULL) {
        values_out->count = schema->param_count;
        for (size_t i = 0U; i < schema->param_count; i++) {
            copy_cstr(values_out->entries[i].name,
                      sizeof(values_out->entries[i].name),
                      schema->params[i].name);
            values_out->entries[i].type = schema->params[i].type;
            values_out->entries[i].present = false;
        }
    }

    json_parser_t parser = { .src = json, .len = json_len, .pos = 0U };
    skip_ws(&parser);

    if (parser.pos >= parser.len) {
        set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, parser.pos, NULL,
                   "empty JSON input for tool '%s'; expected JSON object '{...}'",
                   tool_label(schema));
        return KIRA_SCHEMA_ERR_SYNTAX;
    }
    if (parser.src[parser.pos] != '{') {
        set_result(result_out, KIRA_SCHEMA_ERR_NOT_OBJECT, parser.pos, NULL,
                   "tool '%s' arguments must be a JSON object '{...}', got '%c' at offset %zu",
                   tool_label(schema), parser.src[parser.pos], parser.pos);
        return KIRA_SCHEMA_ERR_NOT_OBJECT;
    }
    parser.pos++; /* consume '{' */
    skip_ws(&parser);

    bool seen[KIRA_SCHEMA_MAX_PARAMS];
    memset(seen, 0, sizeof(seen));
    key_set_t unknown_keys = { .keys = NULL, .count = 0U, .cap = 0U };
    str_buf_t key_buf;
    str_buf_t val_buf;
    sb_init(&key_buf);
    sb_init(&val_buf);

    if (parser.pos < parser.len && parser.src[parser.pos] == '}') {
        parser.pos++; /* empty object {} */
    } else {
        for (;;) {
            skip_ws(&parser);
            size_t key_off = parser.pos;
            if (parser.pos >= parser.len || parser.src[parser.pos] != '"') {
                set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, key_off, NULL,
                           "expected quoted field name in JSON object at offset %zu", key_off);
                st = KIRA_SCHEMA_ERR_SYNTAX;
                goto fail;
            }

            key_buf.len = 0U;
            st = parse_json_string(&parser, &key_buf, 0U, NULL, result_out);
            if (st != KIRA_SCHEMA_OK) {
                goto fail;
            }

            skip_ws(&parser);
            if (parser.pos >= parser.len || parser.src[parser.pos] != ':') {
                set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, parser.pos, key_buf.data,
                           "expected ':' after field '%s' at offset %zu",
                           key_buf.data, parser.pos);
                st = KIRA_SCHEMA_ERR_SYNTAX;
                goto fail;
            }
            parser.pos++; /* consume ':' */
            skip_ws(&parser);

            int pidx = find_param_index(schema, key_buf.data);
            if (pidx < 0) {
                if (!schema->allow_unknown) {
                    set_result(result_out, KIRA_SCHEMA_ERR_UNKNOWN_FIELD, key_off, key_buf.data,
                               "unknown field '%s' is not allowed for tool '%s'",
                               key_buf.data, tool_label(schema));
                    st = KIRA_SCHEMA_ERR_UNKNOWN_FIELD;
                    goto fail;
                }
                if (ks_contains(&unknown_keys, key_buf.data)) {
                    set_result(result_out, KIRA_SCHEMA_ERR_DUPLICATE_KEY, key_off, key_buf.data,
                               "duplicate field '%s' in JSON arguments at offset %zu",
                               key_buf.data, key_off);
                    st = KIRA_SCHEMA_ERR_DUPLICATE_KEY;
                    goto fail;
                }
                if (unknown_keys.count >= KIRA_SCHEMA_MAX_UNKNOWN_KEYS) {
                    set_result(result_out, KIRA_SCHEMA_ERR_CAPACITY, key_off, key_buf.data,
                               "unknown field count exceeds maximum (%u) at field '%s'",
                               (unsigned)KIRA_SCHEMA_MAX_UNKNOWN_KEYS, key_buf.data);
                    st = KIRA_SCHEMA_ERR_CAPACITY;
                    goto fail;
                }
                if (!ks_add(&unknown_keys, key_buf.data, key_buf.len)) {
                    set_result(result_out, KIRA_SCHEMA_ERR_NOMEM, key_off, key_buf.data,
                               "out of memory tracking field '%s'", key_buf.data);
                    st = KIRA_SCHEMA_ERR_NOMEM;
                    goto fail;
                }
                st = skip_json_value(&parser, 0U, key_buf.data, result_out);
                if (st != KIRA_SCHEMA_OK) {
                    goto fail;
                }
            } else {
                const kira_schema_param_t *param = &schema->params[pidx];
                if (seen[pidx]) {
                    set_result(result_out, KIRA_SCHEMA_ERR_DUPLICATE_KEY, key_off, param->name,
                               "duplicate field '%s' in JSON arguments for tool '%s' at offset %zu",
                               param->name, tool_label(schema), key_off);
                    st = KIRA_SCHEMA_ERR_DUPLICATE_KEY;
                    goto fail;
                }
                seen[pidx] = true;

                size_t val_off = parser.pos;
                if (val_off >= parser.len) {
                    set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, val_off, param->name,
                               "unexpected end of JSON input while reading value for field '%s'",
                               param->name);
                    st = KIRA_SCHEMA_ERR_SYNTAX;
                    goto fail;
                }

                char vc = parser.src[val_off];

                /* Reject nested objects/arrays explicitly */
                if (vc == '{' || vc == '[') {
                    set_result(result_out, KIRA_SCHEMA_ERR_NESTED_UNSUPPORTED, val_off, param->name,
                               "field '%s' has nested %s value; flat JSON arguments only (expected %s)",
                               param->name,
                               (vc == '{') ? "object" : "array",
                               kira_schema_type_str(param->type));
                    st = KIRA_SCHEMA_ERR_NESTED_UNSUPPORTED;
                    goto fail;
                }

                /* Parse & validate according to actual JSON token vs expected schema type */
                if (vc == '"') {
                    val_buf.len = 0U;
                    size_t max_decoded = (param->type == KIRA_SCHEMA_STRING) ? param->max_len : 0U;
                    st = parse_json_string(&parser, &val_buf, max_decoded, param->name, result_out);
                    if (st != KIRA_SCHEMA_OK) {
                        goto fail;
                    }
                    if (param->type != KIRA_SCHEMA_STRING) {
                        set_result(result_out, KIRA_SCHEMA_ERR_TYPE_MISMATCH, val_off, param->name,
                                   "field '%s' expects %s, got string",
                                   param->name, kira_schema_type_str(param->type));
                        st = KIRA_SCHEMA_ERR_TYPE_MISMATCH;
                        goto fail;
                    }
                    if (param->min_len > 0U && val_buf.len < param->min_len) {
                        set_result(result_out, KIRA_SCHEMA_ERR_STRING_TOO_SHORT, val_off, param->name,
                                   "field '%s' length %zu is below minimum length %zu",
                                   param->name, val_buf.len, param->min_len);
                        st = KIRA_SCHEMA_ERR_STRING_TOO_SHORT;
                        goto fail;
                    }
                    if (param->max_len > 0U && val_buf.len > param->max_len) {
                        set_result(result_out, KIRA_SCHEMA_ERR_STRING_TOO_LONG, val_off, param->name,
                                   "field '%s' length %zu exceeds maximum length %zu",
                                   param->name, val_buf.len, param->max_len);
                        st = KIRA_SCHEMA_ERR_STRING_TOO_LONG;
                        goto fail;
                    }
                    if (values_out != NULL) {
                        char *dup = (char *)malloc(val_buf.len + 1U);
                        if (dup == NULL) {
                            set_result(result_out, KIRA_SCHEMA_ERR_NOMEM, val_off, param->name,
                                       "out of memory storing string value for field '%s'",
                                       param->name);
                            st = KIRA_SCHEMA_ERR_NOMEM;
                            goto fail;
                        }
                        memcpy(dup, val_buf.data, val_buf.len + 1U);
                        values_out->entries[pidx].present = true;
                        values_out->entries[pidx].v.str_val.data = dup;
                        values_out->entries[pidx].v.str_val.len = val_buf.len;
                    }
                } else if (vc == '-' || (vc >= '0' && vc <= '9')) {
                    parsed_number_t num;
                    st = parse_json_number(&parser, &num, param->name, result_out);
                    if (st != KIRA_SCHEMA_OK) {
                        goto fail;
                    }
                    if (param->type != KIRA_SCHEMA_INT) {
                        set_result(result_out, KIRA_SCHEMA_ERR_TYPE_MISMATCH, val_off, param->name,
                                   "field '%s' expects %s, got number",
                                   param->name, kira_schema_type_str(param->type));
                        st = KIRA_SCHEMA_ERR_TYPE_MISMATCH;
                        goto fail;
                    }
                    if (num.is_float) {
                        set_result(result_out, KIRA_SCHEMA_ERR_TYPE_MISMATCH, val_off, param->name,
                                   "field '%s' expects integer, got floating-point number",
                                   param->name);
                        st = KIRA_SCHEMA_ERR_TYPE_MISMATCH;
                        goto fail;
                    }
                    if (num.overflow) {
                        set_result(result_out, KIRA_SCHEMA_ERR_INT_OVERFLOW, val_off, param->name,
                                   "field '%s' integer value overflows 64-bit signed range",
                                   param->name);
                        st = KIRA_SCHEMA_ERR_INT_OVERFLOW;
                        goto fail;
                    }
                    if (param->has_min && num.int_val < param->min_val) {
                        set_result(result_out, KIRA_SCHEMA_ERR_INT_RANGE, val_off, param->name,
                                   "field '%s' value %" PRId64 " is below minimum %" PRId64,
                                   param->name, num.int_val, param->min_val);
                        st = KIRA_SCHEMA_ERR_INT_RANGE;
                        goto fail;
                    }
                    if (param->has_max && num.int_val > param->max_val) {
                        set_result(result_out, KIRA_SCHEMA_ERR_INT_RANGE, val_off, param->name,
                                   "field '%s' value %" PRId64 " exceeds maximum %" PRId64,
                                   param->name, num.int_val, param->max_val);
                        st = KIRA_SCHEMA_ERR_INT_RANGE;
                        goto fail;
                    }
                    if (values_out != NULL) {
                        values_out->entries[pidx].present = true;
                        values_out->entries[pidx].v.int_val = num.int_val;
                    }
                } else if (match_literal(&parser, "true", 4U)) {
                    if (param->type != KIRA_SCHEMA_BOOL) {
                        set_result(result_out, KIRA_SCHEMA_ERR_TYPE_MISMATCH, val_off, param->name,
                                   "field '%s' expects %s, got boolean",
                                   param->name, kira_schema_type_str(param->type));
                        st = KIRA_SCHEMA_ERR_TYPE_MISMATCH;
                        goto fail;
                    }
                    if (values_out != NULL) {
                        values_out->entries[pidx].present = true;
                        values_out->entries[pidx].v.bool_val = true;
                    }
                } else if (match_literal(&parser, "false", 5U)) {
                    if (param->type != KIRA_SCHEMA_BOOL) {
                        set_result(result_out, KIRA_SCHEMA_ERR_TYPE_MISMATCH, val_off, param->name,
                                   "field '%s' expects %s, got boolean",
                                   param->name, kira_schema_type_str(param->type));
                        st = KIRA_SCHEMA_ERR_TYPE_MISMATCH;
                        goto fail;
                    }
                    if (values_out != NULL) {
                        values_out->entries[pidx].present = true;
                        values_out->entries[pidx].v.bool_val = false;
                    }
                } else if (match_literal(&parser, "null", 4U)) {
                    set_result(result_out, KIRA_SCHEMA_ERR_TYPE_MISMATCH, val_off, param->name,
                               "field '%s' expects %s, got null",
                               param->name, kira_schema_type_str(param->type));
                    st = KIRA_SCHEMA_ERR_TYPE_MISMATCH;
                    goto fail;
                } else {
                    set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, val_off, param->name,
                               "invalid JSON value for field '%s' at offset %zu",
                               param->name, val_off);
                    st = KIRA_SCHEMA_ERR_SYNTAX;
                    goto fail;
                }
            }

            skip_ws(&parser);
            if (parser.pos >= parser.len) {
                set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, parser.pos, NULL,
                           "unterminated JSON object (missing '}') at offset %zu", parser.pos);
                st = KIRA_SCHEMA_ERR_SYNTAX;
                goto fail;
            }
            if (parser.src[parser.pos] == '}') {
                parser.pos++;
                break;
            }
            if (parser.src[parser.pos] != ',') {
                set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, parser.pos, NULL,
                           "expected ',' or '}' in JSON object at offset %zu", parser.pos);
                st = KIRA_SCHEMA_ERR_SYNTAX;
                goto fail;
            }
            parser.pos++; /* consume ',' */
            skip_ws(&parser);
            if (parser.pos < parser.len && parser.src[parser.pos] == '}') {
                set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, parser.pos, NULL,
                           "trailing comma before '}' in JSON object at offset %zu", parser.pos);
                st = KIRA_SCHEMA_ERR_SYNTAX;
                goto fail;
            }
        }
    }

    /* Ensure no trailing garbage after closing '}' */
    skip_ws(&parser);
    if (parser.pos != parser.len) {
        set_result(result_out, KIRA_SCHEMA_ERR_SYNTAX, parser.pos, NULL,
                   "unexpected trailing content '%c' after JSON object at offset %zu",
                   parser.src[parser.pos], parser.pos);
        st = KIRA_SCHEMA_ERR_SYNTAX;
        goto fail;
    }

    /* Enforce required parameters */
    for (size_t i = 0U; i < schema->param_count; i++) {
        if (schema->params[i].required && !seen[i]) {
            set_result(result_out, KIRA_SCHEMA_ERR_MISSING_REQUIRED, 0U, schema->params[i].name,
                       "missing required %s parameter '%s' for tool '%s'",
                       kira_schema_type_str(schema->params[i].type),
                       schema->params[i].name,
                       tool_label(schema));
            st = KIRA_SCHEMA_ERR_MISSING_REQUIRED;
            goto fail;
        }
    }

    sb_free(&key_buf);
    sb_free(&val_buf);
    ks_free(&unknown_keys);
    set_result(result_out, KIRA_SCHEMA_OK, 0U, NULL, "");
    return KIRA_SCHEMA_OK;

fail:
    sb_free(&key_buf);
    sb_free(&val_buf);
    ks_free(&unknown_keys);
    if (values_out != NULL) {
        kira_schema_values_free(values_out);
    }
    return st;
}

kira_schema_status_t kira_schema_validate_cstr(const kira_schema_t *schema,
                                               const char *json_cstr,
                                               kira_schema_values_t *values_out,
                                               kira_schema_result_t *result_out) {
    if (json_cstr == NULL) {
        if (values_out != NULL) {
            memset(values_out, 0, sizeof(*values_out));
        }
        set_result(result_out, KIRA_SCHEMA_ERR_ARGS, 0U, NULL, "json_cstr is NULL");
        return KIRA_SCHEMA_ERR_ARGS;
    }
    return kira_schema_validate(schema, json_cstr, strlen(json_cstr), values_out, result_out);
}

/* -------------------------------------------------------------------------
 * Validated Value Accessors & Cleanup
 * ------------------------------------------------------------------------- */

void kira_schema_values_free(kira_schema_values_t *values) {
    if (values == NULL) {
        return;
    }
    for (size_t i = 0U; i < values->count && i < KIRA_SCHEMA_MAX_PARAMS; i++) {
        if (values->entries[i].type == KIRA_SCHEMA_STRING &&
            values->entries[i].v.str_val.data != NULL) {
            free(values->entries[i].v.str_val.data);
            values->entries[i].v.str_val.data = NULL;
            values->entries[i].v.str_val.len = 0U;
        }
    }
    memset(values, 0, sizeof(*values));
}

static const kira_schema_value_t *find_value(const kira_schema_values_t *values,
                                             const char *name) {
    if (values == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0U; i < values->count && i < KIRA_SCHEMA_MAX_PARAMS; i++) {
        if (strcmp(values->entries[i].name, name) == 0) {
            return &values->entries[i];
        }
    }
    return NULL;
}

bool kira_schema_has_value(const kira_schema_values_t *values, const char *name) {
    const kira_schema_value_t *v = find_value(values, name);
    return (v != NULL && v->present);
}

bool kira_schema_get_string(const kira_schema_values_t *values,
                            const char *name,
                            const char **out_str,
                            size_t *out_len) {
    const kira_schema_value_t *v = find_value(values, name);
    if (v == NULL || !v->present || v->type != KIRA_SCHEMA_STRING) {
        return false;
    }
    if (out_str != NULL) {
        *out_str = v->v.str_val.data;
    }
    if (out_len != NULL) {
        *out_len = v->v.str_val.len;
    }
    return true;
}

bool kira_schema_get_int(const kira_schema_values_t *values,
                         const char *name,
                         int64_t *out_val) {
    const kira_schema_value_t *v = find_value(values, name);
    if (v == NULL || !v->present || v->type != KIRA_SCHEMA_INT) {
        return false;
    }
    if (out_val != NULL) {
        *out_val = v->v.int_val;
    }
    return true;
}

bool kira_schema_get_bool(const kira_schema_values_t *values,
                          const char *name,
                          bool *out_val) {
    const kira_schema_value_t *v = find_value(values, name);
    if (v == NULL || !v->present || v->type != KIRA_SCHEMA_BOOL) {
        return false;
    }
    if (out_val != NULL) {
        *out_val = v->v.bool_val;
    }
    return true;
}

/* -------------------------------------------------------------------------
 * GaaD 1-Choice Compile-Time Static Schema Span Detector (Study 34 A4)
 * ------------------------------------------------------------------------- */

static bool is_static_key_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '-' || c == '.';
}

static bool is_static_json_punct(char c) {
    return c == '{' || c == '}' || c == '[' || c == ']' || c == ':' || c == ',';
}

bool kira_schema_next_static_span(const char *schema_template,
                                  size_t offset,
                                  kira_schema_forced_span_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (schema_template == NULL || out == NULL) {
        return false;
    }

    size_t tpl_len = strlen(schema_template);
    if (offset >= tpl_len) {
        return false;
    }

    /* Explicitly refuse any dynamic/value slot marker immediately */
    if (schema_template[offset] == '$') {
        return false;
    }

    const size_t max_bytes = sizeof(out->bytes) - 1U;
    size_t pos = offset;
    size_t out_len = 0U;

    while (pos < tpl_len && out_len < max_bytes) {
        char c = schema_template[pos];

        /* Never cross into a dynamic/value slot */
        if (c == '$') {
            break;
        }

        if (is_static_json_punct(c)) {
            out->bytes[out_len++] = c;
            pos++;
            continue;
        }

        if (c == '"') {
            /* Case 1: Complete compile-time static JSON key "<ident>" followed by ':' */
            size_t scan = pos + 1U;
            while (scan < tpl_len &&
                   is_static_key_char((unsigned char)schema_template[scan])) {
                scan++;
            }
            if (scan > pos + 1U &&
                scan < tpl_len &&
                schema_template[scan] == '"' &&
                (scan + 1U) < tpl_len &&
                schema_template[scan + 1U] == ':') {
                size_t key_token_len = (scan - pos) + 1U;
                if (out_len + key_token_len > max_bytes) {
                    break;
                }
                memcpy(out->bytes + out_len, schema_template + pos, key_token_len);
                out_len += key_token_len;
                pos += key_token_len;
                continue;
            }

            /* Case 2: Quote framing immediately before ':', ',', '}', ']', or '$' */
            if (pos + 1U < tpl_len) {
                char next = schema_template[pos + 1U];
                if (next == ':' || next == ',' || next == '}' || next == ']' || next == '$') {
                    out->bytes[out_len++] = '"';
                    pos++;
                    continue;
                }
            } else if (out_len > 0U) {
                /* Case 3: Trailing opening quote in a framing prefix like "{\"" or ",\"" */
                char prev = out->bytes[out_len - 1U];
                if (prev == '{' || prev == ',' || prev == ':') {
                    out->bytes[out_len++] = '"';
                    pos++;
                    continue;
                }
            }

            /* Literal/untrusted string value — stop without skipping */
            break;
        }

        /* Any non-framing byte (literal value, untrusted data, whitespace) stops the span */
        break;
    }

    if (out_len == 0U) {
        out->bytes[0] = '\0';
        out->len = 0U;
        out->is_static_syntax = false;
        return false;
    }

    out->bytes[out_len] = '\0';
    out->len = out_len;
    out->is_static_syntax = true;
    return true;
}

/* -------------------------------------------------------------------------
 * E7 Pure-C11 Flat DFA Decode-Time Logit Bitmask Cache (RFC-W25-T4)
 * ------------------------------------------------------------------------- */

kira_schema_status_t kira_grammar_mask_init(kira_grammar_mask_cache_t *cache,
                                            uint32_t num_states,
                                            size_t vocab_size,
                                            uint32_t special_trigger_token_id) {
    if (cache == NULL) {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    memset(cache, 0, sizeof(*cache));

    if (num_states == 0U || vocab_size == 0U) {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (num_states > KIRA_GRAMMAR_MAX_STATES || vocab_size > KIRA_GRAMMAR_MAX_VOCAB) {
        return KIRA_SCHEMA_ERR_CAPACITY;
    }
    if ((size_t)special_trigger_token_id >= vocab_size) {
        return KIRA_SCHEMA_ERR_ARGS;
    }

    cache->num_states = num_states;
    cache->vocab_size = vocab_size;
    cache->special_trigger_token_id = special_trigger_token_id;
    cache->initialized = true;
    return KIRA_SCHEMA_OK;
}

kira_schema_status_t kira_grammar_mask_set_allowed(kira_grammar_mask_cache_t *cache,
                                                   uint32_t state,
                                                   uint32_t token_id) {
    if (cache == NULL || !cache->initialized) {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (cache->num_states == 0U || cache->num_states > KIRA_GRAMMAR_MAX_STATES ||
        cache->vocab_size == 0U || cache->vocab_size > KIRA_GRAMMAR_MAX_VOCAB) {
        return KIRA_SCHEMA_ERR_INVALID_SCHEMA;
    }
    if (state >= cache->num_states || (size_t)token_id >= cache->vocab_size) {
        return KIRA_SCHEMA_ERR_ARGS;
    }

    size_t word_idx = (size_t)token_id >> 6;
    uint32_t bit_idx = token_id & 63U;
    cache->allowed_bits[state][word_idx] |= (UINT64_C(1) << bit_idx);
    return KIRA_SCHEMA_OK;
}

kira_schema_status_t kira_grammar_mask_apply_logits(const kira_grammar_mask_cache_t *cache,
                                                    uint32_t state,
                                                    bool trigger_active,
                                                    float *logits,
                                                    size_t vocab_size) {
    if (cache == NULL || !cache->initialized || logits == NULL) {
        return KIRA_SCHEMA_ERR_ARGS;
    }
    if (cache->num_states == 0U || cache->num_states > KIRA_GRAMMAR_MAX_STATES ||
        cache->vocab_size == 0U || cache->vocab_size > KIRA_GRAMMAR_MAX_VOCAB) {
        return KIRA_SCHEMA_ERR_INVALID_SCHEMA;
    }
    if (state >= cache->num_states || vocab_size == 0U || vocab_size > cache->vocab_size) {
        return KIRA_SCHEMA_ERR_ARGS;
    }

    /* Zero-overhead passthrough when special trigger token is inactive */
    if (!trigger_active) {
        return KIRA_SCHEMA_OK;
    }

    const uint64_t *words = cache->allowed_bits[state];
    size_t full_words = vocab_size >> 6;

    for (size_t w = 0U; w < full_words; w++) {
        uint64_t allowed = words[w];
        if (allowed == UINT64_MAX) {
            continue;
        }
        size_t base = w << 6;
        if (allowed == 0U) {
            for (size_t b = 0U; b < 64U; b++) {
                logits[base + b] = -INFINITY;
            }
            continue;
        }
        uint64_t disallowed = ~allowed;
        for (size_t b = 0U; b < 64U; b++) {
            if ((disallowed & (UINT64_C(1) << b)) != 0U) {
                logits[base + b] = -INFINITY;
            }
        }
    }

    size_t rem_base = full_words << 6;
    if (rem_base < vocab_size) {
        uint64_t allowed = words[full_words];
        size_t rem = vocab_size - rem_base;
        for (size_t b = 0U; b < rem; b++) {
            if ((allowed & (UINT64_C(1) << b)) == 0U) {
                logits[rem_base + b] = -INFINITY;
            }
        }
    }

    return KIRA_SCHEMA_OK;
}

bool kira_grammar_mask_is_trigger(const kira_grammar_mask_cache_t *cache,
                                  uint32_t token_id) {
    if (cache == NULL || !cache->initialized) {
        return false;
    }
    return token_id == cache->special_trigger_token_id;
}
