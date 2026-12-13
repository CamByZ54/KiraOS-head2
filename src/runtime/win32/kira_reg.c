#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_reg.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef KIRA_REG_MAX_FILE_SIZE
#define KIRA_REG_MAX_FILE_SIZE (16U * 1024U * 1024U)
#endif

/* =========================================================================
 * Internal Utilities (Strict C11, Zero External Dependencies)
 * ========================================================================= */

static void reg_set_error(kira_reg_error_t *err, int code, size_t line, size_t col,
                          const char *msg) {
    if (!err) {
        return;
    }
    err->code = code;
    err->line = line;
    err->col = col;
    if (msg) {
        size_t n = strlen(msg);
        if (n >= sizeof(err->message)) {
            n = sizeof(err->message) - 1;
        }
        memcpy(err->message, msg, n);
        err->message[n] = '\0';
    } else {
        err->message[0] = '\0';
    }
}

static char *reg_strndup(const char *s, size_t n) {
    if ((!s && n > 0) || n == SIZE_MAX) {
        return NULL;
    }
    char *copy = (char *)malloc(n + 1);
    if (!copy) {
        return NULL;
    }
    if (n > 0) {
        memcpy(copy, s, n);
    }
    copy[n] = '\0';
    return copy;
}

static char *reg_strdup(const char *s) {
    if (!s) {
        return NULL;
    }
    return reg_strndup(s, strlen(s));
}

static int reg_tolower_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c + ('a' - 'A'));
    }
    return (int)c;
}

static int reg_strcasecmp(const char *a, const char *b) {
    if (a == b) {
        return 0;
    }
    if (!a) {
        return -1;
    }
    if (!b) {
        return 1;
    }
    while (*a && *b) {
        int ca = reg_tolower_ascii((unsigned char)*a);
        int cb = reg_tolower_ascii((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        a++;
        b++;
    }
    return reg_tolower_ascii((unsigned char)*a) - reg_tolower_ascii((unsigned char)*b);
}

static int reg_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = reg_tolower_ascii((unsigned char)a[i]);
        int cb = reg_tolower_ascii((unsigned char)b[i]);
        if (ca != cb || a[i] == '\0' || b[i] == '\0') {
            return ca - cb;
        }
    }
    return 0;
}

static int reg_hex_val(char c) {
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

/* Dynamic byte buffer for building strings and serialized output */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} reg_buf_t;

static void reg_buf_init(reg_buf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void reg_buf_free(reg_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static int reg_buf_reserve(reg_buf_t *b, size_t extra) {
    if (b->len >= SIZE_MAX || extra > SIZE_MAX - 1U - b->len) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t needed = b->len + extra + 1U;
    if (needed <= b->cap) {
        return KIRA_REG_OK;
    }
    size_t new_cap = b->cap ? b->cap : 64;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = needed;
            break;
        }
        new_cap *= 2;
    }
    char *next = (char *)realloc(b->data, new_cap);
    if (!next) {
        return KIRA_REG_ERR_NOMEM;
    }
    b->data = next;
    b->cap = new_cap;
    return KIRA_REG_OK;
}

static int reg_buf_push_char(reg_buf_t *b, char c) {
    int rc = reg_buf_reserve(b, 1);
    if (rc != KIRA_REG_OK) {
        return rc;
    }
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
    return KIRA_REG_OK;
}

static int reg_buf_push_mem(reg_buf_t *b, const char *s, size_t n) {
    int rc = reg_buf_reserve(b, n);
    if (rc != KIRA_REG_OK) {
        return rc;
    }
    if (n > 0) {
        memcpy(b->data + b->len, s, n);
        b->len += n;
    }
    b->data[b->len] = '\0';
    return KIRA_REG_OK;
}

static int reg_buf_push_str(reg_buf_t *b, const char *s) {
    return reg_buf_push_mem(b, s, strlen(s));
}

/* =========================================================================
 * Section / Value Storage Helpers
 * ========================================================================= */

static void reg_value_free(kira_reg_value_t *v) {
    if (!v) {
        return;
    }
    free(v->name);
    free(v->str_val);
    v->name = NULL;
    v->str_val = NULL;
    v->dword_val = 0;
}

static void reg_section_free(kira_reg_section_t *sec) {
    if (!sec) {
        return;
    }
    free(sec->path);
    for (size_t i = 0; i < sec->value_count; i++) {
        reg_value_free(&sec->values[i]);
    }
    free(sec->values);
    sec->path = NULL;
    sec->values = NULL;
    sec->value_count = 0;
    sec->value_cap = 0;
}

static const char *reg_normalize_value_name(const char *name) {
    if (!name || (name[0] == '@' && name[1] == '\0')) {
        return "";
    }
    return name;
}

/* Unescape Wine section path: collapses "\\" to "\" so logical paths use single backslashes. */
static char *reg_unescape_section_path(const char *raw, size_t len) {
    reg_buf_t buf;
    reg_buf_init(&buf);
    for (size_t i = 0; i < len; i++) {
        if (raw[i] == '\\' && i + 1 < len && raw[i + 1] == '\\') {
            if (reg_buf_push_char(&buf, '\\') != KIRA_REG_OK) {
                reg_buf_free(&buf);
                return NULL;
            }
            i++;
        } else {
            if (reg_buf_push_char(&buf, raw[i]) != KIRA_REG_OK) {
                reg_buf_free(&buf);
                return NULL;
            }
        }
    }
    if (!buf.data) {
        return reg_strdup("");
    }
    return buf.data;
}

static kira_reg_section_t *reg_find_section(const kira_reg_t *reg, const char *path) {
    if (!reg || !path) {
        return NULL;
    }
    for (size_t i = 0; i < reg->section_count; i++) {
        if (reg_strcasecmp(reg->sections[i].path, path) == 0) {
            return &reg->sections[i];
        }
    }
    return NULL;
}

static kira_reg_section_t *reg_get_or_create_section(kira_reg_t *reg, const char *path,
                                                     bool has_ts, int64_t ts) {
    kira_reg_section_t *existing = reg_find_section(reg, path);
    if (existing) {
        if (has_ts) {
            existing->has_timestamp = true;
            existing->timestamp = ts;
        }
        return existing;
    }

    if (reg->section_count == reg->section_cap) {
        if (reg->section_cap > (SIZE_MAX / sizeof(kira_reg_section_t)) / 2U) {
            return NULL;
        }
        size_t new_cap = reg->section_cap ? reg->section_cap * 2U : 8U;
        kira_reg_section_t *next = (kira_reg_section_t *)realloc(
            reg->sections, new_cap * sizeof(kira_reg_section_t));
        if (!next) {
            return NULL;
        }
        reg->sections = next;
        reg->section_cap = new_cap;
    }

    char *path_copy = reg_strdup(path);
    if (!path_copy) {
        return NULL;
    }

    kira_reg_section_t *sec = &reg->sections[reg->section_count++];
    memset(sec, 0, sizeof(*sec));
    sec->path = path_copy;
    sec->has_timestamp = has_ts;
    sec->timestamp = ts;
    return sec;
}

static kira_reg_value_t *reg_find_value(const kira_reg_section_t *sec, const char *name) {
    if (!sec) {
        return NULL;
    }
    const char *norm = reg_normalize_value_name(name);
    for (size_t i = 0; i < sec->value_count; i++) {
        if (reg_strcasecmp(sec->values[i].name, norm) == 0) {
            return &sec->values[i];
        }
    }
    return NULL;
}

static kira_reg_value_t *reg_get_or_create_value(kira_reg_section_t *sec, const char *name) {
    const char *norm = reg_normalize_value_name(name);
    kira_reg_value_t *existing = reg_find_value(sec, norm);
    if (existing) {
        return existing;
    }

    if (sec->value_count == sec->value_cap) {
        if (sec->value_cap > (SIZE_MAX / sizeof(kira_reg_value_t)) / 2U) {
            return NULL;
        }
        size_t new_cap = sec->value_cap ? sec->value_cap * 2U : 8U;
        kira_reg_value_t *next = (kira_reg_value_t *)realloc(
            sec->values, new_cap * sizeof(kira_reg_value_t));
        if (!next) {
            return NULL;
        }
        sec->values = next;
        sec->value_cap = new_cap;
    }

    char *name_copy = reg_strdup(norm);
    if (!name_copy) {
        return NULL;
    }

    kira_reg_value_t *val = &sec->values[sec->value_count++];
    memset(val, 0, sizeof(*val));
    val->name = name_copy;
    return val;
}

static int reg_section_set_raw(kira_reg_section_t *sec, const char *name, const char *raw_rhs) {
    char *copy = reg_strdup(raw_rhs);
    if (!copy) {
        return KIRA_REG_ERR_NOMEM;
    }
    kira_reg_value_t *v = reg_get_or_create_value(sec, name);
    if (!v) {
        free(copy);
        return KIRA_REG_ERR_NOMEM;
    }
    free(v->str_val);
    v->type = KIRA_REG_RAW;
    v->str_val = copy;
    v->dword_val = 0;
    return KIRA_REG_OK;
}

/* =========================================================================
 * Lifecycle
 * ========================================================================= */

void kira_reg_init(kira_reg_t *reg) {
    if (!reg) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
}

void kira_reg_free(kira_reg_t *reg) {
    if (!reg) {
        return;
    }
    free(reg->header);
    free(reg->arch);
    for (size_t i = 0; i < reg->section_count; i++) {
        reg_section_free(&reg->sections[i]);
    }
    free(reg->sections);
    memset(reg, 0, sizeof(*reg));
}

/* =========================================================================
 * Parser Implementation
 * ========================================================================= */

/* Parse a double-quoted string starting at s[*pos] == '"'.
 * Advances *pos past the closing '"'. Returns heap-allocated unescaped string.
 */
static int reg_parse_quoted_string(const char *s, size_t len, size_t *pos,
                                   size_t line, kira_reg_error_t *err,
                                   char **out_str) {
    if (*pos >= len || s[*pos] != '"') {
        reg_set_error(err, KIRA_REG_ERR_SYNTAX, line, *pos + 1, "expected '\"'");
        return KIRA_REG_ERR_SYNTAX;
    }
    (*pos)++; /* skip opening quote */

    reg_buf_t buf;
    reg_buf_init(&buf);

    while (*pos < len) {
        char c = s[*pos];
        if (c == '"') {
            (*pos)++; /* skip closing quote */
            if (!buf.data) {
                *out_str = reg_strdup("");
                if (!*out_str) {
                    reg_set_error(err, KIRA_REG_ERR_NOMEM, line, *pos + 1, "out of memory");
                    return KIRA_REG_ERR_NOMEM;
                }
            } else {
                *out_str = buf.data;
            }
            return KIRA_REG_OK;
        }
        if (c == '\\') {
            (*pos)++;
            if (*pos >= len) {
                reg_buf_free(&buf);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line, *pos + 1,
                              "unterminated escape sequence");
                return KIRA_REG_ERR_SYNTAX;
            }
            char esc = s[*pos];
            char decoded;
            switch (esc) {
                case '\\': decoded = '\\'; break;
                case '"':  decoded = '"';  break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'a':  decoded = '\a'; break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'v':  decoded = '\v'; break;
                case 'x': {
                    /* Optional hex escape \xHH */
                    if (len - *pos > 2U &&
                        reg_hex_val(s[*pos + 1]) >= 0 &&
                        reg_hex_val(s[*pos + 2]) >= 0) {
                        int hi = reg_hex_val(s[*pos + 1]);
                        int lo = reg_hex_val(s[*pos + 2]);
                        if (hi == 0 && lo == 0) {
                            reg_buf_free(&buf);
                            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line, *pos + 1,
                                          "embedded NUL escape in quoted string");
                            return KIRA_REG_ERR_SYNTAX;
                        }
                        decoded = (char)((hi << 4) | lo);
                        *pos += 2;
                    } else {
                        decoded = esc;
                    }
                    break;
                }
                default:
                    decoded = esc;
                    break;
            }
            int rc = reg_buf_push_char(&buf, decoded);
            if (rc != KIRA_REG_OK) {
                reg_buf_free(&buf);
                reg_set_error(err, rc, line, *pos + 1, "out of memory");
                return rc;
            }
            (*pos)++;
        } else {
            int rc = reg_buf_push_char(&buf, c);
            if (rc != KIRA_REG_OK) {
                reg_buf_free(&buf);
                reg_set_error(err, rc, line, *pos + 1, "out of memory");
                return rc;
            }
            (*pos)++;
        }
    }

    reg_buf_free(&buf);
    reg_set_error(err, KIRA_REG_ERR_SYNTAX, line, *pos + 1, "unterminated quoted string");
    return KIRA_REG_ERR_SYNTAX;
}

static void reg_skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t')) {
        (*pos)++;
    }
}

static size_t reg_trim_right(const char *s, size_t len) {
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r')) {
        len--;
    }
    return len;
}

/* Read one logical line (advancing *offset past \n). Handles \r\n and \n. */
static void reg_next_raw_line(const char *input, size_t len, size_t *offset,
                              const char **out_start, size_t *out_len) {
    size_t start = *offset;
    size_t cur = start;
    while (cur < len && input[cur] != '\n') {
        cur++;
    }
    size_t line_len = cur - start;
    if (line_len > 0 && input[start + line_len - 1] == '\r') {
        line_len--;
    }
    *out_start = input + start;
    *out_len = line_len;
    *offset = (cur < len) ? (cur + 1) : len;
}

static bool reg_is_valid_header(const char *line, size_t len) {
    if (len == 23 && reg_strncasecmp(line, "WINE REGISTRY Version 2", 23) == 0) {
        return true;
    }
    if (len == 36 && reg_strncasecmp(line, "Windows Registry Editor Version 5.00", 36) == 0) {
        return true;
    }
    if (len == 8 && reg_strncasecmp(line, "REGEDIT4", 8) == 0) {
        return true;
    }
    return false;
}

/*
 * Contract: kira_reg_parse
 *   requires:   reg != NULL; input != NULL when len > 0.
 *   ensures:    parses bounded Windows .reg text with NUL/length guards; returns 0
 *               on success or negative error code (populating *err if non-NULL).
 *   terminates: linear scan of input[0..len).
 *   effects:    mutates *reg and optional *err.
 */
int kira_reg_parse(kira_reg_t *reg, const char *input, size_t len, kira_reg_error_t *err) {
    if (!reg || (!input && len > 0)) {
        reg_set_error(err, KIRA_REG_ERR_ARGS, 0, 0, "invalid arguments");
        return KIRA_REG_ERR_ARGS;
    }
    if (err) {
        memset(err, 0, sizeof(*err));
    }

    /* Reset any previous content */
    kira_reg_free(reg);
    kira_reg_init(reg);

    /* Reject embedded NUL bytes to prevent C-string truncation/smuggling */
    if (len > 0 && memchr(input, '\0', len) != NULL) {
        reg_set_error(err, KIRA_REG_ERR_SYNTAX, 0, 0, "embedded NUL byte in registry input");
        return KIRA_REG_ERR_SYNTAX;
    }

    size_t offset = 0;
    /* Strip UTF-8 BOM if present */
    if (len >= 3 &&
        (unsigned char)input[0] == 0xEF &&
        (unsigned char)input[1] == 0xBB &&
        (unsigned char)input[2] == 0xBF) {
        offset = 3;
    }

    size_t line_no = 0;
    bool seen_header = false;
    kira_reg_section_t *current_sec = NULL;

    while (offset < len) {
        const char *raw_line = NULL;
        size_t raw_len = 0;
        reg_next_raw_line(input, len, &offset, &raw_line, &raw_len);
        line_no++;

        size_t pos = 0;
        reg_skip_ws(raw_line, raw_len, &pos);
        size_t trimmed_end = reg_trim_right(raw_line, raw_len);

        /* Blank line */
        if (pos >= trimmed_end) {
            continue;
        }

        const char *line = raw_line + pos;
        size_t l_len = trimmed_end - pos;

        /* Comments: ';' */
        if (line[0] == ';') {
            continue;
        }

        /* Wine directives: '#' (e.g. #arch=win64, #time=..., #link) */
        if (line[0] == '#') {
            if (l_len > 6 && reg_strncasecmp(line, "#arch=", 6) == 0) {
                char *arch_copy = reg_strndup(line + 6, l_len - 6);
                if (!arch_copy) {
                    reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                    kira_reg_free(reg);
                    return KIRA_REG_ERR_NOMEM;
                }
                free(reg->arch);
                reg->arch = arch_copy;
            }
            continue;
        }

        /* Header line (must precede sections if present, or may be omitted only if error?
         * Wine/Windows .reg files start with header; if first non-comment line is header, capture it.)
         */
        if (!seen_header && !current_sec && reg_is_valid_header(line, l_len)) {
            reg->header = reg_strndup(line, l_len);
            if (!reg->header) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            seen_header = true;
            continue;
        }

        /* Section header: [Section\\Key] or [-Section\\Key] with optional Wine timestamp */
        if (line[0] == '[') {
            const char *close = (l_len > 1U)
                                    ? (const char *)memchr(line + 1, ']', l_len - 1U)
                                    : NULL;
            if (!close) {
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 1,
                              "unterminated section header (missing ']')");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }

            const char *sec_start = line + 1;
            size_t sec_raw_len = (size_t)(close - sec_start);
            bool is_delete = false;
            if (sec_raw_len > 0 && sec_start[0] == '-') {
                is_delete = true;
                sec_start++;
                sec_raw_len--;
            }
            if (sec_raw_len == 0) {
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 2,
                              "empty section header");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }

            /* Check trailing text after ']' for optional Wine Unix timestamp */
            size_t after_pos = (size_t)((close + 1) - line);
            reg_skip_ws(line, l_len, &after_pos);
            bool has_ts = false;
            int64_t ts = 0;
            if (after_pos < l_len) {
                size_t ts_start = after_pos;
                bool neg = false;
                if (line[after_pos] == '-') {
                    neg = true;
                    after_pos++;
                }
                if (after_pos >= l_len || !isdigit((unsigned char)line[after_pos])) {
                    reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + ts_start + 1,
                                  "unexpected trailing characters after section header");
                    kira_reg_free(reg);
                    return KIRA_REG_ERR_SYNTAX;
                }
                uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
                uint64_t acc = 0;
                while (after_pos < l_len && isdigit((unsigned char)line[after_pos])) {
                    uint64_t digit = (uint64_t)(line[after_pos] - '0');
                    if (acc > (limit - digit) / 10ULL) {
                        reg_set_error(err, KIRA_REG_ERR_OVERFLOW, line_no, pos + ts_start + 1,
                                      "section timestamp overflow");
                        kira_reg_free(reg);
                        return KIRA_REG_ERR_OVERFLOW;
                    }
                    acc = acc * 10ULL + digit;
                    after_pos++;
                }
                reg_skip_ws(line, l_len, &after_pos);
                if (after_pos < l_len) {
                    reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + after_pos + 1,
                                  "unexpected trailing text after section timestamp");
                    kira_reg_free(reg);
                    return KIRA_REG_ERR_SYNTAX;
                }
                has_ts = true;
                if (neg) {
                    if (acc == (uint64_t)INT64_MAX + 1ULL) {
                        ts = INT64_MIN;
                    } else {
                        ts = -(int64_t)acc;
                    }
                } else {
                    ts = (int64_t)acc;
                }
            }

            char *unescaped_path = reg_unescape_section_path(sec_start, sec_raw_len);
            if (!unescaped_path) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }

            if (is_delete) {
                (void)kira_reg_delete_section(reg, unescaped_path);
                current_sec = NULL;
                free(unescaped_path);
                continue;
            }

            current_sec = reg_get_or_create_section(reg, unescaped_path, has_ts, ts);
            free(unescaped_path);
            if (!current_sec) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            continue;
        }

        /* Value assignment: must be inside a section */
        if (!current_sec) {
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 1,
                          "expected registry header or [Section] before value");
            kira_reg_free(reg);
            return KIRA_REG_ERR_SYNTAX;
        }

        /* Parse value name: either '@' or "QuotedName" */
        size_t lpos = 0;
        char *val_name = NULL;
        if (line[lpos] == '@') {
            val_name = reg_strdup("");
            if (!val_name) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            lpos++;
        } else if (line[lpos] == '"') {
            int rc = reg_parse_quoted_string(line, l_len, &lpos, line_no, err, &val_name);
            if (rc != KIRA_REG_OK) {
                kira_reg_free(reg);
                return rc;
            }
        } else {
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 1,
                          "expected quoted value name or '@'");
            kira_reg_free(reg);
            return KIRA_REG_ERR_SYNTAX;
        }

        reg_skip_ws(line, l_len, &lpos);
        if (lpos >= l_len || line[lpos] != '=') {
            free(val_name);
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                          "expected '=' after value name");
            kira_reg_free(reg);
            return KIRA_REG_ERR_SYNTAX;
        }
        lpos++; /* skip '=' */
        reg_skip_ws(line, l_len, &lpos);

        if (lpos >= l_len) {
            free(val_name);
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                          "missing value data after '='");
            kira_reg_free(reg);
            return KIRA_REG_ERR_SYNTAX;
        }

        /* Value deletion: "Name"=- */
        if (line[lpos] == '-' && lpos + 1 == l_len) {
            (void)kira_reg_delete_value(reg, current_sec->path, val_name);
            free(val_name);
            continue;
        }

        /* String value: "Name"="String" */
        if (line[lpos] == '"') {
            char *val_str = NULL;
            int rc = reg_parse_quoted_string(line, l_len, &lpos, line_no, err, &val_str);
            if (rc != KIRA_REG_OK) {
                free(val_name);
                kira_reg_free(reg);
                return rc;
            }
            reg_skip_ws(line, l_len, &lpos);
            if (lpos < l_len) {
                free(val_name);
                free(val_str);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                              "unexpected trailing characters after string value");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }
            kira_reg_value_t *v = reg_get_or_create_value(current_sec, val_name);
            free(val_name);
            if (!v) {
                free(val_str);
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            free(v->str_val);
            v->type = KIRA_REG_SZ;
            v->str_val = val_str;
            v->dword_val = 0;
            continue;
        }

        /* DWORD value: "Dpi"=dword:00000060 */
        if (l_len - lpos >= 6 && reg_strncasecmp(line + lpos, "dword:", 6) == 0) {
            lpos += 6;
            size_t hex_start = lpos;
            uint32_t dword_val = 0;
            size_t digits = 0;
            while (lpos < l_len) {
                int hv = reg_hex_val(line[lpos]);
                if (hv < 0) {
                    break;
                }
                digits++;
                if (digits > 8) {
                    free(val_name);
                    reg_set_error(err, KIRA_REG_ERR_OVERFLOW, line_no, pos + hex_start + 1,
                                  "dword hex value exceeds 32 bits (max 8 hex digits)");
                    kira_reg_free(reg);
                    return KIRA_REG_ERR_OVERFLOW;
                }
                dword_val = (dword_val << 4) | (uint32_t)hv;
                lpos++;
            }
            if (digits == 0) {
                free(val_name);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + hex_start + 1,
                              "expected hexadecimal digits after 'dword:'");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }
            reg_skip_ws(line, l_len, &lpos);
            if (lpos < l_len) {
                free(val_name);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                              "invalid trailing characters in dword value");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }
            kira_reg_value_t *v = reg_get_or_create_value(current_sec, val_name);
            free(val_name);
            if (!v) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            free(v->str_val);
            v->str_val = NULL;
            v->type = KIRA_REG_DWORD;
            v->dword_val = dword_val;
            continue;
        }

        /* Raw typed values: hex:..., hex(N):..., str(N):... (with '\' line continuations) */
        if ((l_len - lpos >= 4 && reg_strncasecmp(line + lpos, "hex:", 4) == 0) ||
            (l_len - lpos >= 4 && reg_strncasecmp(line + lpos, "hex(", 4) == 0) ||
            (l_len - lpos >= 4 && reg_strncasecmp(line + lpos, "str(", 4) == 0)) {
            reg_buf_t raw_buf;
            reg_buf_init(&raw_buf);

            const char *chunk = line + lpos;
            size_t chunk_len = l_len - lpos;
            for (;;) {
                bool cont = (chunk_len > 0 && chunk[chunk_len - 1] == '\\');
                int rc = reg_buf_push_mem(&raw_buf, chunk, chunk_len);
                if (rc != KIRA_REG_OK) {
                    reg_buf_free(&raw_buf);
                    free(val_name);
                    reg_set_error(err, rc, line_no, pos + 1, "out of memory");
                    kira_reg_free(reg);
                    return rc;
                }
                if (!cont || offset >= len) {
                    break;
                }
                rc = reg_buf_push_char(&raw_buf, '\n');
                if (rc != KIRA_REG_OK) {
                    reg_buf_free(&raw_buf);
                    free(val_name);
                    reg_set_error(err, rc, line_no, pos + 1, "out of memory");
                    kira_reg_free(reg);
                    return rc;
                }
                const char *next_line = NULL;
                size_t next_len = 0;
                reg_next_raw_line(input, len, &offset, &next_line, &next_len);
                line_no++;
                chunk = next_line;
                chunk_len = reg_trim_right(next_line, next_len);
            }

            int rc = reg_section_set_raw(current_sec, val_name,
                                         raw_buf.data ? raw_buf.data : "");
            reg_buf_free(&raw_buf);
            free(val_name);
            if (rc != KIRA_REG_OK) {
                reg_set_error(err, rc, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return rc;
            }
            continue;
        }

        free(val_name);
        reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                      "unsupported or malformed registry value syntax");
        kira_reg_free(reg);
        return KIRA_REG_ERR_SYNTAX;
    }

    if (!reg->header) {
        reg->header = reg_strdup("WINE REGISTRY Version 2");
        if (!reg->header) {
            reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, 0, "out of memory");
            kira_reg_free(reg);
            return KIRA_REG_ERR_NOMEM;
        }
    }

    return KIRA_REG_OK;
}

/*
 * Contract: kira_reg_parse_file
 *   requires:   reg != NULL && path != NULL && path[0] != '\0'.
 *   ensures:    opens regular file without following symlinks, reads up to
 *               KIRA_REG_MAX_FILE_SIZE without truncation, and parses into *reg.
 *   terminates: bounded by file size <= KIRA_REG_MAX_FILE_SIZE.
 *   effects:    reads filesystem via fd; mutates *reg and optional *err.
 */
int kira_reg_parse_file(kira_reg_t *reg, const char *path, kira_reg_error_t *err) {
    if (!reg || !path || path[0] == '\0') {
        reg_set_error(err, KIRA_REG_ERR_ARGS, 0, 0, "invalid arguments");
        return KIRA_REG_ERR_ARGS;
    }

    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno == ELOOP) {
            reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "refusing to follow symlink");
        } else {
            reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "failed to open file for reading");
        }
        return KIRA_REG_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "failed to stat file");
        return KIRA_REG_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "not a regular file");
        return KIRA_REG_ERR_IO;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)KIRA_REG_MAX_FILE_SIZE) {
        close(fd);
        reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "file exceeds maximum allowed size");
        return KIRA_REG_ERR_IO;
    }

    size_t expected = (size_t)st.st_size;
    char *buf = (char *)malloc(expected + 1);
    if (!buf) {
        close(fd);
        reg_set_error(err, KIRA_REG_ERR_NOMEM, 0, 0, "out of memory");
        return KIRA_REG_ERR_NOMEM;
    }

    size_t total = 0;
    while (total < expected) {
        ssize_t n = read(fd, buf + total, expected - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "failed to read file");
            return KIRA_REG_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    if (total != expected) {
        free(buf);
        reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "short read on registry file");
        return KIRA_REG_ERR_IO;
    }
    buf[total] = '\0';

    int rc = kira_reg_parse(reg, buf, total, err);
    free(buf);
    return rc;
}

/* =========================================================================
 * Query & Edit API
 * ========================================================================= */

int kira_reg_get_str(const kira_reg_t *reg, const char *section, const char *name,
                     const char **out_val) {
    if (!reg || !section || !out_val) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_find_section(reg, section);
    if (!sec) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    kira_reg_value_t *v = reg_find_value(sec, name);
    if (!v) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    if (v->type != KIRA_REG_SZ) {
        return KIRA_REG_ERR_TYPE;
    }
    *out_val = v->str_val ? v->str_val : "";
    return KIRA_REG_OK;
}

int kira_reg_set_str(kira_reg_t *reg, const char *section, const char *name,
                     const char *val) {
    if (!reg || !section || section[0] == '\0' || !val) {
        return KIRA_REG_ERR_ARGS;
    }
    char *val_copy = reg_strdup(val);
    if (!val_copy) {
        return KIRA_REG_ERR_NOMEM;
    }
    kira_reg_section_t *sec = reg_get_or_create_section(reg, section, false, 0);
    if (!sec) {
        free(val_copy);
        return KIRA_REG_ERR_NOMEM;
    }
    kira_reg_value_t *v = reg_get_or_create_value(sec, name);
    if (!v) {
        free(val_copy);
        return KIRA_REG_ERR_NOMEM;
    }
    free(v->str_val);
    v->type = KIRA_REG_SZ;
    v->str_val = val_copy;
    v->dword_val = 0;
    return KIRA_REG_OK;
}

int kira_reg_get_dword(const kira_reg_t *reg, const char *section, const char *name,
                       uint32_t *out_val) {
    if (!reg || !section || !out_val) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_find_section(reg, section);
    if (!sec) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    kira_reg_value_t *v = reg_find_value(sec, name);
    if (!v) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    if (v->type != KIRA_REG_DWORD) {
        return KIRA_REG_ERR_TYPE;
    }
    *out_val = v->dword_val;
    return KIRA_REG_OK;
}

int kira_reg_set_dword(kira_reg_t *reg, const char *section, const char *name,
                       uint32_t val) {
    if (!reg || !section || section[0] == '\0') {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_get_or_create_section(reg, section, false, 0);
    if (!sec) {
        return KIRA_REG_ERR_NOMEM;
    }
    kira_reg_value_t *v = reg_get_or_create_value(sec, name);
    if (!v) {
        return KIRA_REG_ERR_NOMEM;
    }
    free(v->str_val);
    v->str_val = NULL;
    v->type = KIRA_REG_DWORD;
    v->dword_val = val;
    return KIRA_REG_OK;
}

int kira_reg_get_type(const kira_reg_t *reg, const char *section, const char *name,
                      kira_reg_type_t *out_type) {
    if (!reg || !section || !out_type) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_find_section(reg, section);
    if (!sec) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    kira_reg_value_t *v = reg_find_value(sec, name);
    if (!v) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    *out_type = v->type;
    return KIRA_REG_OK;
}

int kira_reg_delete_value(kira_reg_t *reg, const char *section, const char *name) {
    if (!reg || !section) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_find_section(reg, section);
    if (!sec) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    const char *norm = reg_normalize_value_name(name);
    for (size_t i = 0; i < sec->value_count; i++) {
        if (reg_strcasecmp(sec->values[i].name, norm) == 0) {
            reg_value_free(&sec->values[i]);
            if (i + 1 < sec->value_count) {
                memmove(&sec->values[i], &sec->values[i + 1],
                        (sec->value_count - i - 1) * sizeof(kira_reg_value_t));
            }
            sec->value_count--;
            return KIRA_REG_OK;
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

int kira_reg_delete_section(kira_reg_t *reg, const char *section) {
    if (!reg || !section) {
        return KIRA_REG_ERR_ARGS;
    }
    for (size_t i = 0; i < reg->section_count; i++) {
        if (reg_strcasecmp(reg->sections[i].path, section) == 0) {
            reg_section_free(&reg->sections[i]);
            if (i + 1 < reg->section_count) {
                memmove(&reg->sections[i], &reg->sections[i + 1],
                        (reg->section_count - i - 1) * sizeof(kira_reg_section_t));
            }
            reg->section_count--;
            return KIRA_REG_OK;
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

bool kira_reg_has_section(const kira_reg_t *reg, const char *section) {
    return reg_find_section(reg, section) != NULL;
}

size_t kira_reg_section_count(const kira_reg_t *reg) {
    return reg ? reg->section_count : 0;
}

size_t kira_reg_value_count(const kira_reg_t *reg, const char *section) {
    kira_reg_section_t *sec = reg_find_section(reg, section);
    return sec ? sec->value_count : 0;
}

/* =========================================================================
 * Serialization
 * ========================================================================= */

static int reg_buf_push_escaped_section(reg_buf_t *b, const char *path) {
    for (const char *p = path; *p; p++) {
        if (*p == '\\') {
            int rc = reg_buf_push_mem(b, "\\\\", 2);
            if (rc != KIRA_REG_OK) {
                return rc;
            }
        } else {
            int rc = reg_buf_push_char(b, *p);
            if (rc != KIRA_REG_OK) {
                return rc;
            }
        }
    }
    return KIRA_REG_OK;
}

static int reg_buf_push_quoted(reg_buf_t *b, const char *s) {
    int rc = reg_buf_push_char(b, '"');
    if (rc != KIRA_REG_OK) {
        return rc;
    }
    for (const char *p = s; *p; p++) {
        switch (*p) {
            case '\\': rc = reg_buf_push_mem(b, "\\\\", 2); break;
            case '"':  rc = reg_buf_push_mem(b, "\\\"", 2); break;
            case '\n': rc = reg_buf_push_mem(b, "\\n", 2);  break;
            case '\r': rc = reg_buf_push_mem(b, "\\r", 2);  break;
            case '\t': rc = reg_buf_push_mem(b, "\\t", 2);  break;
            default:   rc = reg_buf_push_char(b, *p);       break;
        }
        if (rc != KIRA_REG_OK) {
            return rc;
        }
    }
    return reg_buf_push_char(b, '"');
}

int kira_reg_serialize(const kira_reg_t *reg, char **out_buf, size_t *out_len) {
    if (!reg || !out_buf) {
        return KIRA_REG_ERR_ARGS;
    }

    reg_buf_t b;
    reg_buf_init(&b);

    const char *hdr = (reg->header && reg->header[0] != '\0')
                          ? reg->header
                          : "WINE REGISTRY Version 2";
    int rc = reg_buf_push_str(&b, hdr);
    if (rc != KIRA_REG_OK) goto fail;
    rc = reg_buf_push_char(&b, '\n');
    if (rc != KIRA_REG_OK) goto fail;

    if (reg->arch && reg->arch[0] != '\0') {
        rc = reg_buf_push_str(&b, "\n#arch=");
        if (rc != KIRA_REG_OK) goto fail;
        rc = reg_buf_push_str(&b, reg->arch);
        if (rc != KIRA_REG_OK) goto fail;
        rc = reg_buf_push_char(&b, '\n');
        if (rc != KIRA_REG_OK) goto fail;
    }

    for (size_t i = 0; i < reg->section_count; i++) {
        const kira_reg_section_t *sec = &reg->sections[i];
        rc = reg_buf_push_str(&b, "\n[");
        if (rc != KIRA_REG_OK) goto fail;
        rc = reg_buf_push_escaped_section(&b, sec->path ? sec->path : "");
        if (rc != KIRA_REG_OK) goto fail;
        rc = reg_buf_push_char(&b, ']');
        if (rc != KIRA_REG_OK) goto fail;

        if (sec->has_timestamp) {
            char ts_buf[32];
            int n = snprintf(ts_buf, sizeof(ts_buf), " %lld", (long long)sec->timestamp);
            if (n < 0 || (size_t)n >= sizeof(ts_buf)) {
                rc = KIRA_REG_ERR_OVERFLOW;
                goto fail;
            }
            rc = reg_buf_push_mem(&b, ts_buf, (size_t)n);
            if (rc != KIRA_REG_OK) goto fail;
        }
        rc = reg_buf_push_char(&b, '\n');
        if (rc != KIRA_REG_OK) goto fail;

        for (size_t j = 0; j < sec->value_count; j++) {
            const kira_reg_value_t *v = &sec->values[j];
            if (!v->name || v->name[0] == '\0') {
                rc = reg_buf_push_char(&b, '@');
            } else {
                rc = reg_buf_push_quoted(&b, v->name);
            }
            if (rc != KIRA_REG_OK) goto fail;

            rc = reg_buf_push_char(&b, '=');
            if (rc != KIRA_REG_OK) goto fail;

            if (v->type == KIRA_REG_SZ) {
                rc = reg_buf_push_quoted(&b, v->str_val ? v->str_val : "");
            } else if (v->type == KIRA_REG_DWORD) {
                char dw_buf[24];
                int n = snprintf(dw_buf, sizeof(dw_buf), "dword:%08x",
                                 (unsigned int)v->dword_val);
                if (n < 0 || (size_t)n >= sizeof(dw_buf)) {
                    rc = KIRA_REG_ERR_OVERFLOW;
                    goto fail;
                }
                rc = reg_buf_push_mem(&b, dw_buf, (size_t)n);
            } else {
                rc = reg_buf_push_str(&b, v->str_val ? v->str_val : "");
            }
            if (rc != KIRA_REG_OK) goto fail;

            rc = reg_buf_push_char(&b, '\n');
            if (rc != KIRA_REG_OK) goto fail;
        }
    }

    *out_buf = b.data;
    if (out_len) {
        *out_len = b.len;
    }
    return KIRA_REG_OK;

fail:
    reg_buf_free(&b);
    return rc;
}

static void reg_fsync_parent_dir(const char *path) {
    const char *slash = strrchr(path, '/');
    char *dir_alloc = NULL;
    const char *dir_path = ".";

    if (slash) {
        if (slash == path) {
            dir_path = "/";
        } else {
            size_t dir_len = (size_t)(slash - path);
            dir_alloc = (char *)malloc(dir_len + 1);
            if (!dir_alloc) {
                return;
            }
            memcpy(dir_alloc, path, dir_len);
            dir_alloc[dir_len] = '\0';
            dir_path = dir_alloc;
        }
    }

    int dir_fd;
    do {
        dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } while (dir_fd < 0 && errno == EINTR);
    if (dir_fd >= 0) {
        int rc;
        do {
            rc = fsync(dir_fd);
        } while (rc != 0 && errno == EINTR);
        (void)rc;
        close(dir_fd);
    }

    free(dir_alloc);
}

int kira_reg_write_file(const kira_reg_t *reg, const char *path) {
    static _Atomic unsigned long g_reg_tmp_seq = 0;

    if (!reg || !path || path[0] == '\0') {
        return KIRA_REG_ERR_ARGS;
    }

    /* Reject pre-existing symlinks (including dangling) and non-regular files */
    struct stat lst;
    if (lstat(path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
            return KIRA_REG_ERR_IO;
        }
    } else if (errno != ENOENT) {
        return KIRA_REG_ERR_IO;
    }

    char *buf = NULL;
    size_t len = 0;
    int rc = kira_reg_serialize(reg, &buf, &len);
    if (rc != KIRA_REG_OK) {
        return rc;
    }

    size_t path_len = strlen(path);
    if (path_len > SIZE_MAX - 64U) {
        free(buf);
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t tmp_cap = path_len + 64U;
    char *tmp_path = (char *)malloc(tmp_cap);
    if (!tmp_path) {
        free(buf);
        return KIRA_REG_ERR_NOMEM;
    }

    int fd = -1;
    unsigned long pid = (unsigned long)getpid();
    for (int attempt = 0; attempt < 16; attempt++) {
        unsigned long seq = atomic_fetch_add_explicit(&g_reg_tmp_seq, 1UL, memory_order_relaxed);
        int n = snprintf(tmp_path, tmp_cap, "%s.tmp.%lu.%lu", path, pid, seq);
        if (n < 0 || (size_t)n >= tmp_cap) {
            free(tmp_path);
            free(buf);
            return KIRA_REG_ERR_IO;
        }
        do {
            fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      (mode_t)0600);
        } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            free(tmp_path);
            free(buf);
            return KIRA_REG_ERR_IO;
        }
    }
    if (fd < 0) {
        free(tmp_path);
        free(buf);
        return KIRA_REG_ERR_IO;
    }

    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            goto fail_fd;
        }
        if (n == 0) {
            goto fail_fd;
        }
        written += (size_t)n;
    }

    while (fsync(fd) != 0) {
        if (errno == EINTR) {
            continue;
        }
        goto fail_fd;
    }

    if (close(fd) != 0) {
        fd = -1;
        goto fail_tmp;
    }
    fd = -1;

    if (rename(tmp_path, path) != 0) {
        goto fail_tmp;
    }

    reg_fsync_parent_dir(path);

    free(tmp_path);
    free(buf);
    return KIRA_REG_OK;

fail_fd:
    if (fd >= 0) {
        close(fd);
    }
fail_tmp:
    unlink(tmp_path);
    free(tmp_path);
    free(buf);
    return KIRA_REG_ERR_IO;
}

/* =========================================================================
 * Error Descriptions
 * ========================================================================= */

const char *kira_reg_strerror(int code) {
    switch (code) {
        case KIRA_REG_OK:            return "ok";
        case KIRA_REG_ERR_ARGS:      return "invalid arguments";
        case KIRA_REG_ERR_NOMEM:     return "out of memory";
        case KIRA_REG_ERR_SYNTAX:    return "syntax error";
        case KIRA_REG_ERR_NOT_FOUND: return "section or value not found";
        case KIRA_REG_ERR_TYPE:      return "value type mismatch";
        case KIRA_REG_ERR_IO:        return "I/O error";
        case KIRA_REG_ERR_OVERFLOW:  return "numeric overflow";
        default:                     return "unknown error";
    }
}

uint32_t kira_hive_crc32c(const void *data, size_t len) {
    if (!data || len == 0u) {
        return 0u;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; ++i) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

void kira_hive_init(kira_hive_kv_t *hive) {
    if (!hive) return;
    memset(hive, 0, sizeof(*hive));
    hive->super[0].epoch = 1u;
    hive->super[0].crc32c = kira_hive_crc32c(&hive->super[0], offsetof(kira_hive_super_t, crc32c));
}

/*
 * Contract: kira_hive_write_cell
 *   requires:   hive != NULL && val != NULL && key_hash != 0 && 0 < val_len <= KIRA_HIVE_ARENA_BYTES.
 *   ensures:    verifies active superblock CRC32C and arena/cell bounds without overflow,
 *               commits cell atomically via odd/even serial and flipped superblock.
 *   terminates: O(1) cell append (CRC32C over fixed superblock header).
 *   effects:    mutates *hive only; zero heap allocation.
 */
int kira_hive_write_cell(kira_hive_kv_t *hive, uint32_t key_hash, const void *val, uint32_t val_len) {
    if (!hive || !val || key_hash == 0u || val_len == 0u || val_len > KIRA_HIVE_ARENA_BYTES) {
        return KIRA_REG_ERR_ARGS;
    }
    if (hive->active_super > 1u) {
        return KIRA_REG_ERR_ARGS;
    }
    const kira_hive_super_t *cur = &hive->super[hive->active_super];
    if (cur->crc32c != kira_hive_crc32c(cur, offsetof(kira_hive_super_t, crc32c))) {
        return KIRA_REG_ERR_IO;
    }
    uint32_t used = cur->used_bytes;
    if (used > KIRA_HIVE_ARENA_BYTES || val_len > KIRA_HIVE_ARENA_BYTES - used) {
        return KIRA_REG_ERR_NOMEM;
    }
    if (hive->cell_count >= KIRA_HIVE_MAX_CELLS) {
        return KIRA_REG_ERR_NOMEM;
    }
    uint32_t idx = hive->cell_count++;
    kira_hive_cell_t *cell = &hive->cells[idx];
    cell->serial += 1u; /* odd = write in progress */
    memcpy(hive->arena + used, val, val_len);
    cell->offset = used;
    cell->len = val_len;
    cell->key_hash = key_hash;
    cell->serial += 1u; /* even = committed */

    uint32_t next_slot = (hive->active_super ^ 1u) & 1u;
    hive->super[next_slot].epoch = cur->epoch + 1u;
    hive->super[next_slot].used_bytes = used + val_len;
    hive->super[next_slot].crc32c = kira_hive_crc32c(&hive->super[next_slot], offsetof(kira_hive_super_t, crc32c));
    hive->active_super = next_slot;
    return KIRA_REG_OK;
}

/*
 * Contract: kira_hive_read_serial
 *   requires:   hive != NULL && out_buf != NULL && out_len != NULL && key_hash != 0.
 *   ensures:    validates superblock CRC32C, cell_count <= KIRA_HIVE_MAX_CELLS, even serial,
 *               and overflow-safe arena bounds before copying into out_buf[0..cap).
 *   terminates: bounded by cell_count <= KIRA_HIVE_MAX_CELLS.
 *   effects:    writes *out_buf and *out_len only; zero heap allocation.
 */
int kira_hive_read_serial(const kira_hive_kv_t *hive, uint32_t key_hash, void *out_buf, uint32_t cap, uint32_t *out_len) {
    if (!hive || !out_buf || !out_len || key_hash == 0u) {
        return KIRA_REG_ERR_ARGS;
    }
    if (hive->active_super > 1u || hive->cell_count > KIRA_HIVE_MAX_CELLS) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    const kira_hive_super_t *cur = &hive->super[hive->active_super];
    if (cur->crc32c != kira_hive_crc32c(cur, offsetof(kira_hive_super_t, crc32c))) {
        return KIRA_REG_ERR_IO;
    }
    for (uint32_t i = hive->cell_count; i > 0u; --i) {
        const kira_hive_cell_t *c = &hive->cells[i - 1u];
        if (c->key_hash == key_hash) {
            if ((c->serial & 1u) != 0u) return KIRA_REG_ERR_IO;
            if (c->offset > KIRA_HIVE_ARENA_BYTES || c->len > KIRA_HIVE_ARENA_BYTES - c->offset || c->len > cap) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            memcpy(out_buf, hive->arena + c->offset, c->len);
            *out_len = c->len;
            return KIRA_REG_OK;
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

int kira_sealed_hive_selftest(void) {
    kira_hive_kv_t hive;
    kira_hive_init(&hive);
    const char msg[] = "KiraHiveOK";
    char out[32];
    uint32_t out_len = 0u;
    if (kira_hive_write_cell(&hive, 0xABCD1234u, msg, (uint32_t)sizeof(msg)) != KIRA_REG_OK) {
        return -1;
    }
    if (kira_hive_read_serial(&hive, 0xABCD1234u, out, (uint32_t)sizeof(out), &out_len) != KIRA_REG_OK ||
        out_len != (uint32_t)sizeof(msg) || memcmp(out, msg, sizeof(msg)) != 0) {
        return -2;
    }
    /* Corrupt active superblock CRC check */
    uint32_t check = kira_hive_crc32c(&hive.super[hive.active_super], offsetof(kira_hive_super_t, crc32c));
    if (check != hive.super[hive.active_super].crc32c) {
        return -3;
    }
    return 0;
}
