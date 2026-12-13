#include "kira_udev_rules.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/*
 * KiraOS v2.3.0 Zero-Systemd udev-Compatible Device Rule Parser & Matcher
 * Pure C11 implementation with zero heap allocations.
 */

static int kira_udev_copy_str(char *dst, size_t dst_size,
                              const char *src, size_t src_len)
{
    if (dst == NULL || dst_size == 0U || src == NULL) {
        return KIRA_UDEV_ERR_ARGS;
    }
    if (src_len >= dst_size) {
        return KIRA_UDEV_ERR_OVERFLOW;
    }
    if (src_len > 0U) {
        memcpy(dst, src, src_len);
    }
    dst[src_len] = '\0';
    return KIRA_UDEV_OK;
}

static bool kira_udev_is_key_char(unsigned char c)
{
    return isalnum(c) || c == '_';
}

static bool kira_udev_is_attr_char(unsigned char c)
{
    return isalnum(c) || c == '_' || c == '-' || c == '.' || c == '/';
}

static bool kira_udev_has_ctrl_chars(const char *s, size_t len)
{
    for (size_t i = 0U; i < len; ++i) {
        unsigned char uc = (unsigned char)s[i];
        if (uc < 0x20U || uc == 0x7FU) {
            return true;
        }
    }
    return false;
}

static bool kira_udev_has_dotdot(const char *s, size_t len)
{
    for (size_t i = 0U; i + 1U < len; ++i) {
        if (s[i] == '.' && s[i + 1U] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Validate a non-empty field value (SYMLINK item, ATTRS/ATTR name, OWNER, GROUP):
 * rejects leading '/', any '..' sequence, and ASCII control chars (< 0x20 or 0x7F).
 */
static bool kira_udev_is_safe_field(const char *s, size_t len)
{
    if (s == NULL || len == 0U) {
        return false;
    }
    if (s[0] == '/') {
        return false;
    }
    if (kira_udev_has_ctrl_chars(s, len) || kira_udev_has_dotdot(s, len)) {
        return false;
    }
    return true;
}

static bool kira_udev_validate_symlinks(const char *value)
{
    size_t total_len;
    const char *p;

    if (value == NULL) {
        return false;
    }
    total_len = strlen(value);
    if (total_len == 0U) {
        return true;
    }
    if (kira_udev_has_ctrl_chars(value, total_len)) {
        return false;
    }

    p = value;
    while (*p != '\0') {
        const char *start;
        size_t len;

        while (*p == ' ') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        start = p;
        while (*p != '\0' && *p != ' ') {
            ++p;
        }
        len = (size_t)(p - start);
        if (!kira_udev_is_safe_field(start, len)) {
            return false;
        }
    }
    return true;
}

void kira_udev_ruleset_init(kira_udev_ruleset_t *ruleset)
{
    if (ruleset == NULL) {
        return;
    }
    memset(ruleset, 0, sizeof(*ruleset));
}

void kira_udev_dev_props_init(kira_udev_dev_props_t *props)
{
    if (props == NULL) {
        return;
    }
    memset(props, 0, sizeof(*props));
}

int kira_udev_dev_props_set(kira_udev_dev_props_t *props,
                            const char *key,
                            const char *value)
{
    size_t i;
    size_t klen;
    size_t vlen;

    if (props == NULL || key == NULL || value == NULL || key[0] == '\0') {
        return KIRA_UDEV_ERR_ARGS;
    }

    klen = strlen(key);
    vlen = strlen(value);
    if (klen >= sizeof(props->props[0].key) ||
        vlen >= sizeof(props->props[0].value)) {
        return KIRA_UDEV_ERR_OVERFLOW;
    }

    for (i = 0U; i < props->prop_count; ++i) {
        if (strcmp(props->props[i].key, key) == 0) {
            memcpy(props->props[i].value, value, vlen + 1U);
            return KIRA_UDEV_OK;
        }
    }

    if (props->prop_count >= KIRA_UDEV_MAX_PROPS) {
        return KIRA_UDEV_ERR_OVERFLOW;
    }

    memcpy(props->props[props->prop_count].key, key, klen + 1U);
    memcpy(props->props[props->prop_count].value, value, vlen + 1U);
    props->prop_count++;
    return KIRA_UDEV_OK;
}

const char *kira_udev_dev_props_get(const kira_udev_dev_props_t *props,
                                    const char *key)
{
    size_t i;

    if (props == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0U; i < props->prop_count; ++i) {
        if (strcmp(props->props[i].key, key) == 0) {
            return props->props[i].value;
        }
    }
    return NULL;
}

bool kira_udev_glob_match(const char *pattern, const char *text)
{
    const char *p = pattern;
    const char *t = text;
    const char *star_p = NULL;
    const char *star_t = NULL;

    if (pattern == NULL || text == NULL) {
        return false;
    }

    while (*t != '\0') {
        if (*p == '*') {
            star_p = p++;
            star_t = t;
        } else if (*p == '?' || *p == *t) {
            ++p;
            ++t;
        } else if (star_p != NULL) {
            p = star_p + 1;
            t = ++star_t;
        } else {
            return false;
        }
    }

    while (*p == '*') {
        ++p;
    }

    return *p == '\0';
}

int kira_udev_parse_octal_mode(const char *mode_str, uint32_t *out_mode)
{
    uint32_t val = 0U;
    size_t digits = 0U;
    const char *p;

    if (mode_str == NULL || out_mode == NULL || mode_str[0] == '\0') {
        return KIRA_UDEV_ERR_INVALID_MODE;
    }

    p = mode_str;
    while (*p != '\0') {
        if (*p < '0' || *p > '7') {
            return KIRA_UDEV_ERR_INVALID_MODE;
        }
        val = (val << 3U) | (uint32_t)(*p - '0');
        digits++;
        if (digits > 4U || val > 0777U) {
            return KIRA_UDEV_ERR_INVALID_MODE;
        }
        ++p;
    }

    *out_mode = val;
    return KIRA_UDEV_OK;
}

static const char *kira_udev_skip_ws(const char *p)
{
    while (*p != '\0' && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        ++p;
    }
    return p;
}

int kira_udev_parse_line(kira_udev_ruleset_t *ruleset,
                         const char *line,
                         uint32_t line_number)
{
    const char *p;
    kira_udev_rule_t rule;

    if (ruleset == NULL || line == NULL) {
        return KIRA_UDEV_ERR_ARGS;
    }

    ruleset->lines_parsed++;
    p = kira_udev_skip_ws(line);

    if (*p == '\0') {
        return KIRA_UDEV_OK;
    }
    if (*p == '#') {
        ruleset->comments_skipped++;
        return KIRA_UDEV_OK;
    }

    if (ruleset->rule_count >= KIRA_UDEV_MAX_RULES) {
        return KIRA_UDEV_ERR_OVERFLOW;
    }

    memset(&rule, 0, sizeof(rule));
    rule.line_number = line_number;

    while (*p != '\0') {
        kira_udev_token_t tok;
        const char *key_start;
        size_t key_len;
        size_t val_len = 0U;
        int rc;

        p = kira_udev_skip_ws(p);
        if (*p == '\0' || *p == '#') {
            break;
        }

        if (rule.token_count >= KIRA_UDEV_MAX_TOKENS) {
            return KIRA_UDEV_ERR_OVERFLOW;
        }

        memset(&tok, 0, sizeof(tok));

        /* Parse key identifier */
        key_start = p;
        while (*p != '\0' && kira_udev_is_key_char((unsigned char)*p)) {
            ++p;
        }
        key_len = (size_t)(p - key_start);
        if (key_len == 0U) {
            return KIRA_UDEV_ERR_SYNTAX;
        }
        rc = kira_udev_copy_str(tok.key, sizeof(tok.key), key_start, key_len);
        if (rc != KIRA_UDEV_OK) {
            return rc;
        }

        /* Optional {attr} parameter (e.g., ATTRS{idVendor}, ENV{ID_INPUT}) */
        if (*p == '{') {
            const char *attr_start;
            size_t attr_len;

            ++p;
            attr_start = p;
            while (*p != '\0' && *p != '}') {
                if (!kira_udev_is_attr_char((unsigned char)*p)) {
                    return KIRA_UDEV_ERR_SYNTAX;
                }
                ++p;
            }
            if (*p != '}') {
                return KIRA_UDEV_ERR_SYNTAX;
            }
            attr_len = (size_t)(p - attr_start);
            if (attr_len == 0U) {
                return KIRA_UDEV_ERR_SYNTAX;
            }
            if (!kira_udev_is_safe_field(attr_start, attr_len)) {
                return KIRA_UDEV_ERR_SYNTAX;
            }
            rc = kira_udev_copy_str(tok.attr, sizeof(tok.attr),
                                    attr_start, attr_len);
            if (rc != KIRA_UDEV_OK) {
                return rc;
            }
            tok.has_attr = true;
            ++p; /* consume '}' */
        }

        p = kira_udev_skip_ws(p);

        /* Parse operator: ==, !=, +=, :=, = */
        if (p[0] == '=' && p[1] == '=') {
            tok.op = KIRA_UDEV_OP_MATCH;
            p += 2;
        } else if (p[0] == '!' && p[1] == '=') {
            tok.op = KIRA_UDEV_OP_NOMATCH;
            p += 2;
        } else if (p[0] == '+' && p[1] == '=') {
            tok.op = KIRA_UDEV_OP_ADD;
            p += 2;
        } else if (p[0] == ':' && p[1] == '=') {
            tok.op = KIRA_UDEV_OP_ASSIGN_FINAL;
            p += 2;
        } else if (p[0] == '=') {
            tok.op = KIRA_UDEV_OP_ASSIGN;
            p += 1;
        } else {
            return KIRA_UDEV_ERR_SYNTAX;
        }

        p = kira_udev_skip_ws(p);

        /* Parse double-quoted value */
        if (*p != '"') {
            return KIRA_UDEV_ERR_SYNTAX;
        }
        ++p; /* consume opening '"' */

        while (*p != '\0' && *p != '"') {
            char c = *p;
            if (c == '\\') {
                ++p;
                if (*p == '\0') {
                    return KIRA_UDEV_ERR_SYNTAX;
                }
                c = *p;
            }
            if (val_len + 1U >= sizeof(tok.value)) {
                return KIRA_UDEV_ERR_OVERFLOW;
            }
            tok.value[val_len++] = c;
            ++p;
        }

        if (*p != '"') {
            return KIRA_UDEV_ERR_SYNTAX;
        }
        tok.value[val_len] = '\0';
        ++p; /* consume closing '"' */

        /* Security validation on sensitive keys/values */
        if (strcmp(tok.key, "ATTRS") == 0 || strcmp(tok.key, "ATTR") == 0) {
            if (val_len > 0U && !kira_udev_is_safe_field(tok.value, val_len)) {
                return KIRA_UDEV_ERR_SYNTAX;
            }
        } else if (tok.op == KIRA_UDEV_OP_ASSIGN ||
                   tok.op == KIRA_UDEV_OP_ADD ||
                   tok.op == KIRA_UDEV_OP_ASSIGN_FINAL) {
            if (strcmp(tok.key, "MODE") == 0) {
                uint32_t dummy_mode = 0U;
                rc = kira_udev_parse_octal_mode(tok.value, &dummy_mode);
                if (rc != KIRA_UDEV_OK) {
                    return rc;
                }
            } else if (strcmp(tok.key, "SYMLINK") == 0) {
                if (!kira_udev_validate_symlinks(tok.value)) {
                    return KIRA_UDEV_ERR_SYNTAX;
                }
            } else if (strcmp(tok.key, "OWNER") == 0 ||
                       strcmp(tok.key, "GROUP") == 0) {
                if (!kira_udev_is_safe_field(tok.value, val_len)) {
                    return KIRA_UDEV_ERR_SYNTAX;
                }
            }
        }

        rule.tokens[rule.token_count++] = tok;

        p = kira_udev_skip_ws(p);
        if (*p == ',') {
            ++p;
            p = kira_udev_skip_ws(p);
            if (*p == '\0' || *p == '#') {
                /* Trailing comma before EOL or comment is allowed in udev */
                break;
            }
        } else if (*p == '\0' || *p == '#') {
            break;
        } else {
            return KIRA_UDEV_ERR_SYNTAX;
        }
    }

    if (rule.token_count == 0U) {
        return KIRA_UDEV_ERR_SYNTAX;
    }

    ruleset->rules[ruleset->rule_count++] = rule;
    return KIRA_UDEV_OK;
}

int kira_udev_parse_rules(kira_udev_ruleset_t *ruleset,
                          const char *text,
                          uint32_t *error_line)
{
    char line_buf[2048];
    size_t buf_len = 0U;
    uint32_t cur_line = 1U;
    uint32_t rule_start_line = 1U;
    const char *p;

    if (ruleset == NULL || text == NULL) {
        return KIRA_UDEV_ERR_ARGS;
    }

    if (error_line != NULL) {
        *error_line = 0U;
    }

    p = text;
    while (*p != '\0') {
        const char *eol = p;
        size_t seg_len;
        bool continued = false;
        bool is_comment_line = false;

        while (*eol != '\0' && *eol != '\n') {
            ++eol;
        }

        seg_len = (size_t)(eol - p);
        if (seg_len > 0U && p[seg_len - 1U] == '\r') {
            seg_len--;
        }

        /* Comment lines never participate in trailing-backslash continuation. */
        if (buf_len == 0U) {
            const char *first = p;
            while (first < p + seg_len && (*first == ' ' || *first == '\t')) {
                ++first;
            }
            if (first < p + seg_len && *first == '#') {
                is_comment_line = true;
            }
        }

        if (!is_comment_line && seg_len > 0U && p[seg_len - 1U] == '\\') {
            continued = true;
            seg_len--;
        }

        if (buf_len == 0U) {
            rule_start_line = cur_line;
        }

        if (buf_len + seg_len + 1U >= sizeof(line_buf)) {
            if (error_line != NULL) {
                *error_line = cur_line;
            }
            return KIRA_UDEV_ERR_OVERFLOW;
        }

        if (seg_len > 0U) {
            memcpy(line_buf + buf_len, p, seg_len);
            buf_len += seg_len;
        }
        line_buf[buf_len] = '\0';

        if (!continued) {
            int rc = kira_udev_parse_line(ruleset, line_buf, rule_start_line);
            if (rc != KIRA_UDEV_OK) {
                if (error_line != NULL) {
                    *error_line = rule_start_line;
                }
                return rc;
            }
            buf_len = 0U;
        }

        if (*eol == '\n') {
            p = eol + 1;
            cur_line++;
        } else {
            p = eol;
        }
    }

    /* Flush any trailing continued line */
    if (buf_len > 0U) {
        int rc = kira_udev_parse_line(ruleset, line_buf, rule_start_line);
        if (rc != KIRA_UDEV_OK) {
            if (error_line != NULL) {
                *error_line = rule_start_line;
            }
            return rc;
        }
    }

    return KIRA_UDEV_OK;
}

static const char *kira_udev_lookup_prop(const kira_udev_dev_props_t *dev_props,
                                         const kira_udev_result_t *result,
                                         const kira_udev_token_t *tok)
{
    char full_key[KIRA_UDEV_MAX_KEY_LEN + KIRA_UDEV_MAX_ATTR_LEN + 4U];
    const char *val = NULL;

    if (!tok->has_attr) {
        val = kira_udev_dev_props_get(dev_props, tok->key);
        /* SUBSYSTEMS / KERNELS / DRIVERS fall back to SUBSYSTEM / KERNEL / DRIVER */
        if (val == NULL) {
            if (strcmp(tok->key, "SUBSYSTEMS") == 0) {
                val = kira_udev_dev_props_get(dev_props, "SUBSYSTEM");
            } else if (strcmp(tok->key, "KERNELS") == 0) {
                val = kira_udev_dev_props_get(dev_props, "KERNEL");
            } else if (strcmp(tok->key, "DRIVERS") == 0) {
                val = kira_udev_dev_props_get(dev_props, "DRIVER");
            }
        }
        return val;
    }

    /* Check dynamic ENV{...} assigned by earlier rules first */
    if (strcmp(tok->key, "ENV") == 0 && result != NULL) {
        val = kira_udev_result_get_env(result, tok->attr);
        if (val != NULL) {
            return val;
        }
    }

    snprintf(full_key, sizeof(full_key), "%s{%s}", tok->key, tok->attr);
    val = kira_udev_dev_props_get(dev_props, full_key);
    if (val != NULL) {
        return val;
    }

    /* Fallback between ATTRS{x} and ATTR{x} */
    if (strcmp(tok->key, "ATTRS") == 0) {
        snprintf(full_key, sizeof(full_key), "ATTR{%s}", tok->attr);
        val = kira_udev_dev_props_get(dev_props, full_key);
    } else if (strcmp(tok->key, "ATTR") == 0) {
        snprintf(full_key, sizeof(full_key), "ATTRS{%s}", tok->attr);
        val = kira_udev_dev_props_get(dev_props, full_key);
    }

    return val;
}

static int kira_udev_add_unique_str(char list[][KIRA_UDEV_MAX_VAL_LEN],
                                    size_t *count,
                                    size_t max_count,
                                    const char *value)
{
    size_t i;
    size_t len;

    if (value == NULL || value[0] == '\0') {
        return KIRA_UDEV_OK;
    }

    for (i = 0U; i < *count; ++i) {
        if (strcmp(list[i], value) == 0) {
            return KIRA_UDEV_OK;
        }
    }

    if (*count >= max_count) {
        return KIRA_UDEV_ERR_OVERFLOW;
    }

    len = strlen(value);
    if (len >= KIRA_UDEV_MAX_VAL_LEN) {
        return KIRA_UDEV_ERR_OVERFLOW;
    }

    memcpy(list[*count], value, len + 1U);
    (*count)++;
    return KIRA_UDEV_OK;
}

static int kira_udev_add_symlinks_split(kira_udev_result_t *result,
                                        const char *value)
{
    const char *p = value;

    if (!kira_udev_validate_symlinks(value)) {
        return KIRA_UDEV_ERR_SYNTAX;
    }

    while (*p != '\0') {
        const char *start;
        size_t len;
        char item[KIRA_UDEV_MAX_VAL_LEN];
        int rc;

        while (*p == ' ') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        start = p;
        while (*p != '\0' && *p != ' ') {
            ++p;
        }
        len = (size_t)(p - start);
        rc = kira_udev_copy_str(item, sizeof(item), start, len);
        if (rc != KIRA_UDEV_OK) {
            return rc;
        }
        rc = kira_udev_add_unique_str(result->symlinks,
                                      &result->symlink_count,
                                      KIRA_UDEV_MAX_SYMLINKS,
                                      item);
        if (rc != KIRA_UDEV_OK) {
            return rc;
        }
    }
    return KIRA_UDEV_OK;
}

static int kira_udev_set_result_env(kira_udev_result_t *result,
                                    const char *key,
                                    const char *value,
                                    bool append)
{
    size_t i;
    size_t klen;
    size_t vlen;

    if (key == NULL || key[0] == '\0' || value == NULL) {
        return KIRA_UDEV_ERR_ARGS;
    }

    klen = strlen(key);
    vlen = strlen(value);
    if (klen >= sizeof(result->envs[0].key) ||
        vlen >= sizeof(result->envs[0].value)) {
        return KIRA_UDEV_ERR_OVERFLOW;
    }

    for (i = 0U; i < result->env_count; ++i) {
        if (strcmp(result->envs[i].key, key) == 0) {
            if (append && result->envs[i].value[0] != '\0') {
                size_t cur_len = strlen(result->envs[i].value);
                if (cur_len + 1U + vlen >= sizeof(result->envs[i].value)) {
                    return KIRA_UDEV_ERR_OVERFLOW;
                }
                result->envs[i].value[cur_len] = ' ';
                memcpy(result->envs[i].value + cur_len + 1U, value, vlen + 1U);
            } else {
                memcpy(result->envs[i].value, value, vlen + 1U);
            }
            return KIRA_UDEV_OK;
        }
    }

    if (result->env_count >= KIRA_UDEV_MAX_ENVS) {
        return KIRA_UDEV_ERR_OVERFLOW;
    }

    memcpy(result->envs[result->env_count].key, key, klen + 1U);
    memcpy(result->envs[result->env_count].value, value, vlen + 1U);
    result->env_count++;
    return KIRA_UDEV_OK;
}

static int kira_udev_apply_assignment(kira_udev_result_t *result,
                                      const kira_udev_token_t *tok)
{
    bool is_final = (tok->op == KIRA_UDEV_OP_ASSIGN_FINAL);
    bool is_add = (tok->op == KIRA_UDEV_OP_ADD);
    int rc;

    if (strcmp(tok->key, "MODE") == 0) {
        uint32_t parsed_mode = 0U;
        if (result->mode_final) {
            return KIRA_UDEV_OK;
        }
        rc = kira_udev_parse_octal_mode(tok->value, &parsed_mode);
        if (rc != KIRA_UDEV_OK) {
            return rc;
        }
        result->mode = parsed_mode;
        result->has_mode = true;
        if (is_final) {
            result->mode_final = true;
        }
        return KIRA_UDEV_OK;
    }

    if (strcmp(tok->key, "GROUP") == 0) {
        size_t len = strlen(tok->value);
        if (result->group_final) {
            return KIRA_UDEV_OK;
        }
        if (!kira_udev_is_safe_field(tok->value, len)) {
            return KIRA_UDEV_ERR_SYNTAX;
        }
        rc = kira_udev_copy_str(result->group, sizeof(result->group),
                                tok->value, len);
        if (rc != KIRA_UDEV_OK) {
            return rc;
        }
        result->has_group = true;
        if (is_final) {
            result->group_final = true;
        }
        return KIRA_UDEV_OK;
    }

    if (strcmp(tok->key, "OWNER") == 0) {
        size_t len = strlen(tok->value);
        if (result->owner_final) {
            return KIRA_UDEV_OK;
        }
        if (!kira_udev_is_safe_field(tok->value, len)) {
            return KIRA_UDEV_ERR_SYNTAX;
        }
        rc = kira_udev_copy_str(result->owner, sizeof(result->owner),
                                tok->value, len);
        if (rc != KIRA_UDEV_OK) {
            return rc;
        }
        result->has_owner = true;
        if (is_final) {
            result->owner_final = true;
        }
        return KIRA_UDEV_OK;
    }

    if (strcmp(tok->key, "TAG") == 0) {
        if (!is_add) {
            result->tag_count = 0U;
        }
        return kira_udev_add_unique_str(result->tags,
                                        &result->tag_count,
                                        KIRA_UDEV_MAX_TAGS,
                                        tok->value);
    }

    if (strcmp(tok->key, "SYMLINK") == 0) {
        if (!is_add) {
            result->symlink_count = 0U;
        }
        return kira_udev_add_symlinks_split(result, tok->value);
    }

    if (strcmp(tok->key, "ENV") == 0 && tok->has_attr) {
        return kira_udev_set_result_env(result, tok->attr, tok->value, is_add);
    }

    if (strcmp(tok->key, "OPTIONS") == 0) {
        if (strcmp(tok->value, "last_rule") == 0) {
            result->last_rule = true;
        }
        return KIRA_UDEV_OK;
    }

    /* Ignore unknown non-fatal assignment keys gracefully */
    return KIRA_UDEV_OK;
}

int kira_udev_eval_rules(const kira_udev_ruleset_t *ruleset,
                         const kira_udev_dev_props_t *dev_props,
                         kira_udev_result_t *result)
{
    size_t r;

    if (ruleset == NULL || dev_props == NULL || result == NULL) {
        return KIRA_UDEV_ERR_ARGS;
    }

    memset(result, 0, sizeof(*result));

    for (r = 0U; r < ruleset->rule_count; ++r) {
        const kira_udev_rule_t *rule = &ruleset->rules[r];
        bool matched = true;
        size_t t;

        if (result->last_rule) {
            break;
        }

        /* Pass 1: Evaluate all match clauses (== and !=) */
        for (t = 0U; t < rule->token_count; ++t) {
            const kira_udev_token_t *tok = &rule->tokens[t];
            const char *prop_val;

            if (tok->op != KIRA_UDEV_OP_MATCH &&
                tok->op != KIRA_UDEV_OP_NOMATCH) {
                continue;
            }

            prop_val = kira_udev_lookup_prop(dev_props, result, tok);

            if (tok->op == KIRA_UDEV_OP_MATCH) {
                if (prop_val == NULL ||
                    !kira_udev_glob_match(tok->value, prop_val)) {
                    matched = false;
                    break;
                }
            } else {
                /* != : matches if property is absent or does not match glob */
                if (prop_val != NULL &&
                    kira_udev_glob_match(tok->value, prop_val)) {
                    matched = false;
                    break;
                }
            }
        }

        if (!matched) {
            continue;
        }

        result->matched_rules++;

        /* Pass 2: Apply all assignment clauses (=, +=, :=) in order */
        for (t = 0U; t < rule->token_count; ++t) {
            const kira_udev_token_t *tok = &rule->tokens[t];
            int rc;

            if (tok->op == KIRA_UDEV_OP_MATCH ||
                tok->op == KIRA_UDEV_OP_NOMATCH) {
                continue;
            }

            rc = kira_udev_apply_assignment(result, tok);
            if (rc != KIRA_UDEV_OK) {
                return rc;
            }
        }
    }

    return KIRA_UDEV_OK;
}

bool kira_udev_result_has_tag(const kira_udev_result_t *result,
                              const char *tag)
{
    size_t i;

    if (result == NULL || tag == NULL) {
        return false;
    }
    for (i = 0U; i < result->tag_count; ++i) {
        if (strcmp(result->tags[i], tag) == 0) {
            return true;
        }
    }
    return false;
}

bool kira_udev_result_has_symlink(const kira_udev_result_t *result,
                                  const char *symlink)
{
    size_t i;

    if (result == NULL || symlink == NULL) {
        return false;
    }
    for (i = 0U; i < result->symlink_count; ++i) {
        if (strcmp(result->symlinks[i], symlink) == 0) {
            return true;
        }
    }
    return false;
}

const char *kira_udev_result_get_env(const kira_udev_result_t *result,
                                     const char *key)
{
    size_t i;

    if (result == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0U; i < result->env_count; ++i) {
        if (strcmp(result->envs[i].key, key) == 0) {
            return result->envs[i].value;
        }
    }
    return NULL;
}
