#include "kira_systemd_unit.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef enum {
    SDUNIT_SEC_NONE = 0,
    SDUNIT_SEC_UNIT,
    SDUNIT_SEC_SERVICE,
    SDUNIT_SEC_INSTALL,
    SDUNIT_SEC_UNKNOWN
} sdunit_section_t;

static bool is_ws(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f');
}

static size_t trim_bounds(const char *s, size_t len, const char **out_start) {
    size_t start = 0;
    size_t end = len;
    while (start < end && is_ws(s[start])) {
        start++;
    }
    while (end > start && is_ws(s[end - 1])) {
        end--;
    }
    *out_start = s + start;
    return end - start;
}

static int copy_bounded(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (dst == NULL || dst_cap == 0U) {
        return KIRA_SDUNIT_ERR_ARGS;
    }
    if (src_len >= dst_cap) {
        return KIRA_SDUNIT_ERR_OVERFLOW;
    }
    if (src_len > 0U) {
        memcpy(dst, src, src_len);
    }
    dst[src_len] = '\0';
    return KIRA_SDUNIT_OK;
}

static bool streq_n(const char *a, size_t a_len, const char *lit) {
    size_t lit_len = strlen(lit);
    return (a_len == lit_len && memcmp(a, lit, lit_len) == 0);
}

static int append_list_tokens(char list[][KIRA_SDUNIT_MAX_DEP_NAME],
                              size_t *count,
                              size_t max_items,
                              const char *val,
                              size_t val_len) {
    if (val_len == 0U) {
        /* Systemd semantics: empty assignment resets the list */
        *count = 0U;
        return KIRA_SDUNIT_OK;
    }

    size_t i = 0;
    while (i < val_len) {
        while (i < val_len && is_ws(val[i])) {
            i++;
        }
        if (i >= val_len) {
            break;
        }
        size_t tok_start = i;
        while (i < val_len && !is_ws(val[i])) {
            i++;
        }
        size_t tok_len = i - tok_start;
        if (tok_len == 0U) {
            continue;
        }
        if (tok_len >= KIRA_SDUNIT_MAX_DEP_NAME) {
            return KIRA_SDUNIT_ERR_OVERFLOW;
        }

        /* Deduplicate within the same list */
        bool dup = false;
        for (size_t k = 0; k < *count; k++) {
            if (strlen(list[k]) == tok_len &&
                memcmp(list[k], val + tok_start, tok_len) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }
        if (*count >= max_items) {
            return KIRA_SDUNIT_ERR_OVERFLOW;
        }
        memcpy(list[*count], val + tok_start, tok_len);
        list[*count][tok_len] = '\0';
        (*count)++;
    }
    return KIRA_SDUNIT_OK;
}

static int upsert_env(kira_sdunit_t *unit,
                      const char *key,
                      size_t key_len,
                      const char *val,
                      size_t val_len) {
    if (key_len == 0U) {
        return KIRA_SDUNIT_ERR_SYNTAX;
    }
    if (key_len >= KIRA_SDUNIT_MAX_ENV_KEY || val_len >= KIRA_SDUNIT_MAX_ENV_VAL) {
        return KIRA_SDUNIT_ERR_OVERFLOW;
    }

    /* Validate environment variable key characters */
    for (size_t i = 0; i < key_len; i++) {
        unsigned char ch = (unsigned char)key[i];
        if (i == 0U) {
            if (!(isalpha(ch) || ch == '_')) {
                return KIRA_SDUNIT_ERR_INVALID_VALUE;
            }
        } else {
            if (!(isalnum(ch) || ch == '_')) {
                return KIRA_SDUNIT_ERR_INVALID_VALUE;
            }
        }
    }

    /* Update existing key if already present */
    for (size_t i = 0; i < unit->env_count; i++) {
        if (strlen(unit->envs[i].key) == key_len &&
            memcmp(unit->envs[i].key, key, key_len) == 0) {
            if (val_len > 0U) {
                memcpy(unit->envs[i].value, val, val_len);
            }
            unit->envs[i].value[val_len] = '\0';
            return KIRA_SDUNIT_OK;
        }
    }

    if (unit->env_count >= KIRA_SDUNIT_MAX_ENVS) {
        return KIRA_SDUNIT_ERR_OVERFLOW;
    }

    memcpy(unit->envs[unit->env_count].key, key, key_len);
    unit->envs[unit->env_count].key[key_len] = '\0';
    if (val_len > 0U) {
        memcpy(unit->envs[unit->env_count].value, val, val_len);
    }
    unit->envs[unit->env_count].value[val_len] = '\0';
    unit->env_count++;
    return KIRA_SDUNIT_OK;
}

static int parse_environment_value(kira_sdunit_t *unit, const char *val, size_t val_len) {
    if (val_len == 0U) {
        /* Empty Environment= resets previously defined environment entries */
        unit->env_count = 0U;
        return KIRA_SDUNIT_OK;
    }

    size_t i = 0;
    while (i < val_len) {
        while (i < val_len && is_ws(val[i])) {
            i++;
        }
        if (i >= val_len) {
            break;
        }

        char pair_buf[KIRA_SDUNIT_MAX_ENV_KEY + KIRA_SDUNIT_MAX_ENV_VAL + 2U];
        size_t pair_len = 0;

        if (val[i] == '"' || val[i] == '\'') {
            char quote = val[i++];
            bool closed = false;
            while (i < val_len) {
                if (val[i] == '\\' && (i + 1U) < val_len &&
                    (val[i + 1U] == quote || val[i + 1U] == '\\')) {
                    i++;
                } else if (val[i] == quote) {
                    i++;
                    closed = true;
                    break;
                }
                if (pair_len + 1U >= sizeof(pair_buf)) {
                    return KIRA_SDUNIT_ERR_OVERFLOW;
                }
                pair_buf[pair_len++] = val[i++];
            }
            if (!closed) {
                return KIRA_SDUNIT_ERR_SYNTAX;
            }
        } else {
            while (i < val_len && !is_ws(val[i])) {
                if (pair_len + 1U >= sizeof(pair_buf)) {
                    return KIRA_SDUNIT_ERR_OVERFLOW;
                }
                pair_buf[pair_len++] = val[i++];
            }
        }
        pair_buf[pair_len] = '\0';

        const char *eq = memchr(pair_buf, '=', pair_len);
        if (eq == NULL) {
            return KIRA_SDUNIT_ERR_SYNTAX;
        }
        size_t klen = (size_t)(eq - pair_buf);
        const char *vptr = eq + 1;
        size_t vlen = pair_len - klen - 1U;

        /* Strip surrounding quotes on value if written as KEY="val" */
        if (vlen >= 2U &&
            ((vptr[0] == '"' && vptr[vlen - 1U] == '"') ||
             (vptr[0] == '\'' && vptr[vlen - 1U] == '\''))) {
            vptr++;
            vlen -= 2U;
        }

        int rc = upsert_env(unit, pair_buf, klen, vptr, vlen);
        if (rc != KIRA_SDUNIT_OK) {
            return rc;
        }
    }

    return KIRA_SDUNIT_OK;
}

static int apply_kv(kira_sdunit_t *unit,
                    sdunit_section_t sec,
                    const char *key,
                    size_t key_len,
                    const char *val,
                    size_t val_len) {
    if (sec == SDUNIT_SEC_UNIT) {
        if (streq_n(key, key_len, "Description")) {
            return copy_bounded(unit->description, sizeof(unit->description), val, val_len);
        }
        if (streq_n(key, key_len, "After")) {
            return append_list_tokens(unit->after, &unit->after_count,
                                      KIRA_SDUNIT_MAX_DEPS, val, val_len);
        }
        if (streq_n(key, key_len, "Requires")) {
            return append_list_tokens(unit->requires, &unit->requires_count,
                                      KIRA_SDUNIT_MAX_DEPS, val, val_len);
        }
        if (streq_n(key, key_len, "Wants")) {
            return append_list_tokens(unit->wants, &unit->wants_count,
                                      KIRA_SDUNIT_MAX_DEPS, val, val_len);
        }
        unit->unknown_keys_ignored++;
        return KIRA_SDUNIT_OK;
    }

    if (sec == SDUNIT_SEC_SERVICE) {
        if (streq_n(key, key_len, "Type")) {
            if (streq_n(val, val_len, "simple")) {
                unit->type = KIRA_SDUNIT_TYPE_SIMPLE;
            } else if (streq_n(val, val_len, "oneshot")) {
                unit->type = KIRA_SDUNIT_TYPE_ONESHOT;
            } else if (streq_n(val, val_len, "forking")) {
                unit->type = KIRA_SDUNIT_TYPE_FORKING;
            } else if (streq_n(val, val_len, "notify")) {
                unit->type = KIRA_SDUNIT_TYPE_NOTIFY;
            } else {
                return KIRA_SDUNIT_ERR_INVALID_VALUE;
            }
            unit->has_type = true;
            return KIRA_SDUNIT_OK;
        }
        if (streq_n(key, key_len, "ExecStart")) {
            return copy_bounded(unit->exec_start, sizeof(unit->exec_start), val, val_len);
        }
        if (streq_n(key, key_len, "ExecStop")) {
            return copy_bounded(unit->exec_stop, sizeof(unit->exec_stop), val, val_len);
        }
        if (streq_n(key, key_len, "Restart")) {
            if (streq_n(val, val_len, "no")) {
                unit->restart = KIRA_SDUNIT_RESTART_NO;
            } else if (streq_n(val, val_len, "always")) {
                unit->restart = KIRA_SDUNIT_RESTART_ALWAYS;
            } else if (streq_n(val, val_len, "on-failure")) {
                unit->restart = KIRA_SDUNIT_RESTART_ON_FAILURE;
            } else {
                return KIRA_SDUNIT_ERR_INVALID_VALUE;
            }
            unit->has_restart = true;
            return KIRA_SDUNIT_OK;
        }
        if (streq_n(key, key_len, "User")) {
            return copy_bounded(unit->user, sizeof(unit->user), val, val_len);
        }
        if (streq_n(key, key_len, "WorkingDirectory")) {
            return copy_bounded(unit->working_directory,
                                sizeof(unit->working_directory), val, val_len);
        }
        if (streq_n(key, key_len, "Environment")) {
            return parse_environment_value(unit, val, val_len);
        }
        unit->unknown_keys_ignored++;
        return KIRA_SDUNIT_OK;
    }

    if (sec == SDUNIT_SEC_INSTALL) {
        if (streq_n(key, key_len, "WantedBy")) {
            return append_list_tokens(unit->wanted_by, &unit->wanted_by_count,
                                      KIRA_SDUNIT_MAX_WANTED_BY, val, val_len);
        }
        unit->unknown_keys_ignored++;
        return KIRA_SDUNIT_OK;
    }

    /* Unknown sections are tolerated without failing */
    unit->unknown_keys_ignored++;
    return KIRA_SDUNIT_OK;
}

void kira_sdunit_init(kira_sdunit_t *unit) {
    if (unit == NULL) {
        return;
    }
    memset(unit, 0, sizeof(*unit));
    unit->type = KIRA_SDUNIT_TYPE_SIMPLE;
    unit->restart = KIRA_SDUNIT_RESTART_NO;
}

int kira_sdunit_parse(const char *text, size_t len, kira_sdunit_t *out) {
    if (text == NULL || out == NULL) {
        return KIRA_SDUNIT_ERR_ARGS;
    }

    kira_sdunit_init(out);

    sdunit_section_t section = SDUNIT_SEC_NONE;
    size_t pos = 0;
    uint32_t line_no = 0;

    /* Buffer for assembling logical lines (supports trailing '\' continuation) */
    char logical[KIRA_SDUNIT_MAX_CMD_LEN + KIRA_SDUNIT_MAX_NAME_LEN + 64U];
    size_t logical_len = 0;
    uint32_t logical_start_line = 0;
    bool continuing = false;

    while (pos < len || continuing) {
        if (pos >= len && continuing) {
            continuing = false;
        } else {
            size_t line_start = pos;
            while (pos < len && text[pos] != '\n') {
                pos++;
            }
            size_t raw_len = pos - line_start;
            if (pos < len && text[pos] == '\n') {
                pos++;
            }
            if (raw_len > 0U && text[line_start + raw_len - 1U] == '\r') {
                raw_len--;
            }
            line_no++;
            out->lines_parsed++;

            const char *trimmed = NULL;
            size_t trimmed_len = trim_bounds(text + line_start, raw_len, &trimmed);

            if (!continuing) {
                if (trimmed_len == 0U) {
                    continue;
                }
                if (trimmed[0] == '#' || trimmed[0] == ';') {
                    out->comments_skipped++;
                    continue;
                }
                logical_len = 0U;
                logical_start_line = line_no;
            } else {
                /* Comment lines inside a continuation are skipped per systemd spec */
                if (trimmed_len > 0U && (trimmed[0] == '#' || trimmed[0] == ';')) {
                    out->comments_skipped++;
                    continue;
                }
                if (logical_len > 0U && trimmed_len > 0U) {
                    if (logical_len + 1U >= sizeof(logical)) {
                        out->error_line = line_no;
                        return KIRA_SDUNIT_ERR_OVERFLOW;
                    }
                    logical[logical_len++] = ' ';
                }
            }

            bool has_cont = (trimmed_len > 0U && trimmed[trimmed_len - 1U] == '\\');
            if (has_cont) {
                trimmed_len--;
                while (trimmed_len > 0U && is_ws(trimmed[trimmed_len - 1U])) {
                    trimmed_len--;
                }
            }

            if (logical_len + trimmed_len >= sizeof(logical)) {
                out->error_line = line_no;
                return KIRA_SDUNIT_ERR_OVERFLOW;
            }
            if (trimmed_len > 0U) {
                memcpy(logical + logical_len, trimmed, trimmed_len);
                logical_len += trimmed_len;
            }
            logical[logical_len] = '\0';

            if (has_cont) {
                continuing = true;
                continue;
            }
            continuing = false;
        }

        const char *line = NULL;
        size_t l_len = trim_bounds(logical, logical_len, &line);
        if (l_len == 0U) {
            continue;
        }

        /* Section header: [Section] */
        if (line[0] == '[') {
            if (line[l_len - 1U] != ']' || l_len < 3U) {
                out->error_line = logical_start_line;
                return KIRA_SDUNIT_ERR_SYNTAX;
            }
            const char *sec_name = NULL;
            size_t sec_len = trim_bounds(line + 1, l_len - 2U, &sec_name);
            if (sec_len == 0U) {
                out->error_line = logical_start_line;
                return KIRA_SDUNIT_ERR_SYNTAX;
            }
            if (streq_n(sec_name, sec_len, "Unit")) {
                section = SDUNIT_SEC_UNIT;
            } else if (streq_n(sec_name, sec_len, "Service")) {
                section = SDUNIT_SEC_SERVICE;
            } else if (streq_n(sec_name, sec_len, "Install")) {
                section = SDUNIT_SEC_INSTALL;
            } else {
                section = SDUNIT_SEC_UNKNOWN;
            }
            continue;
        }

        /* Key=Value directive must reside inside a section */
        if (section == SDUNIT_SEC_NONE) {
            out->error_line = logical_start_line;
            return KIRA_SDUNIT_ERR_SYNTAX;
        }

        const char *eq = memchr(line, '=', l_len);
        if (eq == NULL) {
            out->error_line = logical_start_line;
            return KIRA_SDUNIT_ERR_SYNTAX;
        }

        const char *key = NULL;
        size_t key_len = trim_bounds(line, (size_t)(eq - line), &key);
        if (key_len == 0U) {
            out->error_line = logical_start_line;
            return KIRA_SDUNIT_ERR_SYNTAX;
        }

        const char *val = NULL;
        size_t val_len = trim_bounds(eq + 1, l_len - (size_t)(eq - line) - 1U, &val);

        int rc = apply_kv(out, section, key, key_len, val, val_len);
        if (rc != KIRA_SDUNIT_OK) {
            out->error_line = logical_start_line;
            return rc;
        }
    }

    return KIRA_SDUNIT_OK;
}

const char *kira_sdunit_type_str(kira_sdunit_type_t type) {
    switch (type) {
        case KIRA_SDUNIT_TYPE_SIMPLE:  return "simple";
        case KIRA_SDUNIT_TYPE_ONESHOT: return "oneshot";
        case KIRA_SDUNIT_TYPE_FORKING: return "forking";
        case KIRA_SDUNIT_TYPE_NOTIFY:  return "notify";
        default:                       return "simple";
    }
}

const char *kira_sdunit_restart_str(kira_sdunit_restart_t restart) {
    switch (restart) {
        case KIRA_SDUNIT_RESTART_NO:         return "no";
        case KIRA_SDUNIT_RESTART_ALWAYS:     return "always";
        case KIRA_SDUNIT_RESTART_ON_FAILURE: return "on-failure";
        default:                             return "no";
    }
}

const char *kira_sdunit_kirainit_restart_str(kira_sdunit_restart_t restart) {
    switch (restart) {
        case KIRA_SDUNIT_RESTART_NO:         return "never";
        case KIRA_SDUNIT_RESTART_ALWAYS:     return "always";
        case KIRA_SDUNIT_RESTART_ON_FAILURE: return "on-failure";
        default:                             return "never";
    }
}

const char *kira_sdunit_normalize_target(const char *sd_name,
                                         char *buf,
                                         size_t buf_len) {
    if (sd_name == NULL || buf == NULL || buf_len == 0U) {
        return NULL;
    }

    const char *mapped = NULL;
    if (strcmp(sd_name, "network.target") == 0 ||
        strcmp(sd_name, "network-online.target") == 0 ||
        strcmp(sd_name, "nss-lookup.target") == 0) {
        mapped = "kira-net";
    } else if (strcmp(sd_name, "local-fs.target") == 0 ||
               strcmp(sd_name, "remote-fs.target") == 0 ||
               strcmp(sd_name, "sysinit.target") == 0 ||
               strcmp(sd_name, "basic.target") == 0) {
        mapped = "kira-vfs";
    } else if (strcmp(sd_name, "multi-user.target") == 0 ||
               strcmp(sd_name, "default.target") == 0) {
        mapped = "kira-boot";
    } else if (strcmp(sd_name, "graphical.target") == 0) {
        mapped = "kira-display";
    } else if (strcmp(sd_name, "sound.target") == 0) {
        mapped = "kira-audio";
    } else if (strcmp(sd_name, "bluetooth.target") == 0) {
        mapped = "kira-bt";
    } else if (strcmp(sd_name, "dbus.service") == 0 ||
               strcmp(sd_name, "dbus.socket") == 0) {
        mapped = "kira-dbus-bridge";
    } else if (strcmp(sd_name, "syslog.target") == 0 ||
               strcmp(sd_name, "systemd-journald.service") == 0) {
        mapped = "kira-logd";
    }

    if (mapped != NULL) {
        size_t mlen = strlen(mapped);
        if (mlen >= buf_len) {
            return NULL;
        }
        memcpy(buf, mapped, mlen + 1U);
        return buf;
    }

    /* Strip trailing ".service" suffix for native KiraInit service names */
    size_t slen = strlen(sd_name);
    const char *suffix = ".service";
    size_t suflen = 8U;
    if (slen > suflen && strcmp(sd_name + slen - suflen, suffix) == 0) {
        slen -= suflen;
    }
    if (slen >= buf_len) {
        return NULL;
    }
    memcpy(buf, sd_name, slen);
    buf[slen] = '\0';
    return buf;
}

typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
    bool   overflowed;
} sdunit_writer_t;

static void writer_appendf(sdunit_writer_t *w, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    size_t avail = (w->len < w->cap) ? (w->cap - w->len) : 0U;
    int n = vsnprintf((avail > 0U) ? (w->buf + w->len) : NULL, avail, fmt, ap);
    va_end(ap);

    if (n < 0) {
        w->overflowed = true;
        return;
    }
    size_t un = (size_t)n;
    if (w->len + un >= w->cap) {
        w->overflowed = true;
    }
    w->len += un;
}

static void writer_append_dep_list(sdunit_writer_t *w,
                                   const char *field_name,
                                   const char items[][KIRA_SDUNIT_MAX_DEP_NAME],
                                   size_t count,
                                   const char *empty_default) {
    char dedup[KIRA_SDUNIT_MAX_DEPS][KIRA_SDUNIT_MAX_DEP_NAME];
    size_t dedup_count = 0U;

    for (size_t i = 0; i < count && dedup_count < KIRA_SDUNIT_MAX_DEPS; i++) {
        char norm[KIRA_SDUNIT_MAX_DEP_NAME];
        if (kira_sdunit_normalize_target(items[i], norm, sizeof(norm)) == NULL) {
            continue;
        }
        bool seen = false;
        for (size_t j = 0; j < dedup_count; j++) {
            if (strcmp(dedup[j], norm) == 0) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            size_t nlen = strlen(norm);
            memcpy(dedup[dedup_count], norm, nlen + 1U);
            dedup_count++;
        }
    }

    writer_appendf(w, "%s = ", field_name);
    if (dedup_count == 0U) {
        writer_appendf(w, "%s\n", empty_default);
        return;
    }
    for (size_t i = 0; i < dedup_count; i++) {
        writer_appendf(w, "%s%s", (i > 0U) ? "," : "", dedup[i]);
    }
    writer_appendf(w, "\n");
}

int kira_sdunit_to_kirainit_conf(const kira_sdunit_t *unit,
                                 const char *service_name,
                                 char *out_buf,
                                 size_t out_cap,
                                 size_t *out_len) {
    if (unit == NULL || service_name == NULL || service_name[0] == '\0' ||
        out_buf == NULL || out_cap == 0U) {
        return KIRA_SDUNIT_ERR_ARGS;
    }
    if (unit->exec_start[0] == '\0') {
        return KIRA_SDUNIT_ERR_MISSING_EXEC;
    }

    /* Normalize service name (strip optional ".service" suffix) */
    char clean_name[KIRA_SDUNIT_MAX_NAME_LEN];
    if (kira_sdunit_normalize_target(service_name, clean_name, sizeof(clean_name)) == NULL) {
        return KIRA_SDUNIT_ERR_OVERFLOW;
    }

    const char *desc = (unit->description[0] != '\0') ? unit->description : clean_name;
    const char *workdir = (unit->working_directory[0] != '\0') ? unit->working_directory : "/";
    const char *user = (unit->user[0] != '\0') ? unit->user : "nobody";
    bool is_root = (strcmp(user, "root") == 0);
    unsigned int max_restarts = (unit->restart == KIRA_SDUNIT_RESTART_NO) ? 0U : 5U;

    sdunit_writer_t w;
    w.buf = out_buf;
    w.cap = out_cap;
    w.len = 0U;
    w.overflowed = false;
    out_buf[0] = '\0';

    writer_appendf(&w, "# Generated by KiraOS v2.4.0 kira_sdunit (Zero-Systemd Translator)\n");
    writer_appendf(&w, "[kira-service]\n");
    writer_appendf(&w, "name = %s\n", clean_name);
    writer_appendf(&w, "description = %s\n", desc);
    writer_appendf(&w, "mode = %s\n", kira_sdunit_type_str(unit->type));
    writer_appendf(&w, "exec_start = %s\n", unit->exec_start);
    if (unit->exec_stop[0] != '\0') {
        writer_appendf(&w, "exec_stop = %s\n", unit->exec_stop);
    }
    writer_appendf(&w, "workdir = %s\n", workdir);
    writer_appendf(&w, "user = %s\n", user);

    writer_appendf(&w, "\n[kira-supervision]\n");
    writer_appendf(&w, "restart = %s\n", kira_sdunit_kirainit_restart_str(unit->restart));
    writer_appendf(&w, "backoff_base_ms = 100\n");
    writer_appendf(&w, "backoff_max_ms = 30000\n");
    writer_appendf(&w, "max_restarts = %u\n", max_restarts);
    writer_appendf(&w, "notify_ready = %s\n",
                   (unit->type == KIRA_SDUNIT_TYPE_NOTIFY) ? "true" : "false");

    writer_appendf(&w, "\n[kira-dependencies]\n");
    writer_append_dep_list(&w, "requires", unit->requires, unit->requires_count, "none");
    writer_append_dep_list(&w, "after", unit->after, unit->after_count, "none");
    writer_append_dep_list(&w, "wants", unit->wants, unit->wants_count, "none");
    writer_append_dep_list(&w, "wanted_by", unit->wanted_by, unit->wanted_by_count, "kira-boot");

    writer_appendf(&w, "\n[kira-sandbox]\n");
    writer_appendf(&w, "seccomp = default-strict\n");
    writer_appendf(&w, "no_new_privs = true\n");
    writer_appendf(&w, "private_tmp = true\n");
    writer_appendf(&w, "protect_system = strict\n");
    writer_appendf(&w, "capabilities = %s\n", is_root ? "minimal" : "none");
    writer_appendf(&w, "namespace = mount,pid,ipc\n");

    if (unit->env_count > 0U) {
        writer_appendf(&w, "\n[kira-environment]\n");
        for (size_t i = 0; i < unit->env_count; i++) {
            writer_appendf(&w, "%s = %s\n", unit->envs[i].key, unit->envs[i].value);
        }
    }

    if (out_len != NULL) {
        *out_len = w.len;
    }
    if (w.overflowed) {
        out_buf[out_cap - 1U] = '\0';
        return KIRA_SDUNIT_ERR_BUF_TOO_SMALL;
    }
    return KIRA_SDUNIT_OK;
}
