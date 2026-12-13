#include "kira_sysctl.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- Internal helpers --- */

static void set_table_error(kira_sysctl_table_t *table,
                            uint32_t line_no,
                            const char *msg) {
    if (table == NULL) {
        return;
    }
    table->error_line = line_no;
    if (msg != NULL) {
        (void)snprintf(table->error_msg, sizeof(table->error_msg), "%s", msg);
    } else {
        table->error_msg[0] = '\0';
    }
}

static bool is_allowed_key_char(unsigned char ch) {
    return isalnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '/';
}

static bool is_separator(char ch) {
    return ch == '.' || ch == '/';
}

static bool is_root_path_safe(const char *root) {
    if (root == NULL || root[0] == '\0') {
        return false;
    }
    /* Reject embedded ".." path segments in root */
    size_t i = 0;
    while (root[i] != '\0') {
        if ((unsigned char)root[i] < 0x20U || root[i] == '\\') {
            return false;
        }
        if (root[i] == '.' && root[i + 1] == '.') {
            bool prev_ok = (i == 0 || root[i - 1] == '/');
            bool next_ok = (root[i + 2] == '\0' || root[i + 2] == '/');
            if (prev_ok && next_ok) {
                return false;
            }
        }
        i++;
    }
    return true;
}

static void trim_inplace(char *s) {
    if (s == NULL) {
        return;
    }
    size_t len = strlen(s);
    size_t start = 0;
    while (start < len && isspace((unsigned char)s[start])) {
        start++;
    }
    size_t end = len;
    while (end > start && isspace((unsigned char)s[end - 1])) {
        end--;
    }
    size_t new_len = end - start;
    if (start > 0 && new_len > 0) {
        memmove(s, s + start, new_len);
    }
    s[new_len] = '\0';
}

static bool parse_strict_int64(const char *s, int64_t *out) {
    if (s == NULL || out == NULL || s[0] == '\0') {
        return false;
    }
    /* Skip leading whitespace */
    while (isspace((unsigned char)*s)) {
        s++;
    }
    if (*s == '\0') {
        return false;
    }
    errno = 0;
    char *endptr = NULL;
    long long val = strtoll(s, &endptr, 10);
    if (errno == ERANGE || endptr == s) {
        return false;
    }
    while (isspace((unsigned char)*endptr)) {
        endptr++;
    }
    if (*endptr != '\0') {
        return false;
    }
    *out = (int64_t)val;
    return true;
}

static int append_fmt(char *out, size_t out_cap, size_t *pos, const char *s) {
    if (out == NULL || pos == NULL || s == NULL || out_cap == 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    size_t slen = strlen(s);
    if (*pos + slen >= out_cap) {
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }
    memcpy(out + *pos, s, slen);
    *pos += slen;
    out[*pos] = '\0';
    return KIRA_SYSCTL_OK;
}

/* --- Key validation & /proc/sys path mapping --- */

bool kira_sysctl_key_is_valid(const char *key) {
    if (key == NULL || key[0] == '\0') {
        return false;
    }
    size_t len = strlen(key);
    if (len >= KIRA_SYSCTL_KEY_MAX) {
        return false;
    }
    /* Must not start or end with a separator */
    if (is_separator(key[0]) || is_separator(key[len - 1])) {
        return false;
    }

    size_t seg_count = 0;
    size_t seg_start = 0;
    for (size_t i = 0; i <= len; i++) {
        char ch = key[i];
        if (ch == '\0' || is_separator(ch)) {
            size_t seg_len = i - seg_start;
            /* Reject empty segments (e.g. "a..b", "a//b", "a./b") */
            if (seg_len == 0) {
                return false;
            }
            /* Reject "." or ".." segments (redundant with empty check, kept explicit) */
            if ((seg_len == 1 && key[seg_start] == '.') ||
                (seg_len == 2 && key[seg_start] == '.' && key[seg_start + 1] == '.')) {
                return false;
            }
            /* Reject segment starting with '-' to avoid flag confusion */
            if (key[seg_start] == '-') {
                return false;
            }
            seg_count++;
            seg_start = i + 1;
        } else {
            if (!is_allowed_key_char((unsigned char)ch)) {
                return false;
            }
        }
    }

    /* Sysctl keys always have at least two components (e.g. kernel.kptr_restrict) */
    return seg_count >= 2;
}

int kira_sysctl_normalize_key(const char *key, char *out, size_t out_cap) {
    if (key == NULL || out == NULL || out_cap == 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    if (!kira_sysctl_key_is_valid(key)) {
        return KIRA_SYSCTL_ERR_UNSAFE;
    }
    size_t len = strlen(key);
    if (len + 1 > out_cap) {
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }
    for (size_t i = 0; i < len; i++) {
        out[i] = (key[i] == '/') ? '.' : key[i];
    }
    out[len] = '\0';
    return KIRA_SYSCTL_OK;
}

int kira_sysctl_key_to_path(const char *proc_sys_root,
                            const char *key,
                            char *path_out,
                            size_t path_cap) {
    if (key == NULL || path_out == NULL || path_cap == 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    const char *root = (proc_sys_root != NULL && proc_sys_root[0] != '\0')
                           ? proc_sys_root
                           : KIRA_SYSCTL_DEFAULT_PROC_ROOT;

    if (!is_root_path_safe(root)) {
        return KIRA_SYSCTL_ERR_UNSAFE;
    }
    if (!kira_sysctl_key_is_valid(key)) {
        return KIRA_SYSCTL_ERR_UNSAFE;
    }

    size_t root_len = strlen(root);
    while (root_len > 1 && root[root_len - 1] == '/') {
        root_len--;
    }
    size_t key_len = strlen(key);
    bool need_slash = !(root_len == 1 && root[0] == '/');
    size_t total_len = root_len + (need_slash ? 1U : 0U) + key_len;

    if (total_len + 1 > path_cap || total_len >= KIRA_SYSCTL_PATH_MAX) {
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }

    size_t pos = 0;
    memcpy(path_out, root, root_len);
    pos += root_len;
    if (need_slash) {
        path_out[pos++] = '/';
    }
    for (size_t i = 0; i < key_len; i++) {
        path_out[pos++] = (key[i] == '.') ? '/' : key[i];
    }
    path_out[pos] = '\0';
    return KIRA_SYSCTL_OK;
}

int kira_sysctl_path_to_key(const char *proc_sys_root,
                            const char *path,
                            char *key_out,
                            size_t key_cap) {
    if (path == NULL || key_out == NULL || key_cap == 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    const char *root = (proc_sys_root != NULL && proc_sys_root[0] != '\0')
                           ? proc_sys_root
                           : KIRA_SYSCTL_DEFAULT_PROC_ROOT;

    if (!is_root_path_safe(root)) {
        return KIRA_SYSCTL_ERR_UNSAFE;
    }

    size_t root_len = strlen(root);
    while (root_len > 1 && root[root_len - 1] == '/') {
        root_len--;
    }

    if (strncmp(path, root, root_len) != 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }

    const char *rel = path + root_len;
    if (root_len == 1 && root[0] == '/') {
        /* root is "/", path started with "/" so rel points after '/' */
    } else {
        if (*rel != '/') {
            return KIRA_SYSCTL_ERR_INVALID;
        }
        rel++;
    }

    if (!kira_sysctl_key_is_valid(rel)) {
        return KIRA_SYSCTL_ERR_UNSAFE;
    }

    return kira_sysctl_normalize_key(rel, key_out, key_cap);
}

/* --- sysctl.conf parsing & lookup --- */

static int parse_sysctl_line(const char *line_start,
                             size_t line_len,
                             uint32_t line_no,
                             kira_sysctl_table_t *table) {
    /* Copy trimmed line into local buffer */
    char buf[KIRA_SYSCTL_KEY_MAX + KIRA_SYSCTL_VAL_MAX + 64];
    if (line_len >= sizeof(buf)) {
        set_table_error(table, line_no, "line exceeds maximum length");
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }
    memcpy(buf, line_start, line_len);
    buf[line_len] = '\0';
    trim_inplace(buf);

    /* Ignore empty lines and full-line comments (# or ;) */
    if (buf[0] == '\0' || buf[0] == '#' || buf[0] == ';') {
        return KIRA_SYSCTL_OK;
    }

    /* Locate '=' delimiter */
    char *eq = strchr(buf, '=');
    if (eq == NULL) {
        set_table_error(table, line_no, "missing '=' delimiter in key=value assignment");
        return KIRA_SYSCTL_ERR_SYNTAX;
    }

    *eq = '\0';
    char *raw_key = buf;
    char *raw_val = eq + 1;

    trim_inplace(raw_key);
    trim_inplace(raw_val);

    bool ignore_err = false;
    if (raw_key[0] == '-') {
        ignore_err = true;
        raw_key++;
        trim_inplace(raw_key);
    }

    if (raw_key[0] == '\0') {
        set_table_error(table, line_no, "empty sysctl key");
        return KIRA_SYSCTL_ERR_SYNTAX;
    }

    char norm_key[KIRA_SYSCTL_KEY_MAX];
    int rc = kira_sysctl_normalize_key(raw_key, norm_key, sizeof(norm_key));
    if (rc != KIRA_SYSCTL_OK) {
        set_table_error(table, line_no, "invalid or unsafe sysctl key");
        return (rc == KIRA_SYSCTL_ERR_OVERFLOW) ? KIRA_SYSCTL_ERR_OVERFLOW : KIRA_SYSCTL_ERR_SYNTAX;
    }

    /* Parse value: handle optional quotes or strip unquoted inline comments */
    char parsed_val[KIRA_SYSCTL_VAL_MAX];
    size_t val_len = strlen(raw_val);
    if (val_len >= 2 &&
        ((raw_val[0] == '"' && raw_val[val_len - 1] == '"') ||
         (raw_val[0] == '\'' && raw_val[val_len - 1] == '\''))) {
        raw_val[val_len - 1] = '\0';
        raw_val++;
        val_len -= 2;
    } else if (val_len >= 1 && (raw_val[0] == '"' || raw_val[0] == '\'')) {
        /* Check if there is a closing quote followed by optional inline comment */
        char q = raw_val[0];
        char *close_q = strchr(raw_val + 1, q);
        if (close_q == NULL) {
            set_table_error(table, line_no, "unterminated quoted value");
            return KIRA_SYSCTL_ERR_SYNTAX;
        }
        char *after = close_q + 1;
        while (*after != '\0' && isspace((unsigned char)*after)) {
            after++;
        }
        if (*after != '\0' && *after != '#' && *after != ';') {
            set_table_error(table, line_no, "unexpected trailing characters after quoted value");
            return KIRA_SYSCTL_ERR_SYNTAX;
        }
        *close_q = '\0';
        raw_val++;
        val_len = strlen(raw_val);
    } else {
        /* Strip unquoted inline comment preceded by whitespace */
        for (size_t i = 0; raw_val[i] != '\0'; i++) {
            if ((raw_val[i] == '#' || raw_val[i] == ';') &&
                (i == 0 || isspace((unsigned char)raw_val[i - 1]))) {
                raw_val[i] = '\0';
                break;
            }
        }
        trim_inplace(raw_val);
        val_len = strlen(raw_val);
    }

    if (val_len >= sizeof(parsed_val)) {
        set_table_error(table, line_no, "value exceeds maximum length");
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }
    memcpy(parsed_val, raw_val, val_len + 1);

    if (table->count >= KIRA_SYSCTL_MAX_ENTRIES) {
        set_table_error(table, line_no, "exceeded maximum sysctl entry capacity");
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }

    kira_sysctl_entry_t *entry = &table->entries[table->count++];
    (void)snprintf(entry->key, sizeof(entry->key), "%s", norm_key);
    (void)snprintf(entry->value, sizeof(entry->value), "%s", parsed_val);
    entry->line_number = line_no;
    entry->ignore_errors = ignore_err;

    return KIRA_SYSCTL_OK;
}

int kira_sysctl_parse_string(const char *text, kira_sysctl_table_t *table) {
    if (text == NULL || table == NULL) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    memset(table, 0, sizeof(*table));

    const char *p = text;
    uint32_t line_no = 1;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - p) : strlen(p);
        if (len > 0 && p[len - 1] == '\r') {
            len--;
        }
        int rc = parse_sysctl_line(p, len, line_no, table);
        if (rc != KIRA_SYSCTL_OK) {
            return rc;
        }
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
        line_no++;
    }
    return KIRA_SYSCTL_OK;
}

int kira_sysctl_parse_file(const char *filepath, kira_sysctl_table_t *table) {
    if (filepath == NULL || filepath[0] == '\0' || table == NULL) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    memset(table, 0, sizeof(*table));

    FILE *fp = fopen(filepath, "r");
    if (fp == NULL) {
        set_table_error(table, 0, "failed to open sysctl.conf file");
        return KIRA_SYSCTL_ERR_IO;
    }

    char line[KIRA_SYSCTL_KEY_MAX + KIRA_SYSCTL_VAL_MAX + 64];
    uint32_t line_no = 1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        /* Detect truncated line (missing newline before EOF) */
        if (len == sizeof(line) - 1 && line[len - 1] != '\n' && !feof(fp)) {
            fclose(fp);
            set_table_error(table, line_no, "line exceeds maximum length");
            return KIRA_SYSCTL_ERR_OVERFLOW;
        }
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            len--;
        }
        int rc = parse_sysctl_line(line, len, line_no, table);
        if (rc != KIRA_SYSCTL_OK) {
            fclose(fp);
            return rc;
        }
        line_no++;
    }

    if (ferror(fp)) {
        fclose(fp);
        set_table_error(table, line_no, "I/O error while reading sysctl.conf");
        return KIRA_SYSCTL_ERR_IO;
    }

    fclose(fp);
    return KIRA_SYSCTL_OK;
}

const kira_sysctl_entry_t *kira_sysctl_table_get(const kira_sysctl_table_t *table,
                                                 const char *key) {
    if (table == NULL || key == NULL) {
        return NULL;
    }
    char norm_key[KIRA_SYSCTL_KEY_MAX];
    if (kira_sysctl_normalize_key(key, norm_key, sizeof(norm_key)) != KIRA_SYSCTL_OK) {
        return NULL;
    }
    /* Last-wins semantics matching Linux sysctl(8) */
    for (size_t i = table->count; i > 0; i--) {
        if (strcmp(table->entries[i - 1].key, norm_key) == 0) {
            return &table->entries[i - 1];
        }
    }
    return NULL;
}

int kira_sysctl_format_conf(const kira_sysctl_table_t *table,
                            char *out,
                            size_t out_cap) {
    if (table == NULL || out == NULL || out_cap == 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    out[0] = '\0';
    size_t pos = 0;
    char line[KIRA_SYSCTL_KEY_MAX + KIRA_SYSCTL_VAL_MAX + 16];

    for (size_t i = 0; i < table->count; i++) {
        const kira_sysctl_entry_t *e = &table->entries[i];
        int n = snprintf(line, sizeof(line), "%s%s = %s\n",
                         e->ignore_errors ? "-" : "",
                         e->key,
                         e->value);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return KIRA_SYSCTL_ERR_OVERFLOW;
        }
        int rc = append_fmt(out, out_cap, &pos, line);
        if (rc != KIRA_SYSCTL_OK) {
            return rc;
        }
    }
    return KIRA_SYSCTL_OK;
}

/* --- Live / mock /proc/sys parameter I/O --- */

int kira_sysctl_read_param(const char *proc_sys_root,
                           const char *key,
                           char *val_out,
                           size_t val_cap) {
    if (key == NULL || val_out == NULL || val_cap == 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    char path[KIRA_SYSCTL_PATH_MAX];
    int rc = kira_sysctl_key_to_path(proc_sys_root, key, path, sizeof(path));
    if (rc != KIRA_SYSCTL_OK) {
        return rc;
    }

    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return (errno == ENOENT) ? KIRA_SYSCTL_ERR_NOT_FOUND : KIRA_SYSCTL_ERR_IO;
    }

    char buf[KIRA_SYSCTL_VAL_MAX];
    if (fgets(buf, sizeof(buf), fp) == NULL) {
        bool had_err = ferror(fp) != 0;
        fclose(fp);
        if (had_err) {
            return KIRA_SYSCTL_ERR_IO;
        }
        buf[0] = '\0';
    } else {
        fclose(fp);
    }

    trim_inplace(buf);
    size_t len = strlen(buf);
    if (len + 1 > val_cap) {
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }
    memcpy(val_out, buf, len + 1);
    return KIRA_SYSCTL_OK;
}

int kira_sysctl_write_param(const char *proc_sys_root,
                            const char *key,
                            const char *value) {
    if (key == NULL || value == NULL) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    char path[KIRA_SYSCTL_PATH_MAX];
    int rc = kira_sysctl_key_to_path(proc_sys_root, key, path, sizeof(path));
    if (rc != KIRA_SYSCTL_OK) {
        return rc;
    }

    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        return (errno == ENOENT) ? KIRA_SYSCTL_ERR_NOT_FOUND : KIRA_SYSCTL_ERR_IO;
    }

    if (fprintf(fp, "%s\n", value) < 0) {
        fclose(fp);
        return KIRA_SYSCTL_ERR_IO;
    }
    if (fclose(fp) != 0) {
        return KIRA_SYSCTL_ERR_IO;
    }
    return KIRA_SYSCTL_OK;
}

/* --- Hardening baseline & security posture auditing --- */

int kira_sysctl_baseline_add_rule(kira_sysctl_baseline_t *baseline,
                                  const char *key,
                                  kira_sysctl_op_t op,
                                  int64_t expected_int,
                                  const char *expected_str,
                                  kira_sysctl_severity_t severity,
                                  uint32_t weight,
                                  const char *description) {
    if (baseline == NULL || key == NULL) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    if (baseline->count >= KIRA_SYSCTL_MAX_RULES) {
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }
    char norm_key[KIRA_SYSCTL_KEY_MAX];
    int rc = kira_sysctl_normalize_key(key, norm_key, sizeof(norm_key));
    if (rc != KIRA_SYSCTL_OK) {
        return rc;
    }

    kira_sysctl_rule_t *r = &baseline->rules[baseline->count++];
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->key, sizeof(r->key), "%s", norm_key);
    r->op = op;
    r->expected_int = expected_int;
    if (expected_str != NULL) {
        (void)snprintf(r->expected_str, sizeof(r->expected_str), "%s", expected_str);
    } else if (op != KIRA_SYSCTL_OP_EQ_STR) {
        (void)snprintf(r->expected_str, sizeof(r->expected_str), "%lld",
                       (long long)expected_int);
    }
    r->severity = severity;
    r->weight = (weight > 0) ? weight : 1U;
    if (description != NULL) {
        (void)snprintf(r->description, sizeof(r->description), "%s", description);
    }
    return KIRA_SYSCTL_OK;
}

void kira_sysctl_baseline_init_default(kira_sysctl_baseline_t *baseline) {
    if (baseline == NULL) {
        return;
    }
    memset(baseline, 0, sizeof(*baseline));

    /* Core KiraOS v1.4.0 Kernel Hardening Baseline (total weight = 100) */
    (void)kira_sysctl_baseline_add_rule(
        baseline, "kernel.kptr_restrict",
        KIRA_SYSCTL_OP_GE_INT, 2, "2",
        KIRA_SYSCTL_SEV_CRITICAL, 15,
        "Hide kernel pointers from all users regardless of privileges");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "kernel.dmesg_restrict",
        KIRA_SYSCTL_OP_EQ_INT, 1, "1",
        KIRA_SYSCTL_SEV_HIGH, 10,
        "Restrict access to kernel dmesg ring buffer to CAP_SYSLOG");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "kernel.randomize_va_space",
        KIRA_SYSCTL_OP_EQ_INT, 2, "2",
        KIRA_SYSCTL_SEV_CRITICAL, 15,
        "Enable full Address Space Layout Randomization (ASLR)");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "net.ipv4.tcp_syncookies",
        KIRA_SYSCTL_OP_EQ_INT, 1, "1",
        KIRA_SYSCTL_SEV_HIGH, 10,
        "Enable TCP SYN cookies to mitigate SYN flood DoS attacks");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "kernel.yama.ptrace_scope",
        KIRA_SYSCTL_OP_GE_INT, 1, "1",
        KIRA_SYSCTL_SEV_HIGH, 10,
        "Restrict ptrace attachment to direct child processes");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "kernel.unprivileged_bpf_disabled",
        KIRA_SYSCTL_OP_GE_INT, 1, "1",
        KIRA_SYSCTL_SEV_HIGH, 8,
        "Disable unprivileged eBPF syscall access");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "fs.protected_hardlinks",
        KIRA_SYSCTL_OP_EQ_INT, 1, "1",
        KIRA_SYSCTL_SEV_MEDIUM, 6,
        "Prevent hardlink creation to files not owned by the caller");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "fs.protected_symlinks",
        KIRA_SYSCTL_OP_EQ_INT, 1, "1",
        KIRA_SYSCTL_SEV_MEDIUM, 6,
        "Prevent following symlinks in world-writable sticky directories");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "fs.suid_dumpable",
        KIRA_SYSCTL_OP_EQ_INT, 0, "0",
        KIRA_SYSCTL_SEV_MEDIUM, 6,
        "Disable core dumps for setuid/setgid executables");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "net.ipv4.conf.all.rp_filter",
        KIRA_SYSCTL_OP_EQ_INT, 1, "1",
        KIRA_SYSCTL_SEV_MEDIUM, 5,
        "Enable strict reverse path filtering against IP spoofing");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "net.ipv4.conf.all.accept_redirects",
        KIRA_SYSCTL_OP_EQ_INT, 0, "0",
        KIRA_SYSCTL_SEV_LOW, 5,
        "Ignore ICMPv4 redirects to prevent route hijacking");

    (void)kira_sysctl_baseline_add_rule(
        baseline, "net.ipv4.icmp_echo_ignore_broadcasts",
        KIRA_SYSCTL_OP_EQ_INT, 1, "1",
        KIRA_SYSCTL_SEV_LOW, 4,
        "Ignore broadcast ICMP echo requests (Smurf attack protection)");
}

static kira_sysctl_status_t evaluate_rule(const kira_sysctl_rule_t *rule,
                                          const char *actual_val) {
    if (rule->op == KIRA_SYSCTL_OP_EQ_STR) {
        return (strcmp(actual_val, rule->expected_str) == 0)
                   ? KIRA_SYSCTL_STATUS_PASS
                   : KIRA_SYSCTL_STATUS_FAIL;
    }

    int64_t actual_int = 0;
    if (!parse_strict_int64(actual_val, &actual_int)) {
        return KIRA_SYSCTL_STATUS_PARSE_ERR;
    }

    switch (rule->op) {
        case KIRA_SYSCTL_OP_EQ_INT:
            return (actual_int == rule->expected_int)
                       ? KIRA_SYSCTL_STATUS_PASS
                       : KIRA_SYSCTL_STATUS_FAIL;
        case KIRA_SYSCTL_OP_GE_INT:
            return (actual_int >= rule->expected_int)
                       ? KIRA_SYSCTL_STATUS_PASS
                       : KIRA_SYSCTL_STATUS_FAIL;
        case KIRA_SYSCTL_OP_LE_INT:
            return (actual_int <= rule->expected_int)
                       ? KIRA_SYSCTL_STATUS_PASS
                       : KIRA_SYSCTL_STATUS_FAIL;
        case KIRA_SYSCTL_OP_EQ_STR:
        default:
            return KIRA_SYSCTL_STATUS_FAIL;
    }
}

static void finalize_report_score(kira_sysctl_report_t *report) {
    if (report->total_weight == 0) {
        report->score_pct = 0;
        report->grade = KIRA_SYSCTL_GRADE_F;
        return;
    }

    /* Rounded integer percentage 0..100 */
    uint64_t pct = ((uint64_t)report->earned_weight * 100ULL +
                    (uint64_t)(report->total_weight / 2U)) /
                   (uint64_t)report->total_weight;
    if (pct > 100ULL) {
        pct = 100ULL;
    }
    report->score_pct = (uint32_t)pct;

    /* Grade thresholds with critical-failure cap: any critical failure caps grade at C */
    kira_sysctl_grade_t g;
    if (report->score_pct >= 90U) {
        g = KIRA_SYSCTL_GRADE_A;
    } else if (report->score_pct >= 80U) {
        g = KIRA_SYSCTL_GRADE_B;
    } else if (report->score_pct >= 65U) {
        g = KIRA_SYSCTL_GRADE_C;
    } else if (report->score_pct >= 50U) {
        g = KIRA_SYSCTL_GRADE_D;
    } else {
        g = KIRA_SYSCTL_GRADE_F;
    }

    if (report->critical_failures > 0 && g > KIRA_SYSCTL_GRADE_C) {
        g = KIRA_SYSCTL_GRADE_C;
    }
    report->grade = g;
}

static void record_finding_stats(kira_sysctl_report_t *report,
                                 kira_sysctl_finding_t *f) {
    report->total_weight += f->rule.weight;
    switch (f->status) {
        case KIRA_SYSCTL_STATUS_PASS:
            f->earned_weight = f->rule.weight;
            report->earned_weight += f->rule.weight;
            report->passed_count++;
            break;
        case KIRA_SYSCTL_STATUS_FAIL:
            f->earned_weight = 0;
            report->failed_count++;
            if (f->rule.severity == KIRA_SYSCTL_SEV_CRITICAL) {
                report->critical_failures++;
            } else if (f->rule.severity == KIRA_SYSCTL_SEV_HIGH) {
                report->high_failures++;
            }
            break;
        case KIRA_SYSCTL_STATUS_MISSING:
            f->earned_weight = 0;
            report->missing_count++;
            if (f->rule.severity == KIRA_SYSCTL_SEV_CRITICAL) {
                report->critical_failures++;
            } else if (f->rule.severity == KIRA_SYSCTL_SEV_HIGH) {
                report->high_failures++;
            }
            break;
        case KIRA_SYSCTL_STATUS_PARSE_ERR:
            f->earned_weight = 0;
            report->parse_err_count++;
            if (f->rule.severity == KIRA_SYSCTL_SEV_CRITICAL) {
                report->critical_failures++;
            } else if (f->rule.severity == KIRA_SYSCTL_SEV_HIGH) {
                report->high_failures++;
            }
            break;
    }
}

int kira_sysctl_audit_procfs(const char *proc_sys_root,
                             const kira_sysctl_baseline_t *baseline,
                             kira_sysctl_report_t *report) {
    if (baseline == NULL || report == NULL) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    const char *root = (proc_sys_root != NULL && proc_sys_root[0] != '\0')
                           ? proc_sys_root
                           : KIRA_SYSCTL_DEFAULT_PROC_ROOT;
    if (!is_root_path_safe(root)) {
        return KIRA_SYSCTL_ERR_UNSAFE;
    }

    memset(report, 0, sizeof(*report));

    for (size_t i = 0; i < baseline->count && i < KIRA_SYSCTL_MAX_RULES; i++) {
        const kira_sysctl_rule_t *rule = &baseline->rules[i];
        kira_sysctl_finding_t *f = &report->findings[report->count++];
        memset(f, 0, sizeof(*f));
        f->rule = *rule;

        int prc = kira_sysctl_key_to_path(root, rule->key,
                                          f->resolved_path,
                                          sizeof(f->resolved_path));
        if (prc != KIRA_SYSCTL_OK) {
            f->status = KIRA_SYSCTL_STATUS_MISSING;
            record_finding_stats(report, f);
            continue;
        }

        int rrc = kira_sysctl_read_param(root, rule->key,
                                         f->actual_value,
                                         sizeof(f->actual_value));
        if (rrc == KIRA_SYSCTL_ERR_NOT_FOUND || rrc == KIRA_SYSCTL_ERR_IO) {
            f->status = KIRA_SYSCTL_STATUS_MISSING;
            f->actual_value[0] = '\0';
        } else if (rrc != KIRA_SYSCTL_OK) {
            f->status = KIRA_SYSCTL_STATUS_PARSE_ERR;
        } else {
            f->status = evaluate_rule(rule, f->actual_value);
        }

        record_finding_stats(report, f);
    }

    finalize_report_score(report);
    return KIRA_SYSCTL_OK;
}

int kira_sysctl_audit_table(const kira_sysctl_table_t *table,
                            const kira_sysctl_baseline_t *baseline,
                            kira_sysctl_report_t *report) {
    if (table == NULL || baseline == NULL || report == NULL) {
        return KIRA_SYSCTL_ERR_INVALID;
    }

    memset(report, 0, sizeof(*report));

    for (size_t i = 0; i < baseline->count && i < KIRA_SYSCTL_MAX_RULES; i++) {
        const kira_sysctl_rule_t *rule = &baseline->rules[i];
        kira_sysctl_finding_t *f = &report->findings[report->count++];
        memset(f, 0, sizeof(*f));
        f->rule = *rule;

        (void)kira_sysctl_key_to_path(KIRA_SYSCTL_DEFAULT_PROC_ROOT,
                                      rule->key,
                                      f->resolved_path,
                                      sizeof(f->resolved_path));

        const kira_sysctl_entry_t *entry = kira_sysctl_table_get(table, rule->key);
        if (entry == NULL) {
            f->status = KIRA_SYSCTL_STATUS_MISSING;
            f->actual_value[0] = '\0';
        } else {
            (void)snprintf(f->actual_value, sizeof(f->actual_value), "%s", entry->value);
            f->status = evaluate_rule(rule, f->actual_value);
        }

        record_finding_stats(report, f);
    }

    finalize_report_score(report);
    return KIRA_SYSCTL_OK;
}

int kira_sysctl_generate_remediation_conf(const kira_sysctl_report_t *report,
                                          char *out,
                                          size_t out_cap) {
    if (report == NULL || out == NULL || out_cap == 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    out[0] = '\0';
    size_t pos = 0;

    int rc = append_fmt(out, out_cap, &pos,
                        "# KiraOS v1.4.0 Kernel Hardening Remediation\n");
    if (rc != KIRA_SYSCTL_OK) {
        return rc;
    }

    size_t remediated = 0;
    char line[KIRA_SYSCTL_KEY_MAX + KIRA_SYSCTL_VAL_MAX + KIRA_SYSCTL_DESC_MAX + 64];

    for (size_t i = 0; i < report->count; i++) {
        const kira_sysctl_finding_t *f = &report->findings[i];
        if (f->status == KIRA_SYSCTL_STATUS_PASS) {
            continue;
        }
        int n = snprintf(line, sizeof(line),
                         "# [%s] %s\n%s = %s\n",
                         kira_sysctl_severity_name(f->rule.severity),
                         f->rule.description[0] != '\0' ? f->rule.description : "Hardening baseline",
                         f->rule.key,
                         f->rule.expected_str);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return KIRA_SYSCTL_ERR_OVERFLOW;
        }
        rc = append_fmt(out, out_cap, &pos, line);
        if (rc != KIRA_SYSCTL_OK) {
            return rc;
        }
        remediated++;
    }

    if (remediated == 0) {
        rc = append_fmt(out, out_cap, &pos, "# All baseline checks passed. No changes required.\n");
        if (rc != KIRA_SYSCTL_OK) {
            return rc;
        }
    }

    return KIRA_SYSCTL_OK;
}

int kira_sysctl_format_report(const kira_sysctl_report_t *report,
                              char *out,
                              size_t out_cap) {
    if (report == NULL || out == NULL || out_cap == 0) {
        return KIRA_SYSCTL_ERR_INVALID;
    }
    out[0] = '\0';
    size_t pos = 0;
    char line[512];

    int n = snprintf(line, sizeof(line),
                     "KiraOS Kernel Hardening Audit: Score %u/100 (Grade %s) | "
                     "Pass=%zu Fail=%zu Missing=%zu ParseErr=%zu\n",
                     report->score_pct,
                     kira_sysctl_grade_name(report->grade),
                     report->passed_count,
                     report->failed_count,
                     report->missing_count,
                     report->parse_err_count);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return KIRA_SYSCTL_ERR_OVERFLOW;
    }
    int rc = append_fmt(out, out_cap, &pos, line);
    if (rc != KIRA_SYSCTL_OK) {
        return rc;
    }

    for (size_t i = 0; i < report->count; i++) {
        const kira_sysctl_finding_t *f = &report->findings[i];
        n = snprintf(line, sizeof(line),
                     "[%-7s] %-8s %-38s actual=%-8s expected %s %s\n",
                     kira_sysctl_status_name(f->status),
                     kira_sysctl_severity_name(f->rule.severity),
                     f->rule.key,
                     f->actual_value[0] != '\0' ? f->actual_value : "<none>",
                     kira_sysctl_op_name(f->rule.op),
                     f->rule.expected_str);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return KIRA_SYSCTL_ERR_OVERFLOW;
        }
        rc = append_fmt(out, out_cap, &pos, line);
        if (rc != KIRA_SYSCTL_OK) {
            return rc;
        }
    }

    return KIRA_SYSCTL_OK;
}

/* --- Label helpers --- */

const char *kira_sysctl_status_name(kira_sysctl_status_t status) {
    switch (status) {
        case KIRA_SYSCTL_STATUS_PASS:      return "PASS";
        case KIRA_SYSCTL_STATUS_FAIL:      return "FAIL";
        case KIRA_SYSCTL_STATUS_MISSING:   return "MISSING";
        case KIRA_SYSCTL_STATUS_PARSE_ERR: return "BADVAL";
        default:                           return "UNKNOWN";
    }
}

const char *kira_sysctl_severity_name(kira_sysctl_severity_t severity) {
    switch (severity) {
        case KIRA_SYSCTL_SEV_LOW:      return "LOW";
        case KIRA_SYSCTL_SEV_MEDIUM:   return "MEDIUM";
        case KIRA_SYSCTL_SEV_HIGH:     return "HIGH";
        case KIRA_SYSCTL_SEV_CRITICAL: return "CRITICAL";
        default:                       return "UNKNOWN";
    }
}

const char *kira_sysctl_grade_name(kira_sysctl_grade_t grade) {
    switch (grade) {
        case KIRA_SYSCTL_GRADE_A: return "A";
        case KIRA_SYSCTL_GRADE_B: return "B";
        case KIRA_SYSCTL_GRADE_C: return "C";
        case KIRA_SYSCTL_GRADE_D: return "D";
        case KIRA_SYSCTL_GRADE_F: return "F";
        default:                  return "?";
    }
}

const char *kira_sysctl_op_name(kira_sysctl_op_t op) {
    switch (op) {
        case KIRA_SYSCTL_OP_EQ_INT: return "==";
        case KIRA_SYSCTL_OP_GE_INT: return ">=";
        case KIRA_SYSCTL_OP_LE_INT: return "<=";
        case KIRA_SYSCTL_OP_EQ_STR: return "==";
        default:                    return "?";
    }
}
