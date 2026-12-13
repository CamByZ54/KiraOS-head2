#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_waydroid.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* -------------------------------------------------------------------------
 * Internal pure-C11 helpers (strict ASCII, no locale-dependent ctype)
 * ------------------------------------------------------------------------- */

static bool wd_is_ascii_alpha(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool wd_is_ascii_digit(unsigned char c) {
    return c >= '0' && c <= '9';
}

static bool wd_is_ascii_alnum(unsigned char c) {
    return wd_is_ascii_alpha(c) || wd_is_ascii_digit(c);
}

static int wd_ascii_tolower(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return c;
}

static bool wd_streq_nocase(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (wd_ascii_tolower((unsigned char)*a) != wd_ascii_tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool wd_is_nul_terminated(const char *buf, size_t cap) {
    if (!buf || cap == 0U) {
        return false;
    }
    return memchr(buf, '\0', cap) != NULL;
}

static bool wd_copy_str(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (!dst || dst_cap == 0U || (!src && src_len > 0U)) {
        return false;
    }
    if (src_len >= dst_cap) {
        return false;
    }
    if (src_len > 0U) {
        /* Reject embedded NUL bytes that could cause truncation smuggling */
        if (memchr(src, '\0', src_len) != NULL) {
            return false;
        }
        memcpy(dst, src, src_len);
    }
    dst[src_len] = '\0';
    return true;
}

static bool wd_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static void wd_trim_slice(const char *in, size_t len, const char **out_start, size_t *out_len) {
    size_t start = 0U;
    size_t end = len;
    while (start < end && wd_is_space(in[start])) {
        start++;
    }
    while (end > start && wd_is_space(in[end - 1U])) {
        end--;
    }
    *out_start = in + start;
    *out_len = end - start;
}

static void wd_strip_quotes(const char **start, size_t *len) {
    if (*len >= 2U) {
        char first = (*start)[0];
        char last = (*start)[*len - 1U];
        if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
            *start += 1U;
            *len -= 2U;
        }
    }
}

static bool wd_is_shell_metachar(char c) {
    switch (c) {
        case ';':
        case '&':
        case '|':
        case '$':
        case '`':
        case '\\':
        case '\'':
        case '"':
        case '<':
        case '>':
        case '(':
        case ')':
        case '{':
        case '}':
        case '[':
        case ']':
        case '*':
        case '?':
        case '~':
        case '!':
        case '#':
        case '\n':
        case '\r':
        case '\t':
        case ' ':
            return true;
        default:
            return false;
    }
}

static bool wd_is_safe_path(const char *path) {
    size_t len;
    if (!path || path[0] != '/') {
        return false;
    }
    if (!wd_is_nul_terminated(path, KIRA_WAYDROID_PATH_MAX)) {
        return false;
    }
    len = strlen(path);
    if (len == 0U || len >= KIRA_WAYDROID_PATH_MAX) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c >= 0x7FU || wd_is_shell_metachar((char)c)) {
            return false;
        }
        /* Reject non-canonical double slashes */
        if (c == '/' && i + 1U < len && path[i + 1U] == '/') {
            return false;
        }
        /* Reject '.' and '..' path segments */
        if (c == '.' && (i == 0U || path[i - 1U] == '/')) {
            if (i + 1U == len || path[i + 1U] == '/') {
                return false;
            }
            if (i + 1U < len && path[i + 1U] == '.' &&
                (i + 2U == len || path[i + 2U] == '/')) {
                return false;
            }
        }
    }
    return true;
}

static bool wd_is_safe_local_path(const char *path) {
    if (!path || path[0] == '\0' || path[0] == '-') {
        return false;
    }
    if (path[0] == '/') {
        return wd_is_safe_path(path);
    }
    if (!wd_is_nul_terminated(path, KIRA_WAYDROID_PATH_MAX)) {
        return false;
    }
    for (size_t i = 0U; path[i] != '\0'; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c >= 0x7FU || c == ';' || c == '|' || c == '&' ||
            c == '$' || c == '`' || c == '<' || c == '>' || c == '\\' ||
            c == '\'' || c == '"' || c == '\n' || c == '\r') {
            return false;
        }
        if (c == '.' && path[i + 1U] == '.' &&
            (i == 0U || path[i - 1U] == '/') &&
            (path[i + 2U] == '\0' || path[i + 2U] == '/')) {
            return false;
        }
    }
    return true;
}

static bool wd_is_safe_socket_path(const char *path) {
    return wd_is_safe_local_path(path);
}

static bool wd_is_safe_token(const char *s, size_t max_len) {
    size_t len;
    if (!s || max_len == 0U || s[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(s, max_len)) {
        return false;
    }
    len = strlen(s);
    if (len == 0U || len >= max_len) {
        return false;
    }
    /* Reject leading '-' or '.' to prevent CLI option/path-dot smuggling */
    if (s[0] == '-' || s[0] == '.') {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(wd_is_ascii_alnum(c) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

static bool wd_parse_u32(const char *s, uint32_t *out) {
    uint64_t val = 0U;
    if (!s || s[0] == '\0' || !out) {
        return false;
    }
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        val = val * 10U + (uint64_t)(s[i] - '0');
        if (val > 0xFFFFFFFFULL) {
            return false;
        }
    }
    *out = (uint32_t)val;
    return true;
}

static uint16_t wd_read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint32_t wd_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static bool wd_pread_all(int fd, uint8_t *buf, size_t len, uint64_t offset) {
    size_t done = 0U;
    if (offset > (uint64_t)INT64_MAX || (uint64_t)len > (uint64_t)INT64_MAX - offset) {
        return false;
    }
    while (done < len) {
        ssize_t n = pread(fd, buf + done, len - done, (off_t)(offset + (uint64_t)done));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        done += (size_t)n;
    }
    return true;
}

static bool wd_zip_entry_is_safe(const uint8_t *name, size_t name_len) {
    size_t seg_start = 0U;

    if (!name || name_len == 0U) {
        return false;
    }
    /* Reject leading '/' or '\' */
    if (name[0] == '/' || name[0] == '\\') {
        return false;
    }
    /* Reject Windows drive-letter prefixed paths (e.g. C:foo or C:/foo) */
    if (name_len >= 2U && wd_is_ascii_alpha(name[0]) && name[1] == ':') {
        return false;
    }
    for (size_t i = 0U; i < name_len; i++) {
        uint8_t c = name[i];
        /* Reject embedded NUL, control characters, DEL, and backslashes */
        if (c < 0x20U || c == 0x7FU || c == '\\') {
            return false;
        }
        if (c == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 2U && name[seg_start] == '.' && name[seg_start + 1U] == '.') {
                return false;
            }
            seg_start = i + 1U;
        }
    }
    /* Check final path component for ".." */
    {
        size_t seg_len = name_len - seg_start;
        if (seg_len == 2U && name[seg_start] == '.' && name[seg_start + 1U] == '.') {
            return false;
        }
    }
    return true;
}

static void wd_record_offending_entry(char *dst, size_t dst_cap,
                                      const uint8_t *name, size_t name_len) {
    size_t copy_len;
    if (!dst || dst_cap == 0U) {
        return;
    }
    copy_len = (name_len < dst_cap - 1U) ? name_len : (dst_cap - 1U);
    for (size_t i = 0U; i < copy_len; i++) {
        uint8_t c = name[i];
        dst[i] = (c >= 0x20U && c < 0x7FU) ? (char)c : '?';
    }
    dst[copy_len] = '\0';
}

static bool wd_is_root_dex_entry(const uint8_t *name, size_t name_len) {
    /* Matches root-level classes*.dex (e.g. classes.dex, classes2.dex) */
    if (name_len < 11U) {
        return false;
    }
    if (memchr(name, '/', name_len) != NULL) {
        return false;
    }
    if (memcmp(name, "classes", 7U) != 0) {
        return false;
    }
    if (memcmp(name + (name_len - 4U), ".dex", 4U) != 0) {
        return false;
    }
    return true;
}

static bool wd_is_native_lib_entry(const uint8_t *name, size_t name_len) {
    if (name_len <= 4U) {
        return false;
    }
    if (memcmp(name, "lib/", 4U) != 0) {
        return false;
    }
    /* Exclude directory-only entries ending with '/' */
    if (name[name_len - 1U] == '/') {
        return false;
    }
    return true;
}

static kira_waydroid_err_t wd_cfg_set_prop(kira_waydroid_cfg_t *cfg,
                                           const char *key,
                                           size_t key_len,
                                           const char *val,
                                           size_t val_len) {
    char key_buf[KIRA_WAYDROID_PROP_KEY_MAX];
    char val_buf[KIRA_WAYDROID_PROP_VAL_MAX];

    if (key_len >= sizeof(key_buf) || val_len >= sizeof(val_buf)) {
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    if (!wd_copy_str(key_buf, sizeof(key_buf), key, key_len) ||
        !wd_copy_str(val_buf, sizeof(val_buf), val, val_len)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!kira_waydroid_validate_prop_key(key_buf) ||
        !kira_waydroid_validate_prop_value(val_buf)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    for (size_t i = 0U; i < cfg->prop_count; i++) {
        if (strcmp(cfg->props[i].key, key_buf) == 0) {
            (void)wd_copy_str(cfg->props[i].value, sizeof(cfg->props[i].value),
                              val_buf, strlen(val_buf));
            return KIRA_WAYDROID_OK;
        }
    }

    if (cfg->prop_count >= KIRA_WAYDROID_MAX_PROPS) {
        return KIRA_WAYDROID_ERR_LIMIT_REACHED;
    }

    (void)wd_copy_str(cfg->props[cfg->prop_count].key,
                      sizeof(cfg->props[cfg->prop_count].key),
                      key_buf, strlen(key_buf));
    (void)wd_copy_str(cfg->props[cfg->prop_count].value,
                      sizeof(cfg->props[cfg->prop_count].value),
                      val_buf, strlen(val_buf));
    cfg->prop_count++;
    return KIRA_WAYDROID_OK;
}

/* -------------------------------------------------------------------------
 * Configuration (waydroid.cfg INI) API
 * ------------------------------------------------------------------------- */

void kira_waydroid_cfg_init(kira_waydroid_cfg_t *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
}

kira_waydroid_err_t kira_waydroid_cfg_parse(kira_waydroid_cfg_t *cfg,
                                            const char *ini_text,
                                            size_t ini_len) {
    enum {
        SEC_NONE = 0,
        SEC_WAYDROID,
        SEC_PROPERTIES,
        SEC_OTHER
    } section = SEC_NONE;

    size_t pos = 0U;

    if (!cfg || (!ini_text && ini_len > 0U)) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }

    kira_waydroid_cfg_init(cfg);

    /* Reject embedded NUL bytes anywhere in INI input */
    if (ini_len > 0U && memchr(ini_text, '\0', ini_len) != NULL) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    while (pos < ini_len) {
        size_t line_start = pos;
        size_t line_end = pos;
        const char *trimmed = NULL;
        size_t trimmed_len = 0U;

        while (line_end < ini_len && ini_text[line_end] != '\n') {
            line_end++;
        }
        pos = (line_end < ini_len) ? (line_end + 1U) : ini_len;

        wd_trim_slice(ini_text + line_start, line_end - line_start, &trimmed, &trimmed_len);
        if (trimmed_len == 0U || trimmed[0] == '#' || trimmed[0] == ';') {
            continue;
        }

        /* Section header: [section_name] */
        if (trimmed[0] == '[') {
            const char *close_br = (const char *)memchr(trimmed, ']', trimmed_len);
            const char *sec_name = NULL;
            size_t sec_len = 0U;
            char sec_buf[64];

            if (!close_br) {
                return KIRA_WAYDROID_ERR_PARSE;
            }
            /* Ensure only whitespace or inline comment follows ']' */
            {
                size_t after_idx = (size_t)(close_br - trimmed) + 1U;
                const char *trail = NULL;
                size_t trail_len = 0U;
                wd_trim_slice(trimmed + after_idx, trimmed_len - after_idx, &trail, &trail_len);
                if (trail_len > 0U && trail[0] != '#' && trail[0] != ';') {
                    return KIRA_WAYDROID_ERR_PARSE;
                }
            }

            wd_trim_slice(trimmed + 1U, (size_t)(close_br - (trimmed + 1U)),
                          &sec_name, &sec_len);
            if (sec_len == 0U || !wd_copy_str(sec_buf, sizeof(sec_buf), sec_name, sec_len)) {
                return KIRA_WAYDROID_ERR_PARSE;
            }

            if (wd_streq_nocase(sec_buf, "waydroid")) {
                section = SEC_WAYDROID;
            } else if (wd_streq_nocase(sec_buf, "properties")) {
                section = SEC_PROPERTIES;
            } else {
                section = SEC_OTHER;
            }
            continue;
        }

        /* Key = Value line */
        {
            const char *eq = (const char *)memchr(trimmed, '=', trimmed_len);
            const char *key_ptr = NULL;
            const char *val_ptr = NULL;
            size_t key_len = 0U;
            size_t val_len = 0U;
            char key_buf[KIRA_WAYDROID_PROP_KEY_MAX];

            if (!eq) {
                return KIRA_WAYDROID_ERR_PARSE;
            }

            wd_trim_slice(trimmed, (size_t)(eq - trimmed), &key_ptr, &key_len);
            wd_trim_slice(eq + 1U, trimmed_len - (size_t)(eq - trimmed) - 1U,
                          &val_ptr, &val_len);
            wd_strip_quotes(&val_ptr, &val_len);

            if (key_len == 0U) {
                return KIRA_WAYDROID_ERR_PARSE;
            }
            if (!wd_copy_str(key_buf, sizeof(key_buf), key_ptr, key_len)) {
                return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
            }

            if (section == SEC_WAYDROID || section == SEC_NONE) {
                if (wd_streq_nocase(key_buf, "arch")) {
                    if (!wd_copy_str(cfg->arch, sizeof(cfg->arch), val_ptr, val_len)) {
                        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
                    }
                    cfg->has_arch = true;
                } else if (wd_streq_nocase(key_buf, "images_path")) {
                    if (!wd_copy_str(cfg->images_path, sizeof(cfg->images_path), val_ptr, val_len)) {
                        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
                    }
                    cfg->has_images_path = true;
                } else if (wd_streq_nocase(key_buf, "binder")) {
                    if (!wd_copy_str(cfg->binder, sizeof(cfg->binder), val_ptr, val_len)) {
                        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
                    }
                    cfg->has_binder = true;
                } else if (wd_streq_nocase(key_buf, "vendor_type")) {
                    if (!wd_copy_str(cfg->vendor_type, sizeof(cfg->vendor_type), val_ptr, val_len)) {
                        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
                    }
                    cfg->has_vendor_type = true;
                }
            } else if (section == SEC_PROPERTIES) {
                kira_waydroid_err_t err = wd_cfg_set_prop(cfg, key_ptr, key_len, val_ptr, val_len);
                if (err != KIRA_WAYDROID_OK) {
                    return err;
                }
            }
        }
    }

    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_cfg_validate(const kira_waydroid_cfg_t *cfg) {
    if (!cfg) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!cfg->has_arch || !cfg->has_images_path || !cfg->has_binder || !cfg->has_vendor_type) {
        return KIRA_WAYDROID_ERR_MISSING_FIELD;
    }
    if (!wd_is_safe_token(cfg->arch, sizeof(cfg->arch))) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_safe_path(cfg->images_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_safe_token(cfg->binder, sizeof(cfg->binder))) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_safe_token(cfg->vendor_type, sizeof(cfg->vendor_type))) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (cfg->prop_count > KIRA_WAYDROID_MAX_PROPS) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    for (size_t i = 0U; i < cfg->prop_count; i++) {
        if (!kira_waydroid_validate_prop_key(cfg->props[i].key) ||
            !kira_waydroid_validate_prop_value(cfg->props[i].value)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    }
    return KIRA_WAYDROID_OK;
}

const char *kira_waydroid_cfg_get_prop(const kira_waydroid_cfg_t *cfg, const char *key) {
    size_t count;
    if (!cfg || !key) {
        return NULL;
    }
    count = (cfg->prop_count <= KIRA_WAYDROID_MAX_PROPS)
                ? cfg->prop_count
                : KIRA_WAYDROID_MAX_PROPS;
    for (size_t i = 0U; i < count; i++) {
        if (strcmp(cfg->props[i].key, key) == 0) {
            return cfg->props[i].value;
        }
    }
    return NULL;
}

/* -------------------------------------------------------------------------
 * Session State Machine API
 * ------------------------------------------------------------------------- */

const char *kira_waydroid_state_str(kira_waydroid_state_t state) {
    switch (state) {
        case KIRA_WAYDROID_STATE_STOPPED:  return "STOPPED";
        case KIRA_WAYDROID_STATE_STARTING: return "STARTING";
        case KIRA_WAYDROID_STATE_RUNNING:  return "RUNNING";
        case KIRA_WAYDROID_STATE_FROZEN:   return "FROZEN";
        default:                           return "UNKNOWN";
    }
}

kira_waydroid_err_t kira_waydroid_state_parse(const char *str,
                                              kira_waydroid_state_t *out_state) {
    if (!str || !out_state) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (wd_streq_nocase(str, "STOPPED")) {
        *out_state = KIRA_WAYDROID_STATE_STOPPED;
        return KIRA_WAYDROID_OK;
    }
    if (wd_streq_nocase(str, "STARTING")) {
        *out_state = KIRA_WAYDROID_STATE_STARTING;
        return KIRA_WAYDROID_OK;
    }
    if (wd_streq_nocase(str, "RUNNING")) {
        *out_state = KIRA_WAYDROID_STATE_RUNNING;
        return KIRA_WAYDROID_OK;
    }
    if (wd_streq_nocase(str, "FROZEN")) {
        *out_state = KIRA_WAYDROID_STATE_FROZEN;
        return KIRA_WAYDROID_OK;
    }
    return KIRA_WAYDROID_ERR_PARSE;
}

bool kira_waydroid_state_can_transition(kira_waydroid_state_t from,
                                        kira_waydroid_state_t to) {
    if (from == to) {
        return true;
    }
    switch (from) {
        case KIRA_WAYDROID_STATE_STOPPED:
            return to == KIRA_WAYDROID_STATE_STARTING;
        case KIRA_WAYDROID_STATE_STARTING:
            return to == KIRA_WAYDROID_STATE_RUNNING ||
                   to == KIRA_WAYDROID_STATE_STOPPED;
        case KIRA_WAYDROID_STATE_RUNNING:
            return to == KIRA_WAYDROID_STATE_FROZEN ||
                   to == KIRA_WAYDROID_STATE_STOPPED;
        case KIRA_WAYDROID_STATE_FROZEN:
            return to == KIRA_WAYDROID_STATE_RUNNING ||
                   to == KIRA_WAYDROID_STATE_STOPPED;
        default:
            return false;
    }
}

/* -------------------------------------------------------------------------
 * Input Validation API
 * ------------------------------------------------------------------------- */

bool kira_waydroid_validate_package(const char *pkg) {
    size_t len;
    size_t seg_len = 0U;
    size_t dot_count = 0U;

    if (!pkg || pkg[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(pkg, KIRA_WAYDROID_PKG_MAX)) {
        return false;
    }
    len = strlen(pkg);
    if (len < 3U || len >= KIRA_WAYDROID_PKG_MAX) {
        return false;
    }
    if (pkg[0] == '.' || pkg[len - 1U] == '.') {
        return false;
    }

    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)pkg[i];
        if (c == '.') {
            if (seg_len == 0U) {
                return false; /* leading dot or consecutive ".." */
            }
            dot_count++;
            seg_len = 0U;
        } else {
            if (seg_len == 0U) {
                if (!wd_is_ascii_alpha(c)) {
                    return false; /* Android package segment must start with ASCII letter */
                }
            } else {
                if (!(wd_is_ascii_alnum(c) || c == '_')) {
                    return false;
                }
            }
            seg_len++;
        }
    }

    if (seg_len == 0U || dot_count == 0U) {
        return false;
    }
    return true;
}

bool kira_waydroid_valid_pkg_name(const char *pkg) {
    size_t len;
    size_t seg_len = 0U;
    size_t dot_count = 0U;

    if (!pkg || pkg[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(pkg, KIRA_WAYDROID_PKG_MAX + 1U)) {
        return false;
    }
    len = strlen(pkg);
    if (len < 3U || len > KIRA_WAYDROID_PKG_MAX) {
        return false;
    }
    if (!wd_is_ascii_alpha((unsigned char)pkg[0])) {
        return false;
    }
    if (pkg[len - 1U] == '.') {
        return false;
    }

    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)pkg[i];
        if (c == '.') {
            if (seg_len == 0U) {
                return false; /* leading '.' or consecutive ".." */
            }
            dot_count++;
            seg_len = 0U;
        } else if (wd_is_ascii_alnum(c) || c == '_') {
            seg_len++;
        } else {
            return false; /* spaces, control chars, shell metachars, non-ASCII */
        }
    }

    return seg_len > 0U && dot_count > 0U;
}

bool kira_waydroid_valid_apk_path(const char *path) {
    size_t len;

    if (!path || path[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(path, KIRA_WAYDROID_PATH_MAX)) {
        return false;
    }
    len = strlen(path);
    if (len < 5U || len >= KIRA_WAYDROID_PATH_MAX) {
        return false;
    }
    if (path[0] == '-') {
        return false;
    }

    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c >= 0x7FU || wd_is_shell_metachar((char)c)) {
            return false;
        }
        if (c == '.' && i + 1U < len && path[i + 1U] == '.') {
            return false;
        }
    }

    if (!wd_streq_nocase(path + (len - 4U), ".apk")) {
        return false;
    }
    if (path[len - 5U] == '/') {
        return false;
    }
    return true;
}

bool kira_waydroid_validate_prop_key(const char *key) {
    size_t len;
    if (!key || key[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(key, KIRA_WAYDROID_PROP_KEY_MAX)) {
        return false;
    }
    len = strlen(key);
    if (len == 0U || len >= KIRA_WAYDROID_PROP_KEY_MAX) {
        return false;
    }
    if (key[0] == '.' || key[0] == '-' || key[len - 1U] == '.') {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)key[i];
        if (!(wd_is_ascii_alnum(c) || c == '.' || c == '_' || c == '-')) {
            return false;
        }
        if (c == '.' && i + 1U < len && key[i + 1U] == '.') {
            return false;
        }
    }
    return true;
}

bool kira_waydroid_validate_prop_value(const char *value) {
    size_t len;
    if (!value || value[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(value, KIRA_WAYDROID_PROP_VAL_MAX)) {
        return false;
    }
    len = strlen(value);
    if (len == 0U || len >= KIRA_WAYDROID_PROP_VAL_MAX) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)value[i];
        if (c <= 0x20U || c >= 0x7FU || wd_is_shell_metachar((char)c)) {
            return false;
        }
    }
    return true;
}

bool kira_waydroid_validate_action(const char *action) {
    size_t len;
    size_t dot_count = 0U;
    size_t seg_len = 0U;

    if (!action || action[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(action, KIRA_WAYDROID_ACTION_MAX)) {
        return false;
    }
    len = strlen(action);
    if (len < 3U || len >= KIRA_WAYDROID_ACTION_MAX) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)action[i];
        if (c == '.') {
            if (seg_len == 0U) {
                return false;
            }
            dot_count++;
            seg_len = 0U;
        } else if (wd_is_ascii_alnum(c) || c == '_') {
            if (seg_len == 0U && !wd_is_ascii_alpha(c)) {
                return false;
            }
            seg_len++;
        } else {
            return false;
        }
    }
    return seg_len > 0U && dot_count > 0U;
}

bool kira_waydroid_validate_uri(const char *uri) {
    size_t len;
    size_t colon_pos = 0U;

    if (!uri || uri[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(uri, KIRA_WAYDROID_URI_MAX)) {
        return false;
    }
    len = strlen(uri);
    if (len < 4U || len >= KIRA_WAYDROID_URI_MAX) {
        return false;
    }

    /* Validate scheme: [A-Za-z][A-Za-z0-9+.-]* ':' */
    if (!wd_is_ascii_alpha((unsigned char)uri[0])) {
        return false;
    }
    for (size_t i = 1U; i < len; i++) {
        unsigned char c = (unsigned char)uri[i];
        if (c == ':') {
            colon_pos = i;
            break;
        }
        if (!(wd_is_ascii_alnum(c) || c == '+' || c == '-' || c == '.')) {
            return false;
        }
    }
    if (colon_pos == 0U || colon_pos + 1U >= len) {
        return false;
    }

    /* Validate remainder: RFC 3986 safe subset, no shell metachars or whitespace */
    for (size_t i = colon_pos + 1U; i < len; i++) {
        unsigned char c = (unsigned char)uri[i];
        if (c <= 0x20U || c >= 0x7FU) {
            return false;
        }
        /* Allow URI query/fragment chars like ? = / : @ % _ - . ~ + , #
         * but strictly reject shell-dangerous chars: ; & | $ ` \ ' " ( ) { } [ ] < > * ! \n */
        if (!(wd_is_ascii_alnum(c) || c == '/' || c == ':' || c == '.' || c == '-' ||
              c == '_' || c == '~' || c == '%' || c == '?' || c == '=' ||
              c == '+' || c == '@' || c == ',' || c == '#')) {
            return false;
        }
    }
    return true;
}

bool kira_waydroid_validate_mime(const char *mime) {
    size_t len;
    const char *slash = NULL;
    size_t type_len;
    size_t sub_len;

    if (!mime || mime[0] == '\0') {
        return false;
    }
    if (!wd_is_nul_terminated(mime, 64U)) {
        return false;
    }
    len = strlen(mime);
    if (len < 3U || len >= 64U) {
        return false;
    }
    slash = strchr(mime, '/');
    if (!slash || strchr(slash + 1U, '/') != NULL) {
        return false;
    }
    type_len = (size_t)(slash - mime);
    sub_len = len - type_len - 1U;
    if (type_len == 0U || sub_len == 0U) {
        return false;
    }
    if (!wd_is_ascii_alnum((unsigned char)mime[0]) ||
        !wd_is_ascii_alnum((unsigned char)slash[1])) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)mime[i];
        if (c == '/') {
            continue;
        }
        if (!(wd_is_ascii_alnum(c) || c == '-' || c == '.' || c == '+')) {
            return false;
        }
    }
    return true;
}

/* -------------------------------------------------------------------------
 * APK Pre-Flight Validation API
 * ------------------------------------------------------------------------- */

kira_waydroid_err_t kira_waydroid_validate_apk_file(const char *apk_path,
                                                    kira_waydroid_apk_check_t *out) {
    kira_waydroid_apk_check_t local_check;
    kira_waydroid_apk_check_t *check = out ? out : &local_check;
    int fd = -1;
    struct stat st;
    uint8_t lfh_magic[4];
    uint64_t file_size = 0U;
    size_t tail_len = 0U;
    uint64_t tail_off = 0U;
    uint8_t *tail_buf = NULL;
    uint8_t *cd_buf = NULL;
    bool eocd_found = false;
    uint16_t entries_total = 0U;
    uint32_t cd_size = 0U;
    uint32_t cd_offset = 0U;
    uint64_t eocd_file_offset = 0U;
    kira_waydroid_err_t res = KIRA_WAYDROID_ERR_BAD_APK;

    memset(check, 0, sizeof(*check));

    if (!apk_path || apk_path[0] == '\0') {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    for (const char *p = apk_path; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    }

    do {
        fd = open(apk_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno == ENOENT) {
            return KIRA_WAYDROID_ERR_NOT_FOUND;
        }
        if (errno == ELOOP) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        return KIRA_WAYDROID_ERR_IO;
    }

    if (fstat(fd, &st) != 0) {
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }
    if (!S_ISREG(st.st_mode)) {
        res = KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        goto cleanup;
    }
    if (st.st_size < 22 || (uint64_t)st.st_size > KIRA_WAYDROID_APK_MAX_BYTES) {
        res = KIRA_WAYDROID_ERR_BAD_APK;
        goto cleanup;
    }

    file_size = (uint64_t)st.st_size;
    check->file_size = file_size;

    /* Verify ZIP Local File Header magic: PK\x03\x04 */
    if (!wd_pread_all(fd, lfh_magic, sizeof(lfh_magic), 0U)) {
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }
    if (lfh_magic[0] != 0x50U || lfh_magic[1] != 0x4BU ||
        lfh_magic[2] != 0x03U || lfh_magic[3] != 0x04U) {
        res = KIRA_WAYDROID_ERR_BAD_APK;
        goto cleanup;
    }

    /* Locate End of Central Directory (PK\x05\x06) within last 22 + 65535 bytes */
    tail_len = (file_size < (uint64_t)(22U + 65535U))
                   ? (size_t)file_size
                   : (size_t)(22U + 65535U);
    tail_off = file_size - (uint64_t)tail_len;
    tail_buf = (uint8_t *)malloc(tail_len);
    if (!tail_buf) {
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }
    if (!wd_pread_all(fd, tail_buf, tail_len, tail_off)) {
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }

    for (size_t i = tail_len - 22U;; i--) {
        if (tail_buf[i] == 0x50U && tail_buf[i + 1U] == 0x4BU &&
            tail_buf[i + 2U] == 0x05U && tail_buf[i + 3U] == 0x06U) {
            uint16_t comment_len = wd_read_le16(tail_buf + i + 20U);
            if (i + 22U + (size_t)comment_len == tail_len) {
                uint16_t disk_num = wd_read_le16(tail_buf + i + 4U);
                uint16_t cd_disk = wd_read_le16(tail_buf + i + 6U);
                uint16_t entries_disk = wd_read_le16(tail_buf + i + 8U);
                entries_total = wd_read_le16(tail_buf + i + 10U);
                cd_size = wd_read_le32(tail_buf + i + 12U);
                cd_offset = wd_read_le32(tail_buf + i + 16U);
                eocd_file_offset = tail_off + (uint64_t)i;

                if (disk_num == 0U && cd_disk == 0U &&
                    entries_disk == entries_total &&
                    entries_total > 0U &&
                    entries_total != 0xFFFFU &&
                    entries_total < KIRA_WAYDROID_APK_MAX_ENTRIES &&
                    cd_size > 0U &&
                    cd_size != 0xFFFFFFFFU &&
                    cd_size <= (32U * 1024U * 1024U) &&
                    cd_offset != 0xFFFFFFFFU &&
                    (uint64_t)cd_offset <= eocd_file_offset &&
                    (uint64_t)cd_size <= eocd_file_offset - (uint64_t)cd_offset) {
                    eocd_found = true;
                }
                break;
            }
        }
        if (i == 0U) {
            break;
        }
    }

    if (!eocd_found) {
        res = KIRA_WAYDROID_ERR_BAD_APK;
        goto cleanup;
    }

    cd_buf = (uint8_t *)malloc((size_t)cd_size);
    if (!cd_buf) {
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }
    if (!wd_pread_all(fd, cd_buf, (size_t)cd_size, (uint64_t)cd_offset)) {
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }

    /* Walk Central Directory entries (PK\x01\x02) */
    {
        size_t pos = 0U;
        for (uint16_t idx = 0U; idx < entries_total; idx++) {
            const uint8_t *hdr;
            uint16_t ver_made_by;
            uint16_t name_len;
            uint16_t extra_len;
            uint16_t comment_len;
            uint32_t ext_attr;
            uint32_t lh_offset;
            uint64_t entry_total;
            const uint8_t *name_ptr;

            if ((size_t)cd_size - pos < 46U) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }
            hdr = cd_buf + pos;
            if (hdr[0] != 0x50U || hdr[1] != 0x4BU ||
                hdr[2] != 0x01U || hdr[3] != 0x02U) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }

            ver_made_by = wd_read_le16(hdr + 4U);
            name_len = wd_read_le16(hdr + 28U);
            extra_len = wd_read_le16(hdr + 30U);
            comment_len = wd_read_le16(hdr + 32U);
            ext_attr = wd_read_le32(hdr + 38U);
            lh_offset = wd_read_le32(hdr + 42U);

            if (name_len == 0U || lh_offset >= cd_offset ||
                (cd_offset - lh_offset) < 30U) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }

            entry_total = 46ULL + (uint64_t)name_len +
                          (uint64_t)extra_len + (uint64_t)comment_len;
            if (entry_total > (uint64_t)cd_size - (uint64_t)pos) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }

            name_ptr = hdr + 46U;

            /* Reject Unix symlinks (symlink Zip-Slip) and special device entries */
            if ((ver_made_by >> 8U) == 3U) {
                uint32_t unix_type = (ext_attr >> 16U) & 0170000U;
                if (unix_type == 0120000U) {
                    check->has_zip_slip = true;
                    wd_record_offending_entry(check->offending_entry,
                                              sizeof(check->offending_entry),
                                              name_ptr, (size_t)name_len);
                    res = KIRA_WAYDROID_ERR_ZIP_SLIP;
                    goto cleanup;
                }
                if (unix_type != 0U && unix_type != 0100000U && unix_type != 0040000U) {
                    res = KIRA_WAYDROID_ERR_BAD_APK;
                    goto cleanup;
                }
            }

            if (!wd_zip_entry_is_safe(name_ptr, (size_t)name_len)) {
                check->has_zip_slip = true;
                wd_record_offending_entry(check->offending_entry,
                                          sizeof(check->offending_entry),
                                          name_ptr, (size_t)name_len);
                res = KIRA_WAYDROID_ERR_ZIP_SLIP;
                goto cleanup;
            }

            if (name_len == 19U && memcmp(name_ptr, "AndroidManifest.xml", 19U) == 0) {
                check->has_manifest = true;
            } else if (wd_is_root_dex_entry(name_ptr, (size_t)name_len)) {
                check->dex_count++;
            } else if (wd_is_native_lib_entry(name_ptr, (size_t)name_len)) {
                check->native_lib_count++;
            }

            check->entry_count++;
            pos += (size_t)entry_total;
        }

        if (pos != (size_t)cd_size) {
            res = KIRA_WAYDROID_ERR_BAD_APK;
            goto cleanup;
        }
    }

    if (!check->has_manifest) {
        res = KIRA_WAYDROID_ERR_BAD_APK;
        goto cleanup;
    }

    res = KIRA_WAYDROID_OK;

cleanup:
    free(cd_buf);
    free(tail_buf);
    if (fd >= 0) {
        close(fd);
    }
    return res;
}

/* -------------------------------------------------------------------------
 * Safe Command Formatting API
 * ------------------------------------------------------------------------- */

kira_waydroid_err_t kira_waydroid_format_app_launch(const char *pkg,
                                                    char *out,
                                                    size_t out_cap) {
    int n;
    if (!pkg || !out || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!kira_waydroid_validate_package(pkg)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    n = snprintf(out, out_cap, "waydroid app launch %s", pkg);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_format_app_install(const char *apk_path,
                                                     char *out,
                                                     size_t out_cap) {
    size_t len;
    int n;
    if (!apk_path || !out || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!wd_is_safe_path(apk_path) || !kira_waydroid_valid_apk_path(apk_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    len = strlen(apk_path);
    if (len < 6U) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    n = snprintf(out, out_cap, "waydroid app install %s", apk_path);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_format_prop_set(const char *key,
                                                  const char *value,
                                                  char *out,
                                                  size_t out_cap) {
    int n;
    if (!key || !value || !out || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!kira_waydroid_validate_prop_key(key) || !kira_waydroid_validate_prop_value(value)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    n = snprintf(out, out_cap, "waydroid prop set %s %s", key, value);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_format_prop_get(const char *key,
                                                  char *out,
                                                  size_t out_cap) {
    int n;
    if (!key || !out || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!kira_waydroid_validate_prop_key(key)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    n = snprintf(out, out_cap, "waydroid prop get %s", key);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_format_multi_window(bool enabled,
                                                      char *out,
                                                      size_t out_cap) {
    return kira_waydroid_format_prop_set(KIRA_WAYDROID_PROP_MULTI_WINDOWS,
                                         enabled ? "true" : "false",
                                         out,
                                         out_cap);
}

kira_waydroid_err_t kira_waydroid_format_window_size(uint32_t width,
                                                     uint32_t height,
                                                     char *out_width_cmd,
                                                     size_t width_cap,
                                                     char *out_height_cmd,
                                                     size_t height_cap) {
    char w_buf[16];
    char h_buf[16];
    kira_waydroid_err_t err;

    if (!out_width_cmd || !out_height_cmd || width_cap == 0U || height_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (width < 240U || width > 7680U || height < 240U || height > 4320U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }

    (void)snprintf(w_buf, sizeof(w_buf), "%u", width);
    (void)snprintf(h_buf, sizeof(h_buf), "%u", height);

    err = kira_waydroid_format_prop_set(KIRA_WAYDROID_PROP_WIDTH, w_buf,
                                        out_width_cmd, width_cap);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    return kira_waydroid_format_prop_set(KIRA_WAYDROID_PROP_HEIGHT, h_buf,
                                         out_height_cmd, height_cap);
}

kira_waydroid_err_t kira_waydroid_format_session_cmd(kira_waydroid_session_cmd_t cmd,
                                                     char *out,
                                                     size_t out_cap) {
    const char *text = NULL;
    int n;

    if (!out || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    switch (cmd) {
        case KIRA_WAYDROID_CMD_SESSION_START:
            text = "waydroid session start";
            break;
        case KIRA_WAYDROID_CMD_SESSION_STOP:
            text = "waydroid session stop";
            break;
        case KIRA_WAYDROID_CMD_CONTAINER_FREEZE:
            text = "waydroid container freeze";
            break;
        case KIRA_WAYDROID_CMD_CONTAINER_UNFREEZE:
            text = "waydroid container unfreeze";
            break;
        case KIRA_WAYDROID_CMD_STATUS:
            text = "waydroid status";
            break;
        case KIRA_WAYDROID_CMD_SHOW_FULL_UI:
            text = "waydroid show-full-ui";
            break;
        default:
            return KIRA_WAYDROID_ERR_INVALID_ARG;
    }

    n = snprintf(out, out_cap, "%s", text);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_format_intent_cmd(const kira_waydroid_intent_t *intent,
                                                    char *out,
                                                    size_t out_cap) {
    bool has_action;
    bool has_uri;
    bool has_pkg;
    bool has_mime;
    size_t used = 0U;
    int n;

    if (!intent || !out || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }

    if (!wd_is_nul_terminated(intent->action, sizeof(intent->action)) ||
        !wd_is_nul_terminated(intent->uri, sizeof(intent->uri)) ||
        !wd_is_nul_terminated(intent->package_name, sizeof(intent->package_name)) ||
        !wd_is_nul_terminated(intent->mime_type, sizeof(intent->mime_type))) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    has_action = (intent->action[0] != '\0');
    has_uri = (intent->uri[0] != '\0');
    has_pkg = (intent->package_name[0] != '\0');
    has_mime = (intent->mime_type[0] != '\0');

    if (!has_action && !has_uri) {
        return KIRA_WAYDROID_ERR_MISSING_FIELD;
    }
    if (has_action && !kira_waydroid_validate_action(intent->action)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (has_uri && !kira_waydroid_validate_uri(intent->uri)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (has_pkg && !kira_waydroid_validate_package(intent->package_name)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (has_mime && !kira_waydroid_validate_mime(intent->mime_type)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    /* Simple URI intent uses Waydroid's native `waydroid app intent <uri>` */
    if (!has_action && has_uri && !has_pkg && !has_mime) {
        n = snprintf(out, out_cap, "waydroid app intent %s", intent->uri);
        if (n < 0 || (size_t)n >= out_cap) {
            return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
        }
        return KIRA_WAYDROID_OK;
    }

    if (!has_action) {
        return KIRA_WAYDROID_ERR_MISSING_FIELD;
    }

    n = snprintf(out, out_cap, "waydroid shell am start -a %s", intent->action);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    used = (size_t)n;

    if (has_uri) {
        n = snprintf(out + used, out_cap - used, " -d %s", intent->uri);
        if (n < 0 || (size_t)n >= out_cap - used) {
            return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
        }
        used += (size_t)n;
    }
    if (has_mime) {
        n = snprintf(out + used, out_cap - used, " -t %s", intent->mime_type);
        if (n < 0 || (size_t)n >= out_cap - used) {
            return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
        }
        used += (size_t)n;
    }
    if (has_pkg) {
        n = snprintf(out + used, out_cap - used, " -p %s", intent->package_name);
        if (n < 0 || (size_t)n >= out_cap - used) {
            return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
        }
    }

    return KIRA_WAYDROID_OK;
}

/* -------------------------------------------------------------------------
 * Controller API
 * ------------------------------------------------------------------------- */

void kira_waydroid_ctrl_init(kira_waydroid_ctrl_t *ctrl) {
    if (!ctrl) {
        return;
    }
    memset(ctrl, 0, sizeof(*ctrl));
    kira_waydroid_cfg_init(&ctrl->cfg);
    ctrl->state = KIRA_WAYDROID_STATE_STOPPED;
}

kira_waydroid_err_t kira_waydroid_ctrl_load_cfg(kira_waydroid_ctrl_t *ctrl,
                                                const char *ini_text,
                                                size_t ini_len) {
    kira_waydroid_cfg_t parsed;
    kira_waydroid_err_t err;
    const char *val;
    uint32_t dim;

    if (!ctrl || (!ini_text && ini_len > 0U)) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }

    err = kira_waydroid_cfg_parse(&parsed, ini_text, ini_len);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }

    err = kira_waydroid_cfg_validate(&parsed);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }

    ctrl->cfg = parsed;

    val = kira_waydroid_cfg_get_prop(&ctrl->cfg, KIRA_WAYDROID_PROP_MULTI_WINDOWS);
    if (val) {
        ctrl->multi_windows = wd_streq_nocase(val, "true") || strcmp(val, "1") == 0;
    }
    val = kira_waydroid_cfg_get_prop(&ctrl->cfg, KIRA_WAYDROID_PROP_CURSOR_SUBSURFACE);
    if (val) {
        ctrl->cursor_on_subsurface = wd_streq_nocase(val, "true") || strcmp(val, "1") == 0;
    }
    val = kira_waydroid_cfg_get_prop(&ctrl->cfg, KIRA_WAYDROID_PROP_WIDTH);
    if (val && wd_parse_u32(val, &dim)) {
        ctrl->window_width = dim;
    }
    val = kira_waydroid_cfg_get_prop(&ctrl->cfg, KIRA_WAYDROID_PROP_HEIGHT);
    if (val && wd_parse_u32(val, &dim)) {
        ctrl->window_height = dim;
    }

    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_ctrl_set_state(kira_waydroid_ctrl_t *ctrl,
                                                 kira_waydroid_state_t next_state) {
    if (!ctrl) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!kira_waydroid_state_can_transition(ctrl->state, next_state)) {
        return KIRA_WAYDROID_ERR_INVALID_STATE;
    }
    if (ctrl->state != next_state) {
        ctrl->state = next_state;
        ctrl->transition_count++;
        if (next_state == KIRA_WAYDROID_STATE_STOPPED) {
            ctrl->ip_address[0] = '\0';
        }
    }
    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_ctrl_sync_status(kira_waydroid_ctrl_t *ctrl,
                                                   const char *status_text,
                                                   size_t status_len) {
    size_t pos = 0U;
    bool found_session = false;
    bool found_container = false;
    kira_waydroid_state_t session_state = KIRA_WAYDROID_STATE_STOPPED;
    kira_waydroid_state_t container_state = KIRA_WAYDROID_STATE_STOPPED;

    if (!ctrl || (!status_text && status_len > 0U)) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (status_len > 0U && memchr(status_text, '\0', status_len) != NULL) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    while (pos < status_len) {
        size_t line_start = pos;
        size_t line_end = pos;
        const char *trimmed = NULL;
        size_t trimmed_len = 0U;
        const char *colon = NULL;

        while (line_end < status_len && status_text[line_end] != '\n') {
            line_end++;
        }
        pos = (line_end < status_len) ? (line_end + 1U) : status_len;

        wd_trim_slice(status_text + line_start, line_end - line_start, &trimmed, &trimmed_len);
        if (trimmed_len == 0U) {
            continue;
        }

        colon = (const char *)memchr(trimmed, ':', trimmed_len);
        if (!colon) {
            continue;
        }

        {
            const char *k_ptr = NULL;
            const char *v_ptr = NULL;
            size_t k_len = 0U;
            size_t v_len = 0U;
            char k_buf[64];
            char v_buf[128];

            wd_trim_slice(trimmed, (size_t)(colon - trimmed), &k_ptr, &k_len);
            wd_trim_slice(colon + 1U, trimmed_len - (size_t)(colon - trimmed) - 1U,
                          &v_ptr, &v_len);

            if (!wd_copy_str(k_buf, sizeof(k_buf), k_ptr, k_len) ||
                !wd_copy_str(v_buf, sizeof(v_buf), v_ptr, v_len)) {
                continue;
            }

            if (wd_streq_nocase(k_buf, "Session")) {
                if (kira_waydroid_state_parse(v_buf, &session_state) == KIRA_WAYDROID_OK) {
                    found_session = true;
                }
            } else if (wd_streq_nocase(k_buf, "Container")) {
                if (kira_waydroid_state_parse(v_buf, &container_state) == KIRA_WAYDROID_OK) {
                    found_container = true;
                }
            } else if (wd_streq_nocase(k_buf, "IP address")) {
                if (wd_is_safe_token(v_buf, sizeof(ctrl->ip_address))) {
                    (void)wd_copy_str(ctrl->ip_address, sizeof(ctrl->ip_address),
                                      v_buf, strlen(v_buf));
                }
            } else if (wd_streq_nocase(k_buf, "Vendor type")) {
                if (wd_is_safe_token(v_buf, sizeof(ctrl->cfg.vendor_type))) {
                    (void)wd_copy_str(ctrl->cfg.vendor_type, sizeof(ctrl->cfg.vendor_type),
                                      v_buf, strlen(v_buf));
                    ctrl->cfg.has_vendor_type = true;
                }
            }
        }
    }

    if (!found_session && !found_container) {
        return KIRA_WAYDROID_ERR_PARSE;
    }

    /* Container FROZEN takes precedence when session is active */
    {
        kira_waydroid_state_t resolved = found_session ? session_state : container_state;
        if (found_container && container_state == KIRA_WAYDROID_STATE_FROZEN) {
            resolved = KIRA_WAYDROID_STATE_FROZEN;
        }
        if (ctrl->state != resolved) {
            ctrl->state = resolved;
            ctrl->transition_count++;
            if (resolved == KIRA_WAYDROID_STATE_STOPPED) {
                ctrl->ip_address[0] = '\0';
            }
        }
    }

    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_ctrl_set_multi_window(kira_waydroid_ctrl_t *ctrl,
                                                        bool enabled,
                                                        char *out_cmd,
                                                        size_t out_cap) {
    kira_waydroid_err_t err;
    if (!ctrl || !out_cmd || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    err = kira_waydroid_format_multi_window(enabled, out_cmd, out_cap);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    ctrl->multi_windows = enabled;
    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_ctrl_launch_app(kira_waydroid_ctrl_t *ctrl,
                                                  const char *pkg,
                                                  char *out_cmd,
                                                  size_t out_cap) {
    kira_waydroid_err_t err;
    if (!ctrl || !pkg || !out_cmd || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (ctrl->state != KIRA_WAYDROID_STATE_RUNNING) {
        return KIRA_WAYDROID_ERR_INVALID_STATE;
    }
    err = kira_waydroid_format_app_launch(pkg, out_cmd, out_cap);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    ctrl->launch_count++;
    return KIRA_WAYDROID_OK;
}

kira_waydroid_err_t kira_waydroid_ctrl_send_intent(kira_waydroid_ctrl_t *ctrl,
                                                   const kira_waydroid_intent_t *intent,
                                                   char *out_cmd,
                                                   size_t out_cap) {
    kira_waydroid_err_t err;
    if (!ctrl || !intent || !out_cmd || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (ctrl->state != KIRA_WAYDROID_STATE_RUNNING) {
        return KIRA_WAYDROID_ERR_INVALID_STATE;
    }
    err = kira_waydroid_format_intent_cmd(intent, out_cmd, out_cap);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    ctrl->intent_count++;
    return KIRA_WAYDROID_OK;
}

/* -------------------------------------------------------------------------
 * Scoped binderfs & Split-Privilege Wayland Socket Isolation API
 * ------------------------------------------------------------------------- */

int kira_waydroid_validate_isolation(const kira_waydroid_isolation_t *iso) {
    if (!iso) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (iso->binderfs_max_nodes < 1U ||
        iso->binderfs_max_nodes > KIRA_WAYDROID_BINDERFS_MAX_NODES) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (iso->split_privilege && iso->allow_privileged_lxc_in_session) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_nul_terminated(iso->wl_socket_path, sizeof(iso->wl_socket_path))) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (iso->wl_socket_path[0] != '\0') {
        struct stat st;
        if (!wd_is_safe_socket_path(iso->wl_socket_path)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        if (lstat(iso->wl_socket_path, &st) != 0) {
            if (errno == ENOENT) {
                return KIRA_WAYDROID_ERR_NOT_FOUND;
            }
            return KIRA_WAYDROID_ERR_IO;
        }
        if (S_ISLNK(st.st_mode)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        if (!S_ISSOCK(st.st_mode)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        if ((uint32_t)st.st_uid != iso->session_uid) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    }
    return KIRA_WAYDROID_OK;
}

/* -------------------------------------------------------------------------
 * Waydroid Android APK Binder Bridge Hardening API
 * ------------------------------------------------------------------------- */

static bool wd_has_unsafe_path_chars_or_dotdot(const char *path, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c >= 0x7FU || wd_is_shell_metachar((char)c)) {
            return true;
        }
        /* Reject non-canonical double slashes */
        if (c == '/' && i + 1U < len && path[i + 1U] == '/') {
            return true;
        }
        /* Reject any ".." sequence and "." path components */
        if (c == '.' && i + 1U < len && path[i + 1U] == '.') {
            return true;
        }
        if (c == '.' && (i == 0U || path[i - 1U] == '/') &&
            (i + 1U == len || path[i + 1U] == '/')) {
            return true;
        }
    }
    return false;
}

int kira_waydroid_validate_apk_bridge(const char *binder_node,
                                      const char *apk_abi,
                                      int has_ndk_translation,
                                      const char *install_dir) {
    size_t binder_len;
    size_t install_len;
    bool abi_ok = false;

    if (!binder_node || !apk_abi || !install_dir) {
        return -1;
    }

    /* Validate binder_node: must be /dev/binder[0-9]* or /dev/binderfs/<node> */
    if (!wd_is_nul_terminated(binder_node, KIRA_WAYDROID_PATH_MAX)) {
        return -1;
    }
    binder_len = strlen(binder_node);
    if (binder_len < 11U || binder_len >= KIRA_WAYDROID_PATH_MAX) {
        return -1;
    }
    if (wd_has_unsafe_path_chars_or_dotdot(binder_node, binder_len)) {
        return -1;
    }
    if (binder_node[binder_len - 1U] == '/') {
        return -1;
    }
    if (strncmp(binder_node, "/dev/binderfs/", 14U) == 0) {
        if (binder_len <= 14U || binder_node[14U] == '-') {
            return -1;
        }
    } else if (strncmp(binder_node, "/dev/binder", 11U) == 0) {
        for (size_t i = 11U; i < binder_len; i++) {
            if (!wd_is_ascii_digit((unsigned char)binder_node[i])) {
                return -1;
            }
        }
    } else {
        return -1;
    }

    /* Validate apk_abi & NDK translation gate */
    if (strcmp(apk_abi, "x86_64") == 0 || strcmp(apk_abi, "x86") == 0) {
        abi_ok = true;
    } else if (strcmp(apk_abi, "arm64-v8a") == 0 || strcmp(apk_abi, "armeabi-v7a") == 0) {
        abi_ok = (has_ndk_translation == 1);
    }
    if (!abi_ok) {
        return -1;
    }

    /* Validate install_dir: safe canonical absolute path, no "/data/local/tmp" */
    if (!wd_is_nul_terminated(install_dir, KIRA_WAYDROID_PATH_MAX)) {
        return -1;
    }
    install_len = strlen(install_dir);
    if (install_len == 0U || install_len >= KIRA_WAYDROID_PATH_MAX || install_dir[0] != '/') {
        return -1;
    }
    if (wd_has_unsafe_path_chars_or_dotdot(install_dir, install_len)) {
        return -1;
    }
    if (strstr(install_dir, "/data/local/tmp") != NULL) {
        return -1;
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * Waydroid 0 MiB Idle Teardown + Private binderfs + memfd
 * ------------------------------------------------------------------------- */

int kira_wd_plan_zero_idle_teardown(uint32_t idle_sec,
                                    bool active_windows,
                                    kira_wd_idle_teardown_plan_t *out) {
    if (!out) {
        return -EINVAL;
    }

    out->grace_sec = 90U;
    out->should_teardown = (!active_windows && idle_sec >= 90U);
    out->use_cgroup_kill = true;
    out->wait_populated_zero = true;
    out->forbid_mnt_detach = true;
    out->est_reclaim_mib = out->should_teardown ? 480U : 0U;
    return 0;
}

int kira_wd_probe_binderfs(const char *features_dir,
                           kira_wd_binderfs_probe_t *out) {
    if (!out) {
        return -EINVAL;
    }

    out->memfd_enforced = true;
    out->suspend_action_none = true;
    out->binderfs_present = false;
    out->rust_binder_ready = false;

    if (features_dir && features_dir[0] != '\0') {
        int dirfd;
        if (!wd_is_safe_local_path(features_dir)) {
            return -EINVAL;
        }
        dirfd = open(features_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dirfd >= 0) {
            int rfd;
            out->binderfs_present = true;
            do {
                rfd = openat(dirfd, "rust_binder", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            } while (rfd < 0 && errno == EINTR);
            if (rfd >= 0) {
                out->rust_binder_ready = true;
                (void)close(rfd);
            }
            (void)close(dirfd);
        }
    }

    return 0;
}

int kira_wd_w28_selftest(void) {
    kira_wd_idle_teardown_plan_t plan;
    kira_wd_binderfs_probe_t probe;

    if (kira_wd_plan_zero_idle_teardown(0U, false, NULL) != -EINVAL) {
        return -1;
    }

    /* Active window defers teardown even past 90s grace */
    if (kira_wd_plan_zero_idle_teardown(120U, true, &plan) != 0 ||
        plan.grace_sec != 90U ||
        plan.should_teardown ||
        !plan.use_cgroup_kill ||
        !plan.wait_populated_zero ||
        !plan.forbid_mnt_detach ||
        plan.est_reclaim_mib != 0U) {
        return -1;
    }

    /* Below 90s grace defers teardown */
    if (kira_wd_plan_zero_idle_teardown(89U, false, &plan) != 0 ||
        plan.grace_sec != 90U ||
        plan.should_teardown ||
        plan.est_reclaim_mib != 0U) {
        return -1;
    }

    /* >=90s idle with no active windows triggers 0 MiB teardown */
    if (kira_wd_plan_zero_idle_teardown(90U, false, &plan) != 0 ||
        plan.grace_sec != 90U ||
        !plan.should_teardown ||
        !plan.use_cgroup_kill ||
        !plan.wait_populated_zero ||
        !plan.forbid_mnt_detach ||
        plan.est_reclaim_mib != 480U) {
        return -1;
    }

    if (kira_wd_probe_binderfs(NULL, NULL) != -EINVAL) {
        return -1;
    }

    if (kira_wd_probe_binderfs(NULL, &probe) != 0 ||
        !probe.memfd_enforced ||
        !probe.suspend_action_none ||
        probe.binderfs_present ||
        probe.rust_binder_ready) {
        return -1;
    }

    if (kira_wd_probe_binderfs("/nonexistent/kira_wd_binderfs_w28", &probe) != 0 ||
        !probe.memfd_enforced ||
        !probe.suspend_action_none ||
        probe.binderfs_present ||
        probe.rust_binder_ready) {
        return -1;
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * Dynamic BINDER_CTL_ADD Allocator (Linux 6.18+/7.4 Rust Binder)
 * ------------------------------------------------------------------------- */

static uint32_t g_wd_binder_nodes_allocated = 0U;

int kira_wd_validate_binder_name(const char *name) {
    size_t len = 0U;

    if (!name || name[0] == '\0' || name[0] == '-') {
        return -EINVAL;
    }

    while (len < KIRA_WD_BINDER_NAME_MAX && name[len] != '\0') {
        unsigned char c = (unsigned char)name[len];
        if (!(wd_is_ascii_alnum(c) || c == '_' || c == '-')) {
            return -EINVAL;
        }
        len++;
    }

    if (len == 0U || len >= KIRA_WD_BINDER_NAME_MAX) {
        return -EINVAL;
    }

    return 0;
}

int kira_wd_binder_ctl_add(const char *binder_ctl_path,
                           const char *node_name,
                           uint32_t *out_major,
                           uint32_t *out_minor) {
    kira_wd_binderfs_dev_t dev;
    struct stat st;
    size_t name_len;
    int fd;

    if (!binder_ctl_path || binder_ctl_path[0] == '\0' || !node_name) {
        return -EINVAL;
    }

    if (!wd_is_safe_local_path(binder_ctl_path)) {
        return -EINVAL;
    }

    if (kira_wd_validate_binder_name(node_name) != 0) {
        return -EINVAL;
    }

    if (g_wd_binder_nodes_allocated >= KIRA_WD_MAX_BINDER_NODES) {
        return -ENOSPC;
    }

    fd = open(binder_ctl_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }

    if (fstat(fd, &st) != 0) {
        (void)close(fd);
        return -EIO;
    }
    if (!S_ISCHR(st.st_mode)) {
        (void)close(fd);
        return -ENOTTY;
    }

    memset(&dev, 0, sizeof(dev));
    name_len = strlen(node_name);
    if (name_len >= sizeof(dev.name)) {
        (void)close(fd);
        return -EINVAL;
    }
    memcpy(dev.name, node_name, name_len);
    dev.name[name_len] = '\0';

    if (ioctl(fd, KIRA_BINDER_CTL_ADD, &dev) < 0) {
        int err = errno;
        (void)close(fd);
        return (err > 0) ? -err : -EIO;
    }

    (void)close(fd);
    g_wd_binder_nodes_allocated++;

    if (out_major) {
        *out_major = dev.major;
    }
    if (out_minor) {
        *out_minor = dev.minor;
    }

    return 0;
}

int kira_wd_w29_selftest(void) {
    char max_name[KIRA_WD_BINDER_NAME_MAX + 1U];
    uint32_t major = 0U;
    uint32_t minor = 0U;
    int rc;

    /* Valid binder node names */
    if (kira_wd_validate_binder_name("kira-binder0") != 0 ||
        kira_wd_validate_binder_name("anbox_hwbinder") != 0 ||
        kira_wd_validate_binder_name("A1") != 0) {
        return -1;
    }

    /* Exact boundary: 31 chars valid, 32 chars rejected */
    memset(max_name, 'a', KIRA_WD_BINDER_NAME_MAX - 1U);
    max_name[KIRA_WD_BINDER_NAME_MAX - 1U] = '\0';
    if (kira_wd_validate_binder_name(max_name) != 0) {
        return -1;
    }
    max_name[KIRA_WD_BINDER_NAME_MAX - 1U] = 'b';
    max_name[KIRA_WD_BINDER_NAME_MAX] = '\0';
    if (kira_wd_validate_binder_name(max_name) != -EINVAL) {
        return -1;
    }

    /* Invalid binder node names */
    if (kira_wd_validate_binder_name(NULL) != -EINVAL ||
        kira_wd_validate_binder_name("") != -EINVAL ||
        kira_wd_validate_binder_name("..") != -EINVAL ||
        kira_wd_validate_binder_name("../escape") != -EINVAL ||
        kira_wd_validate_binder_name("foo/bar") != -EINVAL ||
        kira_wd_validate_binder_name("foo..bar") != -EINVAL ||
        kira_wd_validate_binder_name("bad;id") != -EINVAL) {
        return -1;
    }

    /* Argument validation and ENOENT handling */
    if (kira_wd_binder_ctl_add(NULL, "kira-binder0", &major, &minor) != -EINVAL ||
        kira_wd_binder_ctl_add("/dev/null", NULL, &major, &minor) != -EINVAL ||
        kira_wd_binder_ctl_add("/dev/null", "../evil", &major, &minor) != -EINVAL ||
        kira_wd_binder_ctl_add("/nonexistent/kira_wd_binder_ctl_w29",
                               "kira-binder0", &major, &minor) != -ENOENT) {
        return -1;
    }

    /* Non-binder character device (/dev/null) returns -ENOTTY */
    rc = kira_wd_binder_ctl_add("/dev/null", "kira-binder0", &major, &minor);
    if (rc != -ENOTTY) {
        return -1;
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * Parent-Side PSI-v2 Throttled readahead(2) Prefetcher
 * ------------------------------------------------------------------------- */

static bool wd_parse_psi_bp(const char *buf, const char *prefix, uint32_t *out_bp) {
    const char *p = buf;
    size_t plen = strlen(prefix);
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        if (strncmp(p, prefix, plen) == 0) {
            const char *a = strstr(p, "avg10=");
            if (a && (!eol || a < eol)) {
                uint32_t whole = 0U, frac = 0U, mult = 10U;
                a += 6;
                if (!wd_is_ascii_digit((unsigned char)*a)) {
                    return false;
                }
                while (wd_is_ascii_digit((unsigned char)*a)) {
                    if (whole <= 100U) {
                        whole = whole * 10U + (uint32_t)(*a - '0');
                    }
                    a++;
                }
                if (*a == '.') {
                    a++;
                    while (wd_is_ascii_digit((unsigned char)*a)) {
                        if (mult > 0U) {
                            frac += (uint32_t)(*a - '0') * mult;
                            mult /= 10U;
                        }
                        a++;
                    }
                }
                uint32_t bp = whole * 100U + frac;
                *out_bp = (bp > 10000U) ? 10000U : bp;
                return true;
            }
        }
        if (!eol) {
            break;
        }
        p = eol + 1;
    }
    return false;
}

int kira_wd_probe_psi_mem(const char *psi_path,
                          uint32_t *some_bp,
                          uint32_t *full_bp,
                          kira_psi_level_t *out_level) {
    const char *path = psi_path ? psi_path : "/proc/pressure/memory";
    char buf[512];
    struct stat st;
    uint32_t s_bp = 0U, f_bp = 0U;
    if (some_bp) { *some_bp = 0U; }
    if (full_bp) { *full_bp = 0U; }
    if (out_level) { *out_level = KIRA_MGLRU_PSI_NONE; }
    if (!wd_is_safe_path(path)) {
        return -EINVAL;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int err = errno;
        return (err == ELOOP) ? -EINVAL : ((err > 0) ? -err : -EIO);
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -EINVAL;
    }
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1U);
    } while (n < 0 && errno == EINTR);
    int err = errno;
    (void)close(fd);
    if (n < 0) {
        return (err > 0) ? -err : -EIO;
    }
    buf[(size_t)n] = '\0';
    bool has_some = wd_parse_psi_bp(buf, "some ", &s_bp);
    bool has_full = wd_parse_psi_bp(buf, "full ", &f_bp);
    if (!has_some && !has_full) {
        return -EINVAL;
    }
    if (some_bp) { *some_bp = s_bp; }
    if (full_bp) { *full_bp = f_bp; }
    if (out_level) { *out_level = kira_psi_classify_bp(s_bp, f_bp); }
    return 0;
}

int kira_wd_prefetch_profile(int base_dirfd,
                             const char *rel_file,
                             const kira_prefetch_extent_t *ext,
                             size_t n_ext,
                             kira_psi_level_t psi,
                             size_t *bytes_queued_out) {
    if (bytes_queued_out) {
        *bytes_queued_out = 0U;
    }
    if (base_dirfd < 0 || !rel_file || rel_file[0] == '\0' ||
        rel_file[0] == '/' || !wd_is_nul_terminated(rel_file, KIRA_WAYDROID_PATH_MAX) ||
        (!ext && n_ext > 0U) || n_ext > KIRA_PREFETCH_MAX_EXTENTS) {
        return -EINVAL;
    }
    if (wd_has_unsafe_path_chars_or_dotdot(rel_file, strlen(rel_file))) {
        return -EINVAL;
    }
    if (psi == KIRA_MGLRU_PSI_CRITICAL) {
        return 0;
    }
    size_t ext_cap, total_cap;
    if (psi == KIRA_MGLRU_PSI_NONE) {
        ext_cap = 256U * 1024U;
        total_cap = 2U * 1024U * 1024U;
    } else if (psi == KIRA_MGLRU_PSI_ELEVATED) {
        ext_cap = 64U * 1024U;
        total_cap = 512U * 1024U;
    } else {
        return -EINVAL;
    }
    int fd = openat(base_dirfd, rel_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int err = errno;
        return (err == ELOOP || err == EISDIR) ? -EINVAL : ((err > 0) ? -err : -EIO);
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -EINVAL;
    }
    struct timespec t0, now;
    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    size_t queued = 0U;
    for (size_t i = 0U; i < n_ext && queued < total_cap; i++) {
        (void)clock_gettime(CLOCK_MONOTONIC, &now);
        int64_t ms = (int64_t)(now.tv_sec - t0.tv_sec) * 1000LL +
                     (int64_t)(now.tv_nsec - t0.tv_nsec) / 1000000LL;
        if (ms > (int64_t)KIRA_PREFETCH_MAX_MS) {
            break;
        }
        if (st.st_size <= 0 || ext[i].offset >= (uint64_t)st.st_size || ext[i].length == 0U) {
            continue;
        }
        uint64_t len64 = (uint64_t)ext[i].length;
        uint64_t rem_file = (uint64_t)st.st_size - ext[i].offset;
        size_t rem_budget = total_cap - queued;
        if (len64 > (uint64_t)ext_cap) { len64 = (uint64_t)ext_cap; }
        if (len64 > rem_file) { len64 = rem_file; }
        if (len64 > (uint64_t)rem_budget) { len64 = (uint64_t)rem_budget; }
        size_t len = (size_t)len64;
        if (len > 0U && readahead(fd, (off64_t)ext[i].offset, len) == 0) {
            queued += len;
        }
    }
    (void)close(fd);
    if (bytes_queued_out) {
        *bytes_queued_out = queued;
    }
    return 0;
}

int kira_wd_w30_selftest(void) {
    char dir[96], psi_p[128], dat_p[128], sub_p[128], lnk_p[128];
    int rc = -1, dirfd = -1;
    snprintf(dir, sizeof(dir), "/tmp/kira_wd_w30_%ld", (long)getpid());
    snprintf(psi_p, sizeof(psi_p), "%s/psi", dir);
    snprintf(dat_p, sizeof(dat_p), "%s/prof.bin", dir);
    snprintf(sub_p, sizeof(sub_p), "%s/sub", dir);
    snprintf(lnk_p, sizeof(lnk_p), "%s/lnk", dir);
    (void)unlink(lnk_p); (void)unlink(dat_p); (void)unlink(psi_p);
    (void)rmdir(sub_p); (void)rmdir(dir);
    if (mkdir(dir, 0700) != 0 || mkdir(sub_p, 0700) != 0) {
        goto cleanup;
    }
    int f = open(dat_p, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
    if (f < 0 || ftruncate(f, 512 * 1024) != 0) {
        if (f >= 0) { (void)close(f); }
        goto cleanup;
    }
    (void)close(f);
    if (symlink("prof.bin", lnk_p) != 0) {
        goto cleanup;
    }
    const char *mock_psi = "some avg10=15.25 avg60=10.00 avg300=5.00 total=100\n"
                           "full avg10=1.50 avg60=1.00 avg300=0.50 total=20\n";
    f = open(psi_p, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (f < 0 || write(f, mock_psi, strlen(mock_psi)) != (ssize_t)strlen(mock_psi)) {
        if (f >= 0) { (void)close(f); }
        goto cleanup;
    }
    (void)close(f);
    uint32_t s_bp = 0U, f_bp = 0U;
    kira_psi_level_t lvl = KIRA_MGLRU_PSI_CRITICAL;
    if (kira_wd_probe_psi_mem(psi_p, &s_bp, &f_bp, &lvl) != 0 ||
        s_bp != 1525U || f_bp != 150U || lvl != KIRA_MGLRU_PSI_ELEVATED) {
        goto cleanup;
    }
    if (kira_wd_probe_psi_mem("/nonexistent/kira_wd_psi_w30", &s_bp, &f_bp, &lvl) != -ENOENT ||
        s_bp != 0U || f_bp != 0U || lvl != KIRA_MGLRU_PSI_NONE) {
        goto cleanup;
    }
    dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        goto cleanup;
    }
    kira_prefetch_extent_t ex[2] = { { 0U, 262144U, 0U }, { 262144U, 262144U, 0U } };
    kira_prefetch_extent_t too_many[KIRA_PREFETCH_MAX_EXTENTS + 1U];
    memset(too_many, 0, sizeof(too_many));
    size_t queued = 999U;
    if (kira_wd_prefetch_profile(dirfd, "prof.bin", ex, 2U, KIRA_MGLRU_PSI_CRITICAL, &queued) != 0 ||
        queued != 0U) {
        goto cleanup;
    }
    if (kira_wd_prefetch_profile(dirfd, "prof.bin", ex, 1U, KIRA_MGLRU_PSI_ELEVATED, &queued) != 0 ||
        queued != 65536U) {
        goto cleanup;
    }
    if (kira_wd_prefetch_profile(dirfd, "prof.bin", ex, 2U, KIRA_MGLRU_PSI_NONE, &queued) != 0 ||
        queued != 524288U) {
        goto cleanup;
    }
    if (kira_wd_prefetch_profile(dirfd, "prof.bin", too_many, KIRA_PREFETCH_MAX_EXTENTS + 1U,
                                 KIRA_MGLRU_PSI_NONE, &queued) != -EINVAL ||
        kira_wd_prefetch_profile(dirfd, "/prof.bin", ex, 1U, KIRA_MGLRU_PSI_NONE, &queued) != -EINVAL ||
        kira_wd_prefetch_profile(dirfd, "../prof.bin", ex, 1U, KIRA_MGLRU_PSI_NONE, &queued) != -EINVAL ||
        kira_wd_prefetch_profile(dirfd, "sub", ex, 1U, KIRA_MGLRU_PSI_NONE, &queued) != -EINVAL ||
        kira_wd_prefetch_profile(dirfd, "lnk", ex, 1U, KIRA_MGLRU_PSI_NONE, &queued) != -EINVAL) {
        goto cleanup;
    }
    rc = 0;
cleanup:
    if (dirfd >= 0) { (void)close(dirfd); }
    (void)unlink(lnk_p);
    (void)unlink(dat_p);
    (void)unlink(psi_p);
    (void)rmdir(sub_p);
    (void)rmdir(dir);
    return rc;
}

/* -------------------------------------------------------------------------
 * Kira-BinderFreezeGuard (Two-Phase Binder + Cgroup v2 Freeze)
 * ------------------------------------------------------------------------- */

static int wd_write_cgroup_freeze(const char *path, char state_ch) {
    struct stat st;
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -EINVAL;
    }
    ssize_t n;
    do {
        n = write(fd, &state_ch, 1U);
    } while (n < 0 && errno == EINTR);
    int err = errno;
    (void)close(fd);
    if (n != 1) {
        return (err > 0) ? -err : -EIO;
    }
    return 0;
}

int kira_wd_binder_freeze_two_phase(int binder_fd,
                                    const char *cgroup_freeze_path,
                                    uint32_t pid,
                                    uint32_t timeout_ms,
                                    kira_wd_freeze_result_t *out) {
    if (out) {
        memset(out, 0, sizeof(*out));
        out->binder_fd = binder_fd;
        out->pid = pid;
    }
    if (pid <= 1U || !cgroup_freeze_path || !wd_is_safe_path(cgroup_freeze_path)) {
        if (out) { out->last_errno = EINVAL; }
        return -EINVAL;
    }
    if (timeout_ms == 0U) {
        timeout_ms = KIRA_WD_FREEZE_DEFAULT_TIMEOUT_MS;
    } else if (timeout_ms > KIRA_WD_FREEZE_MAX_TIMEOUT_MS) {
        timeout_ms = KIRA_WD_FREEZE_MAX_TIMEOUT_MS;
    }
    if (out) {
        out->timeout_ms = timeout_ms;
    }

    /* Phase 1: Freeze Android binder transactions before freezing cgroup tasks */
    if (binder_fd >= 0) {
        struct kira_binder_freeze_info info = {
            .pid = pid,
            .enable = 1U,
            .timeout_ms = timeout_ms
        };
        int io_rc;
        do {
            io_rc = ioctl(binder_fd, KIRA_BINDER_FREEZE, &info);
        } while (io_rc < 0 && errno == EINTR);
        if (io_rc < 0) {
            int err = (errno > 0) ? errno : EIO;
            if (out) {
                out->frozen = false;
                out->rolled_back = true;
                out->last_errno = err;
            }
            return -err;
        }
    }

    /* Phase 2: Write "1" to cgroup.freeze; atomically roll back Phase 1 on failure */
    int cg_rc = wd_write_cgroup_freeze(cgroup_freeze_path, '1');
    if (cg_rc < 0) {
        if (binder_fd >= 0) {
            struct kira_binder_freeze_info unfreeze = {
                .pid = pid,
                .enable = 0U,
                .timeout_ms = 0U
            };
            int rb_rc;
            do {
                rb_rc = ioctl(binder_fd, KIRA_BINDER_FREEZE, &unfreeze);
            } while (rb_rc < 0 && errno == EINTR);
            (void)rb_rc;
        }
        if (out) {
            out->frozen = false;
            out->rolled_back = true;
            out->last_errno = -cg_rc;
        }
        return cg_rc;
    }

    if (out) {
        out->frozen = true;
        out->rolled_back = false;
        out->last_errno = 0;
    }
    return 0;
}

int kira_wd_binder_thaw(int binder_fd,
                        const char *cgroup_freeze_path,
                        uint32_t pid) {
    if (pid <= 1U || !cgroup_freeze_path || !wd_is_safe_path(cgroup_freeze_path)) {
        return -EINVAL;
    }
    int cg_rc = wd_write_cgroup_freeze(cgroup_freeze_path, '0');
    int binder_rc = 0;
    if (binder_fd >= 0) {
        struct kira_binder_freeze_info unfreeze = {
            .pid = pid,
            .enable = 0U,
            .timeout_ms = 0U
        };
        int io_rc;
        do {
            io_rc = ioctl(binder_fd, KIRA_BINDER_FREEZE, &unfreeze);
        } while (io_rc < 0 && errno == EINTR);
        if (io_rc < 0) {
            int err = errno;
            binder_rc = (err > 0) ? -err : -EIO;
        }
    }
    return (cg_rc != 0) ? cg_rc : binder_rc;
}

int kira_wd_w31_selftest(void) {
    char tmp_path[96];
    char state_ch = '\0';
    kira_wd_freeze_result_t res;
    uint32_t self_pid = (uint32_t)getpid();
    int rc = -1;
    int f = -1;

    snprintf(tmp_path, sizeof(tmp_path), "/tmp/kira_wd_w31_cg_%u", self_pid);
    (void)unlink(tmp_path);

    /* Argument validation */
    if (kira_wd_binder_freeze_two_phase(-1, tmp_path, 0U, 100U, &res) != -EINVAL ||
        kira_wd_binder_freeze_two_phase(-1, NULL, self_pid, 100U, &res) != -EINVAL ||
        kira_wd_binder_freeze_two_phase(-1, "/tmp/../etc/passwd", self_pid, 100U, &res) != -EINVAL ||
        kira_wd_binder_thaw(-1, NULL, self_pid) != -EINVAL ||
        kira_wd_binder_thaw(-1, tmp_path, 0U) != -EINVAL) {
        return -1;
    }

    /* Phase 1 failure on non-binder fd (/dev/null -> ENOTTY) */
    int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null_fd < 0) {
        return -1;
    }
    int p1_rc = kira_wd_binder_freeze_two_phase(null_fd, tmp_path, self_pid, 100U, &res);
    (void)close(null_fd);
    if (p1_rc >= 0 || res.frozen || !res.rolled_back || res.last_errno != -p1_rc) {
        return -1;
    }

    /* Phase 2 failure on non-existent cgroup path triggers rollback */
    if (kira_wd_binder_freeze_two_phase(-1, "/nonexistent/kira_wd_w31_freeze",
                                        self_pid, 5000U, &res) != -ENOENT ||
        res.frozen || !res.rolled_back ||
        res.timeout_ms != KIRA_WD_FREEZE_MAX_TIMEOUT_MS ||
        res.last_errno != ENOENT) {
        return -1;
    }

    /* Clean freeze + thaw on a /tmp file with binder_fd = -1 */
    f = open(tmp_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC, 0600);
    if (f < 0) {
        return -1;
    }
    (void)close(f);

    if (kira_wd_binder_freeze_two_phase(-1, tmp_path, self_pid, 0U, &res) != 0 ||
        !res.frozen || res.rolled_back ||
        res.timeout_ms != KIRA_WD_FREEZE_DEFAULT_TIMEOUT_MS ||
        res.last_errno != 0) {
        goto cleanup;
    }
    f = open(tmp_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (f < 0 || read(f, &state_ch, 1U) != 1 || state_ch != '1') {
        if (f >= 0) { (void)close(f); }
        goto cleanup;
    }
    (void)close(f);

    if (kira_wd_binder_thaw(-1, tmp_path, self_pid) != 0) {
        goto cleanup;
    }
    state_ch = '\0';
    f = open(tmp_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (f < 0 || read(f, &state_ch, 1U) != 1 || state_ch != '0') {
        if (f >= 0) { (void)close(f); }
        goto cleanup;
    }
    (void)close(f);

    rc = 0;
cleanup:
    (void)unlink(tmp_path);
    return rc;
}

/* -------------------------------------------------------------------------
 * Kira-Waydroid-GPUFence (Explicit Sync Timeline Handoff)
 * ------------------------------------------------------------------------- */

int kira_w47_gpufence_init(kira_w47_gpufence_timeline_t *tl,
                           uint32_t max_timeout_ms) {
    if (!tl) {
        return -EINVAL;
    }
    memset(tl, 0, sizeof(*tl));
    if (max_timeout_ms < KIRA_W47_GPUFENCE_MIN_TIMEOUT_MS) {
        max_timeout_ms = KIRA_W47_GPUFENCE_MIN_TIMEOUT_MS;
    } else if (max_timeout_ms > KIRA_W47_GPUFENCE_MAX_TIMEOUT_MS) {
        max_timeout_ms = KIRA_W47_GPUFENCE_MAX_TIMEOUT_MS;
    }
    tl->max_timeout_ms = max_timeout_ms;
    return 0;
}

int kira_w47_gpufence_submit(kira_w47_gpufence_timeline_t *tl,
                             uint64_t sync_point,
                             int acquire_fd) {
    if (!tl) {
        return -EINVAL;
    }
    if (tl->max_timeout_ms < KIRA_W47_GPUFENCE_MIN_TIMEOUT_MS ||
        tl->max_timeout_ms > KIRA_W47_GPUFENCE_MAX_TIMEOUT_MS) {
        return -EINVAL;
    }
    if (acquire_fd < -1) {
        return -EINVAL;
    }
    if (sync_point <= tl->pending_point) {
        return -EINVAL;
    }
    tl->pending_point = sync_point;
    return 0;
}

int kira_w47_gpufence_signal(kira_w47_gpufence_timeline_t *tl,
                             uint64_t sync_point,
                             uint32_t waited_ms) {
    if (!tl) {
        return -EINVAL;
    }
    if (tl->max_timeout_ms < KIRA_W47_GPUFENCE_MIN_TIMEOUT_MS ||
        tl->max_timeout_ms > KIRA_W47_GPUFENCE_MAX_TIMEOUT_MS) {
        return -EINVAL;
    }
    if (sync_point <= tl->last_signaled || sync_point > tl->pending_point) {
        return -EINVAL;
    }
    tl->last_signaled = sync_point;
    if (waited_ms > tl->max_timeout_ms) {
        if (tl->timeout_drops < UINT32_MAX) {
            tl->timeout_drops++;
        }
        return -ETIMEDOUT;
    }
    if (tl->completed_frames < UINT32_MAX) {
        tl->completed_frames++;
    }
    return 0;
}

int kira_w47_waydroid_gpufence_selftest(void) {
    kira_w47_gpufence_timeline_t tl;

    /* NULL argument and timeout clamping checks */
    if (kira_w47_gpufence_init(NULL, 16U) != -EINVAL ||
        kira_w47_gpufence_submit(NULL, 1ULL, -1) != -EINVAL ||
        kira_w47_gpufence_signal(NULL, 1ULL, 0U) != -EINVAL) {
        return -1;
    }

    if (kira_w47_gpufence_init(&tl, 0U) != 0 ||
        tl.max_timeout_ms != KIRA_W47_GPUFENCE_MIN_TIMEOUT_MS) {
        return -1;
    }
    if (kira_w47_gpufence_init(&tl, 5000U) != 0 ||
        tl.max_timeout_ms != KIRA_W47_GPUFENCE_MAX_TIMEOUT_MS) {
        return -1;
    }
    if (kira_w47_gpufence_init(&tl, 16U) != 0 ||
        tl.max_timeout_ms != 16U ||
        tl.last_signaled != 0ULL ||
        tl.pending_point != 0ULL ||
        tl.timeout_drops != 0U ||
        tl.completed_frames != 0U) {
        return -1;
    }

    /* Invalid fd and non-monotonic zero sync_point rejection */
    if (kira_w47_gpufence_submit(&tl, 1ULL, -2) != -EINVAL ||
        kira_w47_gpufence_submit(&tl, 0ULL, -1) != -EINVAL ||
        kira_w47_gpufence_signal(&tl, 1ULL, 1U) != -EINVAL) {
        return -1;
    }

    /* Monotonic submit -> signal handoff (implicit-free explicit sync fd = -1) */
    if (kira_w47_gpufence_submit(&tl, 1ULL, -1) != 0 ||
        tl.pending_point != 1ULL) {
        return -1;
    }
    if (kira_w47_gpufence_signal(&tl, 1ULL, 4U) != 0 ||
        tl.last_signaled != 1ULL ||
        tl.completed_frames != 1U ||
        tl.timeout_drops != 0U) {
        return -1;
    }

    /* Reject non-monotonic replay on submit and signal */
    if (kira_w47_gpufence_submit(&tl, 1ULL, 0) != -EINVAL ||
        kira_w47_gpufence_submit(&tl, 0ULL, 0) != -EINVAL ||
        kira_w47_gpufence_signal(&tl, 1ULL, 2U) != -EINVAL ||
        kira_w47_gpufence_signal(&tl, 2ULL, 2U) != -EINVAL) {
        return -1;
    }

    /* Bounded timeout drop accounting with valid acquire_fd >= 0 */
    if (kira_w47_gpufence_submit(&tl, 2ULL, 3) != 0 ||
        kira_w47_gpufence_signal(&tl, 2ULL, 25U) != -ETIMEDOUT ||
        tl.last_signaled != 2ULL ||
        tl.timeout_drops != 1U ||
        tl.completed_frames != 1U) {
        return -1;
    }

    /* Recovery on boundary waited_ms == max_timeout_ms */
    if (kira_w47_gpufence_submit(&tl, 3ULL, 0) != 0 ||
        kira_w47_gpufence_signal(&tl, 3ULL, 16U) != 0 ||
        tl.last_signaled != 3ULL ||
        tl.completed_frames != 2U ||
        tl.timeout_drops != 1U) {
        return -1;
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * Wave 49 N220: Kira-Android16-PrivacySandbox-WorkProfile (0 B .bss)
 * ------------------------------------------------------------------------- */
static bool wd_android_profile_valid(const kira_android_profile_t *p) {
    if (!p || p->slot >= KIRA_ANDROID_PROFILE_MAX_SLOTS) {
        return false;
    }
    if (p->kind < KIRA_ANDROID_PROFILE_PERSONAL ||
        p->kind > KIRA_ANDROID_PROFILE_PRIVATE) {
        return false;
    }
    if (p->uid_stride != KIRA_ANDROID_PROFILE_UID_STRIDE ||
        p->host_uid_base != KIRA_ANDROID_PROFILE_UID_STRIDE * (p->slot + 1U) ||
        p->mls_cat != (uint16_t)(KIRA_ANDROID_PROFILE_MLS_CAT_BASE + p->slot)) {
        return false;
    }
    return p->private_binderfs && p->isolated_netns && p->forbid_shared_bind;
}

int kira_android_profile_init(kira_android_profile_t *prof,
                              uint32_t slot,
                              kira_android_profile_kind_t kind) {
    if (!prof || slot >= KIRA_ANDROID_PROFILE_MAX_SLOTS ||
        kind < KIRA_ANDROID_PROFILE_PERSONAL ||
        kind > KIRA_ANDROID_PROFILE_PRIVATE) {
        return -EINVAL;
    }
    memset(prof, 0, sizeof(*prof));
    prof->slot               = slot;
    prof->kind               = kind;
    prof->host_uid_base      = KIRA_ANDROID_PROFILE_UID_STRIDE * (slot + 1U);
    prof->uid_stride         = KIRA_ANDROID_PROFILE_UID_STRIDE;
    prof->mls_cat            = (uint16_t)(KIRA_ANDROID_PROFILE_MLS_CAT_BASE + slot);
    prof->locked             = false;
    prof->private_binderfs   = true;
    prof->isolated_netns     = true;
    prof->forbid_shared_bind = true;
    prof->allowed_same_ipc   = KIRA_ANDROID_IPC_ALL_MASK;
    prof->allowed_cross_ipc  = 0U;
    return 0;
}

bool kira_android_profile_ipc_allowed(const kira_android_profile_t *src,
                                      const kira_android_profile_t *dst,
                                      uint32_t ipc_kind) {
    if (!wd_android_profile_valid(src) || !wd_android_profile_valid(dst)) {
        return false;
    }
    if (ipc_kind == 0U || (ipc_kind & ~KIRA_ANDROID_IPC_ALL_MASK) != 0U) {
        return false;
    }
    if (src->locked || dst->locked) {
        return false;
    }
    if (src->slot == dst->slot) {
        return (ipc_kind & src->allowed_same_ipc) == ipc_kind;
    }
    if ((ipc_kind & (KIRA_ANDROID_IPC_BINDER |
                     KIRA_ANDROID_IPC_CLIPBOARD |
                     KIRA_ANDROID_IPC_LOOPBACK)) != 0U) {
        return false;
    }
    if (src->kind == KIRA_ANDROID_PROFILE_PRIVATE ||
        dst->kind == KIRA_ANDROID_PROFILE_PRIVATE) {
        return false;
    }
    return (ipc_kind & src->allowed_cross_ipc & dst->allowed_cross_ipc) == ipc_kind;
}

int kira_android_profile_set_locked(kira_android_profile_t *prof,
                                    bool locked,
                                    uint32_t *evict_flags_out) {
    uint32_t flags = 0U;

    if (evict_flags_out) {
        *evict_flags_out = 0U;
    }
    if (!wd_android_profile_valid(prof)) {
        return -EINVAL;
    }

    prof->locked = locked;
    if (locked) {
        flags = KIRA_ANDROID_EVICT_CLIPBOARD |
                KIRA_ANDROID_EVICT_NOTIFS |
                KIRA_ANDROID_EVICT_SURFACES |
                KIRA_ANDROID_EVICT_CGROUP_FREEZE;
        if (prof->kind == KIRA_ANDROID_PROFILE_PRIVATE) {
            flags |= KIRA_ANDROID_EVICT_CE_KEY;
        }
    }
    if (evict_flags_out) {
        *evict_flags_out = flags;
    }
    return 0;
}

int kira_w48_android_profile_selftest(void) {
    kira_android_profile_t personal;
    kira_android_profile_t priv;
    kira_android_profile_t work;
    kira_android_profile_t uninit;
    uint32_t evict = 0xFFFFFFFFU;
    uint32_t expected_priv_evict;

    if (kira_android_profile_init(NULL, 0U, KIRA_ANDROID_PROFILE_PERSONAL) != -EINVAL ||
        kira_android_profile_init(&personal, KIRA_ANDROID_PROFILE_MAX_SLOTS,
                                  KIRA_ANDROID_PROFILE_PERSONAL) != -EINVAL ||
        kira_android_profile_init(&personal, 0U, (kira_android_profile_kind_t)99) != -EINVAL) {
        return -1;
    }

    memset(&uninit, 0, sizeof(uninit));
    if (kira_android_profile_set_locked(&uninit, true, &evict) != -EINVAL ||
        evict != 0U ||
        kira_android_profile_ipc_allowed(&uninit, &uninit, KIRA_ANDROID_IPC_BINDER)) {
        return -1;
    }

    if (kira_android_profile_init(&personal, 0U, KIRA_ANDROID_PROFILE_PERSONAL) != 0 ||
        kira_android_profile_init(&priv, 1U, KIRA_ANDROID_PROFILE_PRIVATE) != 0 ||
        kira_android_profile_init(&work, 7U, KIRA_ANDROID_PROFILE_WORK) != 0) {
        return -1;
    }
    if (personal.host_uid_base != 200000U || personal.mls_cat != 100U ||
        priv.host_uid_base != 400000U || priv.mls_cat != 101U ||
        work.host_uid_base != 1600000U || work.mls_cat != 107U ||
        (personal.host_uid_base + personal.uid_stride) > priv.host_uid_base ||
        (priv.host_uid_base + priv.uid_stride) > work.host_uid_base) {
        return -1;
    }

    uninit = personal;
    uninit.private_binderfs = false;
    if (kira_android_profile_ipc_allowed(&uninit, &uninit, KIRA_ANDROID_IPC_BINDER) ||
        kira_android_profile_set_locked(&uninit, true, &evict) != -EINVAL) {
        return -1;
    }

    if (!kira_android_profile_ipc_allowed(&priv, &priv, KIRA_ANDROID_IPC_BINDER) ||
        !kira_android_profile_ipc_allowed(&priv, &priv, KIRA_ANDROID_IPC_LOOPBACK) ||
        kira_android_profile_ipc_allowed(&priv, &priv, 0U) ||
        kira_android_profile_ipc_allowed(&priv, &priv, 0x10U)) {
        return -1;
    }

    personal.allowed_cross_ipc = KIRA_ANDROID_IPC_ALL_MASK;
    priv.allowed_cross_ipc     = KIRA_ANDROID_IPC_ALL_MASK;
    work.allowed_cross_ipc     = KIRA_ANDROID_IPC_ALL_MASK;
    if (kira_android_profile_ipc_allowed(&personal, &priv, KIRA_ANDROID_IPC_BINDER) ||
        kira_android_profile_ipc_allowed(&personal, &priv, KIRA_ANDROID_IPC_CLIPBOARD) ||
        kira_android_profile_ipc_allowed(&personal, &priv, KIRA_ANDROID_IPC_LOOPBACK) ||
        kira_android_profile_ipc_allowed(&personal, &priv, KIRA_ANDROID_IPC_INTENT) ||
        kira_android_profile_ipc_allowed(&personal, &work, KIRA_ANDROID_IPC_BINDER) ||
        kira_android_profile_ipc_allowed(&personal, &work, KIRA_ANDROID_IPC_LOOPBACK) ||
        kira_android_profile_ipc_allowed(&personal, &work,
                                         KIRA_ANDROID_IPC_INTENT | KIRA_ANDROID_IPC_CLIPBOARD) ||
        !kira_android_profile_ipc_allowed(&personal, &work, KIRA_ANDROID_IPC_INTENT)) {
        return -1;
    }

    expected_priv_evict = KIRA_ANDROID_EVICT_CLIPBOARD |
                          KIRA_ANDROID_EVICT_NOTIFS |
                          KIRA_ANDROID_EVICT_SURFACES |
                          KIRA_ANDROID_EVICT_CGROUP_FREEZE |
                          KIRA_ANDROID_EVICT_CE_KEY;
    if (kira_android_profile_set_locked(&priv, true, &evict) != 0 ||
        evict != expected_priv_evict || !priv.locked) {
        return -1;
    }
    if (kira_android_profile_ipc_allowed(&priv, &priv, KIRA_ANDROID_IPC_BINDER) ||
        kira_android_profile_ipc_allowed(&priv, &priv, KIRA_ANDROID_IPC_INTENT)) {
        return -1;
    }

    if (kira_android_profile_set_locked(&work, true, &evict) != 0 ||
        (evict & KIRA_ANDROID_EVICT_CE_KEY) != 0U ||
        evict != (expected_priv_evict & ~KIRA_ANDROID_EVICT_CE_KEY)) {
        return -1;
    }

    if (kira_android_profile_set_locked(&priv, false, &evict) != 0 ||
        evict != 0U || priv.locked ||
        !kira_android_profile_ipc_allowed(&priv, &priv, KIRA_ANDROID_IPC_BINDER)) {
        return -1;
    }

    return 0;
}
