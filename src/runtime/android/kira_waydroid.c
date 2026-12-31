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

/*
 * Contract: kira_waydroid_module
 *   requires:   non-NULL profile/container config and validated app_id.
 *   ensures:    enforces PrivacySandbox WorkProfile UID/NS isolation.
 *   terminates: bounded configuration/IPC check.
 *   effects:    none on dry-run; isolated profile state mutation.
 */

/* -------------------------------------------------------------------------
 * Internal pure-C11 helpers (strict ASCII, no locale-dependent ctype)
 * ------------------------------------------------------------------------- */

/*
 * Contract: wd_is_ascii_alpha
 *   requires:   any unsigned char value
 *   ensures:    returns true iff c is in [A-Za-z]
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool wd_is_ascii_alpha(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/*
 * Contract: wd_is_ascii_digit
 *   requires:   any unsigned char value
 *   ensures:    returns true iff c is in [0-9]
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool wd_is_ascii_digit(unsigned char c) {
    return c >= '0' && c <= '9';
}

/*
 * Contract: wd_is_ascii_alnum
 *   requires:   any unsigned char value
 *   ensures:    returns true iff c is ASCII alphanumeric
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool wd_is_ascii_alnum(unsigned char c) {
    return wd_is_ascii_alpha(c) || wd_is_ascii_digit(c);
}

/*
 * Contract: wd_ascii_tolower
 *   requires:   any int character value
 *   ensures:    returns lowercase ASCII equivalent if c in [A-Z], else c
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int wd_ascii_tolower(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return c;
}

/*
 * Contract: wd_streq_nocase
 *   requires:   a and b may be NULL or NUL-terminated strings
 *   ensures:    returns true iff both are non-NULL and ASCII case-insensitive equal
 *   terminates: O(min(|a|, |b|))
 *   effects:    none (read-only)
 */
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

/*
 * Contract: wd_is_nul_terminated
 *   requires:   buf may be NULL or point to at least cap bytes
 *   ensures:    returns true iff buf != NULL, cap > 0, and NUL exists within cap bytes
 *   terminates: O(cap)
 *   effects:    none (read-only)
 */
static bool wd_is_nul_terminated(const char *buf, size_t cap) {
    if (!buf || cap == 0U) {
        return false;
    }
    return memchr(buf, '\0', cap) != NULL;
}

/*
 * Contract: wd_copy_str
 *   requires:   dst != NULL with dst_cap > 0; src != NULL when src_len > 0
 *   ensures:    copies src_len non-NUL bytes and NUL-terminates dst, or returns false
 *   terminates: O(src_len)
 *   effects:    writes dst[0..src_len]
 */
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

/*
 * Contract: wd_is_space
 *   requires:   any char value
 *   ensures:    returns true iff c is ASCII space, tab, CR, or LF
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool wd_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/*
 * Contract: wd_trim_slice
 *   requires:   in != NULL when len > 0; out_start != NULL; out_len != NULL
 *   ensures:    sets *out_start and *out_len to whitespace-trimmed subslice
 *   terminates: O(len)
 *   effects:    writes *out_start and *out_len
 */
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

/*
 * Contract: wd_strip_quotes
 *   requires:   start != NULL, *start != NULL when *len > 0, len != NULL
 *   ensures:    strips matching outer single or double quotes if *len >= 2
 *   terminates: O(1)
 *   effects:    writes *start and *len
 */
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

/*
 * Contract: wd_is_shell_metachar
 *   requires:   any char value
 *   ensures:    returns true iff c is a shell metacharacter or whitespace
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

/*
 * Contract: wd_is_safe_path
 *   requires:   path may be NULL or NUL-terminated string
 *   ensures:    returns true iff path is canonical absolute, < PATH_MAX, no '..'/'.'/'//'/metachars/encoded traversal
 *   terminates: O(min(strlen(path), KIRA_WAYDROID_PATH_MAX))
 *   effects:    none (read-only)
 */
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
        /* Reject percent-encoded NUL (%00), dots (%2e), and path separators (%2f, %5c) */
        if (c == '%' && i + 2U < len) {
            unsigned char h1 = (unsigned char)wd_ascii_tolower((unsigned char)path[i + 1U]);
            unsigned char h2 = (unsigned char)wd_ascii_tolower((unsigned char)path[i + 2U]);
            if ((h1 == '0' && h2 == '0') ||
                (h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
                (h1 == '5' && h2 == 'c')) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: wd_is_safe_local_path
 *   requires:   path may be NULL or NUL-terminated string
 *   ensures:    returns true iff path is safe local relative or absolute path without '..' or metachars
 *   terminates: O(min(strlen(path), KIRA_WAYDROID_PATH_MAX))
 *   effects:    none (read-only)
 */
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
    size_t len = strlen(path);
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c >= 0x7FU || wd_is_shell_metachar((char)c)) {
            return false;
        }
        if (c == '/' && i + 1U < len && path[i + 1U] == '/') {
            return false;
        }
        if (c == '.' && (i == 0U || path[i - 1U] == '/') &&
            (i + 1U == len || path[i + 1U] == '/')) {
            return false;
        }
        if (c == '.' && i + 1U < len && path[i + 1U] == '.' &&
            (i == 0U || path[i - 1U] == '/') &&
            (i + 2U == len || path[i + 2U] == '/')) {
            return false;
        }
        /* Reject percent-encoded NUL (%00), dots (%2e), and path separators (%2f, %5c) */
        if (c == '%' && i + 2U < len) {
            unsigned char h1 = (unsigned char)wd_ascii_tolower((unsigned char)path[i + 1U]);
            unsigned char h2 = (unsigned char)wd_ascii_tolower((unsigned char)path[i + 2U]);
            if ((h1 == '0' && h2 == '0') ||
                (h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
                (h1 == '5' && h2 == 'c')) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: wd_is_safe_socket_path
 *   requires:   path may be NULL or NUL-terminated string
 *   ensures:    returns true iff path is a safe UNIX socket path
 *   terminates: O(min(strlen(path), KIRA_WAYDROID_PATH_MAX))
 *   effects:    none (read-only)
 */
static bool wd_is_safe_socket_path(const char *path) {
    return wd_is_safe_local_path(path);
}

/*
 * Contract: wd_is_safe_token
 *   requires:   s may be NULL or NUL-terminated within max_len
 *   ensures:    returns true iff s is non-empty safe token not starting with '-' or '.'
 *   terminates: O(max_len)
 *   effects:    none (read-only)
 */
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

/*
 * Contract: wd_parse_u32
 *   requires:   s != NULL, out != NULL
 *   ensures:    parses unsigned decimal uint32_t without overflow into *out
 *   terminates: O(strlen(s))
 *   effects:    writes *out on success
 */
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

/*
 * Contract: wd_read_le16
 *   requires:   p points to at least 2 readable bytes
 *   ensures:    returns little-endian uint16_t decoded from p[0..1]
 *   terminates: O(1)
 *   effects:    none (read-only)
 */
static uint16_t wd_read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

/*
 * Contract: wd_read_le32
 *   requires:   p points to at least 4 readable bytes
 *   ensures:    returns little-endian uint32_t decoded from p[0..3]
 *   terminates: O(1)
 *   effects:    none (read-only)
 */
static uint32_t wd_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

/*
 * Contract: wd_pread_all
 *   requires:   fd >= 0, buf != NULL with capacity >= len
 *   ensures:    reads exactly len bytes from offset (retrying EINTR) or returns false
 *   terminates: O(len)
 *   effects:    reads from fd; writes buf[0..len-1]
 */
static bool wd_pread_all(int fd, uint8_t *buf, size_t len, uint64_t offset) {
    size_t done = 0U;
    if (fd < 0 || (!buf && len > 0U)) {
        return false;
    }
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

/*
 * Contract: wd_zip_entry_is_safe
 *   requires:   name != NULL when name_len > 0
 *   ensures:    returns true iff ZIP entry path has no traversal, drive prefix, backslash, or ctrl chars
 *   terminates: O(name_len)
 *   effects:    none (read-only)
 */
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
        /* Reject percent-encoded NUL (%00), dots (%2e), and path separators (%2f, %5c) */
        if (c == '%' && i + 2U < name_len) {
            unsigned char h1 = (unsigned char)wd_ascii_tolower(name[i + 1U]);
            unsigned char h2 = (unsigned char)wd_ascii_tolower(name[i + 2U]);
            if ((h1 == '0' && h2 == '0') ||
                (h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
                (h1 == '5' && h2 == 'c')) {
                return false;
            }
        }
        if (c == '/') {
            size_t seg_len = i - seg_start;
            /* Reject empty segments ('//'), '.', and '..' */
            if (seg_len == 0U) {
                return false;
            }
            if (seg_len == 1U && name[seg_start] == '.') {
                return false;
            }
            if (seg_len == 2U && name[seg_start] == '.' && name[seg_start + 1U] == '.') {
                return false;
            }
            seg_start = i + 1U;
        }
    }
    /* Check final path component for '.' or '..' */
    {
        size_t seg_len = name_len - seg_start;
        if (seg_len == 1U && name[seg_start] == '.') {
            return false;
        }
        if (seg_len == 2U && name[seg_start] == '.' && name[seg_start + 1U] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: wd_record_offending_entry
 *   requires:   dst != NULL with dst_cap > 0; name != NULL when name_len > 0
 *   ensures:    sanitizes and copies offending entry name into dst
 *   terminates: O(min(name_len, dst_cap))
 *   effects:    writes dst
 */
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

/*
 * Contract: wd_is_root_dex_entry
 *   requires:   name != NULL when name_len > 0
 *   ensures:    returns true iff name matches root-level classes*.dex
 *   terminates: O(name_len)
 *   effects:    none (read-only)
 */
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

/*
 * Contract: wd_is_native_lib_entry
 *   requires:   name != NULL when name_len > 0
 *   ensures:    returns true iff name is a non-directory file under lib/
 *   terminates: O(1)
 *   effects:    none (read-only)
 */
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

/*
 * Contract: wd_cfg_set_prop
 *   requires:   cfg != NULL; key and val valid slices
 *   ensures:    validates and inserts or updates property in cfg->props
 *   terminates: O(cfg->prop_count)
 *   effects:    mutates cfg->props and cfg->prop_count
 */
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

/*
 * Contract: kira_waydroid_cfg_init
 *   requires:   cfg may be NULL or valid pointer
 *   ensures:    zero-initializes *cfg when non-NULL
 *   terminates: O(1)
 *   effects:    writes *cfg
 */
void kira_waydroid_cfg_init(kira_waydroid_cfg_t *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
}

/*
 * Contract: kira_waydroid_cfg_parse
 *   requires:   cfg != NULL; ini_text != NULL when ini_len > 0
 *   ensures:    parses INI into *cfg or returns negative kira_waydroid_err_t
 *   terminates: O(ini_len)
 *   effects:    mutates *cfg
 */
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

/*
 * Contract: kira_waydroid_cfg_validate
 *   requires:   cfg != NULL
 *   ensures:    returns KIRA_WAYDROID_OK iff all 4 core fields and all props are safe
 *   terminates: O(cfg->prop_count)
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_cfg_get_prop
 *   requires:   cfg != NULL, key != NULL
 *   ensures:    returns value string for key or NULL if not found
 *   terminates: O(cfg->prop_count)
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_state_str
 *   requires:   any kira_waydroid_state_t enum value
 *   ensures:    returns static uppercase state string
 *   terminates: O(1)
 *   effects:    none (pure)
 */
const char *kira_waydroid_state_str(kira_waydroid_state_t state) {
    switch (state) {
        case KIRA_WAYDROID_STATE_STOPPED:  return "STOPPED";
        case KIRA_WAYDROID_STATE_STARTING: return "STARTING";
        case KIRA_WAYDROID_STATE_RUNNING:  return "RUNNING";
        case KIRA_WAYDROID_STATE_FROZEN:   return "FROZEN";
        default:                           return "UNKNOWN";
    }
}

/*
 * Contract: kira_waydroid_state_parse
 *   requires:   str != NULL, out_state != NULL
 *   ensures:    parses state string into *out_state or returns KIRA_WAYDROID_ERR_PARSE
 *   terminates: O(1)
 *   effects:    writes *out_state on success
 */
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

/*
 * Contract: kira_waydroid_state_can_transition
 *   requires:   valid or invalid state enum values
 *   ensures:    returns true iff transition from -> to is permitted by state machine
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

/*
 * Contract: kira_waydroid_validate_package
 *   requires:   pkg may be NULL or NUL-terminated string
 *   ensures:    returns true iff pkg is a valid Android package identifier
 *   terminates: O(min(strlen(pkg), KIRA_WAYDROID_PKG_MAX))
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_valid_pkg_name
 *   requires:   pkg may be NULL or NUL-terminated string
 *   ensures:    returns true iff pkg matches strict Android package syntax <= 128 chars
 *   terminates: O(min(strlen(pkg), KIRA_WAYDROID_PKG_MAX))
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_valid_apk_path
 *   requires:   path may be NULL or NUL-terminated string
 *   ensures:    returns true iff path is a safe .apk path without traversal or metachars
 *   terminates: O(min(strlen(path), KIRA_WAYDROID_PATH_MAX))
 *   effects:    none (read-only)
 */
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
        if (c == '/' && i + 1U < len && path[i + 1U] == '/') {
            return false;
        }
        if (i == 0U && c == '.' && i + 1U < len && path[i + 1U] == '/') {
            return false;
        }
        if (i > 0U && c == '/' && i + 2U < len &&
            path[i + 1U] == '.' && path[i + 2U] == '/') {
            return false;
        }
        if (c == '%' && i + 2U < len &&
            ((path[i + 1U] == '2' && (path[i + 2U] == 'f' || path[i + 2U] == 'F')) ||
             (path[i + 1U] == '5' && (path[i + 2U] == 'c' || path[i + 2U] == 'C')))) {
            return false;
        }
        if (c == '%' && i + 5U < len &&
            (path[i + 1U] == '2') &&
            (path[i + 2U] == 'e' || path[i + 2U] == 'E') &&
            (path[i + 3U] == '%') &&
            (path[i + 4U] == '2') &&
            (path[i + 5U] == 'e' || path[i + 5U] == 'E')) {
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

/*
 * Contract: kira_waydroid_validate_prop_key
 *   requires:   key may be NULL or NUL-terminated string
 *   ensures:    returns true iff key is a safe Waydroid property key
 *   terminates: O(min(strlen(key), KIRA_WAYDROID_PROP_KEY_MAX))
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_validate_prop_value
 *   requires:   value may be NULL or NUL-terminated string
 *   ensures:    returns true iff value contains no whitespace, control, or shell chars
 *   terminates: O(min(strlen(value), KIRA_WAYDROID_PROP_VAL_MAX))
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_validate_action
 *   requires:   action may be NULL or NUL-terminated string
 *   ensures:    returns true iff action is a valid dotted Android intent action
 *   terminates: O(min(strlen(action), KIRA_WAYDROID_ACTION_MAX))
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_validate_uri
 *   requires:   uri may be NULL or NUL-terminated string
 *   ensures:    returns true iff uri is a safe RFC 3986 URI without shell metachars
 *   terminates: O(min(strlen(uri), KIRA_WAYDROID_URI_MAX))
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_validate_mime
 *   requires:   mime may be NULL or NUL-terminated string
 *   ensures:    returns true iff mime matches type/subtype syntax
 *   terminates: O(min(strlen(mime), 64))
 *   effects:    none (read-only)
 */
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

/*
 * Contract: kira_waydroid_validate_apk_file
 *   requires:   apk_path != NULL; out may be NULL
 *   ensures:    validates APK ZIP structure, rejects zip-slip, populates *out if non-NULL
 *   terminates: O(file_size_tail + cd_entries)
 *   effects:    opens/reads apk_path; allocates temporary hugepage/heap arenas; writes *out
 */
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
    kira_huge_buf_t tail_arena = { NULL, 0U, false };
    kira_huge_buf_t cd_arena = { NULL, 0U, false };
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
    if (!wd_is_safe_local_path(apk_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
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
    if (!kira_huge_alloc_tier(tail_len, kira_huge_select_tier(tail_len),
                              false, &tail_arena) ||
        !kira_huge_truss_buf_valid(&tail_arena, tail_len)) {
        kira_huge_free(&tail_arena);
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }
    tail_buf = (uint8_t *)tail_arena.ptr;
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

    /* Release the EOCD scan arena before allocating the central directory arena. */
    kira_huge_free(&tail_arena);
    tail_buf = NULL;

    if (!eocd_found) {
        res = KIRA_WAYDROID_ERR_BAD_APK;
        goto cleanup;
    }

    if (!kira_huge_alloc_tier((size_t)cd_size,
                              kira_huge_select_tier((size_t)cd_size),
                              false, &cd_arena) ||
        !kira_huge_truss_buf_valid(&cd_arena, (size_t)cd_size)) {
        kira_huge_free(&cd_arena);
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }
    cd_buf = (uint8_t *)cd_arena.ptr;
    if (!wd_pread_all(fd, cd_buf, (size_t)cd_size, (uint64_t)cd_offset)) {
        res = KIRA_WAYDROID_ERR_IO;
        goto cleanup;
    }

    /* Walk Central Directory entries (PK\x01\x02) with overflow & zip-bomb guards */
    {
        size_t pos = 0U;
        uint64_t total_uncompressed = 0ULL;
        uint32_t manifest_count = 0U;

        for (uint16_t idx = 0U; idx < entries_total; idx++) {
            const uint8_t *hdr;
            uint16_t ver_made_by;
            uint16_t comp_method;
            uint32_t comp_size;
            uint32_t uncomp_size;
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
            comp_method = wd_read_le16(hdr + 10U);
            comp_size = wd_read_le32(hdr + 20U);
            uncomp_size = wd_read_le32(hdr + 24U);
            name_len = wd_read_le16(hdr + 28U);
            extra_len = wd_read_le16(hdr + 30U);
            comment_len = wd_read_le16(hdr + 32U);
            ext_attr = wd_read_le32(hdr + 38U);
            lh_offset = wd_read_le32(hdr + 42U);

            if (name_len == 0U || lh_offset >= cd_offset ||
                (cd_offset - lh_offset) < 30U ||
                (uint64_t)(cd_offset - lh_offset) < 30ULL + (uint64_t)name_len) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }

            /* Reject ZIP64 sentinels in 32-bit Central Directory and check zip-bomb ratios */
            if (comp_size == 0xFFFFFFFFU || uncomp_size == 0xFFFFFFFFU ||
                lh_offset == 0xFFFFFFFFU) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }
            if (comp_method == 0U && comp_size != uncomp_size) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }
            if (comp_method != 0U && comp_size == 0U && uncomp_size > 0U) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }
            if (uncomp_size > (64U * 1024U)) {
                uint64_t denom = (comp_size > 0U) ? (uint64_t)comp_size : 1ULL;
                if ((uint64_t)uncomp_size / denom > 100ULL) {
                    res = KIRA_WAYDROID_ERR_BAD_APK;
                    goto cleanup;
                }
            }
            if ((uint64_t)uncomp_size >
                KIRA_WAYDROID_APK_UNCOMPRESSED_MAX - total_uncompressed) {
                res = KIRA_WAYDROID_ERR_BAD_APK;
                goto cleanup;
            }
            total_uncompressed += (uint64_t)uncomp_size;
            if (total_uncompressed > (1024ULL * 1024ULL) &&
                total_uncompressed / file_size > 100ULL) {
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

            bool is_unix_dir = false;
            /* Reject Unix symlinks (symlink Zip-Slip) and special device entries */
            if ((ver_made_by >> 8U) == 3U) {
                uint32_t unix_mode = ext_attr >> 16U;
                uint32_t unix_type = unix_mode & 0170000U;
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
                if ((unix_mode & 0006000U) != 0U) {
                    res = KIRA_WAYDROID_ERR_BAD_APK;
                    goto cleanup;
                }
                is_unix_dir = (unix_type == 0040000U);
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
                uint8_t lfh_hdr[30];
                uint8_t lfh_name[19];
                if (is_unix_dir) {
                    res = KIRA_WAYDROID_ERR_BAD_APK;
                    goto cleanup;
                }
                manifest_count++;
                if (manifest_count > 1U) {
                    res = KIRA_WAYDROID_ERR_BAD_APK;
                    goto cleanup;
                }
                if (!wd_pread_all(fd, lfh_hdr, sizeof(lfh_hdr), (uint64_t)lh_offset) ||
                    lfh_hdr[0] != 0x50U || lfh_hdr[1] != 0x4BU ||
                    lfh_hdr[2] != 0x03U || lfh_hdr[3] != 0x04U ||
                    wd_read_le16(lfh_hdr + 8U) != comp_method ||
                    ((wd_read_le16(lfh_hdr + 6U) & 0x0008U) == 0U &&
                     (wd_read_le32(lfh_hdr + 18U) != comp_size ||
                      wd_read_le32(lfh_hdr + 22U) != uncomp_size)) ||
                    wd_read_le16(lfh_hdr + 26U) != name_len ||
                    !wd_pread_all(fd, lfh_name, sizeof(lfh_name),
                                  (uint64_t)lh_offset + 30ULL) ||
                    memcmp(lfh_name, "AndroidManifest.xml", 19U) != 0) {
                    res = KIRA_WAYDROID_ERR_BAD_APK;
                    goto cleanup;
                }
                check->has_manifest = true;
            } else if (!is_unix_dir && wd_is_root_dex_entry(name_ptr, (size_t)name_len)) {
                check->dex_count++;
            } else if (!is_unix_dir && wd_is_native_lib_entry(name_ptr, (size_t)name_len)) {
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
    kira_huge_free(&cd_arena);
    kira_huge_free(&tail_arena);
    if (fd >= 0) {
        close(fd);
    }
    return res;
}

/* -------------------------------------------------------------------------
 * Safe Command Formatting API
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_waydroid_format_app_launch
 *   requires:   pkg != NULL, out != NULL, out_cap > 0
 *   ensures:    formats validated 'waydroid app launch <pkg>' command into out
 *   terminates: O(strlen(pkg))
 *   effects:    writes out
 */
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

/*
 * Contract: kira_waydroid_format_app_install
 *   requires:   apk_path != NULL, out != NULL, out_cap > 0
 *   ensures:    formats validated 'waydroid app install <apk_path>' command into out
 *   terminates: O(strlen(apk_path))
 *   effects:    writes out
 */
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

/*
 * Contract: kira_waydroid_format_prop_set
 *   requires:   key != NULL, value != NULL, out != NULL, out_cap > 0
 *   ensures:    formats validated 'waydroid prop set <key> <value>' into out
 *   terminates: O(strlen(key) + strlen(value))
 *   effects:    writes out
 */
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

/*
 * Contract: kira_waydroid_format_prop_get
 *   requires:   key != NULL, out != NULL, out_cap > 0
 *   ensures:    formats validated 'waydroid prop get <key>' into out
 *   terminates: O(strlen(key))
 *   effects:    writes out
 */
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

/*
 * Contract: kira_waydroid_format_multi_window
 *   requires:   out != NULL, out_cap > 0
 *   ensures:    formats multi_windows property command into out
 *   terminates: O(1)
 *   effects:    writes out
 */
kira_waydroid_err_t kira_waydroid_format_multi_window(bool enabled,
                                                      char *out,
                                                      size_t out_cap) {
    return kira_waydroid_format_prop_set(KIRA_WAYDROID_PROP_MULTI_WINDOWS,
                                         enabled ? "true" : "false",
                                         out,
                                         out_cap);
}

/*
 * Contract: kira_waydroid_format_window_size
 *   requires:   out_width_cmd != NULL, out_height_cmd != NULL, width in [240,7680], height in [240,4320]
 *   ensures:    formats width and height property commands
 *   terminates: O(1)
 *   effects:    writes out_width_cmd and out_height_cmd
 */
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

/*
 * Contract: kira_waydroid_format_session_cmd
 *   requires:   out != NULL, out_cap > 0, valid cmd enum
 *   ensures:    formats lifecycle command string into out
 *   terminates: O(1)
 *   effects:    writes out
 */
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

/*
 * Contract: kira_waydroid_format_intent_cmd
 *   requires:   intent != NULL, out != NULL, out_cap > 0
 *   ensures:    formats validated Waydroid intent bridge command into out
 *   terminates: O(1)
 *   effects:    writes out
 */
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
        out[0] = '\0';
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    used = (size_t)n;

    if (has_uri) {
        n = snprintf(out + used, out_cap - used, " -d %s", intent->uri);
        if (n < 0 || (size_t)n >= out_cap - used) {
            out[0] = '\0';
            return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
        }
        used += (size_t)n;
    }
    if (has_mime) {
        n = snprintf(out + used, out_cap - used, " -t %s", intent->mime_type);
        if (n < 0 || (size_t)n >= out_cap - used) {
            out[0] = '\0';
            return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
        }
        used += (size_t)n;
    }
    if (has_pkg) {
        n = snprintf(out + used, out_cap - used, " -p %s", intent->package_name);
        if (n < 0 || (size_t)n >= out_cap - used) {
            out[0] = '\0';
            return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
        }
    }

    return KIRA_WAYDROID_OK;
}

/* -------------------------------------------------------------------------
 * Controller API
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_waydroid_ctrl_init
 *   requires:   ctrl may be NULL or valid pointer
 *   ensures:    initializes *ctrl to STOPPED state with zeroed counters
 *   terminates: O(1)
 *   effects:    writes *ctrl
 */
void kira_waydroid_ctrl_init(kira_waydroid_ctrl_t *ctrl) {
    if (!ctrl) {
        return;
    }
    memset(ctrl, 0, sizeof(*ctrl));
    kira_waydroid_cfg_init(&ctrl->cfg);
    ctrl->state = KIRA_WAYDROID_STATE_STOPPED;
}

/*
 * Contract: kira_waydroid_ctrl_load_cfg
 *   requires:   ctrl != NULL; ini_text != NULL when ini_len > 0
 *   ensures:    parses, validates, and applies INI configuration to *ctrl
 *   terminates: O(ini_len)
 *   effects:    mutates *ctrl on success
 */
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

/*
 * Contract: kira_waydroid_ctrl_set_state
 *   requires:   ctrl != NULL
 *   ensures:    transitions ctrl->state to next_state if legal
 *   terminates: O(1)
 *   effects:    mutates *ctrl on state change
 */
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
        if (ctrl->transition_count < UINT32_MAX) {
            ctrl->transition_count++;
        }
        if (next_state == KIRA_WAYDROID_STATE_STOPPED) {
            ctrl->ip_address[0] = '\0';
        }
    }
    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_ctrl_sync_status
 *   requires:   ctrl != NULL; status_text != NULL when status_len > 0
 *   ensures:    parses status output and synchronizes ctrl state/ip/vendor_type
 *   terminates: O(status_len)
 *   effects:    mutates *ctrl
 */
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
            if (ctrl->transition_count < UINT32_MAX) {
                ctrl->transition_count++;
            }
            if (resolved == KIRA_WAYDROID_STATE_STOPPED) {
                ctrl->ip_address[0] = '\0';
            }
        }
    }

    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_ctrl_set_multi_window
 *   requires:   ctrl != NULL, out_cmd != NULL, out_cap > 0
 *   ensures:    formats command and updates ctrl->multi_windows
 *   terminates: O(1)
 *   effects:    writes out_cmd and ctrl->multi_windows
 */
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

/*
 * Contract: kira_waydroid_ctrl_launch_app
 *   requires:   ctrl != NULL, pkg != NULL, out_cmd != NULL, out_cap > 0, state == RUNNING
 *   ensures:    formats app launch command and increments launch_count
 *   terminates: O(strlen(pkg))
 *   effects:    writes out_cmd and increments ctrl->launch_count
 */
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
    if (ctrl->launch_count < UINT32_MAX) {
        ctrl->launch_count++;
    }
    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_ctrl_send_intent
 *   requires:   ctrl != NULL, intent != NULL, out_cmd != NULL, out_cap > 0, state == RUNNING
 *   ensures:    formats intent command and increments intent_count
 *   terminates: O(1)
 *   effects:    writes out_cmd and increments ctrl->intent_count
 */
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
    if (ctrl->intent_count < UINT32_MAX) {
        ctrl->intent_count++;
    }
    return KIRA_WAYDROID_OK;
}

/* -------------------------------------------------------------------------
 * Scoped binderfs & Split-Privilege Wayland Socket Isolation API
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_waydroid_validate_isolation
 *   requires:   iso != NULL
 *   ensures:    returns 0 iff binderfs nodes, split_privilege, and Wayland socket ownership are valid
 *   terminates: O(1) syscall
 *   effects:    lstat() on iso->wl_socket_path if non-empty
 */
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

/*
 * Contract: wd_has_unsafe_path_chars_or_dotdot
 *   requires:   path != NULL when len > 0
 *   ensures:    returns true iff path contains control/metachars, '//', '..', or '.' segments
 *   terminates: O(len)
 *   effects:    none (read-only)
 */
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
        /* Reject percent-encoded NUL (%00), dots (%2e), and path separators (%2f, %5c) */
        if (c == '%' && i + 2U < len) {
            unsigned char h1 = (unsigned char)wd_ascii_tolower((unsigned char)path[i + 1U]);
            unsigned char h2 = (unsigned char)wd_ascii_tolower((unsigned char)path[i + 2U]);
            if ((h1 == '0' && h2 == '0') ||
                (h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
                (h1 == '5' && h2 == 'c')) {
                return true;
            }
        }
    }
    return false;
}

/*
 * Contract: kira_waydroid_validate_apk_bridge
 *   requires:   binder_node != NULL, apk_abi != NULL, install_dir != NULL
 *   ensures:    returns 0 iff binder_node, ABI/NDK gate, and install_dir are safe
 *   terminates: O(1)
 *   effects:    none (read-only)
 */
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
    if (!wd_is_nul_terminated(apk_abi, 32U)) {
        return -1;
    }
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

/*
 * Contract: kira_wd_plan_zero_idle_teardown
 *   requires:   out != NULL
 *   ensures:    populates idle teardown plan with 90s grace and cgroup-kill policy
 *   terminates: O(1)
 *   effects:    writes *out
 */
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

/*
 * Contract: kira_wd_probe_binderfs
 *   requires:   out != NULL; features_dir may be NULL
 *   ensures:    probes binderfs/rust_binder presence and sets memfd/suspend flags
 *   terminates: O(1) syscall
 *   effects:    open()/openat() on features_dir; writes *out
 */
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

/*
 * Contract: kira_wd_w28_selftest
 *   requires:   none
 *   ensures:    returns 0 iff idle teardown and binderfs probe checks pass
 *   terminates: O(1)
 *   effects:    probes nonexistent path; no persistent state
 */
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

    if (kira_wd_probe_binderfs("/nonexistent/kira_wd_binderfs_missing", &probe) != 0 ||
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

#define KIRA_WD_BINDER_CTX_MAGIC 0x4B574431U

typedef struct {
    uint32_t magic;
    uint32_t binder_nodes_allocated;
} kira_wd_binder_ctx_t;

/*
 * Contract: kira_wd_validate_binder_name
 *   requires:   name may be NULL or NUL-terminated string
 *   ensures:    returns 0 iff name is 1..31 chars of [A-Za-z0-9_-] not starting with '-'
 *   terminates: O(KIRA_WD_BINDER_NAME_MAX)
 *   effects:    none (read-only)
 */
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

/*
 * Contract: wd_binder_ctl_add_ctx
 *   requires:   ctx != NULL with ctx->magic == KIRA_WD_BINDER_CTX_MAGIC,
 *               binder_ctl_path != NULL, node_name != NULL
 *   ensures:    allocates dynamic binder node via BINDER_CTL_ADD ioctl or returns -errno;
 *               increments ctx->binder_nodes_allocated on success (no global state)
 *   terminates: O(1) syscall
 *   effects:    opens binder_ctl_path, issues ioctl, updates caller-owned *ctx
 */
static int wd_binder_ctl_add_ctx(kira_wd_binder_ctx_t *ctx,
                                 const char *binder_ctl_path,
                                 const char *node_name,
                                 uint32_t *out_major,
                                 uint32_t *out_minor) {
    kira_wd_binderfs_dev_t dev;
    struct stat st;
    size_t name_len;
    int fd;

    if (out_major) {
        *out_major = 0U;
    }
    if (out_minor) {
        *out_minor = 0U;
    }
    if (!ctx || ctx->magic != KIRA_WD_BINDER_CTX_MAGIC ||
        !binder_ctl_path || binder_ctl_path[0] == '\0' || !node_name) {
        return -EINVAL;
    }

    if (!wd_is_safe_local_path(binder_ctl_path)) {
        return -EINVAL;
    }

    if (kira_wd_validate_binder_name(node_name) != 0) {
        return -EINVAL;
    }

    if (ctx->binder_nodes_allocated >= KIRA_WD_MAX_BINDER_NODES) {
        return -ENOSPC;
    }

    do {
        fd = open(binder_ctl_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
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

    {
        int io_rc;
        do {
            io_rc = ioctl(fd, KIRA_BINDER_CTL_ADD, &dev);
        } while (io_rc < 0 && errno == EINTR);
        if (io_rc < 0) {
            int err = (errno > 0) ? errno : EIO;
            (void)close(fd);
            return -err;
        }
    }

    (void)close(fd);
    ctx->binder_nodes_allocated++;

    if (out_major) {
        *out_major = dev.major;
    }
    if (out_minor) {
        *out_minor = dev.minor;
    }

    return 0;
}

/*
 * Contract: kira_wd_binder_ctl_add
 *   requires:   binder_ctl_path != NULL, node_name != NULL
 *   ensures:    allocates dynamic binder node via BINDER_CTL_ADD ioctl or returns -errno
 *               using a thread-safe local instance context (zero cross-call global state)
 *   terminates: O(1) syscall
 *   effects:    opens binder_ctl_path; writes *out_major and *out_minor on success
 */
int kira_wd_binder_ctl_add(const char *binder_ctl_path,
                           const char *node_name,
                           uint32_t *out_major,
                           uint32_t *out_minor) {
    kira_wd_binder_ctx_t local_ctx = { KIRA_WD_BINDER_CTX_MAGIC, 0U };
    return wd_binder_ctl_add_ctx(&local_ctx, binder_ctl_path, node_name,
                                 out_major, out_minor);
}

/*
 * Contract: kira_wd_w29_selftest
 *   requires:   none
 *   ensures:    returns 0 iff binder name validation, ctx saturation, and ctl_add error paths pass
 *   terminates: O(1)
 *   effects:    opens /dev/null briefly
 */
int kira_wd_w29_selftest(void) {
    char max_name[KIRA_WD_BINDER_NAME_MAX + 1U];
    kira_wd_binder_ctx_t sat_ctx = { KIRA_WD_BINDER_CTX_MAGIC, KIRA_WD_MAX_BINDER_NODES };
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

    /* Argument validation, ctx saturation (-ENOSPC), and ENOENT handling */
    if (kira_wd_binder_ctl_add(NULL, "kira-binder0", &major, &minor) != -EINVAL ||
        kira_wd_binder_ctl_add("/dev/null", NULL, &major, &minor) != -EINVAL ||
        kira_wd_binder_ctl_add("/dev/null", "../evil", &major, &minor) != -EINVAL ||
        wd_binder_ctl_add_ctx(&sat_ctx, "/dev/null", "kira-binder0", &major, &minor) != -ENOSPC ||
        wd_binder_ctl_add_ctx(NULL, "/dev/null", "kira-binder0", &major, &minor) != -EINVAL ||
        kira_wd_binder_ctl_add("/nonexistent/kira_wd_binder_ctl_missing",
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

/*
 * Contract: wd_parse_psi_bp
 *   requires:   buf != NULL, prefix != NULL, out_bp != NULL
 *   ensures:    parses avg10 PSI percentage into basis points [0..10000] in *out_bp
 *   terminates: O(strlen(buf))
 *   effects:    writes *out_bp on success
 */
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

/*
 * Contract: kira_wd_probe_psi_mem
 *   requires:   psi_path may be NULL (defaults to /proc/pressure/memory)
 *   ensures:    reads PSI memory pressure and classifies level
 *   terminates: O(1) syscall
 *   effects:    opens/reads psi_path; writes optional outputs
 */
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
    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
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

/*
 * Contract: kira_wd_prefetch_profile
 *   requires:   base_dirfd >= 0, rel_file != NULL, n_ext <= KIRA_PREFETCH_MAX_EXTENTS
 *   ensures:    issues PSI-throttled readahead(2) bounded by 15 ms and budget
 *   terminates: O(n_ext)
 *   effects:    openat()/readahead() on rel_file; writes *bytes_queued_out
 */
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
    int fd;
    do {
        fd = openat(base_dirfd, rel_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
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
        if (now.tv_sec > t0.tv_sec) {
            int64_t sec_diff = (int64_t)(now.tv_sec - t0.tv_sec);
            if (sec_diff > (int64_t)(INT64_MAX / 1000LL)) {
                break;
            }
            int64_t ms = sec_diff * 1000LL +
                         (int64_t)(now.tv_nsec - t0.tv_nsec) / 1000000LL;
            if (ms > (int64_t)KIRA_PREFETCH_MAX_MS) {
                break;
            }
        } else if (now.tv_sec == t0.tv_sec) {
            int64_t ms = (int64_t)(now.tv_nsec - t0.tv_nsec) / 1000000LL;
            if (ms > (int64_t)KIRA_PREFETCH_MAX_MS) {
                break;
            }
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

/*
 * Contract: kira_wd_w30_selftest
 *   requires:   none
 *   ensures:    returns 0 iff PSI probe and readahead prefetcher tests pass
 *   terminates: O(1)
 *   effects:    creates and cleans up temporary directory under /tmp
 */
int kira_wd_w30_selftest(void) {
    char dir[96], psi_p[128], dat_p[128], sub_p[128], lnk_p[128];
    int rc = -1, dirfd = -1;
    snprintf(dir, sizeof(dir), "/tmp/kira_wd_prefetch_%ld", (long)getpid());
    snprintf(psi_p, sizeof(psi_p), "%s/psi", dir);
    snprintf(dat_p, sizeof(dat_p), "%s/prof.bin", dir);
    snprintf(sub_p, sizeof(sub_p), "%s/sub", dir);
    snprintf(lnk_p, sizeof(lnk_p), "%s/lnk", dir);
    (void)unlink(lnk_p); (void)unlink(dat_p); (void)unlink(psi_p);
    (void)rmdir(sub_p); (void)rmdir(dir);
    if (mkdir(dir, 0700) != 0 || mkdir(sub_p, 0700) != 0) {
        goto cleanup;
    }
    int f = open(dat_p, O_CREAT | O_RDWR | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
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
    f = open(psi_p, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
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
    if (kira_wd_probe_psi_mem("/nonexistent/kira_wd_psi_missing", &s_bp, &f_bp, &lvl) != -ENOENT ||
        s_bp != 0U || f_bp != 0U || lvl != KIRA_MGLRU_PSI_NONE) {
        goto cleanup;
    }
    dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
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

/*
 * Contract: wd_write_cgroup_freeze
 *   requires:   path != NULL, state_ch in {'0', '1'}
 *   ensures:    writes single byte to regular cgroup.freeze file (O_NOFOLLOW)
 *   terminates: O(1) syscall
 *   effects:    opens and writes 1 byte to path
 */
static int wd_write_cgroup_freeze(const char *path, char state_ch) {
    struct stat st;
    int fd;
    do {
        fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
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
    int write_err = (n < 0 && errno > 0) ? errno : EIO;
    int close_rc = close(fd);
    int close_err = (close_rc != 0 && errno > 0) ? errno : EIO;
    if (n != 1) {
        return -write_err;
    }
    if (close_rc != 0) {
        return -close_err;
    }
    return 0;
}

/*
 * Contract: kira_wd_binder_freeze_two_phase
 *   requires:   cgroup_freeze_path != NULL, pid > 1
 *   ensures:    freezes binder transactions then cgroup, rolling back on failure
 *   terminates: O(1) syscall
 *   effects:    ioctl() on binder_fd; writes cgroup_freeze_path and *out
 */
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

/*
 * Contract: kira_wd_binder_thaw
 *   requires:   cgroup_freeze_path != NULL, pid > 1
 *   ensures:    thaws cgroup then binder transactions
 *   terminates: O(1) syscall
 *   effects:    writes cgroup_freeze_path; ioctl() on binder_fd
 */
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

/*
 * Contract: kira_wd_w31_selftest
 *   requires:   none
 *   ensures:    returns 0 iff two-phase freeze, rollback, and thaw tests pass
 *   terminates: O(1)
 *   effects:    creates and cleans up temporary file under /tmp
 */
int kira_wd_w31_selftest(void) {
    char tmp_path[96];
    char state_ch = '\0';
    kira_wd_freeze_result_t res;
    uint32_t self_pid = (uint32_t)getpid();
    int rc = -1;
    int f = -1;

    snprintf(tmp_path, sizeof(tmp_path), "/tmp/kira_wd_freeze_cg_%u", self_pid);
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
    if (kira_wd_binder_freeze_two_phase(-1, "/nonexistent/kira_wd_freeze_missing",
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

/*
 * Contract: kira_w47_gpufence_init
 *   requires:   tl != NULL
 *   ensures:    initializes GPU fence timeline with clamped max_timeout_ms
 *   terminates: O(1)
 *   effects:    writes *tl
 */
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

/*
 * Contract: kira_w47_gpufence_submit
 *   requires:   tl != NULL, acquire_fd >= -1, sync_point > tl->pending_point
 *   ensures:    advances tl->pending_point to sync_point
 *   terminates: O(1)
 *   effects:    writes tl->pending_point
 */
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

/*
 * Contract: kira_w47_gpufence_signal
 *   requires:   tl != NULL, tl->last_signaled < sync_point <= tl->pending_point
 *   ensures:    updates last_signaled and records completion or -ETIMEDOUT drop
 *   terminates: O(1)
 *   effects:    mutates *tl
 */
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

/*
 * Contract: kira_w47_waydroid_gpufence_selftest
 *   requires:   none
 *   ensures:    returns 0 iff GPU fence timeline handoff and timeout tests pass
 *   terminates: O(1)
 *   effects:    none
 */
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
 * Runtime Launch Hardening, 16 KiB Alignment & 2 MiB Staging Arena API
 * ------------------------------------------------------------------------- */

static bool wd_is_forbidden_host_mount(const char *path);

/*
 * Contract: kira_waydroid_is_16k_aligned
 *   requires:   any uint64_t value
 *   ensures:    returns true iff value > 0 and (value % 16384) == 0
 *   terminates: O(1)
 *   effects:    none (pure)
 */
bool kira_waydroid_is_16k_aligned(uint64_t value) {
    return value >= (uint64_t)KIRA_WAYDROID_PAGE_SIZE_16K &&
           (value & ((uint64_t)KIRA_WAYDROID_PAGE_SIZE_16K - 1ULL)) == 0ULL;
}

/*
 * Contract: kira_waydroid_validate_ipc_runtime
 *   requires:   binder_node != NULL; ashmem_path may be NULL
 *   ensures:    returns KIRA_WAYDROID_OK iff binderfs node is safe, memfd is
 *               enforced, and legacy /dev/ashmem is not active
 *   terminates: O(min(strlen(binder_node), KIRA_WAYDROID_PATH_MAX))
 *   effects:    none (read-only)
 */
kira_waydroid_err_t kira_waydroid_validate_ipc_runtime(const char *binder_node,
                                                       const char *ashmem_path,
                                                       bool memfd_enforced) {
    size_t binder_len;

    if (!binder_node || binder_node[0] == '\0') {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!memfd_enforced) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_nul_terminated(binder_node, KIRA_WAYDROID_PATH_MAX)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    binder_len = strlen(binder_node);
    if (binder_len < 11U || binder_len >= KIRA_WAYDROID_PATH_MAX ||
        wd_has_unsafe_path_chars_or_dotdot(binder_node, binder_len) ||
        binder_node[binder_len - 1U] == '/') {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (strncmp(binder_node, "/dev/binderfs/", 14U) == 0) {
        if (binder_len <= 14U || binder_node[14U] == '-') {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    } else if (strncmp(binder_node, "/dev/binder", 11U) == 0) {
        for (size_t i = 11U; i < binder_len; i++) {
            if (!wd_is_ascii_digit((unsigned char)binder_node[i])) {
                return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
            }
        }
    } else {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    if (ashmem_path && ashmem_path[0] != '\0') {
        if (!wd_is_nul_terminated(ashmem_path, KIRA_WAYDROID_PATH_MAX)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        /* Legacy /dev/ashmem must remain disabled when memfd is enforced */
        if (strcmp(ashmem_path, "/dev/ashmem") == 0 ||
            strstr(ashmem_path, "ashmem") != NULL) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    }

    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_validate_caps
 *   requires:   any cap_mask, no_new_privs, uid, gid
 *   ensures:    returns KIRA_WAYDROID_OK iff no_new_privs is true, uid/gid != 0,
 *               and cap_mask is confined within KIRA_WAYDROID_CAP_SAFE_MASK
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_waydroid_err_t kira_waydroid_validate_caps(uint64_t cap_mask,
                                                bool no_new_privs,
                                                uint32_t uid,
                                                uint32_t gid) {
    if (!no_new_privs || uid == 0U || gid == 0U) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if ((cap_mask & KIRA_WAYDROID_CAP_FORBIDDEN_MASK) != 0ULL) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if ((cap_mask & ~KIRA_WAYDROID_CAP_SAFE_MASK) != 0ULL) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_launch_plan_init
 *   requires:   plan != NULL
 *   ensures:    initializes *plan and backs staging_arena with >= 2 MiB
 *               MADV_HUGEPAGE allocation up to KIRA_WAYDROID_APK_MAX_BYTES
 *   terminates: O(1) syscall
 *   effects:    allocates anonymous hugepage/heap arena; writes *plan
 */
kira_waydroid_err_t kira_waydroid_launch_plan_init(kira_waydroid_launch_plan_t *plan,
                                                   size_t arena_bytes) {
    size_t target_bytes;

    if (!plan) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    memset(plan, 0, sizeof(*plan));

    if (arena_bytes > (size_t)KIRA_WAYDROID_APK_MAX_BYTES) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }

    target_bytes = (arena_bytes < KIRA_WAYDROID_STAGING_MIN_BYTES)
                       ? KIRA_WAYDROID_STAGING_MIN_BYTES
                       : arena_bytes;

    if (!kira_huge_alloc(target_bytes, true, &plan->staging_arena)) {
        return KIRA_WAYDROID_ERR_IO;
    }
    if (!kira_huge_truss_buf_valid(&plan->staging_arena, target_bytes)) {
        kira_huge_free(&plan->staging_arena);
        return KIRA_WAYDROID_ERR_IO;
    }

    plan->page_size = KIRA_WAYDROID_PAGE_SIZE_16K;
    plan->no_new_privs = true;
    plan->memfd_enforced = true;
    plan->ashmem_forbidden = true;
    plan->binderfs_isolated = true;
    plan->staging_capacity = (plan->staging_arena.mapped_len > 0U)
                                 ? plan->staging_arena.mapped_len
                                 : target_bytes;
    plan->staging_used = 0U;
    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_launch_plan_free
 *   requires:   plan may be NULL or initialized launch plan
 *   ensures:    releases staging_arena and zeroes *plan
 *   terminates: O(1) syscall
 *   effects:    munmap/free on staging_arena; zeroes *plan
 */
void kira_waydroid_launch_plan_free(kira_waydroid_launch_plan_t *plan) {
    if (!plan) {
        return;
    }
    kira_huge_free(&plan->staging_arena);
    memset(plan, 0, sizeof(*plan));
}

/*
 * Contract: kira_waydroid_launch_plan_validate
 *   requires:   plan != NULL
 *   ensures:    returns KIRA_WAYDROID_OK iff package, paths, IPC, 16 KiB page
 *               alignment, capability confinement, and hugepage arena are valid
 *   terminates: O(PATH_MAX)
 *   effects:    none (read-only)
 */
kira_waydroid_err_t kira_waydroid_launch_plan_validate(const kira_waydroid_launch_plan_t *plan) {
    kira_waydroid_err_t err;

    if (!plan) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!wd_is_nul_terminated(plan->pkg, sizeof(plan->pkg)) ||
        !kira_waydroid_valid_pkg_name(plan->pkg)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (plan->apk_path[0] != '\0') {
        if (!wd_is_safe_path(plan->apk_path) ||
            !kira_waydroid_valid_apk_path(plan->apk_path)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    }
    if (!wd_is_safe_path(plan->rootfs_path) ||
        wd_is_forbidden_host_mount(plan->rootfs_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!plan->binderfs_isolated || !plan->ashmem_forbidden) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    err = kira_waydroid_validate_ipc_runtime(plan->binder_node,
                                             NULL,
                                             plan->memfd_enforced);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    if (!kira_waydroid_is_16k_aligned((uint64_t)plan->page_size)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    err = kira_waydroid_validate_caps(plan->cap_mask,
                                      plan->no_new_privs,
                                      plan->session_uid,
                                      plan->session_gid);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    if (!kira_huge_truss_buf_valid(&plan->staging_arena,
                                   KIRA_WAYDROID_STAGING_MIN_BYTES)) {
        return KIRA_WAYDROID_ERR_INVALID_STATE;
    }
    if (plan->staging_capacity < KIRA_WAYDROID_STAGING_MIN_BYTES ||
        plan->staging_used > plan->staging_capacity ||
        (plan->staging_arena.mapped_len > 0U &&
         plan->staging_capacity > plan->staging_arena.mapped_len)) {
        return KIRA_WAYDROID_ERR_INVALID_STATE;
    }
    return KIRA_WAYDROID_OK;
}


/* -------------------------------------------------------------------------
 * Hardened Container Mount/Rootfs Isolation, SurfaceFlinger IPC & ART Bridge
 * ------------------------------------------------------------------------- */

/*
 * Contract: wd_is_forbidden_host_mount
 *   requires:   path != NULL and NUL-terminated
 *   ensures:    returns true iff path targets sensitive host root or pseudo-fs
 *   terminates: O(1)
 *   effects:    none (read-only)
 */
static bool wd_is_forbidden_host_mount(const char *path) {
    if (!path) {
        return true;
    }
    if (strcmp(path, "/") == 0 ||
        strcmp(path, "/proc") == 0 || strncmp(path, "/proc/", 6U) == 0 ||
        strcmp(path, "/sys") == 0 || strncmp(path, "/sys/", 5U) == 0 ||
        strcmp(path, "/dev") == 0 ||
        strcmp(path, "/dev/mem") == 0 ||
        strcmp(path, "/dev/kmem") == 0 ||
        strcmp(path, "/dev/port") == 0 ||
        strcmp(path, "/dev/ashmem") == 0 ||
        strcmp(path, "/etc") == 0 || strncmp(path, "/etc/", 5U) == 0 ||
        strcmp(path, "/root") == 0 || strncmp(path, "/root/", 6U) == 0 ||
        strcmp(path, "/boot") == 0 || strncmp(path, "/boot/", 6U) == 0 ||
        strstr(path, "/data/local/tmp") != NULL) {
        return true;
    }
    return false;
}

/*
 * Contract: wd_is_valid_art_compiler_filter
 *   requires:   filter != NULL
 *   ensures:    returns true iff filter is an allowed ART dex2oat compiler-filter
 *   terminates: O(1)
 *   effects:    none (read-only)
 */
static bool wd_is_valid_art_compiler_filter(const char *filter) {
    if (!filter || !wd_is_nul_terminated(filter, 32U)) {
        return false;
    }
    return strcmp(filter, "verify") == 0 ||
           strcmp(filter, "quicken") == 0 ||
           strcmp(filter, "speed-profile") == 0 ||
           strcmp(filter, "speed") == 0 ||
           strcmp(filter, "everything") == 0;
}

/*
 * Contract: kira_waydroid_validate_mount_isolation
 *   requires:   iso != NULL
 *   ensures:    returns KIRA_WAYDROID_OK iff rootfs/data paths, namespaces, and
 *               all mount entries enforce confinement and safe mount flags
 *   terminates: O(iso->mount_count)
 *   effects:    lstat() on iso->rootfs_path when verify_fs is true
 */
kira_waydroid_err_t kira_waydroid_validate_mount_isolation(
    const kira_waydroid_container_isolation_t *iso,
    bool verify_fs) {
    if (!iso) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!iso->use_pivot_root || !iso->mount_ns_private ||
        !iso->user_ns_unprivileged || iso->uid_map_host == 0U ||
        iso->gid_map_host == 0U) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_safe_path(iso->rootfs_path) ||
        wd_is_forbidden_host_mount(iso->rootfs_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_safe_path(iso->data_path) ||
        wd_is_forbidden_host_mount(iso->data_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (iso->mount_count > KIRA_WAYDROID_MAX_MOUNTS) {
        return KIRA_WAYDROID_ERR_LIMIT_REACHED;
    }

    for (size_t i = 0U; i < iso->mount_count; i++) {
        const kira_waydroid_mount_entry_t *m = &iso->mounts[i];
        if (!wd_is_safe_path(m->source) || !wd_is_safe_path(m->target) ||
            strcmp(m->target, "/") == 0 ||
            wd_is_forbidden_host_mount(m->source)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        if ((m->flags & KIRA_WD_MNT_SHARED) != 0U) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        if ((m->flags & (KIRA_WD_MNT_NOSUID | KIRA_WD_MNT_NODEV | KIRA_WD_MNT_PRIVATE)) !=
            (KIRA_WD_MNT_NOSUID | KIRA_WD_MNT_NODEV | KIRA_WD_MNT_PRIVATE)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        if (m->read_only && (m->flags & KIRA_WD_MNT_RDONLY) == 0U) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        if (strncmp(m->target, "/system", 7U) == 0 ||
            strncmp(m->target, "/vendor", 7U) == 0) {
            if (!m->read_only || (m->flags & KIRA_WD_MNT_RDONLY) == 0U) {
                return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
            }
        }
        if (strncmp(m->target, "/data", 5U) == 0 ||
            strncmp(m->target, "/cache", 6U) == 0) {
            if ((m->flags & KIRA_WD_MNT_NOEXEC) == 0U) {
                return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
            }
        }
        for (size_t j = 0U; j < i; j++) {
            if (strcmp(iso->mounts[j].target, m->target) == 0) {
                return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
            }
        }
    }

    if (verify_fs) {
        struct stat st;
        if (lstat(iso->rootfs_path, &st) != 0) {
            return (errno == ENOENT) ? KIRA_WAYDROID_ERR_NOT_FOUND : KIRA_WAYDROID_ERR_IO;
        }
        if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    }

    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_validate_surfaceflinger_ipc
 *   requires:   sf != NULL
 *   ensures:    returns KIRA_WAYDROID_OK iff binderfs, memfd, explicit dmabuf sync,
 *               display bounds, and Wayland socket ownership are valid
 *   terminates: O(PATH_MAX)
 *   effects:    lstat() on sf->wl_socket_path when verify_socket is true
 */
kira_waydroid_err_t kira_waydroid_validate_surfaceflinger_ipc(
    const kira_waydroid_surfaceflinger_ipc_t *sf,
    bool verify_socket) {
    kira_waydroid_err_t err;

    if (!sf) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!sf->explicit_dmabuf_sync || sf->session_uid == 0U) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (sf->width < 240U || sf->width > 7680U ||
        sf->height < 240U || sf->height > 4320U ||
        sf->target_fps < 15U || sf->target_fps > 240U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    err = kira_waydroid_validate_ipc_runtime(sf->binder_node,
                                             sf->ashmem_path,
                                             sf->memfd_enforced);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    if (!wd_is_nul_terminated(sf->wl_socket_path, sizeof(sf->wl_socket_path)) ||
        sf->wl_socket_path[0] == '\0' ||
        !wd_is_safe_socket_path(sf->wl_socket_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    if (verify_socket) {
        struct stat st;
        if (lstat(sf->wl_socket_path, &st) != 0) {
            return (errno == ENOENT) ? KIRA_WAYDROID_ERR_NOT_FOUND : KIRA_WAYDROID_ERR_IO;
        }
        if (S_ISLNK(st.st_mode) || !S_ISSOCK(st.st_mode) ||
            (uint32_t)st.st_uid != sf->session_uid) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    }

    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_art_bridge_init
 *   requires:   bridge != NULL
 *   ensures:    initializes *bridge with >= 2 MiB MADV_HUGEPAGE staging arena
 *               up to KIRA_WAYDROID_APK_MAX_BYTES
 *   terminates: O(1) syscall
 *   effects:    allocates hugepage/heap arena; writes *bridge
 */
kira_waydroid_err_t kira_waydroid_art_bridge_init(
    kira_waydroid_art_bridge_t *bridge,
    size_t arena_bytes) {
    size_t target_bytes;

    if (!bridge) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    memset(bridge, 0, sizeof(*bridge));

    if (arena_bytes > (size_t)KIRA_WAYDROID_APK_MAX_BYTES) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    target_bytes = (arena_bytes < KIRA_WAYDROID_STAGING_MIN_BYTES)
                       ? KIRA_WAYDROID_STAGING_MIN_BYTES
                       : arena_bytes;

    if (!kira_huge_alloc(target_bytes, true, &bridge->staging_arena)) {
        return KIRA_WAYDROID_ERR_IO;
    }
    if (!kira_huge_truss_buf_valid(&bridge->staging_arena, target_bytes)) {
        kira_huge_free(&bridge->staging_arena);
        return KIRA_WAYDROID_ERR_IO;
    }

    bridge->page_size = KIRA_WAYDROID_PAGE_SIZE_16K;
    bridge->no_new_privs = true;
    bridge->staging_capacity = (bridge->staging_arena.mapped_len > 0U)
                                   ? bridge->staging_arena.mapped_len
                                   : target_bytes;
    bridge->staging_used = 0U;
    (void)wd_copy_str(bridge->compiler_filter, sizeof(bridge->compiler_filter),
                      "speed-profile", 13U);
    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_art_bridge_free
 *   requires:   bridge may be NULL or initialized
 *   ensures:    frees staging_arena and zeroes *bridge
 *   terminates: O(1) syscall
 *   effects:    munmap/free on staging_arena; writes *bridge
 */
void kira_waydroid_art_bridge_free(kira_waydroid_art_bridge_t *bridge) {
    if (!bridge) {
        return;
    }
    kira_huge_free(&bridge->staging_arena);
    memset(bridge, 0, sizeof(*bridge));
}

/*
 * Contract: kira_waydroid_art_bridge_prepare
 *   requires:   bridge != NULL, sf != NULL, out_exec_cmd != NULL, out_cap > 0
 *   ensures:    validates ART bridge + SurfaceFlinger IPC and formats safe command
 *   terminates: O(PATH_MAX)
 *   effects:    writes out_exec_cmd
 */
kira_waydroid_err_t kira_waydroid_art_bridge_prepare(
    const kira_waydroid_art_bridge_t *bridge,
    const kira_waydroid_surfaceflinger_ipc_t *sf,
    char *out_exec_cmd,
    size_t out_cap) {
    kira_waydroid_err_t err;
    int n;

    if (!bridge || !sf || !out_exec_cmd || out_cap == 0U) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    if (!wd_is_nul_terminated(bridge->pkg, sizeof(bridge->pkg)) ||
        !kira_waydroid_valid_pkg_name(bridge->pkg)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_safe_path(bridge->apk_path) ||
        !kira_waydroid_valid_apk_path(bridge->apk_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_safe_path(bridge->rootfs_path) ||
        wd_is_forbidden_host_mount(bridge->rootfs_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!wd_is_valid_art_compiler_filter(bridge->compiler_filter)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (!kira_waydroid_is_16k_aligned((uint64_t)bridge->page_size)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    err = kira_waydroid_validate_caps(bridge->cap_mask,
                                      bridge->no_new_privs,
                                      bridge->session_uid,
                                      bridge->session_gid);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    if (!kira_huge_truss_buf_valid(&bridge->staging_arena,
                                   KIRA_WAYDROID_STAGING_MIN_BYTES) ||
        bridge->staging_capacity < KIRA_WAYDROID_STAGING_MIN_BYTES ||
        bridge->staging_used > bridge->staging_capacity ||
        (bridge->staging_arena.mapped_len > 0U &&
         bridge->staging_capacity > bridge->staging_arena.mapped_len)) {
        return KIRA_WAYDROID_ERR_INVALID_STATE;
    }
    err = kira_waydroid_validate_surfaceflinger_ipc(sf, false);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    if (bridge->session_uid != sf->session_uid) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }
    if (kira_waydroid_validate_apk_bridge(sf->binder_node,
                                          bridge->apk_abi,
                                          bridge->has_ndk_translation,
                                          bridge->rootfs_path) != 0) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    n = snprintf(out_exec_cmd, out_cap,
                 "waydroid shell cmd package compile -m %s -f %s",
                 bridge->compiler_filter, bridge->pkg);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL;
    }
    return KIRA_WAYDROID_OK;
}

/*
 * Contract: wd_verify_staged_apk_eocd
 *   requires:   staged != NULL when staged_len > 0
 *   ensures:    returns true iff staged[0..staged_len-1] ends with a valid single-disk
 *               ZIP EOCD matching expected_entries and bounded Central Directory offsets
 *   terminates: O(min(staged_len, 65557))
 *   effects:    none (read-only)
 */
static bool wd_verify_staged_apk_eocd(const uint8_t *staged,
                                      size_t staged_len,
                                      uint32_t expected_entries) {
    size_t scan_len;
    size_t scan_start;

    if (!staged || staged_len < 22U || expected_entries == 0U ||
        expected_entries >= KIRA_WAYDROID_APK_MAX_ENTRIES) {
        return false;
    }
    scan_len = (staged_len < (size_t)(22U + 65535U)) ? staged_len : (size_t)(22U + 65535U);
    scan_start = staged_len - scan_len;

    for (size_t i = staged_len - 22U;; i--) {
        if (staged[i] == 0x50U && staged[i + 1U] == 0x4BU &&
            staged[i + 2U] == 0x05U && staged[i + 3U] == 0x06U) {
            uint16_t comment_len = wd_read_le16(staged + i + 20U);
            if (i + 22U + (size_t)comment_len == staged_len) {
                uint16_t disk_num = wd_read_le16(staged + i + 4U);
                uint16_t cd_disk = wd_read_le16(staged + i + 6U);
                uint16_t entries_disk = wd_read_le16(staged + i + 8U);
                uint16_t entries_total = wd_read_le16(staged + i + 10U);
                uint32_t cd_size = wd_read_le32(staged + i + 12U);
                uint32_t cd_offset = wd_read_le32(staged + i + 16U);

                return (disk_num == 0U &&
                        cd_disk == 0U &&
                        entries_disk == entries_total &&
                        (uint32_t)entries_total == expected_entries &&
                        entries_total != 0xFFFFU &&
                        cd_size > 0U &&
                        cd_size != 0xFFFFFFFFU &&
                        cd_size <= (32U * 1024U * 1024U) &&
                        cd_offset != 0xFFFFFFFFU &&
                        (size_t)cd_offset <= i &&
                        (size_t)cd_size <= i - (size_t)cd_offset);
            }
        }
        if (i == scan_start) {
            break;
        }
    }
    return false;
}

/*
 * Contract: kira_waydroid_stage_apk_into_arena
 *   requires:   apk_path != NULL, arena != NULL, out_staged_bytes != NULL
 *   ensures:    pre-flight validates apk_path, stages bytes into >= 2 MiB
 *               MADV_HUGEPAGE arena up to KIRA_WAYDROID_APK_MAX_BYTES, and
 *               re-verifies staged ZIP magic and EOCD integrity
 *   terminates: O(file_size)
 *   effects:    opens/reads apk_path; allocates *arena; writes *out_staged_bytes
 */
kira_waydroid_err_t kira_waydroid_stage_apk_into_arena(
    const char *apk_path,
    kira_huge_buf_t *arena,
    size_t *out_staged_bytes) {
    kira_waydroid_apk_check_t check;
    kira_waydroid_err_t err;
    size_t alloc_bytes;
    int fd = -1;

    if (!apk_path || !arena || !out_staged_bytes) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    *out_staged_bytes = 0U;
    memset(arena, 0, sizeof(*arena));

    if (!wd_is_safe_local_path(apk_path) || !kira_waydroid_valid_apk_path(apk_path)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    err = kira_waydroid_validate_apk_file(apk_path, &check);
    if (err != KIRA_WAYDROID_OK) {
        return err;
    }
    if (check.file_size == 0ULL ||
        check.file_size > (uint64_t)SIZE_MAX ||
        check.file_size > (uint64_t)KIRA_WAYDROID_APK_MAX_BYTES) {
        return KIRA_WAYDROID_ERR_BAD_APK;
    }
    {
        kira_wd_lsm_features_t apk_feat;
        kira_wd_lsm_verdict_t apk_verdict;
        memset(&apk_feat, 0, sizeof(apk_feat));
        if (check.has_zip_slip || !check.has_manifest ||
            check.entry_count == 0U ||
            check.entry_count >= KIRA_WAYDROID_APK_MAX_ENTRIES ||
            !wd_is_nul_terminated(check.offending_entry, sizeof(check.offending_entry))) {
            apk_feat.zip_ratio_risk = 120;
            apk_feat.path_traversal_risk = 120;
        }
        if (kira_wd_lsm_score_int8(&apk_feat, &apk_verdict) != 0 ||
            apk_verdict.action != KIRA_WD_ANOMALY_ALLOW) {
            return KIRA_WAYDROID_ERR_BAD_APK;
        }
    }

    alloc_bytes = ((size_t)check.file_size < KIRA_WAYDROID_STAGING_MIN_BYTES)
                      ? KIRA_WAYDROID_STAGING_MIN_BYTES
                      : (size_t)check.file_size;

    if (!kira_huge_alloc(alloc_bytes, true, arena)) {
        return KIRA_WAYDROID_ERR_IO;
    }
    if (!kira_huge_truss_buf_valid(arena, alloc_bytes)) {
        kira_huge_free(arena);
        return KIRA_WAYDROID_ERR_IO;
    }

    do {
        fd = open(apk_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        int saved_errno = errno;
        kira_huge_free(arena);
        if (saved_errno == ENOENT) {
            return KIRA_WAYDROID_ERR_NOT_FOUND;
        }
        if (saved_errno == ELOOP) {
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
        return KIRA_WAYDROID_ERR_IO;
    }

    {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_size < 22 || (uint64_t)st.st_size != check.file_size) {
            (void)close(fd);
            kira_huge_free(arena);
            return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
        }
    }

    if (!wd_pread_all(fd, (uint8_t *)arena->ptr, (size_t)check.file_size, 0U)) {
        (void)close(fd);
        kira_huge_free(arena);
        return KIRA_WAYDROID_ERR_IO;
    }

    {
        const uint8_t *staged = (const uint8_t *)arena->ptr;
        if (check.file_size < 22ULL ||
            staged[0] != 0x50U || staged[1] != 0x4BU ||
            staged[2] != 0x03U || staged[3] != 0x04U ||
            !wd_verify_staged_apk_eocd(staged, (size_t)check.file_size, check.entry_count)) {
            (void)close(fd);
            kira_huge_free(arena);
            return KIRA_WAYDROID_ERR_BAD_APK;
        }
    }

    (void)close(fd);
    *out_staged_bytes = (size_t)check.file_size;
    return KIRA_WAYDROID_OK;
}

/* -------------------------------------------------------------------------
 * 0-Float INT8 LSM / Syscall Anomaly Guard Scoring
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_wd_lsm_score_int8
 *   requires:   feat != NULL, out != NULL
 *   ensures:    computes 0-float INT8 dot-product risk score in [0, 100] and
 *               maps to ALLOW (<40), AUDIT (40..69), or DENY (>=70)
 *   terminates: O(1)
 *   effects:    writes *out
 */
int kira_wd_lsm_score_int8(const kira_wd_lsm_features_t *feat,
                           kira_wd_lsm_verdict_t *out) {
    static const int8_t k_weights[6] = { 42, 38, 30, 34, 24, 28 };
    int32_t acc = -20;
    int32_t scaled;

    if (!out) {
        return -EINVAL;
    }
    if (!feat) {
        out->raw_logit = 0;
        out->risk_score = 100U;
        out->action = KIRA_WD_ANOMALY_DENY;
        return -EINVAL;
    }

    {
        if (feat->path_traversal_risk == (int8_t)-128 ||
            feat->cap_priv_risk       == (int8_t)-128 ||
            feat->ipc_ashmem_risk     == (int8_t)-128 ||
            feat->mount_escape_risk   == (int8_t)-128 ||
            feat->syscall_burst_z     == (int8_t)-128 ||
            feat->zip_ratio_risk      == (int8_t)-128) {
            out->raw_logit = 0;
            out->risk_score = 100U;
            out->action = KIRA_WD_ANOMALY_DENY;
            return 0;
        }
        int32_t f0 = (feat->path_traversal_risk > 0) ? (int32_t)feat->path_traversal_risk : 0;
        int32_t f1 = (feat->cap_priv_risk       > 0) ? (int32_t)feat->cap_priv_risk       : 0;
        int32_t f2 = (feat->ipc_ashmem_risk     > 0) ? (int32_t)feat->ipc_ashmem_risk     : 0;
        int32_t f3 = (feat->mount_escape_risk   > 0) ? (int32_t)feat->mount_escape_risk   : 0;
        int32_t f4 = (feat->syscall_burst_z     > 0) ? (int32_t)feat->syscall_burst_z     : 0;
        int32_t f5 = (feat->zip_ratio_risk      > 0) ? (int32_t)feat->zip_ratio_risk      : 0;

        acc += f0 * (int32_t)k_weights[0];
        acc += f1 * (int32_t)k_weights[1];
        acc += f2 * (int32_t)k_weights[2];
        acc += f3 * (int32_t)k_weights[3];
        acc += f4 * (int32_t)k_weights[4];
        acc += f5 * (int32_t)k_weights[5];
    }

    out->raw_logit = acc;
    scaled = acc / 64;
    if (scaled < 0) {
        scaled = 0;
    } else if (scaled > 100) {
        scaled = 100;
    }
    out->risk_score = (uint8_t)scaled;

    if (out->risk_score >= 70U) {
        out->action = KIRA_WD_ANOMALY_DENY;
    } else if (out->risk_score >= 40U) {
        out->action = KIRA_WD_ANOMALY_AUDIT;
    } else {
        out->action = KIRA_WD_ANOMALY_ALLOW;
    }
    return 0;
}

/*
 * Contract: kira_wd_lsm_eval_launch
 *   requires:   plan != NULL, out != NULL; apk may be NULL
 *   ensures:    derives INT8 risk features from launch plan and APK check and
 *               writes 0-float LSM anomaly verdict to *out (fail-closed DENY on invalid plan)
 *   terminates: O(PATH_MAX)
 *   effects:    writes *out
 */
int kira_wd_lsm_eval_launch(const kira_waydroid_launch_plan_t *plan,
                            const kira_waydroid_apk_check_t *apk,
                            int8_t syscall_burst_z,
                            kira_wd_lsm_verdict_t *out) {
    kira_wd_lsm_features_t feat;

    if (!out) {
        return -EINVAL;
    }
    if (!plan) {
        out->raw_logit = 0;
        out->risk_score = 100U;
        out->action = KIRA_WD_ANOMALY_DENY;
        return -EINVAL;
    }
    memset(&feat, 0, sizeof(feat));

    if (!wd_is_nul_terminated(plan->pkg, sizeof(plan->pkg)) ||
        !kira_waydroid_valid_pkg_name(plan->pkg) ||
        !wd_is_nul_terminated(plan->rootfs_path, sizeof(plan->rootfs_path)) ||
        !wd_is_safe_path(plan->rootfs_path) ||
        wd_is_forbidden_host_mount(plan->rootfs_path) ||
        strstr(plan->rootfs_path, "/data/local/tmp") != NULL ||
        !wd_is_nul_terminated(plan->apk_path, sizeof(plan->apk_path)) ||
        (plan->apk_path[0] != '\0' &&
         (!wd_is_safe_path(plan->apk_path) || !kira_waydroid_valid_apk_path(plan->apk_path)))) {
        feat.path_traversal_risk = 120;
    }
    if (kira_waydroid_validate_caps(plan->cap_mask, plan->no_new_privs,
                                    plan->session_uid, plan->session_gid) != KIRA_WAYDROID_OK) {
        feat.cap_priv_risk = 120;
    }
    if (!plan->memfd_enforced || !plan->ashmem_forbidden ||
        !plan->binderfs_isolated ||
        kira_waydroid_validate_ipc_runtime(plan->binder_node, NULL,
                                           plan->memfd_enforced) != KIRA_WAYDROID_OK) {
        feat.ipc_ashmem_risk = 120;
    }
    if (!kira_waydroid_is_16k_aligned((uint64_t)plan->page_size) ||
        plan->staging_capacity < KIRA_WAYDROID_STAGING_MIN_BYTES ||
        plan->staging_used > plan->staging_capacity ||
        (plan->staging_arena.mapped_len > 0U &&
         plan->staging_capacity > plan->staging_arena.mapped_len) ||
        !kira_huge_truss_buf_valid(&plan->staging_arena, KIRA_WAYDROID_STAGING_MIN_BYTES)) {
        feat.mount_escape_risk = 90;
    }
    feat.syscall_burst_z = (syscall_burst_z == (int8_t)-128)
                               ? (int8_t)-128
                               : ((syscall_burst_z < 0) ? (int8_t)0 : syscall_burst_z);
    if (apk) {
        if (apk->has_zip_slip || !apk->has_manifest ||
            apk->entry_count == 0U ||
            apk->entry_count >= KIRA_WAYDROID_APK_MAX_ENTRIES ||
            apk->file_size == 0ULL ||
            apk->file_size > (uint64_t)KIRA_WAYDROID_APK_MAX_BYTES ||
            !wd_is_nul_terminated(apk->offending_entry, sizeof(apk->offending_entry))) {
            feat.zip_ratio_risk = 120;
        }
    }

    return kira_wd_lsm_score_int8(&feat, out);
}

/*
 * Contract: wd_validate_container_path_and_id
 *   requires:   container_id and bundle_path may be NULL or NUL-terminated within
 *               id_cap and path_cap respectively; caps describe readable buffer sizes
 *   ensures:    returns true iff container_id is a non-empty ASCII token (no leading
 *               '-'/'.', no '..'), bundle_path is a canonical absolute safe path
 *               (no '//', '.', '..', control chars, or shell metachars), and the
 *               combined path length fits within KIRA_WAYDROID_PATH_MAX without overflow
 *   terminates: O(min(id_cap, KIRA_WAYDROID_PATH_MAX) + min(path_cap, KIRA_WAYDROID_PATH_MAX))
 *   effects:    none (read-only)
 */
static bool wd_validate_container_path_and_id(const char *container_id,
                                              size_t id_cap,
                                              const char *bundle_path,
                                              size_t path_cap) {
    size_t id_len;
    size_t path_len;

    if (!container_id || !bundle_path || id_cap < 2U || path_cap < 2U) {
        return false;
    }
    if (!wd_is_nul_terminated(container_id, id_cap) ||
        !wd_is_nul_terminated(bundle_path, path_cap)) {
        return false;
    }
    if (!wd_is_safe_token(container_id, id_cap)) {
        return false;
    }
    id_len = strlen(container_id);
    for (size_t i = 0U; i + 1U < id_len; i++) {
        if (container_id[i] == '.' && container_id[i + 1U] == '.') {
            return false;
        }
    }
    if (!wd_is_safe_path(bundle_path)) {
        return false;
    }
    path_len = strlen(bundle_path);
    if (path_len >= path_cap || path_len >= KIRA_WAYDROID_PATH_MAX) {
        return false;
    }
    /* Overflow-safe check for bundle_path + "/" + container_id + '\0' */
    if (id_len > SIZE_MAX - 2U) {
        return false;
    }
    if (path_len >= KIRA_WAYDROID_PATH_MAX - (id_len + 2U)) {
        return false;
    }
    return true;
}

/*
 * Contract: wd_lsm_syscall_guard_int8
 *   requires:   features points to feature_count int8_t entries (1..16);
 *               risk_threshold is in [0..126]
 *   ensures:    zero-float fixed-point LSM syscall/container anomaly guard returning
 *               a risk score in [0..126] when acceptable, or 127 fail-closed on
 *               invalid arguments, -128 sentinel values, negative anomaly bias, or
 *               score >= risk_threshold
 *   terminates: O(feature_count), bounded by 16 iterations
 *   effects:    none (pure)
 */
static int8_t wd_lsm_syscall_guard_int8(const int8_t *features,
                                        size_t feature_count,
                                        int8_t risk_threshold) {
    static const int8_t k_weights[16] = {
        12, 10, 8, 9, 14, 11, 7, 6,
        10, 8, 6, 5, 13, 9, 7, 4
    };
    int32_t acc = 0;
    int32_t scaled;

    if (!features || feature_count == 0U || feature_count > 16U) {
        return (int8_t)127;
    }
    if (risk_threshold < 0 || risk_threshold > 126) {
        return (int8_t)127;
    }

    for (size_t i = 0U; i < feature_count; i++) {
        int8_t f = features[i];
        int32_t term;

        /* Sentinel -128 always fails closed */
        if (f == (int8_t)-128) {
            return (int8_t)127;
        }
        term = (int32_t)f * (int32_t)k_weights[i];
        if (term > 0 && acc > INT32_MAX - term) {
            acc = INT32_MAX;
        } else if (term < 0 && acc < INT32_MIN - term) {
            acc = INT32_MIN;
        } else {
            acc += term;
        }
    }

    if (acc < 0) {
        return (int8_t)127;
    }
    scaled = acc >> 4U;
    if (scaled > 126 || scaled >= (int32_t)risk_threshold) {
        return (int8_t)127;
    }
    return (int8_t)scaled;
}

/*
 * Contract: wd_stage_apk_launch_arena
 *   requires:   container_id and apk_path are non-NULL NUL-terminated strings;
 *               payload != NULL and payload_len > 0; out_arena != NULL;
 *               out_staged_len != NULL; out_lsm_score may be NULL
 *   ensures:    validates container_id/apk_path, allocates a 2 MiB-aligned
 *               MADV_HUGEPAGE arena via kira_huge_alloc_tier with no artificial
 *               4 MiB cap, copies payload into the arena, evaluates the zero-float
 *               int8_t LSM guard, and frees the arena on any failure
 *   terminates: O(payload_len + strlen(container_id) + strlen(apk_path))
 *   effects:    allocates anonymous MADV_HUGEPAGE arena into *out_arena;
 *               writes *out_staged_len and optional *out_lsm_score
 */
static kira_waydroid_err_t wd_stage_apk_launch_arena(
    const char *container_id,
    const char *apk_path,
    const uint8_t *payload,
    size_t payload_len,
    kira_huge_buf_t *out_arena,
    size_t *out_staged_len,
    int8_t *out_lsm_score) {
    size_t min_arena_bytes;
    size_t aligned_bytes;
    int8_t features[6];
    int8_t score;
    bool has_zip_magic = false;

    if (!container_id || !apk_path || !payload || payload_len == 0U ||
        !out_arena || !out_staged_len) {
        return KIRA_WAYDROID_ERR_INVALID_ARG;
    }
    out_arena->ptr = NULL;
    out_arena->mapped_len = 0U;
    out_arena->hugepage_hint = false;
    *out_staged_len = 0U;
    if (out_lsm_score) {
        *out_lsm_score = (int8_t)127;
    }

    if (!wd_validate_container_path_and_id(container_id,
                                           KIRA_WAYDROID_PROP_KEY_MAX,
                                           apk_path,
                                           KIRA_WAYDROID_PATH_MAX)) {
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    min_arena_bytes = (payload_len < KIRA_MTHP_2M_SIZE)
                          ? KIRA_MTHP_2M_SIZE
                          : payload_len;
    aligned_bytes = kira_huge_align_up(min_arena_bytes, KIRA_MTHP_2M_SIZE);
    if (aligned_bytes == 0U || aligned_bytes < payload_len) {
        return KIRA_WAYDROID_ERR_LIMIT_REACHED;
    }

    if (!kira_huge_alloc_tier(aligned_bytes, KIRA_HUGE_TIER_2M, true, out_arena)) {
        return KIRA_WAYDROID_ERR_IO;
    }
    if (!kira_huge_truss_buf_valid(out_arena, payload_len)) {
        kira_huge_free(out_arena);
        return KIRA_WAYDROID_ERR_IO;
    }

    memcpy(out_arena->ptr, payload, payload_len);

    if (payload_len >= 4U &&
        payload[0] == 0x50U && payload[1] == 0x4BU &&
        payload[2] == 0x03U && payload[3] == 0x04U) {
        has_zip_magic = true;
    }

    features[0] = has_zip_magic ? (int8_t)0 : (int8_t)24;
    features[1] = (payload_len > (size_t)(16U * 1024U * 1024U)) ? (int8_t)16 : (int8_t)2;
    features[2] = (int8_t)(kira_huge_truss_is_aligned(out_arena->ptr, KIRA_MTHP_2M_SIZE) ? 0 : 12);
    features[3] = (int8_t)0;
    features[4] = (int8_t)0;
    features[5] = (int8_t)0;

    score = wd_lsm_syscall_guard_int8(features, 6U, (int8_t)96);
    if (score == (int8_t)127) {
        kira_huge_free(out_arena);
        return KIRA_WAYDROID_ERR_UNSAFE_INPUT;
    }

    *out_staged_len = payload_len;
    if (out_lsm_score) {
        *out_lsm_score = score;
    }
    return KIRA_WAYDROID_OK;
}

/*
 * Contract: kira_waydroid_selftest
 *   requires:   none
 *   ensures:    returns 0 iff all Waydroid subsystem, hugepage arena (>= 2 MiB MADV_HUGEPAGE),
 *               16 KiB alignment, IPC, and capability confinement tests pass
 *   terminates: bounded
 *   effects:    allocates/frees temporary arenas and /tmp test files
 */
int kira_waydroid_selftest(void) {
    kira_waydroid_launch_plan_t plan;

    if (kira_wd_w28_selftest() != 0 ||
        kira_wd_w29_selftest() != 0 ||
        kira_wd_w30_selftest() != 0 ||
        kira_wd_w31_selftest() != 0 ||
        kira_w47_waydroid_gpufence_selftest() != 0) {
        return -1;
    }

    /* 16 KiB page-size alignment predicate */
    if (kira_waydroid_is_16k_aligned(0ULL) ||
        kira_waydroid_is_16k_aligned(4096ULL) ||
        kira_waydroid_is_16k_aligned(16385ULL) ||
        !kira_waydroid_is_16k_aligned(16384ULL) ||
        !kira_waydroid_is_16k_aligned(65536ULL)) {
        return -1;
    }

    /* binderfs / ashmem / memfd runtime IPC checks */
    if (kira_waydroid_validate_ipc_runtime("/dev/binderfs/anbox0", NULL, true) != KIRA_WAYDROID_OK ||
        kira_waydroid_validate_ipc_runtime("/dev/binder0", "", true) != KIRA_WAYDROID_OK ||
        kira_waydroid_validate_ipc_runtime("/dev/binderfs/anbox0", "/dev/ashmem", true) != KIRA_WAYDROID_ERR_UNSAFE_INPUT ||
        kira_waydroid_validate_ipc_runtime("/dev/binderfs/anbox0", NULL, false) != KIRA_WAYDROID_ERR_UNSAFE_INPUT ||
        kira_waydroid_validate_ipc_runtime("/dev/binderfs/../evil", NULL, true) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
        return -1;
    }

    /* Capability confinement checks */
    if (kira_waydroid_validate_caps(KIRA_WAYDROID_CAP_NET_BIND_SERVICE, true, 1000U, 1000U) != KIRA_WAYDROID_OK ||
        kira_waydroid_validate_caps(KIRA_WAYDROID_CAP_SYS_ADMIN, true, 1000U, 1000U) != KIRA_WAYDROID_ERR_UNSAFE_INPUT ||
        kira_waydroid_validate_caps(KIRA_WAYDROID_CAP_NET_BIND_SERVICE, false, 1000U, 1000U) != KIRA_WAYDROID_ERR_UNSAFE_INPUT ||
        kira_waydroid_validate_caps(KIRA_WAYDROID_CAP_NET_BIND_SERVICE, true, 0U, 1000U) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
        return -1;
    }

    /* URL-encoded and double-slash APK path traversal checks */
    if (kira_waydroid_valid_apk_path("/var/lib/waydroid/%2e%2e/evil.apk") ||
        kira_waydroid_valid_apk_path("/var/lib/waydroid/%2f/evil.apk") ||
        kira_waydroid_valid_apk_path("/var/lib/waydroid//evil.apk") ||
        kira_waydroid_valid_apk_path("/var/lib/waydroid/./evil.apk") ||
        kira_waydroid_valid_apk_path("./evil.apk") ||
        kira_waydroid_validate_apk_file(".", NULL) != KIRA_WAYDROID_ERR_UNSAFE_INPUT ||
        kira_waydroid_validate_apk_file("foo/.", NULL) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
        return -1;
    }

    /* Unterminated apk_abi[32] must be rejected without out-of-bounds read */
    {
        char unterminated_abi[32];
        memset(unterminated_abi, 'x', sizeof(unterminated_abi));
        if (kira_waydroid_validate_apk_bridge("/dev/binderfs/kira0",
                                              unterminated_abi,
                                              0,
                                              "/var/lib/waydroid/apps") != -1) {
            return -1;
        }
    }

    /* Controller counters must saturate at UINT32_MAX without wrapping */
    {
        kira_waydroid_ctrl_t sat_ctrl;
        char cmd_tmp[KIRA_WAYDROID_CMD_MAX];
        kira_waydroid_ctrl_init(&sat_ctrl);
        sat_ctrl.transition_count = UINT32_MAX;
        sat_ctrl.launch_count = UINT32_MAX;
        sat_ctrl.intent_count = UINT32_MAX;
        if (kira_waydroid_ctrl_set_state(&sat_ctrl, KIRA_WAYDROID_STATE_STARTING) != KIRA_WAYDROID_OK ||
            sat_ctrl.transition_count != UINT32_MAX ||
            kira_waydroid_ctrl_set_state(&sat_ctrl, KIRA_WAYDROID_STATE_RUNNING) != KIRA_WAYDROID_OK ||
            sat_ctrl.transition_count != UINT32_MAX) {
            return -1;
        }
        if (kira_waydroid_ctrl_launch_app(&sat_ctrl, "org.kiraos.app", cmd_tmp, sizeof(cmd_tmp)) != KIRA_WAYDROID_OK ||
            sat_ctrl.launch_count != UINT32_MAX) {
            return -1;
        }
        {
            kira_waydroid_intent_t it;
            memset(&it, 0, sizeof(it));
            (void)wd_copy_str(it.uri, sizeof(it.uri), "https://example.org", 19U);
            if (kira_waydroid_ctrl_send_intent(&sat_ctrl, &it, cmd_tmp, sizeof(cmd_tmp)) != KIRA_WAYDROID_OK ||
                sat_ctrl.intent_count != UINT32_MAX) {
                return -1;
            }
        }
    }

    /* 6 MiB staging arena backed by 2 MiB MADV_HUGEPAGE alignment */
    if (kira_waydroid_launch_plan_init(&plan, 6U * 1024U * 1024U) != KIRA_WAYDROID_OK) {
        return -1;
    }
    if (plan.staging_capacity < 6U * 1024U * 1024U ||
        !kira_huge_truss_is_aligned(plan.staging_arena.ptr, KIRA_HUGEPAGE_SIZE)) {
        kira_waydroid_launch_plan_free(&plan);
        return -1;
    }

    (void)wd_copy_str(plan.pkg, sizeof(plan.pkg), "org.kiraos.app", 14U);
    (void)wd_copy_str(plan.apk_path, sizeof(plan.apk_path), "/var/lib/waydroid/apps/demo.apk", 31U);
    (void)wd_copy_str(plan.rootfs_path, sizeof(plan.rootfs_path), "/var/lib/waydroid/rootfs", 24U);
    (void)wd_copy_str(plan.binder_node, sizeof(plan.binder_node), "/dev/binderfs/kira0", 19U);
    plan.session_uid = 1000U;
    plan.session_gid = 1000U;
    plan.cap_mask = KIRA_WAYDROID_CAP_NET_BIND_SERVICE | KIRA_WAYDROID_CAP_KILL;

    if (kira_waydroid_launch_plan_validate(&plan) != KIRA_WAYDROID_OK) {
        kira_waydroid_launch_plan_free(&plan);
        return -1;
    }

    /* Reject staging_capacity exceeding mapped_len */
    {
        size_t orig_cap = plan.staging_capacity;
        plan.staging_capacity = plan.staging_arena.mapped_len + 1U;
        if (kira_waydroid_launch_plan_validate(&plan) != KIRA_WAYDROID_ERR_INVALID_STATE) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        plan.staging_capacity = orig_cap;
    }

    /* Reject unterminated plan.pkg */
    {
        char saved_pkg[KIRA_WAYDROID_PKG_MAX];
        memcpy(saved_pkg, plan.pkg, sizeof(saved_pkg));
        memset(plan.pkg, 'a', sizeof(plan.pkg));
        if (kira_waydroid_launch_plan_validate(&plan) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        memcpy(plan.pkg, saved_pkg, sizeof(saved_pkg));
    }

    /* Reject 4 KiB page_size when 16 KiB alignment is required */
    plan.page_size = KIRA_WAYDROID_PAGE_SIZE_4K;
    if (kira_waydroid_launch_plan_validate(&plan) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
        kira_waydroid_launch_plan_free(&plan);
        return -1;
    }
    plan.page_size = KIRA_WAYDROID_PAGE_SIZE_16K;

    /* Reject rootfs path traversal */
    (void)wd_copy_str(plan.rootfs_path, sizeof(plan.rootfs_path), "/var/lib/../etc", 15U);
    if (kira_waydroid_launch_plan_validate(&plan) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
        kira_waydroid_launch_plan_free(&plan);
        return -1;
    }

    /* Reject forbidden host root and pseudo-fs rootfs paths */
    (void)wd_copy_str(plan.rootfs_path, sizeof(plan.rootfs_path), "/etc", 4U);
    if (kira_waydroid_launch_plan_validate(&plan) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
        kira_waydroid_launch_plan_free(&plan);
        return -1;
    }
    (void)wd_copy_str(plan.rootfs_path, sizeof(plan.rootfs_path), "/", 1U);
    if (kira_waydroid_launch_plan_validate(&plan) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
        kira_waydroid_launch_plan_free(&plan);
        return -1;
    }

    /* Container mount/rootfs isolation checks */
    {
        kira_waydroid_container_isolation_t *ciso =
            (kira_waydroid_container_isolation_t *)calloc(1U, sizeof(*ciso));
        if (!ciso) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        (void)wd_copy_str(ciso->rootfs_path, sizeof(ciso->rootfs_path),
                          "/var/lib/waydroid/rootfs", 24U);
        (void)wd_copy_str(ciso->data_path, sizeof(ciso->data_path),
                          "/var/lib/waydroid/data", 22U);
        ciso->use_pivot_root = true;
        ciso->mount_ns_private = true;
        ciso->user_ns_unprivileged = true;
        ciso->uid_map_host = 1000U;
        ciso->gid_map_host = 1000U;
        ciso->mount_count = 2U;
        (void)wd_copy_str(ciso->mounts[0].source, sizeof(ciso->mounts[0].source),
                          "/var/lib/waydroid/images/system.img", 35U);
        (void)wd_copy_str(ciso->mounts[0].target, sizeof(ciso->mounts[0].target),
                          "/system", 7U);
        ciso->mounts[0].read_only = true;
        ciso->mounts[0].flags = KIRA_WD_MNT_RDONLY | KIRA_WD_MNT_NOSUID |
                                KIRA_WD_MNT_NODEV | KIRA_WD_MNT_PRIVATE;
        (void)wd_copy_str(ciso->mounts[1].source, sizeof(ciso->mounts[1].source),
                          "/var/lib/waydroid/data", 22U);
        (void)wd_copy_str(ciso->mounts[1].target, sizeof(ciso->mounts[1].target),
                          "/data", 5U);
        ciso->mounts[1].read_only = false;
        ciso->mounts[1].flags = KIRA_WD_MNT_NOSUID | KIRA_WD_MNT_NODEV |
                                KIRA_WD_MNT_NOEXEC | KIRA_WD_MNT_PRIVATE;

        if (kira_waydroid_validate_mount_isolation(ciso, false) != KIRA_WAYDROID_OK) {
            free(ciso);
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        /* Reject MS_SHARED mount propagation */
        ciso->mounts[1].flags |= KIRA_WD_MNT_SHARED;
        if (kira_waydroid_validate_mount_isolation(ciso, false) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            free(ciso);
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        /* Reject bind mount targeting '/' and forbidden /etc, /dev/ashmem, /dev/mem host mounts */
        ciso->mounts[1].flags = KIRA_WD_MNT_NOSUID | KIRA_WD_MNT_NODEV |
                                KIRA_WD_MNT_NOEXEC | KIRA_WD_MNT_PRIVATE;
        (void)wd_copy_str(ciso->mounts[1].target, sizeof(ciso->mounts[1].target), "/", 1U);
        if (kira_waydroid_validate_mount_isolation(ciso, false) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            free(ciso);
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        (void)wd_copy_str(ciso->mounts[1].target, sizeof(ciso->mounts[1].target), "/data", 5U);
        (void)wd_copy_str(ciso->mounts[1].source, sizeof(ciso->mounts[1].source), "/etc/passwd", 11U);
        if (kira_waydroid_validate_mount_isolation(ciso, false) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            free(ciso);
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        (void)wd_copy_str(ciso->mounts[1].source, sizeof(ciso->mounts[1].source), "/dev/ashmem", 11U);
        if (kira_waydroid_validate_mount_isolation(ciso, false) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            free(ciso);
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        (void)wd_copy_str(ciso->mounts[1].source, sizeof(ciso->mounts[1].source), "/dev/mem", 8U);
        if (kira_waydroid_validate_mount_isolation(ciso, false) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            free(ciso);
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        /* Reject inconsistent read_only flag without KIRA_WD_MNT_RDONLY */
        (void)wd_copy_str(ciso->mounts[1].source, sizeof(ciso->mounts[1].source),
                          "/var/lib/waydroid/data", 22U);
        ciso->mounts[1].read_only = true;
        ciso->mounts[1].flags = KIRA_WD_MNT_NOSUID | KIRA_WD_MNT_NODEV |
                                KIRA_WD_MNT_NOEXEC | KIRA_WD_MNT_PRIVATE;
        if (kira_waydroid_validate_mount_isolation(ciso, false) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            free(ciso);
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        /* Reject duplicate mount target shadowing */
        ciso->mounts[1].read_only = true;
        ciso->mounts[1].flags = KIRA_WD_MNT_RDONLY | KIRA_WD_MNT_NOSUID |
                                KIRA_WD_MNT_NODEV | KIRA_WD_MNT_PRIVATE;
        (void)wd_copy_str(ciso->mounts[1].target, sizeof(ciso->mounts[1].target),
                          "/system", 7U);
        if (kira_waydroid_validate_mount_isolation(ciso, false) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            free(ciso);
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        free(ciso);
    }

    /* Staged APK EOCD re-verification checks */
    {
        uint8_t fake_apk[64];
        memset(fake_apk, 0, sizeof(fake_apk));
        /* Local file header magic at offset 0 */
        fake_apk[0] = 0x50U; fake_apk[1] = 0x4BU;
        fake_apk[2] = 0x03U; fake_apk[3] = 0x04U;
        /* EOCD at offset 42 (64 - 22): 1 entry, cd_size = 12, cd_offset = 30 */
        fake_apk[42] = 0x50U; fake_apk[43] = 0x4BU;
        fake_apk[44] = 0x05U; fake_apk[45] = 0x06U;
        fake_apk[50] = 1U;  /* entries_disk */
        fake_apk[52] = 1U;  /* entries_total */
        fake_apk[54] = 12U; /* cd_size */
        fake_apk[58] = 30U; /* cd_offset */
        if (!wd_verify_staged_apk_eocd(fake_apk, sizeof(fake_apk), 1U) ||
            wd_verify_staged_apk_eocd(fake_apk, sizeof(fake_apk), 2U) ||
            wd_verify_staged_apk_eocd(NULL, sizeof(fake_apk), 1U)) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        /* Out-of-bounds cd_size must fail closed */
        fake_apk[54] = 20U;
        if (wd_verify_staged_apk_eocd(fake_apk, sizeof(fake_apk), 1U)) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
    }

    /* 0-float INT8 LSM/syscall anomaly guard scoring checks */
    {
        kira_wd_lsm_verdict_t verdict;
        kira_wd_lsm_features_t neg_feat;
        /* Restore valid rootfs_path on plan for clean ALLOW check */
        (void)wd_copy_str(plan.rootfs_path, sizeof(plan.rootfs_path),
                          "/var/lib/waydroid/rootfs", 24U);
        if (kira_wd_lsm_eval_launch(&plan, NULL, 0, &verdict) != 0 ||
            verdict.action != KIRA_WD_ANOMALY_ALLOW ||
            verdict.risk_score >= 40U) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        /* Negative INT8 features must not cancel out positive risk signals */
        memset(&neg_feat, 0, sizeof(neg_feat));
        neg_feat.path_traversal_risk = -120;
        neg_feat.cap_priv_risk = 120;
        neg_feat.ipc_ashmem_risk = 120;
        if (kira_wd_lsm_score_int8(&neg_feat, &verdict) != 0 ||
            verdict.action != KIRA_WD_ANOMALY_DENY ||
            verdict.risk_score < 70U) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        /* Privileged root UID + ashmem + syscall burst triggers DENY */
        plan.session_uid = 0U;
        plan.ashmem_forbidden = false;
        if (kira_wd_lsm_eval_launch(&plan, NULL, 90, &verdict) != 0 ||
            verdict.action != KIRA_WD_ANOMALY_DENY ||
            verdict.risk_score < 70U) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
        /* NULL feature/plan inputs must fail closed to DENY/100 */
        verdict.action = KIRA_WD_ANOMALY_ALLOW;
        verdict.risk_score = 0U;
        if (kira_wd_lsm_score_int8(NULL, &verdict) != -EINVAL ||
            verdict.action != KIRA_WD_ANOMALY_DENY ||
            verdict.risk_score != 100U) {
            kira_waydroid_launch_plan_free(&plan);
            return -1;
        }
    }

    /* Free 6 MiB plan arena before allocating 8 MiB ART bridge arena */
    kira_waydroid_launch_plan_free(&plan);

    /* SurfaceFlinger IPC & ART execution bridge (8 MiB, 2 MiB MADV_HUGEPAGE) */
    {
        kira_waydroid_surfaceflinger_ipc_t sf;
        kira_waydroid_art_bridge_t *art =
            (kira_waydroid_art_bridge_t *)calloc(1U, sizeof(*art));
        char cmd_buf[KIRA_WAYDROID_CMD_MAX];

        if (!art) {
            return -1;
        }
        memset(&sf, 0, sizeof(sf));
        (void)wd_copy_str(sf.wl_socket_path, sizeof(sf.wl_socket_path),
                          "/run/user/1000/wayland-0", 24U);
        (void)wd_copy_str(sf.binder_node, sizeof(sf.binder_node),
                          "/dev/binderfs/kira0", 19U);
        sf.session_uid = 1000U;
        sf.width = 1920U;
        sf.height = 1080U;
        sf.target_fps = 60U;
        sf.memfd_enforced = true;
        sf.explicit_dmabuf_sync = true;

        if (kira_waydroid_validate_surfaceflinger_ipc(&sf, false) != KIRA_WAYDROID_OK) {
            free(art);
            return -1;
        }

        if (kira_waydroid_art_bridge_init(art, 8U * 1024U * 1024U) != KIRA_WAYDROID_OK) {
            free(art);
            return -1;
        }
        (void)wd_copy_str(art->pkg, sizeof(art->pkg), "org.kiraos.artdemo", 18U);
        (void)wd_copy_str(art->apk_path, sizeof(art->apk_path),
                          "/var/lib/waydroid/apps/demo.apk", 31U);
        (void)wd_copy_str(art->apk_abi, sizeof(art->apk_abi), "x86_64", 6U);
        (void)wd_copy_str(art->rootfs_path, sizeof(art->rootfs_path),
                          "/var/lib/waydroid/rootfs", 24U);
        art->cap_mask = KIRA_WAYDROID_CAP_NET_BIND_SERVICE;
        art->session_uid = 1000U;
        art->session_gid = 1000U;

        if (kira_waydroid_art_bridge_prepare(art, &sf, cmd_buf, sizeof(cmd_buf)) != KIRA_WAYDROID_OK) {
            kira_waydroid_art_bridge_free(art);
            free(art);
            return -1;
        }
        /* Reject UID mismatch between ART bridge and SurfaceFlinger IPC */
        art->session_uid = 1001U;
        if (kira_waydroid_art_bridge_prepare(art, &sf, cmd_buf, sizeof(cmd_buf)) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            kira_waydroid_art_bridge_free(art);
            free(art);
            return -1;
        }
        kira_waydroid_art_bridge_free(art);
        free(art);
    }

    /* Deterministic proof/contract receipt chain */
    {
        typedef struct kira_wd_receipt {
            uint32_t magic;
            uint16_t version;
            uint16_t lane_id;
            uint32_t op_code;
            uint32_t status_code;
            uint64_t seq;
            uint64_t subject_hash;
            uint64_t prev_chain;
            uint64_t chain_digest;
            uint32_t crc32c;
            uint32_t flags;
            uint64_t reserved;
        } kira_wd_receipt_t;

        _Static_assert(sizeof(kira_wd_receipt_t) == 64U,
                       "kira_wd_receipt_t must be 64 bytes");

        /*
         * Contract: wd_receipt_chain
         *   requires:   completed Waydroid binder, isolation, and ART bridge checks
         *   ensures:    emits deterministic 64-byte CRC32C/FNV-1a chained proof receipts
         *               and verifies tamper detection fails closed
         *   terminates: O(1)
         *   effects:    stack-local only
         */
        kira_wd_receipt_t r0, r1;
        memset(&r0, 0, sizeof(r0));
        r0.magic = 0x4B545252U;
        r0.version = 1U;
        r0.lane_id = 1U; /* Waydroid */
        r0.op_code = 0x7701U;
        r0.status_code = 0U;
        r0.seq = 0ULL;
        r0.subject_hash = (uint64_t)KIRA_WAYDROID_PAGE_SIZE_16K;
        r0.prev_chain = 0ULL;
        r0.chain_digest = 0x9E3779B97F4A7C15ULL ^ r0.subject_hash;
        r0.flags = 0x1U;
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r0;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            r0.crc32c = ~crc;
        }

        r1 = r0;
        r1.seq = r0.seq + 1ULL;
        r1.op_code = 0x7702U;
        r1.status_code = 0U;
        r1.subject_hash = 0x4B574431ULL;
        r1.prev_chain = r0.chain_digest;
        r1.chain_digest = (r1.prev_chain * 1099511628211ULL) ^
                          r1.subject_hash ^ ((uint64_t)r1.op_code << 16U) ^
                          (uint64_t)r1.seq;
        r1.flags = 0x3U;
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r1;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            r1.crc32c = ~crc;
        }

        if (r1.magic != 0x4B545252U || r1.version != 1U ||
            r1.seq != r0.seq + 1ULL || r1.prev_chain != r0.chain_digest) {
            return -1;
        }

        uint32_t orig_crc = r1.crc32c;
        r1.subject_hash ^= 0x1ULL;
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r1;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            if ((~crc) == orig_crc) {
                return -1;
            }
        }
    }

    /* Overflow-safe path/ID, zero-float int8_t LSM guard, and 2 MiB arena staging check */
    {
        static const uint8_t k_sample_apk[8] = {
            0x50U, 0x4BU, 0x03U, 0x04U, 0x14U, 0x00U, 0x00U, 0x00U
        };
        const int8_t safe_feat[4] = { 1, 0, 2, 0 };
        const int8_t sentinel_feat[4] = { 0, -128, 0, 0 };
        const int8_t high_feat[4] = { 120, 120, 120, 120 };
        kira_huge_buf_t stage_arena = { NULL, 0U, false };
        size_t staged_len = 0U;
        int8_t guard_score = 127;

        if (!wd_validate_container_path_and_id("kira_work_01", 64U,
                                               "/var/lib/waydroid/data", 128U) ||
            wd_validate_container_path_and_id("../escape", 64U,
                                              "/var/lib/waydroid/data", 128U) ||
            wd_validate_container_path_and_id("kira..bad", 64U,
                                              "/var/lib/waydroid/data", 128U) ||
            wd_validate_container_path_and_id("kira_work_01", 64U,
                                              "/var/lib//waydroid/data", 128U) ||
            wd_validate_container_path_and_id("kira_work_01", 64U,
                                              "/var/lib/waydroid/../etc", 128U)) {
            return -1;
        }

        if (wd_lsm_syscall_guard_int8(safe_feat, 4U, 96) >= 96 ||
            wd_lsm_syscall_guard_int8(safe_feat, 4U, 96) < 0 ||
            wd_lsm_syscall_guard_int8(sentinel_feat, 4U, 96) != 127 ||
            wd_lsm_syscall_guard_int8(high_feat, 4U, 96) != 127 ||
            wd_lsm_syscall_guard_int8(NULL, 4U, 96) != 127 ||
            wd_lsm_syscall_guard_int8(safe_feat, 0U, 96) != 127) {
            return -1;
        }

        if (wd_stage_apk_launch_arena("kira_work_01",
                                      "/var/lib/waydroid/apks/sample.apk",
                                      k_sample_apk, sizeof(k_sample_apk),
                                      &stage_arena, &staged_len, &guard_score) != KIRA_WAYDROID_OK) {
            kira_huge_free(&stage_arena);
            return -1;
        }
        if (staged_len != sizeof(k_sample_apk) ||
            guard_score < 0 || guard_score >= 96 ||
            !kira_huge_truss_buf_valid(&stage_arena, sizeof(k_sample_apk)) ||
            (stage_arena.mapped_len > 0U && stage_arena.mapped_len < KIRA_MTHP_2M_SIZE)) {
            kira_huge_free(&stage_arena);
            return -1;
        }
        kira_huge_free(&stage_arena);

        if (wd_stage_apk_launch_arena("../bad",
                                      "/var/lib/waydroid/apks/sample.apk",
                                      k_sample_apk, sizeof(k_sample_apk),
                                      &stage_arena, &staged_len, &guard_score) != KIRA_WAYDROID_ERR_UNSAFE_INPUT) {
            kira_huge_free(&stage_arena);
            return -1;
        }
    }

    return 0;
}
