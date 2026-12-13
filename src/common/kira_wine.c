#define _POSIX_C_SOURCE 200809L

#include "kira_wine.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ========================================================================== */
/* Internal Helpers                                                           */
/* ========================================================================== */

static int wine_join_path(char *dst, size_t dst_sz, const char *base, const char *rel) {
    if (!dst || dst_sz == 0U || !base || !rel) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    size_t base_len = strlen(base);
    while (base_len > 1U && base[base_len - 1U] == '/') {
        base_len--;
    }

    while (*rel == '/') {
        rel++;
    }

    int n;
    if (base_len == 1U && base[0] == '/') {
        n = snprintf(dst, dst_sz, "/%s", rel);
    } else if (*rel == '\0') {
        n = snprintf(dst, dst_sz, "%.*s", (int)base_len, base);
    } else {
        n = snprintf(dst, dst_sz, "%.*s/%s", (int)base_len, base, rel);
    }

    if (n < 0 || (size_t)n >= dst_sz) {
        return KIRA_WINE_ERR_PATH_TOO_LONG;
    }
    return KIRA_WINE_OK;
}

static bool wine_is_dir_nofollow(const char *path) {
    struct stat st;
    if (!path || lstat(path, &st) != 0) {
        return false;
    }
    return S_ISDIR(st.st_mode);
}

static bool wine_is_reg_file_nofollow(const char *path) {
    if (!path) {
        return false;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    bool ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode));
    close(fd);
    return ok;
}

static bool wine_c_drive_link_valid(const char *c_link_path) {
    if (!c_link_path) {
        return false;
    }
    struct stat st;
    if (lstat(c_link_path, &st) != 0 || !S_ISLNK(st.st_mode)) {
        return false;
    }
    char target[KIRA_WINE_PATH_MAX];
    ssize_t n = readlink(c_link_path, target, sizeof(target) - 1U);
    if (n < 0 || (size_t)n >= sizeof(target) - 1U) {
        return false;
    }
    target[n] = '\0';
    return strcmp(target, "../drive_c") == 0;
}

static kira_wine_status_t wine_mkdir_p(const char *path) {
    if (!path || path[0] == '\0') {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    char tmp[KIRA_WINE_PATH_MAX];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) {
        return KIRA_WINE_ERR_PATH_TOO_LONG;
    }

    memcpy(tmp, path, len + 1U);
    while (len > 1U && tmp[len - 1U] == '/') {
        tmp[--len] = '\0';
    }

    for (size_t i = 1U; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
                return KIRA_WINE_ERR_IO;
            }
            if (!wine_is_dir_nofollow(tmp)) {
                return KIRA_WINE_ERR_IO;
            }
            tmp[i] = '/';
        }
    }

    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
        return KIRA_WINE_ERR_IO;
    }
    if (!wine_is_dir_nofollow(tmp)) {
        return KIRA_WINE_ERR_IO;
    }
    return KIRA_WINE_OK;
}

static kira_wine_status_t wine_write_meta_atomic(const char *prefix_root,
                                                 const char *meta_path,
                                                 const char *content,
                                                 size_t content_len) {
    /* Reject if destination already exists as a symlink or non-regular file */
    struct stat dst_st;
    if (lstat(meta_path, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        return KIRA_WINE_ERR_IO;
    }

    char tmp_path[KIRA_WINE_PATH_MAX];
    int fd = -1;
    long pid = (long)getpid();

    for (unsigned int attempt = 0U; attempt < 64U; ++attempt) {
        int n = snprintf(tmp_path, sizeof(tmp_path),
                         "%s/.%s.tmp.%ld.%u",
                         prefix_root, KIRA_WINE_META_FILENAME, pid, attempt);
        if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
            return KIRA_WINE_ERR_PATH_TOO_LONG;
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return KIRA_WINE_ERR_IO;
        }
    }

    if (fd < 0) {
        return KIRA_WINE_ERR_IO;
    }

    /* Enforce strict 0600 mode regardless of process umask */
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        (void)unlink(tmp_path);
        return KIRA_WINE_ERR_IO;
    }

    size_t written_total = 0U;
    while (written_total < content_len) {
        ssize_t w = write(fd, content + written_total, content_len - written_total);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            (void)unlink(tmp_path);
            return KIRA_WINE_ERR_IO;
        }
        written_total += (size_t)w;
    }

    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        return KIRA_WINE_ERR_IO;
    }

    if (rename(tmp_path, meta_path) != 0) {
        (void)unlink(tmp_path);
        return KIRA_WINE_ERR_IO;
    }

    return KIRA_WINE_OK;
}

static void wine_trim_span(const char **start, const char **end) {
    while (*start < *end && isspace((unsigned char)**start)) {
        (*start)++;
    }
    while (*end > *start && isspace((unsigned char)*(*end - 1))) {
        (*end)--;
    }
}

static bool wine_span_ieq(const char *start, const char *end, const char *lit) {
    size_t span_len = (size_t)(end - start);
    size_t lit_len = strlen(lit);
    if (span_len != lit_len) {
        return false;
    }
    for (size_t i = 0U; i < span_len; ++i) {
        if (tolower((unsigned char)start[i]) != tolower((unsigned char)lit[i])) {
            return false;
        }
    }
    return true;
}

static bool wine_valid_dll_name(const char *start, const char *end) {
    size_t len = (size_t)(end - start);
    if (len == 0U || len >= KIRA_WINE_DLL_NAME_MAX) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)start[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == '*')) {
            return false;
        }
    }
    return true;
}

static bool wine_is_dll_override_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '.' || c == ',' ||
           c == '=' || c == ';' || c == '-';
}

static bool wine_parse_dll_mode(const char *start,
                                const char *end,
                                kira_wine_dll_mode_t *out_mode) {
    wine_trim_span(&start, &end);

    /* Empty right-hand side (e.g. "mscoree=") means disabled in Wine. */
    if (start == end) {
        *out_mode = KIRA_WINE_DLL_DISABLED;
        return true;
    }

    if (wine_span_ieq(start, end, "d") || wine_span_ieq(start, end, "disabled")) {
        *out_mode = KIRA_WINE_DLL_DISABLED;
        return true;
    }
    if (wine_span_ieq(start, end, "n") || wine_span_ieq(start, end, "native")) {
        *out_mode = KIRA_WINE_DLL_NATIVE;
        return true;
    }
    if (wine_span_ieq(start, end, "b") || wine_span_ieq(start, end, "builtin")) {
        *out_mode = KIRA_WINE_DLL_BUILTIN;
        return true;
    }

    /* Two-part ordered mode separated by comma: n,b or b,n (with optional spaces). */
    const char *comma = memchr(start, ',', (size_t)(end - start));
    if (!comma) {
        return false;
    }
    /* Reject more than one comma in mode specification. */
    if (memchr(comma + 1, ',', (size_t)(end - (comma + 1))) != NULL) {
        return false;
    }

    const char *first_s = start;
    const char *first_e = comma;
    const char *second_s = comma + 1;
    const char *second_e = end;
    wine_trim_span(&first_s, &first_e);
    wine_trim_span(&second_s, &second_e);

    bool first_n = wine_span_ieq(first_s, first_e, "n") ||
                   wine_span_ieq(first_s, first_e, "native");
    bool first_b = wine_span_ieq(first_s, first_e, "b") ||
                   wine_span_ieq(first_s, first_e, "builtin");
    bool second_n = wine_span_ieq(second_s, second_e, "n") ||
                    wine_span_ieq(second_s, second_e, "native");
    bool second_b = wine_span_ieq(second_s, second_e, "b") ||
                    wine_span_ieq(second_s, second_e, "builtin");

    if (first_n && second_b) {
        *out_mode = KIRA_WINE_DLL_NATIVE_BUILTIN;
        return true;
    }
    if (first_b && second_n) {
        *out_mode = KIRA_WINE_DLL_BUILTIN_NATIVE;
        return true;
    }

    return false;
}

static bool wine_append_fmt(char *buf,
                            size_t buf_sz,
                            size_t *offset,
                            const char *fmt,
                            ...) {
    if (*offset >= buf_sz) {
        return false;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *offset, buf_sz - *offset, fmt, ap);
    va_end(ap);

    if (n < 0 || (size_t)n >= buf_sz - *offset) {
        return false;
    }
    *offset += (size_t)n;
    return true;
}

/* ========================================================================== */
/* Public API Implementation                                                  */
/* ========================================================================== */

bool kira_wine_validate_env_token(const char *val) {
    if (!val || val[0] == '\0') {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)val; *p != '\0'; ++p) {
        unsigned char c = *p;
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
        switch (c) {
            case ';':
            case '|':
            case '&':
            case '$':
            case '`':
            case '(':
            case ')':
            case '<':
            case '>':
            case '\\':
            case '\'':
            case '"':
            case '!':
            case '{':
            case '}':
            case '*':
            case '?':
            case '[':
            case ']':
            case '#':
                return false;
            default:
                break;
        }
    }
    return true;
}

int kira_wine_validate_prefix_path(const char *prefix) {
    if (!prefix || prefix[0] == '\0') {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    size_t len = strlen(prefix);
    if (len >= KIRA_WINE_PATH_MAX) {
        return KIRA_WINE_ERR_PATH_TOO_LONG;
    }

    /* Require absolute path and reject root "/" */
    if (prefix[0] != '/' || (len == 1U && prefix[0] == '/')) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    /* Reject ASCII control characters and shell metacharacters */
    if (!kira_wine_validate_env_token(prefix)) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    /* Reject any parent-directory traversal sequence */
    if (strstr(prefix, "..") != NULL) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    /* Enforce strict prefix containment under /home/, /var/, or /tmp/ */
    const char *rest = NULL;
    if (strncmp(prefix, "/home/", 6U) == 0) {
        rest = prefix + 6U;
    } else if (strncmp(prefix, "/var/", 5U) == 0) {
        rest = prefix + 5U;
    } else if (strncmp(prefix, "/tmp/", 5U) == 0) {
        rest = prefix + 5U;
    } else {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    /* Require at least one non-slash path component beneath the allowed root */
    bool has_component = false;
    for (const char *p = rest; *p != '\0'; ++p) {
        if (*p != '/') {
            has_component = true;
            break;
        }
    }
    if (!has_component) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    return KIRA_WINE_OK;
}

int kira_wine_validate_dll_override(const char *override_spec) {
    if (!override_spec || override_spec[0] == '\0') {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    size_t len = 0U;
    for (const unsigned char *p = (const unsigned char *)override_spec; *p != '\0'; ++p) {
        if (len >= KIRA_WINE_DLL_OVERRIDE_MAX - 1U) {
            return KIRA_WINE_ERR_INVALID_ARG;
        }
        if (!wine_is_dll_override_char(*p)) {
            return KIRA_WINE_ERR_INVALID_ARG;
        }
        len++;
    }

    size_t rule_count = 0U;
    const char *p = override_spec;
    while (*p != '\0') {
        const char *semi = strchr(p, ';');
        const char *seg_s = p;
        const char *seg_e = semi ? semi : (override_spec + len);

        if (seg_s == seg_e) {
            return KIRA_WINE_ERR_PARSE;
        }

        const char *eq = memchr(seg_s, '=', (size_t)(seg_e - seg_s));
        if (!eq) {
            return KIRA_WINE_ERR_PARSE;
        }
        if (memchr(eq + 1, '=', (size_t)(seg_e - (eq + 1))) != NULL) {
            return KIRA_WINE_ERR_PARSE;
        }

        const char *names_s = seg_s;
        const char *names_e = eq;
        const char *mode_s  = eq + 1;
        const char *mode_e  = seg_e;

        if (names_s == names_e || mode_s == mode_e) {
            return KIRA_WINE_ERR_PARSE;
        }

        kira_wine_dll_mode_t mode;
        if (!wine_parse_dll_mode(mode_s, mode_e, &mode)) {
            return KIRA_WINE_ERR_PARSE;
        }

        const char *np = names_s;
        while (np < names_e) {
            const char *comma = memchr(np, ',', (size_t)(names_e - np));
            const char *dll_s = np;
            const char *dll_e = comma ? comma : names_e;

            size_t dll_len = (size_t)(dll_e - dll_s);
            if (dll_len == 0U || dll_len >= KIRA_WINE_DLL_NAME_MAX) {
                return KIRA_WINE_ERR_PARSE;
            }
            if (dll_len == 1U && dll_s[0] == '.') {
                return KIRA_WINE_ERR_PARSE;
            }
            for (size_t i = 0U; i + 1U < dll_len; ++i) {
                if (dll_s[i] == '.' && dll_s[i + 1U] == '.') {
                    return KIRA_WINE_ERR_PARSE;
                }
            }

            if (rule_count >= KIRA_WINE_MAX_DLL_RULES) {
                return KIRA_WINE_ERR_TOO_MANY_RULES;
            }
            rule_count++;

            if (comma) {
                if (comma + 1 == names_e) {
                    return KIRA_WINE_ERR_PARSE;
                }
                np = comma + 1;
            } else {
                np = names_e;
            }
        }

        if (semi) {
            if (*(semi + 1) == '\0') {
                return KIRA_WINE_ERR_PARSE;
            }
            p = semi + 1;
        } else {
            p = seg_e;
        }
    }

    return (rule_count > 0U) ? KIRA_WINE_OK : KIRA_WINE_ERR_INVALID_ARG;
}

bool kira_wine_probe_ntsync(const char *dev_path) {
    const char *path = (dev_path != NULL) ? dev_path : "/dev/ntsync";
    if (path[0] == '\0') {
        return false;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    bool ok = (fstat(fd, &st) == 0) && S_ISCHR(st.st_mode);
    close(fd);
    return ok;
}

const char *kira_wine_status_str(kira_wine_status_t status) {
    switch (status) {
        case KIRA_WINE_OK:                   return "OK";
        case KIRA_WINE_ERR_INVALID_ARG:      return "INVALID_ARG";
        case KIRA_WINE_ERR_PATH_TOO_LONG:    return "PATH_TOO_LONG";
        case KIRA_WINE_ERR_IO:               return "IO_ERROR";
        case KIRA_WINE_ERR_PREFIX_INVALID:   return "PREFIX_INVALID";
        case KIRA_WINE_ERR_PARSE:            return "PARSE_ERROR";
        case KIRA_WINE_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
        case KIRA_WINE_ERR_TOO_MANY_RULES:   return "TOO_MANY_RULES";
        default:                             return "UNKNOWN";
    }
}

const char *kira_wine_dll_mode_str(kira_wine_dll_mode_t mode) {
    switch (mode) {
        case KIRA_WINE_DLL_DISABLED:       return "d";
        case KIRA_WINE_DLL_NATIVE:         return "n";
        case KIRA_WINE_DLL_BUILTIN:        return "b";
        case KIRA_WINE_DLL_NATIVE_BUILTIN: return "n,b";
        case KIRA_WINE_DLL_BUILTIN_NATIVE: return "b,n";
        default:                           return NULL;
    }
}

kira_wine_status_t kira_wine_prefix_init(const char *prefix_root,
                                         kira_wine_prefix_t *out) {
    int path_rc = kira_wine_validate_prefix_path(prefix_root);
    if (path_rc != KIRA_WINE_OK) {
        return (kira_wine_status_t)path_rc;
    }

    kira_wine_prefix_t local;
    memset(&local, 0, sizeof(local));
    local.arch = KIRA_WINE_ARCH_WIN64;

    kira_wine_status_t st;
    if ((st = wine_join_path(local.prefix_root, sizeof(local.prefix_root), prefix_root, "")) != KIRA_WINE_OK ||
        (st = wine_join_path(local.drive_c_path, sizeof(local.drive_c_path), local.prefix_root, "drive_c")) != KIRA_WINE_OK ||
        (st = wine_join_path(local.system32_path, sizeof(local.system32_path), local.prefix_root, "drive_c/windows/system32")) != KIRA_WINE_OK ||
        (st = wine_join_path(local.user_dir_path, sizeof(local.user_dir_path), local.prefix_root, "drive_c/users/kira")) != KIRA_WINE_OK ||
        (st = wine_join_path(local.dosdevices_path, sizeof(local.dosdevices_path), local.prefix_root, "dosdevices")) != KIRA_WINE_OK ||
        (st = wine_join_path(local.meta_path, sizeof(local.meta_path), local.prefix_root, KIRA_WINE_META_FILENAME)) != KIRA_WINE_OK) {
        return st;
    }

    /* Create real directory tree (0700, rejecting any symlink component) */
    if ((st = wine_mkdir_p(local.system32_path)) != KIRA_WINE_OK ||
        (st = wine_mkdir_p(local.user_dir_path)) != KIRA_WINE_OK ||
        (st = wine_mkdir_p(local.dosdevices_path)) != KIRA_WINE_OK) {
        return st;
    }

    /* Create or verify dosdevices/c: -> ../drive_c symlink (reject host escapes) */
    char c_link_path[KIRA_WINE_PATH_MAX];
    if ((st = wine_join_path(c_link_path, sizeof(c_link_path), local.dosdevices_path, "c:")) != KIRA_WINE_OK) {
        return st;
    }
    struct stat c_st;
    if (lstat(c_link_path, &c_st) == 0) {
        if (!wine_c_drive_link_valid(c_link_path)) {
            return KIRA_WINE_ERR_PREFIX_INVALID;
        }
    } else if (errno == ENOENT) {
        if (symlink("../drive_c", c_link_path) != 0) {
            return KIRA_WINE_ERR_IO;
        }
        if (!wine_c_drive_link_valid(c_link_path)) {
            return KIRA_WINE_ERR_PREFIX_INVALID;
        }
    } else {
        return KIRA_WINE_ERR_IO;
    }

    /* Write kira_prefix.meta atomically with O_NOFOLLOW|O_CLOEXEC and 0600 mode */
    local.created_at = (int64_t)time(NULL);
    char meta_buf[1024];
    int written = snprintf(
        meta_buf,
        sizeof(meta_buf),
        "format_version=1\n"
        "kira_version=%s\n"
        "arch=%s\n"
        "prefix_root=%s\n"
        "created_at=%lld\n",
        KIRA_WINE_VERSION_STR,
        local.arch == KIRA_WINE_ARCH_WIN64 ? "win64" : "win32",
        local.prefix_root,
        (long long)local.created_at
    );
    if (written < 0 || (size_t)written >= sizeof(meta_buf)) {
        return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
    }

    st = wine_write_meta_atomic(local.prefix_root, local.meta_path, meta_buf, (size_t)written);
    if (st != KIRA_WINE_OK) {
        return st;
    }

    local.initialized = true;
    if (out) {
        *out = local;
    }
    return KIRA_WINE_OK;
}

kira_wine_status_t kira_wine_prefix_validate(const char *prefix_root,
                                             kira_wine_health_t *health) {
    if (!prefix_root || prefix_root[0] == '\0' || !health) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    memset(health, 0, sizeof(*health));

    char root_norm[KIRA_WINE_PATH_MAX];
    char drive_c[KIRA_WINE_PATH_MAX];
    char system32[KIRA_WINE_PATH_MAX];
    char user_dir[KIRA_WINE_PATH_MAX];
    char dosdevices[KIRA_WINE_PATH_MAX];
    char c_link[KIRA_WINE_PATH_MAX];
    char meta_path[KIRA_WINE_PATH_MAX];

    kira_wine_status_t st;
    if ((st = wine_join_path(root_norm, sizeof(root_norm), prefix_root, "")) != KIRA_WINE_OK ||
        (st = wine_join_path(drive_c, sizeof(drive_c), root_norm, "drive_c")) != KIRA_WINE_OK ||
        (st = wine_join_path(system32, sizeof(system32), root_norm, "drive_c/windows/system32")) != KIRA_WINE_OK ||
        (st = wine_join_path(user_dir, sizeof(user_dir), root_norm, "drive_c/users/kira")) != KIRA_WINE_OK ||
        (st = wine_join_path(dosdevices, sizeof(dosdevices), root_norm, "dosdevices")) != KIRA_WINE_OK ||
        (st = wine_join_path(c_link, sizeof(c_link), dosdevices, "c:")) != KIRA_WINE_OK ||
        (st = wine_join_path(meta_path, sizeof(meta_path), root_norm, KIRA_WINE_META_FILENAME)) != KIRA_WINE_OK) {
        return st;
    }

    health->has_root         = wine_is_dir_nofollow(root_norm);
    health->has_drive_c      = wine_is_dir_nofollow(drive_c);
    health->has_system32     = wine_is_dir_nofollow(system32);
    health->has_user_dir     = wine_is_dir_nofollow(user_dir);
    health->has_dosdevices   = wine_is_dir_nofollow(dosdevices);
    health->has_meta         = wine_is_reg_file_nofollow(meta_path);
    health->has_c_drive_link = wine_c_drive_link_valid(c_link);

    if (!health->has_root)       health->missing_mask |= KIRA_WINE_MISS_ROOT;
    if (!health->has_drive_c)    health->missing_mask |= KIRA_WINE_MISS_DRIVE_C;
    if (!health->has_system32)   health->missing_mask |= KIRA_WINE_MISS_SYSTEM32;
    if (!health->has_user_dir)   health->missing_mask |= KIRA_WINE_MISS_USER_DIR;
    if (!health->has_dosdevices) health->missing_mask |= KIRA_WINE_MISS_DOSDEVICES;
    if (!health->has_meta)       health->missing_mask |= KIRA_WINE_MISS_META;

    health->ready = (health->missing_mask == 0U) && health->has_c_drive_link;

    if (health->ready) {
        snprintf(health->summary, sizeof(health->summary),
                 "prefix ready (dosdevices/c: linked)");
        return KIRA_WINE_OK;
    }

    size_t off = 0U;
    (void)wine_append_fmt(health->summary, sizeof(health->summary), &off, "missing/invalid:");
    if (!health->has_root)         (void)wine_append_fmt(health->summary, sizeof(health->summary), &off, " root");
    if (!health->has_drive_c)      (void)wine_append_fmt(health->summary, sizeof(health->summary), &off, " drive_c");
    if (!health->has_system32)     (void)wine_append_fmt(health->summary, sizeof(health->summary), &off, " system32");
    if (!health->has_user_dir)     (void)wine_append_fmt(health->summary, sizeof(health->summary), &off, " users/kira");
    if (!health->has_dosdevices)   (void)wine_append_fmt(health->summary, sizeof(health->summary), &off, " dosdevices");
    if (!health->has_meta)         (void)wine_append_fmt(health->summary, sizeof(health->summary), &off, " kira_prefix.meta");
    if (!health->has_c_drive_link) (void)wine_append_fmt(health->summary, sizeof(health->summary), &off, " dosdevices/c:");

    return KIRA_WINE_ERR_PREFIX_INVALID;
}

int kira_wine_dll_parse(const char *override_str,
                        kira_wine_dll_rule_t *rules,
                        size_t max_rules) {
    if (!override_str || (!rules && max_rules > 0U)) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    size_t count = 0U;
    const char *p = override_str;

    while (*p != '\0') {
        const char *semi = strchr(p, ';');
        const char *seg_s = p;
        const char *seg_e = semi ? semi : (p + strlen(p));
        p = semi ? (semi + 1) : seg_e;

        wine_trim_span(&seg_s, &seg_e);
        if (seg_s == seg_e) {
            continue;
        }

        const char *eq = memchr(seg_s, '=', (size_t)(seg_e - seg_s));
        if (!eq) {
            return KIRA_WINE_ERR_PARSE;
        }

        const char *names_s = seg_s;
        const char *names_e = eq;
        const char *mode_s  = eq + 1;
        const char *mode_e  = seg_e;

        kira_wine_dll_mode_t mode;
        if (!wine_parse_dll_mode(mode_s, mode_e, &mode)) {
            return KIRA_WINE_ERR_PARSE;
        }

        wine_trim_span(&names_s, &names_e);
        if (names_s == names_e) {
            return KIRA_WINE_ERR_PARSE;
        }

        /* Support comma-separated DLL names sharing the same mode */
        const char *np = names_s;
        while (np < names_e) {
            const char *comma = memchr(np, ',', (size_t)(names_e - np));
            const char *dll_s = np;
            const char *dll_e = comma ? comma : names_e;
            np = comma ? (comma + 1) : names_e;

            wine_trim_span(&dll_s, &dll_e);
            if (!wine_valid_dll_name(dll_s, dll_e)) {
                return KIRA_WINE_ERR_PARSE;
            }
            if (count >= max_rules) {
                return KIRA_WINE_ERR_TOO_MANY_RULES;
            }

            size_t dll_len = (size_t)(dll_e - dll_s);
            memcpy(rules[count].dll_name, dll_s, dll_len);
            rules[count].dll_name[dll_len] = '\0';
            rules[count].mode = mode;
            count++;
        }
    }

    return (int)count;
}

int kira_wine_dll_format(const kira_wine_dll_rule_t *rules,
                         size_t rule_count,
                         char *out_buf,
                         size_t buf_sz) {
    if (!out_buf || buf_sz == 0U || (!rules && rule_count > 0U)) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    out_buf[0] = '\0';
    size_t off = 0U;

    for (size_t i = 0U; i < rule_count; ++i) {
        const char *name = rules[i].dll_name;
        size_t name_len = strlen(name);
        if (!wine_valid_dll_name(name, name + name_len)) {
            return KIRA_WINE_ERR_INVALID_ARG;
        }
        const char *mode_s = kira_wine_dll_mode_str(rules[i].mode);
        if (!mode_s) {
            return KIRA_WINE_ERR_INVALID_ARG;
        }

        if (i > 0U) {
            if (!wine_append_fmt(out_buf, buf_sz, &off, ";")) {
                return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
            }
        }
        if (!wine_append_fmt(out_buf, buf_sz, &off, "%s=%s", name, mode_s)) {
            return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
        }
    }

    return (int)off;
}

int kira_wine_build_env(const kira_wine_config_t *cfg,
                        char *out_buf,
                        size_t buf_sz) {
    if (!cfg || !out_buf || buf_sz == 0U || cfg->prefix_root[0] == '\0') {
        return KIRA_WINE_ERR_INVALID_ARG;
    }
    if (cfg->dll_rule_count > KIRA_WINE_MAX_DLL_RULES) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }
    if ((unsigned int)cfg->sync_mode > (unsigned int)KIRA_WINE_SYNC_NONE) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }
    if (!kira_wine_validate_env_token(cfg->prefix_root)) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }
    if (cfg->dxvk_hud[0] != '\0' && !kira_wine_validate_env_token(cfg->dxvk_hud)) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }
    if (cfg->vkd3d_config[0] != '\0' && !kira_wine_validate_env_token(cfg->vkd3d_config)) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }

    out_buf[0] = '\0';
    size_t off = 0U;

    if (!wine_append_fmt(out_buf, buf_sz, &off, "WINEPREFIX=%s\n", cfg->prefix_root)) {
        return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
    }

    if (!wine_append_fmt(out_buf, buf_sz, &off, "WINEARCH=%s\n",
                         cfg->arch == KIRA_WINE_ARCH_WIN32 ? "win32" : "win64")) {
        return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
    }

    if (cfg->emit_nvapi || cfg->enable_nvapi) {
        if (!wine_append_fmt(out_buf, buf_sz, &off, "PROTON_ENABLE_NVAPI=%d\n",
                             cfg->enable_nvapi ? 1 : 0)) {
            return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
        }
    }

    if (cfg->dxvk_hud[0] != '\0') {
        if (!wine_append_fmt(out_buf, buf_sz, &off, "DXVK_HUD=%s\n", cfg->dxvk_hud)) {
            return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
        }
    }

    if (cfg->vkd3d_config[0] != '\0') {
        if (!wine_append_fmt(out_buf, buf_sz, &off, "VKD3D_CONFIG=%s\n", cfg->vkd3d_config)) {
            return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
        }
    }

    if (cfg->dll_rule_count > 0U) {
        char overrides[KIRA_WINE_DLL_OVERRIDE_MAX];
        int ov_len = kira_wine_dll_format(cfg->dll_rules, cfg->dll_rule_count,
                                          overrides, sizeof(overrides));
        if (ov_len < 0) {
            return ov_len;
        }
        if (!wine_append_fmt(out_buf, buf_sz, &off, "WINEDLLOVERRIDES=%s\n", overrides)) {
            return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
        }
    }

    switch (cfg->sync_mode) {
        case KIRA_WINE_SYNC_AUTO:
            if (kira_wine_probe_ntsync(NULL)) {
                if (!wine_append_fmt(out_buf, buf_sz, &off, "WINENTSYNC=1\n")) {
                    return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
                }
            } else {
                if (cfg->enable_esync) {
                    if (!wine_append_fmt(out_buf, buf_sz, &off, "WINEESYNC=1\n")) {
                        return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
                    }
                }
                if (cfg->enable_fsync) {
                    if (!wine_append_fmt(out_buf, buf_sz, &off, "WINEFSYNC=1\n")) {
                        return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
                    }
                }
            }
            break;

        case KIRA_WINE_SYNC_NTSYNC:
            if (!wine_append_fmt(out_buf, buf_sz, &off, "WINENTSYNC=1\n")) {
                return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
            }
            break;

        case KIRA_WINE_SYNC_FSYNC:
            if (!wine_append_fmt(out_buf, buf_sz, &off, "WINEFSYNC=1\n")) {
                return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
            }
            break;

        case KIRA_WINE_SYNC_ESYNC:
            if (!wine_append_fmt(out_buf, buf_sz, &off, "WINEESYNC=1\n")) {
                return KIRA_WINE_ERR_BUFFER_TOO_SMALL;
            }
            break;

        case KIRA_WINE_SYNC_NONE:
            break;

        default:
            return KIRA_WINE_ERR_INVALID_ARG;
    }

    return (int)off;
}

kira_wine_status_t kira_wine_config_init_defaults(kira_wine_config_t *cfg,
                                                  const char *prefix_root) {
    if (!cfg || !prefix_root || prefix_root[0] == '\0' ||
        !kira_wine_validate_env_token(prefix_root)) {
        return KIRA_WINE_ERR_INVALID_ARG;
    }
    if (strlen(prefix_root) >= sizeof(cfg->prefix_root)) {
        return KIRA_WINE_ERR_PATH_TOO_LONG;
    }

    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->prefix_root, sizeof(cfg->prefix_root), "%s", prefix_root);
    cfg->arch         = KIRA_WINE_ARCH_WIN64;
    cfg->enable_nvapi = true;
    cfg->emit_nvapi   = true;
    snprintf(cfg->dxvk_hud, sizeof(cfg->dxvk_hud), "fps,frametimes");
    snprintf(cfg->vkd3d_config, sizeof(cfg->vkd3d_config), "dxr11,dxr");
    cfg->enable_esync = true;
    cfg->enable_fsync = true;
    cfg->sync_mode    = KIRA_WINE_SYNC_AUTO;

    int parsed = kira_wine_dll_parse("d3d11=n,b;dxgi=n;mscoree=d",
                                     cfg->dll_rules,
                                     KIRA_WINE_MAX_DLL_RULES);
    if (parsed < 0) {
        return (kira_wine_status_t)parsed;
    }
    cfg->dll_rule_count = (size_t)parsed;
    return KIRA_WINE_OK;
}
