/*
 * Contract: kira_steam_compat_resolve
 *   requires:   app_id/env inputs validated for traversal and control bytes.
 *   ensures:    populates deterministic Proton/DXVK compatibility profile.
 *   terminates: bounded table lookup.
 *   effects:    writes output profile struct only.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_steam_compat.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* -------------------------------------------------------------------------
 * Internal helpers
 * ------------------------------------------------------------------------- */

static int kira_steam_ascii_strcasecmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)tolower((unsigned char)*a);
        unsigned char cb = (unsigned char)tolower((unsigned char)*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)(unsigned char)tolower((unsigned char)*a) -
           (int)(unsigned char)tolower((unsigned char)*b);
}

static int kira_steam_parse_u64(const char *s, uint64_t *out) {
    if (s == NULL || *s == '\0' || out == NULL) {
        return KIRA_STEAM_ERR_FORMAT;
    }
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return KIRA_STEAM_ERR_FORMAT;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno == ERANGE || end == NULL || *end != '\0') {
        return KIRA_STEAM_ERR_FORMAT;
    }
    *out = (uint64_t)val;
    return KIRA_STEAM_OK;
}

static int kira_steam_parse_u32(const char *s, uint32_t *out) {
    uint64_t tmp = 0;
    int rc = kira_steam_parse_u64(s, &tmp);
    if (rc != KIRA_STEAM_OK || tmp > (uint64_t)UINT32_MAX) {
        return KIRA_STEAM_ERR_FORMAT;
    }
    *out = (uint32_t)tmp;
    return KIRA_STEAM_OK;
}

static void kira_steam_copy_str(char *dst, size_t dst_sz, const char *src) {
    if (dst == NULL || dst_sz == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_sz) {
        len = dst_sz - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* Strip trailing '/' characters (preserving "/" if root); reject truncation. */
static int kira_steam_trim_trailing_slashes(const char *src, char *dst, size_t dst_sz) {
    if (src == NULL || dst == NULL || dst_sz == 0U) {
        return KIRA_STEAM_ERR_ARGS;
    }
    size_t len = strlen(src);
    while (len > 1U && src[len - 1U] == '/') {
        len--;
    }
    if (len >= dst_sz) {
        dst[0] = '\0';
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
    return KIRA_STEAM_OK;
}

static bool kira_steam_ends_with(const char *str, const char *suffix) {
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);
    if (suflen > slen) {
        return false;
    }
    return memcmp(str + slen - suflen, suffix, suflen) == 0;
}

/*
 * Validate library, compatdata, and tool paths against:
 * - ASCII control characters (< 0x20) and DEL / non-ASCII (>= 0x7F)
 * - Backslashes ('\\')
 * - ".." path traversal segments
 */
static bool kira_steam_is_safe_path(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c >= 0x7FU || c == '\\') {
            return false;
        }
        /* Reject ".." path traversal segments */
        if (p[0] == '.' && p[1] == '.') {
            bool at_start = (p == path) || (p[-1] == '/');
            bool at_end = (p[2] == '\0') || (p[2] == '/');
            if (at_start && at_end) {
                return false;
            }
        }
        p++;
    }
    return true;
}

static bool kira_steam_is_safe_installdir(const char *dir) {
    if (dir == NULL || dir[0] == '\0') {
        return false;
    }
    if (dir[0] == '/' || dir[0] == '\\') {
        return false;
    }
    return kira_steam_is_safe_path(dir);
}

/*
 * Verify that `dosdevices_dir` (if present) is not a symlink and does not
 * contain a `z:` or `Z:` entry exposing the host root filesystem.
 */
static bool kira_steam_dosdevices_z_isolated(const char *dosdevices_dir) {
    struct stat st;
    if (lstat(dosdevices_dir, &st) != 0) {
        return (errno == ENOENT || errno == ENOTDIR);
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        return false;
    }

    static const char *const z_entries[2] = { "z:", "Z:" };
    for (size_t i = 0U; i < 2U; i++) {
        char z_path[KIRA_STEAM_MAX_PATH + 32U];
        int n = snprintf(z_path, sizeof(z_path), "%s/%s", dosdevices_dir, z_entries[i]);
        if (n < 0 || (size_t)n >= sizeof(z_path)) {
            return false;
        }
        struct stat zst;
        if (lstat(z_path, &zst) == 0) {
            /* dosdevices/z: (or Z:) exists -> host root exposure */
            return false;
        }
        if (errno != ENOENT && errno != ENOTDIR) {
            return false;
        }
    }
    return true;
}

/* -------------------------------------------------------------------------
 * Minimal ACF / KeyValues tokenizer
 * ------------------------------------------------------------------------- */

typedef enum {
    TOK_EOF = 0,
    TOK_LBRACE,
    TOK_RBRACE,
    TOK_STRING,
    TOK_TRUNCATED,
    TOK_ERROR
} kira_acf_tok_t;

typedef struct {
    const char *p;
} kira_acf_lexer_t;

static void kira_acf_skip_ws(kira_acf_lexer_t *lex) {
    for (;;) {
        while (*lex->p == ' ' || *lex->p == '\t' || *lex->p == '\r' || *lex->p == '\n') {
            lex->p++;
        }
        if (lex->p[0] == '/' && lex->p[1] == '/') {
            lex->p += 2;
            while (*lex->p != '\0' && *lex->p != '\n') {
                lex->p++;
            }
            continue;
        }
        break;
    }
}

static kira_acf_tok_t kira_acf_next_token(kira_acf_lexer_t *lex, char *buf, size_t buf_sz) {
    kira_acf_skip_ws(lex);

    char c = *lex->p;
    if (c == '\0') {
        return TOK_EOF;
    }
    if (c == '{') {
        lex->p++;
        return TOK_LBRACE;
    }
    if (c == '}') {
        lex->p++;
        return TOK_RBRACE;
    }

    size_t out_len = 0;
    bool truncated = false;
    if (c == '"') {
        lex->p++; /* consume opening quote */
        while (*lex->p != '\0' && *lex->p != '"') {
            char ch = *lex->p++;
            if (ch == '\\') {
                char esc = *lex->p;
                if (esc == '\0') {
                    if (buf != NULL && buf_sz > 0U) {
                        buf[0] = '\0';
                    }
                    return TOK_ERROR;
                }
                lex->p++;
                switch (esc) {
                    case '"':  ch = '"';  break;
                    case '\\': ch = '\\'; break;
                    case 'n':  ch = '\n'; break;
                    case 'r':  ch = '\r'; break;
                    case 't':  ch = '\t'; break;
                    default:   ch = esc;  break;
                }
            }
            if (buf != NULL && buf_sz > 0U) {
                if (out_len + 1U < buf_sz) {
                    buf[out_len++] = ch;
                } else {
                    truncated = true;
                }
            }
        }
        if (*lex->p != '"') {
            if (buf != NULL && buf_sz > 0U) {
                buf[0] = '\0';
            }
            return TOK_ERROR; /* unterminated string */
        }
        lex->p++; /* consume closing quote */
        if (truncated) {
            buf[0] = '\0';
            return TOK_TRUNCATED;
        }
        if (buf != NULL && buf_sz > 0U) {
            buf[out_len] = '\0';
        }
        return TOK_STRING;
    }

    /* Unquoted token */
    while (*lex->p != '\0' &&
           *lex->p != ' ' && *lex->p != '\t' && *lex->p != '\r' && *lex->p != '\n' &&
           *lex->p != '{' && *lex->p != '}' && *lex->p != '"') {
        if (lex->p[0] == '/' && lex->p[1] == '/') {
            break;
        }
        char ch = *lex->p++;
        if (buf != NULL && buf_sz > 0U) {
            if (out_len + 1U < buf_sz) {
                buf[out_len++] = ch;
            } else {
                truncated = true;
            }
        }
    }
    if (truncated) {
        buf[0] = '\0';
        return TOK_TRUNCATED;
    }
    if (buf != NULL && buf_sz > 0U) {
        buf[out_len] = '\0';
    }
    return TOK_STRING;
}

static int kira_acf_skip_object(kira_acf_lexer_t *lex, unsigned int depth) {
    if (depth > KIRA_STEAM_MAX_DEPTH) {
        return KIRA_STEAM_ERR_SYNTAX;
    }
    for (;;) {
        kira_acf_tok_t tok = kira_acf_next_token(lex, NULL, 0);
        if (tok == TOK_RBRACE) {
            return KIRA_STEAM_OK;
        }
        if (tok != TOK_STRING) {
            return KIRA_STEAM_ERR_SYNTAX;
        }
        /* Value or nested object */
        kira_acf_tok_t val = kira_acf_next_token(lex, NULL, 0);
        if (val == TOK_LBRACE) {
            int rc = kira_acf_skip_object(lex, depth + 1U);
            if (rc != KIRA_STEAM_OK) {
                return rc;
            }
        } else if (val != TOK_STRING) {
            return KIRA_STEAM_ERR_SYNTAX;
        }
    }
}

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

int kira_steam_compat_validate_appid_str(const char *appid_str,
                                         uint32_t *out_appid) {
    if (appid_str == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
    uint32_t parsed = 0U;
    int rc = kira_steam_parse_u32(appid_str, &parsed);
    if (rc != KIRA_STEAM_OK || parsed == 0U) {
        return KIRA_STEAM_ERR_FORMAT;
    }
    if (out_appid != NULL) {
        *out_appid = parsed;
    }
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_compat_validate_prefix_path
 *   requires:   prefix_path != NULL.
 *   ensures:    rejects empty paths, control/non-ASCII/backslash bytes, '..' segments,
 *               and lengths >= KIRA_STEAM_MAX_PATH.
 *   terminates: bounded by strlen(prefix_path).
 *   effects:    none (read-only validation).
 */
int kira_steam_compat_validate_prefix_path(const char *prefix_path) {
    if (prefix_path == NULL || prefix_path[0] == '\0') {
        return KIRA_STEAM_ERR_ARGS;
    }
    if (!kira_steam_is_safe_path(prefix_path)) {
        return KIRA_STEAM_ERR_UNSAFE;
    }
    if (strlen(prefix_path) >= KIRA_STEAM_MAX_PATH) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_compat_prefix_hardened_ok
 *   requires:   prefix_path != NULL.
 *   ensures:    verifies path safety, 0700 non-symlink directory, and absence of
 *               dosdevices/z: or pfx/dosdevices/z: host root exposure.
 *   terminates: constant time.
 *   effects:    performs lstat() checks only.
 */
bool kira_steam_compat_prefix_hardened_ok(const char *prefix_path) {
    if (kira_steam_compat_validate_prefix_path(prefix_path) != KIRA_STEAM_OK) {
        return false;
    }

    char clean_prefix[KIRA_STEAM_MAX_PATH];
    if (kira_steam_trim_trailing_slashes(prefix_path, clean_prefix, sizeof(clean_prefix)) != KIRA_STEAM_OK) {
        return false;
    }
    if (strcmp(clean_prefix, "/") == 0) {
        return false;
    }

    struct stat st;
    if (lstat(clean_prefix, &st) != 0) {
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        return false;
    }
    if ((st.st_mode & 07777U) != 0700U) {
        return false;
    }

    /* Check <prefix_path>/dosdevices/z: (direct Wine prefix layout) */
    char direct_dos[KIRA_STEAM_MAX_PATH + 32U];
    int n = snprintf(direct_dos, sizeof(direct_dos), "%s/dosdevices", clean_prefix);
    if (n < 0 || (size_t)n >= sizeof(direct_dos)) {
        return false;
    }
    if (!kira_steam_dosdevices_z_isolated(direct_dos)) {
        return false;
    }

    /* Check <prefix_path>/pfx/dosdevices/z: (Proton compatdata layout) */
    char pfx_dir[KIRA_STEAM_MAX_PATH + 16U];
    n = snprintf(pfx_dir, sizeof(pfx_dir), "%s/pfx", clean_prefix);
    if (n < 0 || (size_t)n >= sizeof(pfx_dir)) {
        return false;
    }
    struct stat pfx_st;
    if (lstat(pfx_dir, &pfx_st) == 0) {
        if (S_ISLNK(pfx_st.st_mode) || !S_ISDIR(pfx_st.st_mode)) {
            return false;
        }
        char pfx_dos[KIRA_STEAM_MAX_PATH + 32U];
        n = snprintf(pfx_dos, sizeof(pfx_dos), "%s/dosdevices", pfx_dir);
        if (n < 0 || (size_t)n >= sizeof(pfx_dos)) {
            return false;
        }
        if (!kira_steam_dosdevices_z_isolated(pfx_dos)) {
            return false;
        }
    } else if (errno != ENOENT && errno != ENOTDIR) {
        return false;
    }

    return true;
}

/*
 * Contract: kira_steam_parse_acf
 *   requires:   acf_text != NULL and out != NULL.
 *   ensures:    parses AppState fields with bounded token buffers, depth <= KIRA_STEAM_MAX_DEPTH,
 *               and safe installdir validation.
 *   terminates: bounded by strlen(acf_text).
 *   effects:    writes *out only.
 */
int kira_steam_parse_acf(const char *acf_text, kira_steam_game_t *out) {
    if (acf_text == NULL || out == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    kira_acf_lexer_t lex;
    lex.p = acf_text;

    /* Strip optional UTF-8 BOM */
    if ((unsigned char)lex.p[0] == 0xEFU &&
        (unsigned char)lex.p[1] == 0xBBU &&
        (unsigned char)lex.p[2] == 0xBFU) {
        lex.p += 3;
    }

    char root_key[128];
    kira_acf_tok_t tok = kira_acf_next_token(&lex, root_key, sizeof(root_key));
    if (tok == TOK_TRUNCATED) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    if (tok != TOK_STRING) {
        return KIRA_STEAM_ERR_SYNTAX;
    }
    if (kira_steam_ascii_strcasecmp(root_key, "AppState") != 0) {
        return KIRA_STEAM_ERR_FORMAT;
    }

    if (kira_acf_next_token(&lex, NULL, 0) != TOK_LBRACE) {
        return KIRA_STEAM_ERR_SYNTAX;
    }

    bool has_appid = false;
    bool has_name = false;
    bool has_installdir = false;

    char key[128];
    char val[KIRA_STEAM_MAX_PATH];

    for (;;) {
        tok = kira_acf_next_token(&lex, key, sizeof(key));
        if (tok == TOK_RBRACE) {
            break;
        }
        if (tok == TOK_TRUNCATED) {
            return KIRA_STEAM_ERR_BUFSIZE;
        }
        if (tok != TOK_STRING) {
            return KIRA_STEAM_ERR_SYNTAX;
        }

        kira_acf_tok_t vtok = kira_acf_next_token(&lex, val, sizeof(val));
        if (vtok == TOK_LBRACE) {
            int rc = kira_acf_skip_object(&lex, 2U);
            if (rc != KIRA_STEAM_OK) {
                return rc;
            }
            continue;
        }
        if (vtok == TOK_TRUNCATED) {
            return KIRA_STEAM_ERR_BUFSIZE;
        }
        if (vtok != TOK_STRING) {
            return KIRA_STEAM_ERR_SYNTAX;
        }

        if (kira_steam_ascii_strcasecmp(key, "appid") == 0) {
            uint32_t appid = 0;
            int rc = kira_steam_compat_validate_appid_str(val, &appid);
            if (rc != KIRA_STEAM_OK) {
                return KIRA_STEAM_ERR_FORMAT;
            }
            out->appid = appid;
            has_appid = true;
        } else if (kira_steam_ascii_strcasecmp(key, "name") == 0) {
            if (strlen(val) >= sizeof(out->name)) {
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            kira_steam_copy_str(out->name, sizeof(out->name), val);
            has_name = (out->name[0] != '\0');
        } else if (kira_steam_ascii_strcasecmp(key, "installdir") == 0) {
            if (val[0] != '\0' && !kira_steam_is_safe_installdir(val)) {
                return KIRA_STEAM_ERR_UNSAFE;
            }
            kira_steam_copy_str(out->installdir, sizeof(out->installdir), val);
            has_installdir = (out->installdir[0] != '\0');
        } else if (kira_steam_ascii_strcasecmp(key, "StateFlags") == 0) {
            uint32_t flags = 0;
            int rc = kira_steam_parse_u32(val, &flags);
            if (rc != KIRA_STEAM_OK) {
                return KIRA_STEAM_ERR_FORMAT;
            }
            out->state_flags = flags;
            out->is_fully_installed =
                ((flags & KIRA_STEAM_COMPAT_STATE_FULLY_INSTALLED) != 0U);
        } else if (kira_steam_ascii_strcasecmp(key, "SizeOnDisk") == 0) {
            uint64_t sz = 0;
            int rc = kira_steam_parse_u64(val, &sz);
            if (rc != KIRA_STEAM_OK) {
                return KIRA_STEAM_ERR_FORMAT;
            }
            out->size_on_disk = sz;
        } else if (kira_steam_ascii_strcasecmp(key, "LastPlayed") == 0) {
            uint64_t lp = 0;
            int rc = kira_steam_parse_u64(val, &lp);
            if (rc != KIRA_STEAM_OK) {
                return KIRA_STEAM_ERR_FORMAT;
            }
            out->last_played = lp;
        }
    }

    if (!has_appid || !has_name || !has_installdir) {
        return KIRA_STEAM_ERR_FORMAT;
    }

    return KIRA_STEAM_OK;
}

static bool kira_steam_is_manifest_filename(const char *filename) {
    static const char prefix[] = "appmanifest_";
    static const char suffix[] = ".acf";
    const size_t pre_len = sizeof(prefix) - 1U;
    const size_t suf_len = sizeof(suffix) - 1U;

    size_t len = strlen(filename);
    if (len <= pre_len + suf_len) {
        return false;
    }
    if (memcmp(filename, prefix, pre_len) != 0) {
        return false;
    }
    if (memcmp(filename + len - suf_len, suffix, suf_len) != 0) {
        return false;
    }
    bool has_nonzero = false;
    for (size_t i = pre_len; i < len - suf_len; i++) {
        if (filename[i] < '0' || filename[i] > '9') {
            return false;
        }
        if (filename[i] != '0') {
            has_nonzero = true;
        }
    }
    return has_nonzero;
}

static int kira_steam_cmp_game_appid(const void *a, const void *b) {
    const kira_steam_game_t *ga = (const kira_steam_game_t *)a;
    const kira_steam_game_t *gb = (const kira_steam_game_t *)b;
    if (ga->appid < gb->appid) {
        return -1;
    }
    if (ga->appid > gb->appid) {
        return 1;
    }
    return 0;
}

/*
 * Contract: kira_steam_scan_steamapps
 *   requires:   dir_path != NULL; out != NULL if max_games > 0.
 *   ensures:    reads regular appmanifest_*.acf files via openat(O_NOFOLLOW) bounded by
 *               KIRA_STEAM_MAX_ACF_SIZE and sorts results deterministically by appid.
 *   terminates: bounded by directory entries and max_games.
 *   effects:    reads manifest files and writes out[0..count).
 */
int kira_steam_scan_steamapps(const char *dir_path,
                              kira_steam_game_t *out,
                              size_t max_games) {
    if (dir_path == NULL || dir_path[0] == '\0' || (out == NULL && max_games > 0U)) {
        return KIRA_STEAM_ERR_ARGS;
    }
    if (!kira_steam_is_safe_path(dir_path)) {
        return KIRA_STEAM_ERR_UNSAFE;
    }

    char clean_dir[KIRA_STEAM_MAX_PATH];
    if (kira_steam_trim_trailing_slashes(dir_path, clean_dir, sizeof(clean_dir)) != KIRA_STEAM_OK) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    DIR *dir = opendir(clean_dir);
    if (dir == NULL) {
        return KIRA_STEAM_ERR_IO;
    }
    int dfd = dirfd(dir);
    if (dfd < 0) {
        closedir(dir);
        return KIRA_STEAM_ERR_IO;
    }

    size_t count = 0;
    struct dirent *ent = NULL;

    while ((ent = readdir(dir)) != NULL) {
        if (count >= max_games || count >= (size_t)INT_MAX) {
            break;
        }
        if (!kira_steam_is_manifest_filename(ent->d_name)) {
            continue;
        }

        int fd;
        do {
            fd = openat(dfd, ent->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            continue;
        }

        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            continue;
        }
        if (st.st_size <= 0 || (uint64_t)st.st_size > KIRA_STEAM_MAX_ACF_SIZE) {
            close(fd);
            continue;
        }

        size_t file_sz = (size_t)st.st_size;
        char *buf = (char *)malloc(file_sz + 1U);
        if (buf == NULL) {
            close(fd);
            closedir(dir);
            return KIRA_STEAM_ERR_NOMEM;
        }

        size_t total = 0U;
        bool read_ok = true;
        while (total < file_sz) {
            ssize_t n = read(fd, buf + total, file_sz - total);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                read_ok = false;
                break;
            }
            if (n == 0) {
                break;
            }
            total += (size_t)n;
        }
        close(fd);

        if (!read_ok) {
            free(buf);
            continue;
        }
        buf[total] = '\0';

        kira_steam_game_t parsed;
        if (kira_steam_parse_acf(buf, &parsed) == KIRA_STEAM_OK) {
            kira_steam_copy_str(parsed.steamapps_dir, sizeof(parsed.steamapps_dir), clean_dir);
            out[count++] = parsed;
        }
        free(buf);
    }

    closedir(dir);

    if (count > 1U) {
        qsort(out, count, sizeof(kira_steam_game_t), kira_steam_cmp_game_appid);
    }

    return (int)count;
}

bool kira_steam_is_fully_installed(const kira_steam_game_t *game) {
    if (game == NULL || game->appid == 0U) {
        return false;
    }
    return (game->state_flags & KIRA_STEAM_COMPAT_STATE_FULLY_INSTALLED) != 0U;
}

int kira_steam_shell_escape(const char *src, char *dst, size_t dst_sz) {
    if (src == NULL || dst == NULL || dst_sz == 0U) {
        return KIRA_STEAM_ERR_ARGS;
    }

    size_t pos = 0;
    for (const char *p = src; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        /* Reject ASCII control chars (< 0x20) and DEL / non-ASCII (>= 0x7F) */
        if (c < 0x20U || c >= 0x7FU) {
            dst[0] = '\0';
            return KIRA_STEAM_ERR_UNSAFE;
        }
        if (c == '"' || c == '\\' || c == '$' || c == '`') {
            if (pos + 2U >= dst_sz) {
                dst[0] = '\0';
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else {
            if (pos + 1U >= dst_sz) {
                dst[0] = '\0';
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            dst[pos++] = (char)c;
        }
    }
    dst[pos] = '\0';
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_build_launch_cmd
 *   requires:   game, proton_path, compatdata_root, out_cmd != NULL; cmd_sz > 0.
 *   ensures:    validates paths/installdir against traversal/control bytes and escapes
 *               shell metacharacters inside double quotes.
 *   terminates: bounded by KIRA_STEAM_MAX_PATH.
 *   effects:    writes out_cmd only.
 */
int kira_steam_build_launch_cmd(const kira_steam_game_t *game,
                                const char *proton_path,
                                const char *compatdata_root,
                                char *out_cmd,
                                size_t cmd_sz) {
    if (game == NULL || proton_path == NULL || compatdata_root == NULL ||
        out_cmd == NULL || cmd_sz == 0U) {
        return KIRA_STEAM_ERR_ARGS;
    }
    out_cmd[0] = '\0';

    if (proton_path[0] == '\0' || compatdata_root[0] == '\0' ||
        game->appid == 0U || game->installdir[0] == '\0') {
        return KIRA_STEAM_ERR_ARGS;
    }

    if (!kira_steam_is_safe_installdir(game->installdir) ||
        !kira_steam_is_safe_path(proton_path) ||
        !kira_steam_is_safe_path(compatdata_root) ||
        (game->steamapps_dir[0] != '\0' && !kira_steam_is_safe_path(game->steamapps_dir))) {
        return KIRA_STEAM_ERR_UNSAFE;
    }

    char clean_proton[KIRA_STEAM_MAX_PATH];
    char clean_compat[KIRA_STEAM_MAX_PATH];
    char clean_steamapps[KIRA_STEAM_MAX_PATH];

    if (kira_steam_trim_trailing_slashes(proton_path, clean_proton, sizeof(clean_proton)) != KIRA_STEAM_OK ||
        kira_steam_trim_trailing_slashes(compatdata_root, clean_compat, sizeof(clean_compat)) != KIRA_STEAM_OK ||
        kira_steam_trim_trailing_slashes(game->steamapps_dir, clean_steamapps, sizeof(clean_steamapps)) != KIRA_STEAM_OK) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    /* 1. STEAM_COMPAT_DATA_PATH = <compatdata_root>/<appid> */
    char raw_compat_data[KIRA_STEAM_MAX_PATH + 32U];
    int n = (strcmp(clean_compat, "/") == 0)
                ? snprintf(raw_compat_data, sizeof(raw_compat_data), "/%u", game->appid)
                : snprintf(raw_compat_data, sizeof(raw_compat_data), "%s/%u", clean_compat, game->appid);
    if (n < 0 || (size_t)n >= sizeof(raw_compat_data)) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    /* 2. STEAM_COMPAT_CLIENT_INSTALL_PATH */
    char raw_client_path[KIRA_STEAM_MAX_PATH];
    if (clean_steamapps[0] != '\0' && kira_steam_ends_with(clean_steamapps, "/steamapps")) {
        size_t base_len = strlen(clean_steamapps) - (sizeof("/steamapps") - 1U);
        if (base_len == 0U) {
            kira_steam_copy_str(raw_client_path, sizeof(raw_client_path), "/");
        } else {
            if (base_len >= sizeof(raw_client_path)) {
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            memcpy(raw_client_path, clean_steamapps, base_len);
            raw_client_path[base_len] = '\0';
        }
    } else if (kira_steam_ends_with(clean_compat, "/steamapps/compatdata")) {
        size_t base_len = strlen(clean_compat) - (sizeof("/steamapps/compatdata") - 1U);
        if (base_len == 0U) {
            kira_steam_copy_str(raw_client_path, sizeof(raw_client_path), "/");
        } else {
            if (base_len >= sizeof(raw_client_path)) {
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            memcpy(raw_client_path, clean_compat, base_len);
            raw_client_path[base_len] = '\0';
        }
    } else {
        kira_steam_copy_str(raw_client_path, sizeof(raw_client_path), "/usr/share/steam");
    }

    /* 3. Proton executable: <proton_path>/proton (avoid duplicate /proton) */
    char raw_proton_bin[KIRA_STEAM_MAX_PATH + 16U];
    if (kira_steam_ends_with(clean_proton, "/proton")) {
        n = snprintf(raw_proton_bin, sizeof(raw_proton_bin), "%s", clean_proton);
    } else if (strcmp(clean_proton, "/") == 0) {
        n = snprintf(raw_proton_bin, sizeof(raw_proton_bin), "/proton");
    } else {
        n = snprintf(raw_proton_bin, sizeof(raw_proton_bin), "%s/proton", clean_proton);
    }
    if (n < 0 || (size_t)n >= sizeof(raw_proton_bin)) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    /* 4. Target game directory */
    char raw_target[KIRA_STEAM_MAX_PATH * 2U];
    if (clean_steamapps[0] != '\0') {
        n = (strcmp(clean_steamapps, "/") == 0)
                ? snprintf(raw_target, sizeof(raw_target), "/common/%s", game->installdir)
                : snprintf(raw_target, sizeof(raw_target), "%s/common/%s", clean_steamapps, game->installdir);
    } else if (kira_steam_ends_with(clean_compat, "/compatdata")) {
        size_t base_len = strlen(clean_compat) - (sizeof("/compatdata") - 1U);
        n = snprintf(raw_target, sizeof(raw_target),
                     "%.*s/common/%s", (int)base_len, clean_compat, game->installdir);
    } else {
        n = snprintf(raw_target, sizeof(raw_target), "common/%s", game->installdir);
    }
    if (n < 0 || (size_t)n >= sizeof(raw_target)) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    /* Shell-escape all four components for safe double-quoted expansion */
    char esc_compat[KIRA_STEAM_MAX_PATH * 2U];
    char esc_client[KIRA_STEAM_MAX_PATH * 2U];
    char esc_proton[KIRA_STEAM_MAX_PATH * 2U];
    char esc_target[KIRA_STEAM_MAX_PATH * 3U];

    int rc = kira_steam_shell_escape(raw_compat_data, esc_compat, sizeof(esc_compat));
    if (rc != KIRA_STEAM_OK) {
        return rc;
    }
    rc = kira_steam_shell_escape(raw_client_path, esc_client, sizeof(esc_client));
    if (rc != KIRA_STEAM_OK) {
        return rc;
    }
    rc = kira_steam_shell_escape(raw_proton_bin, esc_proton, sizeof(esc_proton));
    if (rc != KIRA_STEAM_OK) {
        return rc;
    }
    rc = kira_steam_shell_escape(raw_target, esc_target, sizeof(esc_target));
    if (rc != KIRA_STEAM_OK) {
        return rc;
    }

    n = snprintf(out_cmd, cmd_sz,
                 "STEAM_COMPAT_DATA_PATH=\"%s\" "
                 "STEAM_COMPAT_CLIENT_INSTALL_PATH=\"%s\" "
                 "\"%s\" run \"%s\"",
                 esc_compat, esc_client, esc_proton, esc_target);
    if (n < 0 || (size_t)n >= cmd_sz) {
        out_cmd[0] = '\0';
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    return KIRA_STEAM_OK;
}

int kira_steam_resolve_compat_verdict(kira_anticheat_t ac,
                                      int has_linux_ac_so,
                                      int has_ntsync,
                                      kira_compat_verdict_t *out) {
    if (out == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    const char *note = NULL;
    switch (ac) {
        case KIRA_AC_NONE:
            out->launchable = 1;
            note = "proton-ready: no anticheat";
            break;
        case KIRA_AC_EAC:
            out->launchable = (has_linux_ac_so != 0) ? 1 : 0;
            note = out->launchable
                       ? "proton-ready: EAC Linux runtime .so present"
                       : "blocked: EAC missing Linux runtime .so";
            break;
        case KIRA_AC_BATTLEYE:
            out->launchable = (has_linux_ac_so != 0) ? 1 : 0;
            note = out->launchable
                       ? "proton-ready: BattlEye Linux runtime .so present"
                       : "blocked: BattlEye missing Linux runtime .so";
            break;
        case KIRA_AC_KERNEL_ONLY:
            out->launchable = 0;
            note = "unsupported: kernel-only anticheat cannot run on Linux";
            break;
        default:
            return KIRA_STEAM_ERR_ARGS;
    }

    out->needs_ntsync = (has_ntsync != 0) ? 1 : 0;
    out->eevdf_slice_ns = KIRA_STEAM_EEVDF_SLICE_NS;
    kira_steam_copy_str(out->runtime_note, sizeof(out->runtime_note), note);
    return KIRA_STEAM_OK;
}
