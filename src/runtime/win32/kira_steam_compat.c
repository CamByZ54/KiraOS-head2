/*
 * KiraOS Steam AppManifest (.acf) Library Scanner & Proton Launch Resolver
 * Pure ISO C11, hardened fail-closed validation, 0 B .bss, < 64 KiB stack.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_steam_compat.h"
#include "kira_hugepage.h"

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

#if defined(__linux__)
#include <sys/syscall.h>
#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define KIRA_STEAM_HAS_LINUX_OPENAT2_H 1
#endif
#endif
#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02ULL
#endif
#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04ULL
#endif
#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH 0x08ULL
#endif
#endif /* __linux__ */

/* -------------------------------------------------------------------------
 * Internal helpers
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_steam_ascii_strcasecmp
 *   requires:   a != NULL && b != NULL.
 *   ensures:    returns <0, 0, or >0 comparing a and b ASCII case-insensitively.
 *   terminates: bounded by min(strlen(a), strlen(b)).
 *   effects:    none (pure read-only comparison).
 */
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

/*
 * Contract: kira_steam_parse_u64
 *   requires:   s != NULL, out != NULL.
 *   ensures:    accepts non-empty ASCII decimal digits within [0, UINT64_MAX]
 *               and stores result in *out; rejects signs/whitespace/overflow.
 *   terminates: bounded by strlen(s).
 *   effects:    mutates *out on success only.
 */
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

/*
 * Contract: kira_steam_parse_u32
 *   requires:   s != NULL, out != NULL.
 *   ensures:    accepts non-empty ASCII decimal digits within [0, UINT32_MAX]
 *               and stores result in *out.
 *   terminates: bounded by strlen(s).
 *   effects:    mutates *out on success only.
 */
static int kira_steam_parse_u32(const char *s, uint32_t *out) {
    uint64_t tmp = 0U;
    int rc = kira_steam_parse_u64(s, &tmp);
    if (rc != KIRA_STEAM_OK || tmp > (uint64_t)UINT32_MAX) {
        return KIRA_STEAM_ERR_FORMAT;
    }
    *out = (uint32_t)tmp;
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_copy_str
 *   requires:   dst != NULL && dst_sz > 0 (otherwise no-op).
 *   ensures:    copies up to dst_sz - 1 bytes from src (or "" if src == NULL)
 *               and always NUL-terminates dst.
 *   terminates: bounded by min(strlen(src), dst_sz).
 *   effects:    mutates dst[0..dst_sz).
 */
static void kira_steam_copy_str(char *dst, size_t dst_sz, const char *src) {
    if (dst == NULL || dst_sz == 0U) {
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

/*
 * Contract: kira_steam_trim_trailing_slashes
 *   requires:   src != NULL, dst != NULL, dst_sz > 0.
 *   ensures:    strips trailing '/' characters (preserving "/" for root) and
 *               rejects truncation with KIRA_STEAM_ERR_BUFSIZE.
 *   terminates: bounded by strlen(src).
 *   effects:    mutates dst[0..dst_sz).
 */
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

/*
 * Contract: kira_steam_ends_with
 *   requires:   str != NULL && suffix != NULL.
 *   ensures:    returns true iff str ends with suffix.
 *   terminates: bounded by strlen(str) + strlen(suffix).
 *   effects:    none (pure read-only predicate).
 */
static bool kira_steam_ends_with(const char *str, const char *suffix) {
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);
    if (suflen > slen) {
        return false;
    }
    return memcmp(str + slen - suflen, suffix, suflen) == 0;
}

/*
 * Contract: kira_steam_is_safe_path
 *   requires:   path may be NULL or a NUL-terminated string.
 *   ensures:    returns true iff path is non-empty, contains only printable
 *               7-bit ASCII excluding '\\', and contains no ".." segments.
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure read-only predicate).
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

/*
 * Contract: kira_steam_is_safe_installdir
 *   requires:   dir may be NULL or a NUL-terminated string.
 *   ensures:    returns true iff dir is a relative, traversal-free directory
 *               name with no leading '/', no '\\', no "." or ".." segments,
 *               and no control or non-ASCII bytes.
 *   terminates: bounded by strlen(dir).
 *   effects:    none (pure read-only predicate).
 */
static bool kira_steam_is_safe_installdir(const char *dir) {
    if (dir == NULL || dir[0] == '\0') {
        return false;
    }
    if (dir[0] == '/' || dir[0] == '\\') {
        return false;
    }
    if (!kira_steam_is_safe_path(dir)) {
        return false;
    }
    const char *p = dir;
    while (*p != '\0') {
        if (p[0] == '.') {
            bool at_start = (p == dir) || (p[-1] == '/');
            bool at_end = (p[1] == '\0') || (p[1] == '/');
            if (at_start && at_end) {
                return false;
            }
        }
        p++;
    }
    return true;
}

/*
 * Contract: kira_steam_is_safe_display_name
 *   requires:   name != NULL.
 *   ensures:    returns true iff name contains no ASCII control bytes (< 0x20)
 *               and no DEL byte (0x7F).
 *   terminates: bounded by strlen(name).
 *   effects:    none (pure read-only predicate).
 */
static bool kira_steam_is_safe_display_name(const char *name) {
    if (name == NULL) {
        return false;
    }
    for (const char *p = name; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_steam_openat2_nosym
 *   requires:   path != NULL && out_fd != NULL; dirfd >= 0 or dirfd == AT_FDCWD.
 *   ensures:    opens path via SYS_openat2 with RESOLVE_NO_SYMLINKS (and
 *               RESOLVE_BENEATH when dirfd != AT_FDCWD), falling back to
 *               openat(..., O_NOFOLLOW | O_CLOEXEC) only on ENOSYS/non-Linux;
 *               maps symlink/traversal errors to KIRA_STEAM_ERR_UNSAFE.
 *   terminates: O(1) syscall with EINTR retry.
 *   effects:    opens kernel file descriptor stored in *out_fd on success.
 */
static int kira_steam_openat2_nosym(int dirfd,
                                    const char *path,
                                    int flags,
                                    uint64_t resolve_flags,
                                    int *out_fd) {
    if (path == NULL || path[0] == '\0' || out_fd == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
    *out_fd = -1;

#if defined(__linux__) && defined(SYS_openat2)
#ifdef KIRA_STEAM_HAS_LINUX_OPENAT2_H
    struct open_how how;
#else
    struct {
        uint64_t flags;
        uint64_t mode;
        uint64_t resolve;
    } how;
#endif
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(unsigned int)(flags | O_CLOEXEC);
    how.mode = 0U;
    how.resolve = resolve_flags | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    if (dirfd != AT_FDCWD) {
        how.resolve |= RESOLVE_BENEATH;
    }

    long rc;
    do {
        rc = syscall(SYS_openat2, dirfd, path, &how, sizeof(how));
    } while (rc < 0 && errno == EINTR);
    if (rc >= 0) {
        *out_fd = (int)rc;
        return KIRA_STEAM_OK;
    }
    if (errno != ENOSYS) {
        if (errno == ELOOP || errno == EXDEV || errno == ENOTDIR) {
            return KIRA_STEAM_ERR_UNSAFE;
        }
        return KIRA_STEAM_ERR_IO;
    }
#else
    (void)resolve_flags;
#endif

    int fd;
    do {
        fd = openat(dirfd, path, flags | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno == ELOOP || errno == ENOTDIR) {
            return KIRA_STEAM_ERR_UNSAFE;
        }
        return KIRA_STEAM_ERR_IO;
    }
    *out_fd = fd;
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_dosdevices_z_isolated
 *   requires:   parent_fd >= 0 is an O_NOFOLLOW-pinned directory descriptor;
 *               subname != NULL ("dosdevices").
 *   ensures:    returns true iff subname is absent (ENOENT) or is a real
 *               non-symlink directory opened with O_NOFOLLOW that contains
 *               neither "z:" nor "Z:".
 *   terminates: constant time (at most 2 fstatat checks).
 *   effects:    read-only directory descriptor and fstatat() checks.
 */
static bool kira_steam_dosdevices_z_isolated(int parent_fd, const char *subname) {
    struct stat st;
    if (fstatat(parent_fd, subname, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return (errno == ENOENT || errno == ENOTDIR);
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        return false;
    }

    int dos_fd = -1;
    if (kira_steam_openat2_nosym(parent_fd, subname, O_RDONLY | O_DIRECTORY, 0U, &dos_fd) != KIRA_STEAM_OK ||
        dos_fd < 0) {
        return false;
    }

    static const char *const z_entries[2] = { "z:", "Z:" };
    bool isolated = true;
    for (size_t i = 0U; i < 2U; i++) {
        struct stat zst;
        if (fstatat(dos_fd, z_entries[i], &zst, AT_SYMLINK_NOFOLLOW) == 0) {
            /* dosdevices/z: (or Z:) exists -> host root exposure */
            isolated = false;
            break;
        }
        if (errno != ENOENT && errno != ENOTDIR) {
            isolated = false;
            break;
        }
    }

    close(dos_fd);
    return isolated;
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

/*
 * Contract: kira_acf_skip_ws
 *   requires:   lex != NULL && lex->p != NULL.
 *   ensures:    advances lex->p past ASCII whitespace and '//' line comments.
 *   terminates: bounded by remaining input length.
 *   effects:    advances lex->p only.
 */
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

/*
 * Contract: kira_acf_next_token
 *   requires:   lex != NULL && lex->p != NULL; if buf_sz > 0 then buf != NULL.
 *   ensures:    advances lex->p by one ACF token; NUL-terminates buf when
 *               provided and rejects unterminated strings or oversized tokens.
 *   terminates: bounded by remaining input length.
 *   effects:    advances lex->p and writes buf[0..buf_sz).
 */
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

    size_t out_len = 0U;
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
            if (buf != NULL && buf_sz > 0U) {
                buf[0] = '\0';
            }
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
        if (buf != NULL && buf_sz > 0U) {
            buf[0] = '\0';
        }
        return TOK_TRUNCATED;
    }
    if (buf != NULL && buf_sz > 0U) {
        buf[out_len] = '\0';
    }
    return TOK_STRING;
}

/*
 * Contract: kira_acf_skip_object
 *   requires:   lex != NULL; depth <= KIRA_STEAM_MAX_DEPTH + 1.
 *   ensures:    consumes balanced nested KeyValues block or fails closed with
 *               KIRA_STEAM_ERR_SYNTAX on depth overflow or malformed syntax.
 *   terminates: bounded by remaining tokens and KIRA_STEAM_MAX_DEPTH.
 *   effects:    advances lex->p only.
 */
static int kira_acf_skip_object(kira_acf_lexer_t *lex, unsigned int depth) {
    if (depth > KIRA_STEAM_MAX_DEPTH) {
        return KIRA_STEAM_ERR_SYNTAX;
    }
    for (;;) {
        kira_acf_tok_t tok = kira_acf_next_token(lex, NULL, 0U);
        if (tok == TOK_RBRACE) {
            return KIRA_STEAM_OK;
        }
        if (tok != TOK_STRING) {
            return KIRA_STEAM_ERR_SYNTAX;
        }
        /* Value or nested object */
        kira_acf_tok_t val = kira_acf_next_token(lex, NULL, 0U);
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
 * Launch path resolution & streaming helpers (keeps stack frames < 512 B)
 * ------------------------------------------------------------------------- */

typedef struct {
    char clean_proton[KIRA_STEAM_MAX_PATH];
    char clean_compat[KIRA_STEAM_MAX_PATH];
    char clean_steamapps[KIRA_STEAM_MAX_PATH];
    char proton_dir[KIRA_STEAM_MAX_PATH];
    char raw_compat_data[KIRA_STEAM_MAX_PATH + 32U];
    char raw_client_path[KIRA_STEAM_MAX_PATH];
    char raw_proton_bin[KIRA_STEAM_MAX_PATH + 16U];
    char raw_target[KIRA_STEAM_TARGET_MAX];
} kira_steam_launch_scratch_t;

/*
 * Contract: kira_steam_resolve_launch_paths
 *   requires:   game, proton_path, compatdata_root, sc != NULL.
 *   ensures:    validates game/proton/compatdata inputs, normalizes trailing
 *               slashes, derives compatdata, client install, proton bin/dir,
 *               and target game paths, and re-validates all outputs.
 *   terminates: bounded by KIRA_STEAM_MAX_PATH.
 *   effects:    mutates *sc only.
 */
static int kira_steam_resolve_launch_paths(const kira_steam_game_t *game,
                                           const char *proton_path,
                                           const char *compatdata_root,
                                           kira_steam_launch_scratch_t *sc) {
    if (game == NULL || proton_path == NULL || compatdata_root == NULL || sc == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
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

    if (kira_steam_trim_trailing_slashes(proton_path, sc->clean_proton, sizeof(sc->clean_proton)) != KIRA_STEAM_OK ||
        kira_steam_trim_trailing_slashes(compatdata_root, sc->clean_compat, sizeof(sc->clean_compat)) != KIRA_STEAM_OK ||
        kira_steam_trim_trailing_slashes(game->steamapps_dir, sc->clean_steamapps, sizeof(sc->clean_steamapps)) != KIRA_STEAM_OK) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    /* 1. STEAM_COMPAT_DATA_PATH = <compatdata_root>/<appid> */
    int n = (strcmp(sc->clean_compat, "/") == 0)
                ? snprintf(sc->raw_compat_data, sizeof(sc->raw_compat_data), "/%u", game->appid)
                : snprintf(sc->raw_compat_data, sizeof(sc->raw_compat_data), "%s/%u", sc->clean_compat, game->appid);
    if (n < 0 || (size_t)n >= sizeof(sc->raw_compat_data)) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    /* 2. STEAM_COMPAT_CLIENT_INSTALL_PATH */
    if (sc->clean_steamapps[0] != '\0' && kira_steam_ends_with(sc->clean_steamapps, "/steamapps")) {
        size_t base_len = strlen(sc->clean_steamapps) - (sizeof("/steamapps") - 1U);
        if (base_len == 0U) {
            kira_steam_copy_str(sc->raw_client_path, sizeof(sc->raw_client_path), "/");
        } else {
            if (base_len >= sizeof(sc->raw_client_path)) {
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            memcpy(sc->raw_client_path, sc->clean_steamapps, base_len);
            sc->raw_client_path[base_len] = '\0';
        }
    } else if (kira_steam_ends_with(sc->clean_compat, "/steamapps/compatdata")) {
        size_t base_len = strlen(sc->clean_compat) - (sizeof("/steamapps/compatdata") - 1U);
        if (base_len == 0U) {
            kira_steam_copy_str(sc->raw_client_path, sizeof(sc->raw_client_path), "/");
        } else {
            if (base_len >= sizeof(sc->raw_client_path)) {
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            memcpy(sc->raw_client_path, sc->clean_compat, base_len);
            sc->raw_client_path[base_len] = '\0';
        }
    } else {
        kira_steam_copy_str(sc->raw_client_path, sizeof(sc->raw_client_path), "/usr/share/steam");
    }

    /* 3. Proton executable & parent directory */
    if (kira_steam_ends_with(sc->clean_proton, "/proton")) {
        n = snprintf(sc->raw_proton_bin, sizeof(sc->raw_proton_bin), "%s", sc->clean_proton);
        size_t dir_len = strlen(sc->clean_proton) - (sizeof("/proton") - 1U);
        if (dir_len == 0U) {
            kira_steam_copy_str(sc->proton_dir, sizeof(sc->proton_dir), "/");
        } else {
            if (dir_len >= sizeof(sc->proton_dir)) {
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            memcpy(sc->proton_dir, sc->clean_proton, dir_len);
            sc->proton_dir[dir_len] = '\0';
        }
    } else if (strcmp(sc->clean_proton, "/") == 0) {
        n = snprintf(sc->raw_proton_bin, sizeof(sc->raw_proton_bin), "/proton");
        kira_steam_copy_str(sc->proton_dir, sizeof(sc->proton_dir), "/");
    } else {
        n = snprintf(sc->raw_proton_bin, sizeof(sc->raw_proton_bin), "%s/proton", sc->clean_proton);
        kira_steam_copy_str(sc->proton_dir, sizeof(sc->proton_dir), sc->clean_proton);
    }
    if (n < 0 || (size_t)n >= sizeof(sc->raw_proton_bin)) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    /* 4. Target game directory */
    if (sc->clean_steamapps[0] != '\0') {
        n = (strcmp(sc->clean_steamapps, "/") == 0)
                ? snprintf(sc->raw_target, sizeof(sc->raw_target), "/common/%s", game->installdir)
                : snprintf(sc->raw_target, sizeof(sc->raw_target), "%s/common/%s", sc->clean_steamapps, game->installdir);
    } else if (kira_steam_ends_with(sc->clean_compat, "/compatdata")) {
        size_t base_len = strlen(sc->clean_compat) - (sizeof("/compatdata") - 1U);
        n = snprintf(sc->raw_target, sizeof(sc->raw_target),
                     "%.*s/common/%s", (int)base_len, sc->clean_compat, game->installdir);
    } else {
        n = snprintf(sc->raw_target, sizeof(sc->raw_target), "common/%s", game->installdir);
    }
    if (n < 0 || (size_t)n >= sizeof(sc->raw_target)) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    if (!kira_steam_is_safe_path(sc->raw_compat_data) ||
        !kira_steam_is_safe_path(sc->raw_client_path) ||
        !kira_steam_is_safe_path(sc->raw_proton_bin) ||
        !kira_steam_is_safe_path(sc->raw_target)) {
        return KIRA_STEAM_ERR_UNSAFE;
    }

    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_append_str
 *   requires:   dst != NULL, pos != NULL, lit != NULL, *pos < dst_sz.
 *   ensures:    appends lit to dst[*pos..dst_sz) with NUL termination, or
 *               returns KIRA_STEAM_ERR_BUFSIZE without overflow.
 *   terminates: bounded by strlen(lit).
 *   effects:    mutates dst and *pos.
 */
static int kira_steam_append_str(char *dst, size_t dst_sz, size_t *pos, const char *lit) {
    size_t lit_len = strlen(lit);
    if (*pos >= dst_sz || lit_len >= dst_sz - *pos) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    memcpy(dst + *pos, lit, lit_len);
    *pos += lit_len;
    dst[*pos] = '\0';
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_append_escaped
 *   requires:   dst != NULL, pos != NULL, src != NULL, *pos < dst_sz.
 *   ensures:    appends shell-escaped src directly into dst[*pos..dst_sz),
 *               rejecting control/non-ASCII bytes with KIRA_STEAM_ERR_UNSAFE.
 *   terminates: bounded by strlen(src).
 *   effects:    mutates dst and *pos.
 */
static int kira_steam_append_escaped(char *dst, size_t dst_sz, size_t *pos, const char *src) {
    if (*pos >= dst_sz) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    int rc = kira_steam_shell_escape(src, dst + *pos, dst_sz - *pos);
    if (rc != KIRA_STEAM_OK) {
        return rc;
    }
    *pos += strlen(dst + *pos);
    return KIRA_STEAM_OK;
}

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_steam_compat_validate_appid_str
 *   requires:   appid_str != NULL (or returns KIRA_STEAM_ERR_ARGS).
 *   ensures:    accepts only non-empty ASCII decimal integers in [1, UINT32_MAX];
 *               writes *out_appid iff valid and out_appid != NULL.
 *   terminates: bounded by strlen(appid_str).
 *   effects:    writes *out_appid on success only.
 */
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
 *   ensures:    verifies path safety, O_NOFOLLOW-pinned 0700 directory, and
 *               absence of dosdevices/z: or pfx/dosdevices/z: host exposure.
 *   terminates: constant time.
 *   effects:    performs O_NOFOLLOW open/fstat/fstatat checks only.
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

    int pfx_root_fd = -1;
    if (kira_steam_openat2_nosym(AT_FDCWD, clean_prefix, O_RDONLY | O_DIRECTORY, 0U, &pfx_root_fd) != KIRA_STEAM_OK ||
        pfx_root_fd < 0) {
        return false;
    }

    struct stat st;
    if (fstat(pfx_root_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_mode & 07777U) != 0700U) {
        close(pfx_root_fd);
        return false;
    }

    /* Check <prefix_path>/dosdevices/z: (direct Wine prefix layout) */
    if (!kira_steam_dosdevices_z_isolated(pfx_root_fd, "dosdevices")) {
        close(pfx_root_fd);
        return false;
    }

    /* Check <prefix_path>/pfx/dosdevices/z: (Proton compatdata layout) */
    struct stat pfx_st;
    if (fstatat(pfx_root_fd, "pfx", &pfx_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(pfx_st.st_mode) || !S_ISDIR(pfx_st.st_mode)) {
            close(pfx_root_fd);
            return false;
        }
        int pfx_sub_fd = -1;
        if (kira_steam_openat2_nosym(pfx_root_fd, "pfx", O_RDONLY | O_DIRECTORY, 0U, &pfx_sub_fd) != KIRA_STEAM_OK ||
            pfx_sub_fd < 0) {
            close(pfx_root_fd);
            return false;
        }
        bool ok = kira_steam_dosdevices_z_isolated(pfx_sub_fd, "dosdevices");
        close(pfx_sub_fd);
        if (!ok) {
            close(pfx_root_fd);
            return false;
        }
    } else if (errno != ENOENT && errno != ENOTDIR) {
        close(pfx_root_fd);
        return false;
    }

    close(pfx_root_fd);
    return true;
}

/*
 * Contract: kira_steam_parse_acf
 *   requires:   acf_text != NULL and out != NULL.
 *   ensures:    parses AppState fields fail-closed with bounded token buffers,
 *               depth <= KIRA_STEAM_MAX_DEPTH, strict trailing-EOF check,
 *               control-byte-free name, and safe relative installdir.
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

    if (kira_acf_next_token(&lex, NULL, 0U) != TOK_LBRACE) {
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
            uint32_t appid = 0U;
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
            if (!kira_steam_is_safe_display_name(val)) {
                return KIRA_STEAM_ERR_UNSAFE;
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
            uint32_t flags = 0U;
            int rc = kira_steam_parse_u32(val, &flags);
            if (rc != KIRA_STEAM_OK) {
                return KIRA_STEAM_ERR_FORMAT;
            }
            out->state_flags = flags;
            out->is_fully_installed =
                ((flags & KIRA_STEAM_COMPAT_STATE_FULLY_INSTALLED) != 0U);
        } else if (kira_steam_ascii_strcasecmp(key, "SizeOnDisk") == 0) {
            uint64_t sz = 0U;
            int rc = kira_steam_parse_u64(val, &sz);
            if (rc != KIRA_STEAM_OK) {
                return KIRA_STEAM_ERR_FORMAT;
            }
            out->size_on_disk = sz;
        } else if (kira_steam_ascii_strcasecmp(key, "LastPlayed") == 0) {
            uint64_t lp = 0U;
            int rc = kira_steam_parse_u64(val, &lp);
            if (rc != KIRA_STEAM_OK) {
                return KIRA_STEAM_ERR_FORMAT;
            }
            out->last_played = lp;
        }
    }

    if (kira_acf_next_token(&lex, NULL, 0U) != TOK_EOF) {
        return KIRA_STEAM_ERR_SYNTAX;
    }

    if (!has_appid || !has_name || !has_installdir) {
        return KIRA_STEAM_ERR_FORMAT;
    }

    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_is_manifest_filename
 *   requires:   filename != NULL.
 *   ensures:    returns true iff filename matches "appmanifest_<appid>.acf"
 *               with a valid non-zero uint32_t AppID, and outputs it when
 *               out_appid != NULL.
 *   terminates: bounded by strlen(filename).
 *   effects:    writes *out_appid on success when non-NULL.
 */
static bool kira_steam_is_manifest_filename(const char *filename, uint32_t *out_appid) {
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

    size_t id_len = len - pre_len - suf_len;
    if (id_len == 0U || id_len >= 32U) {
        return false;
    }
    char id_buf[32];
    memcpy(id_buf, filename + pre_len, id_len);
    id_buf[id_len] = '\0';

    return kira_steam_compat_validate_appid_str(id_buf, out_appid) == KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_cmp_game_appid
 *   requires:   a != NULL && b != NULL (both pointing to kira_steam_game_t).
 *   ensures:    returns -1, 0, or 1 ordering games ascending by appid.
 *   terminates: O(1).
 *   effects:    none (pure qsort comparator).
 */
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
 *   ensures:    opens dir_path with O_NOFOLLOW, reads regular appmanifest_*.acf
 *               files via openat(O_NOFOLLOW) with kira_huge_alloc (no 4 MiB cap),
 *               verifies filename AppID == manifest AppID, and sorts results
 *               deterministically by appid.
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

    int root_fd;
    do {
        root_fd = open(clean_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (root_fd < 0 && errno == EINTR);
    if (root_fd < 0) {
        return KIRA_STEAM_ERR_IO;
    }

    DIR *dir = fdopendir(root_fd);
    if (dir == NULL) {
        close(root_fd);
        return KIRA_STEAM_ERR_IO;
    }
    int dfd = dirfd(dir);
    if (dfd < 0) {
        closedir(dir);
        return KIRA_STEAM_ERR_IO;
    }

    size_t count = 0U;
    struct dirent *ent = NULL;
    kira_huge_buf_t stage_buf = { 0 };
    size_t stage_cap = 0U;

    while ((ent = readdir(dir)) != NULL) {
        if (count >= max_games || count >= (size_t)INT_MAX) {
            break;
        }
        uint32_t expected_appid = 0U;
        if (!kira_steam_is_manifest_filename(ent->d_name, &expected_appid)) {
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
        if (st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)(SIZE_MAX - 1U)) {
            close(fd);
            continue;
        }

        size_t file_sz = (size_t)st.st_size;
        size_t needed = file_sz + 1U;
        if (needed > stage_cap) {
            kira_huge_free(&stage_buf);
            stage_cap = 0U;
            kira_huge_tier_t tier = (needed >= KIRA_HUGEPAGE_SIZE)
                                        ? KIRA_HUGE_TIER_2M
                                        : kira_huge_select_tier(needed);
            if (!kira_huge_alloc_tier(needed, tier, false, &stage_buf) ||
                !kira_huge_truss_buf_valid(&stage_buf, needed)) {
                kira_huge_free(&stage_buf);
                close(fd);
                closedir(dir);
                return KIRA_STEAM_ERR_NOMEM;
            }
            stage_cap = (stage_buf.mapped_len > 0U) ? stage_buf.mapped_len : needed;
        }
        char *buf = (char *)stage_buf.ptr;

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

        if (!read_ok || total != file_sz) {
            continue;
        }
        buf[total] = '\0';

        kira_steam_game_t parsed;
        if (kira_steam_parse_acf(buf, &parsed) == KIRA_STEAM_OK &&
            parsed.appid == expected_appid) {
            kira_steam_copy_str(parsed.steamapps_dir, sizeof(parsed.steamapps_dir), clean_dir);
            out[count++] = parsed;
        }
    }

    kira_huge_free(&stage_buf);
    closedir(dir);

    if (count > 1U) {
        qsort(out, count, sizeof(kira_steam_game_t), kira_steam_cmp_game_appid);
    }

    return (int)count;
}

/*
 * Contract: kira_steam_is_fully_installed
 *   requires:   game may be NULL or a valid kira_steam_game_t pointer.
 *   ensures:    returns true iff game != NULL, appid != 0, and
 *               KIRA_STEAM_COMPAT_STATE_FULLY_INSTALLED is set.
 *   terminates: constant time.
 *   effects:    none (pure read-only predicate).
 */
bool kira_steam_is_fully_installed(const kira_steam_game_t *game) {
    if (game == NULL || game->appid == 0U) {
        return false;
    }
    return (game->state_flags & KIRA_STEAM_COMPAT_STATE_FULLY_INSTALLED) != 0U;
}

/*
 * Contract: kira_steam_shell_escape
 *   requires:   src != NULL, dst != NULL, dst_sz > 0.
 *   ensures:    rejects ASCII control chars (< 0x20) and DEL/non-ASCII (>= 0x7F);
 *               escapes '"', '\\', '$', '`' for POSIX double-quoted strings.
 *   terminates: bounded by strlen(src).
 *   effects:    writes dst[0..dst_sz) only.
 */
int kira_steam_shell_escape(const char *src, char *dst, size_t dst_sz) {
    if (src == NULL || dst == NULL || dst_sz == 0U) {
        return KIRA_STEAM_ERR_ARGS;
    }

    size_t pos = 0U;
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
 *   ensures:    validates paths/installdir against traversal/control bytes,
 *               re-validates constructed paths, escapes shell metacharacters
 *               inside double quotes, and keeps stack frame < 512 B.
 *   terminates: bounded by KIRA_STEAM_MAX_PATH.
 *   effects:    allocates temporary scratch via kira_huge_alloc; writes out_cmd.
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

    kira_huge_buf_t scratch_buf = { 0 };
    if (!kira_huge_alloc(sizeof(kira_steam_launch_scratch_t), false, &scratch_buf) ||
        !kira_huge_truss_buf_valid(&scratch_buf, sizeof(kira_steam_launch_scratch_t))) {
        kira_huge_free(&scratch_buf);
        return KIRA_STEAM_ERR_NOMEM;
    }
    kira_steam_launch_scratch_t *sc = (kira_steam_launch_scratch_t *)scratch_buf.ptr;

    int rc = kira_steam_resolve_launch_paths(game, proton_path, compatdata_root, sc);
    if (rc != KIRA_STEAM_OK) {
        kira_huge_free(&scratch_buf);
        return rc;
    }

    size_t pos = 0U;
    rc = kira_steam_append_str(out_cmd, cmd_sz, &pos, "STEAM_COMPAT_DATA_PATH=\"");
    if (rc == KIRA_STEAM_OK) {
        rc = kira_steam_append_escaped(out_cmd, cmd_sz, &pos, sc->raw_compat_data);
    }
    if (rc == KIRA_STEAM_OK) {
        rc = kira_steam_append_str(out_cmd, cmd_sz, &pos, "\" STEAM_COMPAT_CLIENT_INSTALL_PATH=\"");
    }
    if (rc == KIRA_STEAM_OK) {
        rc = kira_steam_append_escaped(out_cmd, cmd_sz, &pos, sc->raw_client_path);
    }
    if (rc == KIRA_STEAM_OK) {
        rc = kira_steam_append_str(out_cmd, cmd_sz, &pos, "\" \"");
    }
    if (rc == KIRA_STEAM_OK) {
        rc = kira_steam_append_escaped(out_cmd, cmd_sz, &pos, sc->raw_proton_bin);
    }
    if (rc == KIRA_STEAM_OK) {
        rc = kira_steam_append_str(out_cmd, cmd_sz, &pos, "\" run \"");
    }
    if (rc == KIRA_STEAM_OK) {
        rc = kira_steam_append_escaped(out_cmd, cmd_sz, &pos, sc->raw_target);
    }
    if (rc == KIRA_STEAM_OK) {
        rc = kira_steam_append_str(out_cmd, cmd_sz, &pos, "\"");
    }

    kira_huge_free(&scratch_buf);
    if (rc != KIRA_STEAM_OK) {
        out_cmd[0] = '\0';
        return rc;
    }
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_launch_desc_close
 *   requires:   desc may be NULL or a valid kira_steam_launch_desc_t pointer.
 *   ensures:    closes any open file descriptors (>= 0), resets all FDs to -1,
 *               and clears argv/envp pointers.
 *   terminates: O(1).
 *   effects:    closes FDs and mutates *desc.
 */
void kira_steam_launch_desc_close(kira_steam_launch_desc_t *desc) {
    if (desc == NULL) {
        return;
    }
    if (desc->proton_bin_fd >= 0) {
        close(desc->proton_bin_fd);
    }
    if (desc->proton_dir_fd >= 0) {
        close(desc->proton_dir_fd);
    }
    if (desc->compatdata_fd >= 0) {
        close(desc->compatdata_fd);
    }
    if (desc->game_dir_fd >= 0) {
        close(desc->game_dir_fd);
    }
    memset(desc, 0, sizeof(*desc));
    desc->proton_dir_fd = -1;
    desc->proton_bin_fd = -1;
    desc->compatdata_fd = -1;
    desc->game_dir_fd = -1;
}

/*
 * Contract: kira_steam_build_launch_desc
 *   requires:   game, proton_path, compatdata_root, out_desc != NULL.
 *   ensures:    resolves launch paths, populates execve-ready argv/envp arrays,
 *               and pins proton_dir_fd, proton_bin_fd, compatdata_fd, and
 *               game_dir_fd using openat2(RESOLVE_NO_SYMLINKS) (fail-closed on
 *               symlinks or invalid file types).
 *   terminates: bounded by KIRA_STEAM_MAX_PATH and 4 open/fstat sequences.
 *   effects:    allocates temporary scratch via kira_huge_alloc; opens FDs and
 *               mutates *out_desc (closes all FDs on failure).
 */
int kira_steam_build_launch_desc(const kira_steam_game_t *game,
                                 const char *proton_path,
                                 const char *compatdata_root,
                                 kira_steam_launch_desc_t *out_desc) {
    if (game == NULL || proton_path == NULL || compatdata_root == NULL || out_desc == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }

    memset(out_desc, 0, sizeof(*out_desc));
    out_desc->proton_dir_fd = -1;
    out_desc->proton_bin_fd = -1;
    out_desc->compatdata_fd = -1;
    out_desc->game_dir_fd = -1;

    kira_huge_buf_t scratch_buf = { 0 };
    if (!kira_huge_alloc(sizeof(kira_steam_launch_scratch_t), false, &scratch_buf) ||
        !kira_huge_truss_buf_valid(&scratch_buf, sizeof(kira_steam_launch_scratch_t))) {
        kira_huge_free(&scratch_buf);
        return KIRA_STEAM_ERR_NOMEM;
    }
    kira_steam_launch_scratch_t *sc = (kira_steam_launch_scratch_t *)scratch_buf.ptr;

    int rc = kira_steam_resolve_launch_paths(game, proton_path, compatdata_root, sc);
    if (rc != KIRA_STEAM_OK) {
        kira_huge_free(&scratch_buf);
        return rc;
    }

    int n = snprintf(out_desc->proton_bin, sizeof(out_desc->proton_bin), "%s", sc->raw_proton_bin);
    if (n < 0 || (size_t)n >= sizeof(out_desc->proton_bin)) {
        kira_huge_free(&scratch_buf);
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    n = snprintf(out_desc->game_target, sizeof(out_desc->game_target), "%s", sc->raw_target);
    if (n < 0 || (size_t)n >= sizeof(out_desc->game_target)) {
        kira_huge_free(&scratch_buf);
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    n = snprintf(out_desc->env_compat_data, sizeof(out_desc->env_compat_data),
                 "STEAM_COMPAT_DATA_PATH=%s", sc->raw_compat_data);
    if (n < 0 || (size_t)n >= sizeof(out_desc->env_compat_data)) {
        kira_huge_free(&scratch_buf);
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    n = snprintf(out_desc->env_client_install, sizeof(out_desc->env_client_install),
                 "STEAM_COMPAT_CLIENT_INSTALL_PATH=%s", sc->raw_client_path);
    if (n < 0 || (size_t)n >= sizeof(out_desc->env_client_install)) {
        kira_huge_free(&scratch_buf);
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    /* 1. Pin Proton directory & binary with openat2(RESOLVE_NO_SYMLINKS) */
    rc = kira_steam_openat2_nosym(AT_FDCWD, sc->proton_dir, O_RDONLY | O_DIRECTORY, 0U,
                                  &out_desc->proton_dir_fd);
    if (rc != KIRA_STEAM_OK) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return rc;
    }
    struct stat st;
    if (fstat(out_desc->proton_dir_fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return KIRA_STEAM_ERR_UNSAFE;
    }

    rc = kira_steam_openat2_nosym(out_desc->proton_dir_fd, "proton", O_RDONLY, 0U,
                                  &out_desc->proton_bin_fd);
    if (rc != KIRA_STEAM_OK) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return rc;
    }
    if (fstat(out_desc->proton_bin_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return KIRA_STEAM_ERR_UNSAFE;
    }

    /* 2. Pin compatdata/<appid> directory beneath compatdata_root */
    int compat_root_fd = -1;
    rc = kira_steam_openat2_nosym(AT_FDCWD, sc->clean_compat, O_RDONLY | O_DIRECTORY, 0U,
                                  &compat_root_fd);
    if (rc != KIRA_STEAM_OK) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return rc;
    }
    char appid_rel[32];
    n = snprintf(appid_rel, sizeof(appid_rel), "%u", game->appid);
    if (n <= 0 || (size_t)n >= sizeof(appid_rel)) {
        close(compat_root_fd);
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    rc = kira_steam_openat2_nosym(compat_root_fd, appid_rel, O_RDONLY | O_DIRECTORY, 0U,
                                  &out_desc->compatdata_fd);
    close(compat_root_fd);
    if (rc != KIRA_STEAM_OK) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return rc;
    }
    if (fstat(out_desc->compatdata_fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return KIRA_STEAM_ERR_UNSAFE;
    }

    /* 3. Pin game install directory with RESOLVE_NO_SYMLINKS */
    if (sc->clean_steamapps[0] != '\0') {
        int steamapps_fd = -1;
        rc = kira_steam_openat2_nosym(AT_FDCWD, sc->clean_steamapps, O_RDONLY | O_DIRECTORY, 0U,
                                      &steamapps_fd);
        if (rc != KIRA_STEAM_OK) {
            kira_huge_free(&scratch_buf);
            kira_steam_launch_desc_close(out_desc);
            return rc;
        }
        int common_fd = -1;
        rc = kira_steam_openat2_nosym(steamapps_fd, "common", O_RDONLY | O_DIRECTORY, 0U,
                                      &common_fd);
        close(steamapps_fd);
        if (rc != KIRA_STEAM_OK) {
            kira_huge_free(&scratch_buf);
            kira_steam_launch_desc_close(out_desc);
            return rc;
        }
        rc = kira_steam_openat2_nosym(common_fd, game->installdir, O_RDONLY | O_DIRECTORY, 0U,
                                      &out_desc->game_dir_fd);
        close(common_fd);
    } else {
        rc = kira_steam_openat2_nosym(AT_FDCWD, sc->raw_target, O_RDONLY | O_DIRECTORY, 0U,
                                      &out_desc->game_dir_fd);
    }
    kira_huge_free(&scratch_buf);

    if (rc != KIRA_STEAM_OK) {
        kira_steam_launch_desc_close(out_desc);
        return rc;
    }
    if (fstat(out_desc->game_dir_fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        kira_steam_launch_desc_close(out_desc);
        return KIRA_STEAM_ERR_UNSAFE;
    }

    out_desc->argv[0] = out_desc->proton_bin;
    out_desc->argv[1] = "run";
    out_desc->argv[2] = out_desc->game_target;
    out_desc->argv[3] = NULL;

    out_desc->envp[0] = out_desc->env_compat_data;
    out_desc->envp[1] = out_desc->env_client_install;
    out_desc->envp[2] = NULL;

    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_resolve_compat_verdict
 *   requires:   out != NULL; ac is a valid kira_anticheat_t enumerator.
 *   ensures:    populates deterministic Proton/anticheat compatibility verdict
 *               with fail-closed launchable=0 for KIRA_AC_KERNEL_ONLY or missing
 *               Linux anticheat runtime.
 *   terminates: constant time.
 *   effects:    writes *out only.
 */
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

/*
 * Contract: kira_steam_compat_selftest
 *   requires:   none.
 *   ensures:    verifies HugePage advise, shrunk launch_cmd, structured argv/envp,
 *               openat2(RESOLVE_NO_SYMLINKS) FD pinning, and symlink rejection.
 *   terminates: bounded by temp directory creation, checks, and cleanup.
 *   effects:    creates and removes temporary files/dirs under /tmp.
 */
int kira_steam_compat_selftest(void) {
    if (!kira_huge_selftest()) {
        return KIRA_STEAM_ERR_IO;
    }

    char tmpl[] = "/tmp/kira_steam_st_XXXXXX";
    char *root = mkdtemp(tmpl);
    if (root == NULL) {
        return KIRA_STEAM_ERR_IO;
    }

    int result = KIRA_STEAM_ERR_IO;
    char proton_dir[256];
    char proton_bin[256];
    char proton_evil[256];
    char steamapps[256];
    char common_dir[256];
    char game_dir[256];
    char sym_game_dir[256];
    char compat_dir[256];
    char app_compat[256];
    char sym_compat[256];

    if (snprintf(proton_dir, sizeof(proton_dir), "%s/proton_dir", root) >= (int)sizeof(proton_dir) ||
        snprintf(proton_bin, sizeof(proton_bin), "%s/proton", proton_dir) >= (int)sizeof(proton_bin) ||
        snprintf(proton_evil, sizeof(proton_evil), "%s/evil_proton", root) >= (int)sizeof(proton_evil) ||
        snprintf(steamapps, sizeof(steamapps), "%s/steamapps", root) >= (int)sizeof(steamapps) ||
        snprintf(common_dir, sizeof(common_dir), "%s/common", steamapps) >= (int)sizeof(common_dir) ||
        snprintf(game_dir, sizeof(game_dir), "%s/TestGame", common_dir) >= (int)sizeof(game_dir) ||
        snprintf(sym_game_dir, sizeof(sym_game_dir), "%s/SymGame", common_dir) >= (int)sizeof(sym_game_dir) ||
        snprintf(compat_dir, sizeof(compat_dir), "%s/compatdata", steamapps) >= (int)sizeof(compat_dir) ||
        snprintf(app_compat, sizeof(app_compat), "%s/620", compat_dir) >= (int)sizeof(app_compat) ||
        snprintf(sym_compat, sizeof(sym_compat), "%s/621", compat_dir) >= (int)sizeof(sym_compat)) {
        rmdir(root);
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    if (mkdir(proton_dir, 0755) != 0 ||
        mkdir(steamapps, 0755) != 0 ||
        mkdir(common_dir, 0755) != 0 ||
        mkdir(game_dir, 0755) != 0 ||
        mkdir(compat_dir, 0755) != 0 ||
        mkdir(app_compat, 0700) != 0) {
        goto cleanup;
    }

    {
        FILE *fp = fopen(proton_bin, "wb");
        if (fp == NULL) {
            goto cleanup;
        }
        (void)fwrite("#!/bin/sh\n", 1U, 10U, fp);
        (void)fclose(fp);

        fp = fopen(proton_evil, "wb");
        if (fp == NULL) {
            goto cleanup;
        }
        (void)fwrite("#!/bin/sh\n", 1U, 10U, fp);
        (void)fclose(fp);
    }

    if (symlink(game_dir, sym_game_dir) != 0 ||
        symlink(app_compat, sym_compat) != 0) {
        goto cleanup;
    }

    kira_steam_game_t g;
    memset(&g, 0, sizeof(g));
    g.appid = 620U;
    kira_steam_copy_str(g.name, sizeof(g.name), "Portal 2");
    kira_steam_copy_str(g.installdir, sizeof(g.installdir), "TestGame");
    kira_steam_copy_str(g.steamapps_dir, sizeof(g.steamapps_dir), steamapps);
    g.state_flags = KIRA_STEAM_STATE_FULLY_INSTALLED;
    g.is_fully_installed = true;

    char cmd[1024];
    if (kira_steam_build_launch_cmd(&g, proton_dir, compat_dir, cmd, sizeof(cmd)) != KIRA_STEAM_OK) {
        result = KIRA_STEAM_ERR_FORMAT;
        goto cleanup;
    }
    if (strstr(cmd, "STEAM_COMPAT_DATA_PATH=") == NULL ||
        strstr(cmd, "STEAM_COMPAT_CLIENT_INSTALL_PATH=") == NULL ||
        strstr(cmd, "\" run \"") == NULL) {
        result = KIRA_STEAM_ERR_FORMAT;
        goto cleanup;
    }

    kira_steam_launch_desc_t desc;
    int rc = kira_steam_build_launch_desc(&g, proton_dir, compat_dir, &desc);
    if (rc != KIRA_STEAM_OK ||
        desc.proton_dir_fd < 0 || desc.proton_bin_fd < 0 ||
        desc.compatdata_fd < 0 || desc.game_dir_fd < 0 ||
        desc.argv[0] != desc.proton_bin ||
        strcmp(desc.argv[1], "run") != 0 ||
        desc.argv[2] != desc.game_target ||
        desc.argv[3] != NULL ||
        desc.envp[0] != desc.env_compat_data ||
        desc.envp[1] != desc.env_client_install ||
        desc.envp[2] != NULL ||
        strncmp(desc.envp[0], "STEAM_COMPAT_DATA_PATH=", 23U) != 0 ||
        strncmp(desc.envp[1], "STEAM_COMPAT_CLIENT_INSTALL_PATH=", 33U) != 0) {
        kira_steam_launch_desc_close(&desc);
        result = KIRA_STEAM_ERR_IO;
        goto cleanup;
    }
    kira_steam_launch_desc_close(&desc);
    if (desc.proton_dir_fd != -1 || desc.proton_bin_fd != -1 ||
        desc.compatdata_fd != -1 || desc.game_dir_fd != -1 ||
        desc.argv[0] != NULL || desc.envp[0] != NULL) {
        result = KIRA_STEAM_ERR_IO;
        goto cleanup;
    }

    /* Symlinked game installdir must be rejected by openat2(RESOLVE_NO_SYMLINKS) */
    kira_steam_copy_str(g.installdir, sizeof(g.installdir), "SymGame");
    if (kira_steam_build_launch_desc(&g, proton_dir, compat_dir, &desc) != KIRA_STEAM_ERR_UNSAFE) {
        kira_steam_launch_desc_close(&desc);
        result = KIRA_STEAM_ERR_UNSAFE;
        goto cleanup;
    }
    kira_steam_copy_str(g.installdir, sizeof(g.installdir), "TestGame");

    /* Symlinked compatdata/<appid> must be rejected */
    g.appid = 621U;
    if (kira_steam_build_launch_desc(&g, proton_dir, compat_dir, &desc) != KIRA_STEAM_ERR_UNSAFE) {
        kira_steam_launch_desc_close(&desc);
        result = KIRA_STEAM_ERR_UNSAFE;
        goto cleanup;
    }
    g.appid = 620U;

    /* Symlinked proton binary must be rejected */
    if (unlink(proton_bin) != 0 || symlink(proton_evil, proton_bin) != 0) {
        goto cleanup;
    }
    if (kira_steam_build_launch_desc(&g, proton_dir, compat_dir, &desc) != KIRA_STEAM_ERR_UNSAFE) {
        kira_steam_launch_desc_close(&desc);
        result = KIRA_STEAM_ERR_UNSAFE;
        goto cleanup;
    }

    result = KIRA_STEAM_OK;

cleanup:
    (void)unlink(proton_bin);
    (void)unlink(proton_evil);
    (void)unlink(sym_game_dir);
    (void)unlink(sym_compat);
    (void)rmdir(app_compat);
    (void)rmdir(compat_dir);
    (void)rmdir(game_dir);
    (void)rmdir(common_dir);
    (void)rmdir(steamapps);
    (void)rmdir(proton_dir);
    (void)rmdir(root);
    return result;
}

/* -------------------------------------------------------------------------
 * Layer-3 0-Float INT8 Proton Launch & Thermal/Sync Guard
 * ------------------------------------------------------------------------- */

#define KIRA_STEAM_TEMP_MIN_MC    (-50000)
#define KIRA_STEAM_TEMP_MAX_MC    200000
#define KIRA_STEAM_TEMP_CUTOFF_MC 92000

/*
 * Contract: kira_steam_score_launch_guard_i8
 *   requires:   verdict != NULL.
 *   ensures:    computes 0-float INT8 Q7 launch risk score in [0, 127]
 *               (0 = hardened & ready, >= 64 = degraded/throttled, 127 = fail-closed block).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int8_t kira_steam_score_launch_guard_i8(const kira_compat_verdict_t *verdict,
                                        int32_t temp_mc,
                                        bool prefix_hardened,
                                        bool has_futex_waitv) {
    if (verdict == NULL || verdict->launchable == 0 || !prefix_hardened ||
        temp_mc < KIRA_STEAM_TEMP_MIN_MC || temp_mc > KIRA_STEAM_TEMP_MAX_MC ||
        temp_mc >= KIRA_STEAM_TEMP_CUTOFF_MC) {
        return (int8_t)127;
    }

    int32_t score = 0;
    if (verdict->needs_ntsync == 0) {
        score += has_futex_waitv ? 8 : 24;
    }
    if (temp_mc >= 75000) {
        score += ((temp_mc - 75000) * 56) / (KIRA_STEAM_TEMP_CUTOFF_MC - 75000);
    }

    if (score < 0) {
        return (int8_t)0;
    }
    if (score > 127) {
        return (int8_t)127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_steam_l3_guard_selftest
 *   requires:   none.
 *   ensures:    verifies 0-float INT8 Proton launch guard fail-closed and ramp behavior (0 = pass).
 *   terminates: O(1).
 *   effects:    none.
 */
int kira_steam_l3_guard_selftest(void) {
    kira_compat_verdict_t v_ok = { 1, 1, KIRA_STEAM_EEVDF_SLICE_NS, "ok" };
    kira_compat_verdict_t v_blk = { 0, 0, KIRA_STEAM_EEVDF_SLICE_NS, "blocked" };

    if (kira_steam_score_launch_guard_i8(NULL, 60000, true, true) != 127) {
        return -1;
    }
    if (kira_steam_score_launch_guard_i8(&v_blk, 60000, true, true) != 127) {
        return -2;
    }
    if (kira_steam_score_launch_guard_i8(&v_ok, 60000, false, true) != 127) {
        return -3;
    }
    if (kira_steam_score_launch_guard_i8(&v_ok, 92000, true, true) != 127) {
        return -4;
    }
    if (kira_steam_score_launch_guard_i8(&v_ok, 60000, true, true) != 0) {
        return -5;
    }
    if (kira_steam_score_launch_guard_i8(&v_ok, 88000, true, false) < 40) {
        return -6;
    }
    return 0;
}
