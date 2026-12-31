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
#include "kira_vdf.h"

_Static_assert(sizeof(kira_steam_library_arena_t) <= 64U,
               "kira_steam_library_arena_t must remain <= 64 bytes");
_Static_assert(sizeof(kira_steam_game_t) <= 2048U,
               "kira_steam_game_t must remain <= 2 KiB");
_Static_assert(sizeof(kira_steam_launch_desc_t) <= 4096U,
               "kira_steam_launch_desc_t must remain <= 4 KiB");
_Static_assert(sizeof(kira_vdf_library_list_t) > 32768U,
               "kira_vdf_library_list_t exceeds safe stack budget; use arena");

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
#include <sys/ioctl.h>
#include <sys/syscall.h>
#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define KIRA_STEAM_HAS_LINUX_OPENAT2_H 1
#endif
#if __has_include(<linux/ntsync.h>)
#include <linux/ntsync.h>
#define KIRA_STEAM_HAS_LINUX_NTSYNC_H 1
#endif
#endif
#ifndef RESOLVE_NO_XDEV
#define RESOLVE_NO_XDEV 0x01ULL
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

#if defined(KIRA_STEAM_HAS_LINUX_NTSYNC_H)
typedef struct ntsync_sem_args  kira_ntsync_sem_args_t;
typedef struct ntsync_wait_args kira_ntsync_wait_args_t;
#define KIRA_NTSYNC_IOC_CREATE_SEM NTSYNC_IOC_CREATE_SEM
#define KIRA_NTSYNC_IOC_WAIT_ANY   NTSYNC_IOC_WAIT_ANY
#define KIRA_NTSYNC_IOC_WAIT_ALL   NTSYNC_IOC_WAIT_ALL
#else
/* Fallback Linux /dev/ntsync UAPI definitions when <linux/ntsync.h> is absent */
typedef struct kira_ntsync_sem_args {
    uint32_t count;
    uint32_t max;
} kira_ntsync_sem_args_t;

typedef struct kira_ntsync_wait_args {
    uint64_t timeout;
    uint64_t objs;
    uint32_t count;
    uint32_t index;
    uint32_t flags;
    uint32_t pad;
    uint64_t owner;
    uint64_t alert;
} kira_ntsync_wait_args_t;

#define KIRA_NTSYNC_IOC_CREATE_SEM _IOW('N', 0x80, kira_ntsync_sem_args_t)
#define KIRA_NTSYNC_IOC_WAIT_ANY   _IOWR('N', 0x82, kira_ntsync_wait_args_t)
#define KIRA_NTSYNC_IOC_WAIT_ALL   _IOWR('N', 0x83, kira_ntsync_wait_args_t)
#endif

#define KIRA_NTSYNC_MAX_WAIT_OBJS 64U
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
 *   terminates: bounded by dst_sz.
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
    size_t len = strnlen(src, dst_sz - 1U);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/*
 * Contract: kira_steam_trim_trailing_slashes
 *   requires:   src != NULL, dst != NULL, dst_sz > 0.
 *   ensures:    strips trailing '/' characters (preserving "/" for root) and
 *               rejects truncation with KIRA_STEAM_ERR_BUFSIZE.
 *   terminates: bounded by dst_sz.
 *   effects:    mutates dst[0..dst_sz).
 */
static int kira_steam_trim_trailing_slashes(const char *src, char *dst, size_t dst_sz) {
    if (src == NULL || dst == NULL || dst_sz == 0U) {
        return KIRA_STEAM_ERR_ARGS;
    }
    size_t len = strnlen(src, dst_sz);
    if (len >= dst_sz) {
        dst[0] = '\0';
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    while (len > 1U && src[len - 1U] == '/') {
        len--;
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
 * Contract: kira_steam_is_reserved_dos_name
 *   requires:   seg != NULL.
 *   ensures:    returns true iff seg[0..seg_len) has a base stem (before the
 *               first '.') matching an MS-DOS reserved device name (CON, PRN,
 *               AUX, NUL, COM1..COM9, LPT1..LPT9) ASCII case-insensitively.
 *   terminates: O(seg_len).
 *   effects:    none (pure read-only predicate).
 */
static bool kira_steam_is_reserved_dos_name(const char *seg, size_t seg_len) {
    size_t base_len = 0U;
    while (base_len < seg_len && seg[base_len] != '.') {
        base_len++;
    }
    if (base_len == 3U) {
        char c0 = (char)toupper((unsigned char)seg[0]);
        char c1 = (char)toupper((unsigned char)seg[1]);
        char c2 = (char)toupper((unsigned char)seg[2]);
        if ((c0 == 'C' && c1 == 'O' && c2 == 'N') ||
            (c0 == 'P' && c1 == 'R' && c2 == 'N') ||
            (c0 == 'A' && c1 == 'U' && c2 == 'X') ||
            (c0 == 'N' && c1 == 'U' && c2 == 'L')) {
            return true;
        }
    } else if (base_len == 4U) {
        char c0 = (char)toupper((unsigned char)seg[0]);
        char c1 = (char)toupper((unsigned char)seg[1]);
        char c2 = (char)toupper((unsigned char)seg[2]);
        char c3 = seg[3];
        if (c3 >= '1' && c3 <= '9') {
            if ((c0 == 'C' && c1 == 'O' && c2 == 'M') ||
                (c0 == 'L' && c1 == 'P' && c2 == 'T')) {
                return true;
            }
        }
    }
    return false;
}

/*
 * Contract: kira_nt_resolve_beneath
 *   requires:   input_path != NULL && out_trace_hash != NULL;
 *               if out_norm != NULL then out_norm_sz > 0.
 *   ensures:    iteratively resolves input_path mirroring ObpLookupObjectName
 *               and RESOLVE_BENEATH: strips a single leading "\??\" or "\\?\"
 *               prefix, normalizes '\' to '/', rejects control/non-ASCII/ADS
 *               bytes, rejects reserved DOS device names (CON/PRN/AUX/NUL/
 *               COM1-9/LPT1-9) before extension/ADS, enforces bounded
 *               reparse_budget, rejects '..' escape past root depth, and
 *               records a deterministic 0-float FNV-1a 64-bit step-trace hash.
 *   terminates: bounded by strlen(input_path) and reparse_budget.
 *   effects:    mutates *out_trace_hash and optionally out_norm[0..out_norm_sz).
 */
static int kira_nt_resolve_beneath(const char *input_path,
                                   uint32_t reparse_budget,
                                   uint32_t reparse_hops,
                                   char *out_norm,
                                   size_t out_norm_sz,
                                   uint64_t *out_trace_hash) {
    if (input_path == NULL || out_trace_hash == NULL ||
        (out_norm != NULL && out_norm_sz == 0U)) {
        return KIRA_STEAM_ERR_ARGS;
    }
    *out_trace_hash = 0ULL;
    if (out_norm != NULL) {
        out_norm[0] = '\0';
    }
    if (input_path[0] == '\0' || reparse_hops > reparse_budget) {
        return KIRA_STEAM_ERR_UNSAFE;
    }

    const uint64_t fnv_prime = 1099511628211ULL;
    uint64_t hash = 14695981039346656037ULL;
    const char *p = input_path;

    if (strncmp(p, "\\??\\", 4U) == 0 || strncmp(p, "\\\\?\\", 4U) == 0) {
        p += 4U;
        hash = (hash ^ 0x50U) * fnv_prime;
    }
    for (uint32_t r = 0U; r < reparse_hops; r++) {
        hash = (hash ^ 0x52U) * fnv_prime;
    }
    while (*p == '/' || *p == '\\') {
        p++;
    }
    if (*p == '\0') {
        return KIRA_STEAM_ERR_UNSAFE;
    }

    size_t depth = 0U;
    size_t out_len = 0U;

    while (*p != '\0') {
        const char *seg_start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c >= 0x7FU || c == ':') {
                return KIRA_STEAM_ERR_UNSAFE;
            }
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        while (*p == '/' || *p == '\\') {
            p++;
        }
        if (seg_len == 0U) {
            continue;
        }
        if (seg_len == 1U && seg_start[0] == '.') {
            hash = (hash ^ 0x2EU) * fnv_prime;
            continue;
        }
        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            if (depth == 0U) {
                return KIRA_STEAM_ERR_UNSAFE;
            }
            depth--;
            if (out_norm != NULL) {
                while (out_len > 0U && out_norm[out_len - 1U] != '/') {
                    out_len--;
                }
                if (out_len > 0U && out_norm[out_len - 1U] == '/') {
                    out_len--;
                }
                out_norm[out_len] = '\0';
            }
            hash = (hash ^ 0x2FU) * fnv_prime;
            continue;
        }
        if (seg_start[seg_len - 1U] == ' ' || seg_start[seg_len - 1U] == '.' ||
            kira_steam_is_reserved_dos_name(seg_start, seg_len)) {
            return KIRA_STEAM_ERR_UNSAFE;
        }
        if (out_norm != NULL) {
            size_t need_slash = (out_len > 0U) ? 1U : 0U;
            if (seg_len > out_norm_sz - 1U ||
                need_slash > out_norm_sz - 1U - seg_len ||
                out_len > out_norm_sz - 1U - seg_len - need_slash) {
                out_norm[0] = '\0';
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            if (need_slash != 0U) {
                out_norm[out_len++] = '/';
            }
            memcpy(out_norm + out_len, seg_start, seg_len);
            out_len += seg_len;
            out_norm[out_len] = '\0';
        }
        hash = (hash ^ 0x43U) * fnv_prime;
        for (size_t i = 0U; i < seg_len; i++) {
            hash = (hash ^ (unsigned char)seg_start[i]) * fnv_prime;
        }
        depth++;
    }

    *out_trace_hash = hash;
    return KIRA_STEAM_OK;
}


/*
 * Contract: kira_steam_is_safe_path
 *   requires:   path may be NULL or a NUL-terminated string.
 *   ensures:    returns true iff path is non-empty, contains only printable
 *               7-bit ASCII excluding '\\' and ':', contains no "." or ".."
 *               traversal segments, no segment ending in ' ' or '.', and no
 *               MS-DOS reserved device name segment.
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure read-only predicate).
 */
static bool kira_steam_is_safe_path(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c >= 0x7FU || c == '\\' || c == ':') {
                return false;
            }
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        if ((seg_len == 1U && seg_start[0] == '.') ||
            (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.')) {
            return false;
        }
        if (seg_start[seg_len - 1U] == ' ' || seg_start[seg_len - 1U] == '.') {
            return false;
        }
        if (kira_steam_is_reserved_dos_name(seg_start, seg_len)) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_steam_is_safe_installdir
 *   requires:   dir may be NULL or a NUL-terminated string.
 *   ensures:    returns true iff dir is a relative, traversal-free directory
 *               name with no leading '/', no '\\' or ':', no "." or ".."
 *               segments, no segment ending in '.' or ' ', no MS-DOS reserved
 *               device names, and no control or non-ASCII bytes.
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
 * Contract: kira_steam_openat_nosym_traverse
 *   requires:   path != NULL && path[0] != '\0' && out_fd != NULL;
 *               dirfd >= 0 or dirfd == AT_FDCWD.
 *   ensures:    performs strict component-by-component openat(..., O_NOFOLLOW |
 *               O_CLOEXEC) traversal, rejecting '..' segments, absolute paths
 *               when dirfd != AT_FDCWD, /proc magiclinks, NT/DOS lexical
 *               hazards, symlinks on any intermediate or final path component
 *               (including trailing '/'), and bind-mount/cross-device crossings
 *               (st_dev invariance against dirfd / starting root, errno = EXDEV).
 *   terminates: bounded by min(strlen(path), KIRA_STEAM_TARGET_MAX) components.
 *   effects:    opens kernel file descriptor stored in *out_fd on success.
 */
static int kira_steam_openat_nosym_traverse(int dirfd,
                                            const char *path,
                                            int flags,
                                            int *out_fd) {
    if (path == NULL || path[0] == '\0' || out_fd == NULL ||
        (dirfd < 0 && dirfd != AT_FDCWD)) {
        return KIRA_STEAM_ERR_ARGS;
    }
    *out_fd = -1;

    size_t path_len = strnlen(path, KIRA_STEAM_TARGET_MAX);
    if (path_len >= KIRA_STEAM_TARGET_MAX) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    if (dirfd != AT_FDCWD && path[0] == '/') {
        return KIRA_STEAM_ERR_UNSAFE;
    }
    const char *proc_check = path;
    while (*proc_check == '/') {
        proc_check++;
    }
    if (!kira_steam_is_safe_path(path) ||
        (path[0] == '/' &&
         strncmp(proc_check, "proc", 4U) == 0 &&
         (proc_check[4] == '/' || proc_check[4] == '\0'))) {
        return KIRA_STEAM_ERR_UNSAFE;
    }

    bool trailing_slash = (path_len > 1U && path[path_len - 1U] == '/');
    bool enforce_xdev = (dirfd != AT_FDCWD || path[0] != '/');
    int cur_fd = -1;

    if (path[0] == '/') {
        do {
            cur_fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        } while (cur_fd < 0 && errno == EINTR);
    } else if (dirfd == AT_FDCWD) {
        do {
            cur_fd = open(".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        } while (cur_fd < 0 && errno == EINTR);
    } else {
        do {
            cur_fd = fcntl(dirfd, F_DUPFD_CLOEXEC, 0);
        } while (cur_fd < 0 && errno == EINTR);
    }
    if (cur_fd < 0) {
        if (errno == ELOOP || errno == ENOTDIR) {
            return KIRA_STEAM_ERR_UNSAFE;
        }
        return KIRA_STEAM_ERR_IO;
    }

    struct stat root_st;
    if (enforce_xdev && fstat(cur_fd, &root_st) != 0) {
        close(cur_fd);
        return KIRA_STEAM_ERR_IO;
    }

    const char *p = path;
    while (*p == '/') {
        p++;
    }
    if (*p == '\0') {
        if ((flags & O_ACCMODE) != O_RDONLY) {
            close(cur_fd);
            return KIRA_STEAM_ERR_UNSAFE;
        }
        *out_fd = cur_fd;
        return KIRA_STEAM_OK;
    }

    char comp[256];
    while (*p != '\0') {
        const char *seg_end = p;
        while (*seg_end != '\0' && *seg_end != '/') {
            seg_end++;
        }
        size_t seg_len = (size_t)(seg_end - p);
        if (seg_len == 0U) {
            p = seg_end + 1;
            continue;
        }
        if (seg_len >= sizeof(comp)) {
            close(cur_fd);
            return KIRA_STEAM_ERR_BUFSIZE;
        }
        memcpy(comp, p, seg_len);
        comp[seg_len] = '\0';

        if (strcmp(comp, "..") == 0) {
            close(cur_fd);
            return KIRA_STEAM_ERR_UNSAFE;
        }

        const char *next = seg_end;
        while (*next == '/') {
            next++;
        }
        bool is_last = (*next == '\0');

        if (strcmp(comp, ".") == 0) {
            if (is_last) {
                if ((flags & O_ACCMODE) != O_RDONLY) {
                    close(cur_fd);
                    return KIRA_STEAM_ERR_UNSAFE;
                }
                *out_fd = cur_fd;
                return KIRA_STEAM_OK;
            }
            p = next;
            continue;
        }

        if (!is_last) {
            int next_fd;
            do {
                next_fd = openat(cur_fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            } while (next_fd < 0 && errno == EINTR);
            close(cur_fd);
            if (next_fd < 0) {
                if (errno == ELOOP || errno == EXDEV || errno == ENOTDIR) {
                    return KIRA_STEAM_ERR_UNSAFE;
                }
                return KIRA_STEAM_ERR_IO;
            }
            if (enforce_xdev) {
                struct stat step_st;
                if (fstat(next_fd, &step_st) != 0) {
                    close(next_fd);
                    return KIRA_STEAM_ERR_IO;
                }
                if (step_st.st_dev != root_st.st_dev) {
                    close(next_fd);
                    errno = EXDEV;
                    return KIRA_STEAM_ERR_UNSAFE;
                }
            }
            cur_fd = next_fd;
            p = next;
        } else {
            int open_flags = flags | O_NOFOLLOW | O_CLOEXEC;
            if (trailing_slash) {
                open_flags |= O_DIRECTORY;
            }
            int final_fd;
            do {
                final_fd = openat(cur_fd, comp, open_flags);
            } while (final_fd < 0 && errno == EINTR);
            close(cur_fd);
            if (final_fd < 0) {
                if (errno == ELOOP || errno == EXDEV || errno == ENOTDIR) {
                    return KIRA_STEAM_ERR_UNSAFE;
                }
                return KIRA_STEAM_ERR_IO;
            }
            if (enforce_xdev) {
                struct stat final_st;
                if (fstat(final_fd, &final_st) != 0) {
                    close(final_fd);
                    return KIRA_STEAM_ERR_IO;
                }
                if (final_st.st_dev != root_st.st_dev) {
                    close(final_fd);
                    errno = EXDEV;
                    return KIRA_STEAM_ERR_UNSAFE;
                }
            }
            *out_fd = final_fd;
            return KIRA_STEAM_OK;
        }
    }

    close(cur_fd);
    return KIRA_STEAM_ERR_UNSAFE;
}

/*
 * Contract: kira_steam_openat2_nosym
 *   requires:   path != NULL && out_fd != NULL; dirfd >= 0 or dirfd == AT_FDCWD.
 *   ensures:    rejects '..' traversal, control/non-ASCII/backslash/colon bytes,
 *               NT/DOS lexical hazards, /proc magiclinks, and absolute paths
 *               when dirfd != AT_FDCWD; opens path via SYS_openat2 with
 *               RESOLVE_NO_SYMLINKS and RESOLVE_NO_MAGICLINKS (plus
 *               RESOLVE_BENEATH | RESOLVE_NO_XDEV when dirfd != AT_FDCWD, or
 *               RESOLVE_NO_XDEV for relative paths); on ENOSYS/non-Linux,
 *               enforces strict component-by-component O_NOFOLLOW | O_CLOEXEC
 *               traversal with st_dev invariance via
 *               kira_steam_openat_nosym_traverse; maps symlink/xdev/traversal
 *               errors to KIRA_STEAM_ERR_UNSAFE.
 *   terminates: O(1) syscall or bounded component traversal with EINTR retry.
 *   effects:    opens kernel file descriptor stored in *out_fd on success.
 */
static int kira_steam_openat2_nosym(int dirfd,
                                    const char *path,
                                    int flags,
                                    uint64_t resolve_flags,
                                    int *out_fd) {
    if (path == NULL || path[0] == '\0' || out_fd == NULL ||
        (dirfd < 0 && dirfd != AT_FDCWD)) {
        return KIRA_STEAM_ERR_ARGS;
    }
    *out_fd = -1;

    if (strnlen(path, KIRA_STEAM_TARGET_MAX) >= KIRA_STEAM_TARGET_MAX) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    const char *proc_check = path;
    while (*proc_check == '/') {
        proc_check++;
    }
    if ((dirfd != AT_FDCWD && path[0] == '/') ||
        !kira_steam_is_safe_path(path) ||
        (path[0] == '/' &&
         strncmp(proc_check, "proc", 4U) == 0 &&
         (proc_check[4] == '/' || proc_check[4] == '\0'))) {
        return KIRA_STEAM_ERR_UNSAFE;
    }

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
        how.resolve |= RESOLVE_BENEATH | RESOLVE_NO_XDEV;
    } else if (path[0] != '/') {
        how.resolve |= RESOLVE_NO_XDEV;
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

    return kira_steam_openat_nosym_traverse(dirfd, path, flags, out_fd);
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
    const char *end;
} kira_acf_lexer_t;

/*
 * Contract: kira_acf_skip_ws
 *   requires:   lex != NULL && lex->p != NULL && lex->end != NULL && lex->p <= lex->end.
 *   ensures:    advances lex->p past ASCII whitespace and '//' line comments
 *               without reading at or past lex->end.
 *   terminates: bounded by (lex->end - lex->p).
 *   effects:    advances lex->p only.
 */
static void kira_acf_skip_ws(kira_acf_lexer_t *lex) {
    for (;;) {
        while (lex->p < lex->end &&
               (*lex->p == ' ' || *lex->p == '\t' || *lex->p == '\r' || *lex->p == '\n')) {
            lex->p++;
        }
        if ((size_t)(lex->end - lex->p) >= 2U && lex->p[0] == '/' && lex->p[1] == '/') {
            lex->p += 2;
            while (lex->p < lex->end && *lex->p != '\0' && *lex->p != '\n') {
                lex->p++;
            }
            continue;
        }
        break;
    }
}

/*
 * Contract: kira_acf_next_token
 *   requires:   lex != NULL && lex->p != NULL && lex->end != NULL && lex->p <= lex->end;
 *               if buf_sz > 0 then buf != NULL.
 *   ensures:    advances lex->p by one ACF token within [lex->p, lex->end);
 *               NUL-terminates buf when provided and rejects embedded NUL bytes,
 *               unterminated strings, or oversized tokens.
 *   terminates: bounded by (lex->end - lex->p).
 *   effects:    advances lex->p and writes buf[0..buf_sz).
 */
static kira_acf_tok_t kira_acf_next_token(kira_acf_lexer_t *lex, char *buf, size_t buf_sz) {
    kira_acf_skip_ws(lex);

    if (lex->p >= lex->end) {
        return TOK_EOF;
    }

    char c = *lex->p;
    if (c == '\0') {
        return TOK_ERROR; /* embedded NUL byte */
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
        while (lex->p < lex->end && *lex->p != '\0' && *lex->p != '"') {
            char ch = *lex->p++;
            if (ch == '\\') {
                if (lex->p >= lex->end || *lex->p == '\0') {
                    if (buf != NULL && buf_sz > 0U) {
                        buf[0] = '\0';
                    }
                    return TOK_ERROR;
                }
                char esc = *lex->p++;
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
                if (buf_sz > 1U && out_len < buf_sz - 1U) {
                    buf[out_len++] = ch;
                } else {
                    truncated = true;
                }
            }
        }
        if (lex->p >= lex->end || *lex->p != '"') {
            if (buf != NULL && buf_sz > 0U) {
                buf[0] = '\0';
            }
            return TOK_ERROR; /* unterminated string or embedded NUL */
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
    while (lex->p < lex->end && *lex->p != '\0' &&
           *lex->p != ' ' && *lex->p != '\t' && *lex->p != '\r' && *lex->p != '\n' &&
           *lex->p != '{' && *lex->p != '}' && *lex->p != '"') {
        if ((size_t)(lex->end - lex->p) >= 2U && lex->p[0] == '/' && lex->p[1] == '/') {
            break;
        }
        char ch = *lex->p++;
        if (buf != NULL && buf_sz > 0U) {
            if (buf_sz > 1U && out_len < buf_sz - 1U) {
                buf[out_len++] = ch;
            } else {
                truncated = true;
            }
        }
    }
    if (lex->p < lex->end && *lex->p == '\0') {
        if (buf != NULL && buf_sz > 0U) {
            buf[0] = '\0';
        }
        return TOK_ERROR;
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
 *   requires:   lex != NULL && lex->p != NULL && lex->end != NULL &&
 *               lex->p <= lex->end; depth >= 1.
 *   ensures:    consumes a balanced nested KeyValues block starting after '{'
 *               up to KIRA_STEAM_MAX_DEPTH nesting levels; fails closed with
 *               KIRA_STEAM_ERR_ARGS on invalid lexer bounds, or
 *               KIRA_STEAM_ERR_SYNTAX on depth overflow (depth > KIRA_STEAM_MAX_DEPTH),
 *               truncated/error tokens, or premature EOF.
 *   terminates: bounded by remaining bytes (lex->end - lex->p) and
 *               KIRA_STEAM_MAX_DEPTH (no uint wrap since depth <= 32).
 *   effects:    advances lex->p only.
 */
static int kira_acf_skip_object(kira_acf_lexer_t *lex, unsigned int depth) {
    if (lex == NULL || lex->p == NULL || lex->end == NULL || lex->p > lex->end) {
        return KIRA_STEAM_ERR_ARGS;
    }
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

    if (strnlen(proton_path, KIRA_STEAM_MAX_PATH) >= KIRA_STEAM_MAX_PATH ||
        strnlen(compatdata_root, KIRA_STEAM_MAX_PATH) >= KIRA_STEAM_MAX_PATH ||
        strnlen(game->installdir, sizeof(game->installdir)) >= sizeof(game->installdir) ||
        strnlen(game->steamapps_dir, sizeof(game->steamapps_dir)) >= sizeof(game->steamapps_dir)) {
        return KIRA_STEAM_ERR_BUFSIZE;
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
        if (base_len > (size_t)INT_MAX) {
            return KIRA_STEAM_ERR_BUFSIZE;
        }
        n = snprintf(sc->raw_target, sizeof(sc->raw_target),
                     "%.*s/common/%s", (int)base_len, sc->clean_compat, game->installdir);
    } else {
        n = snprintf(sc->raw_target, sizeof(sc->raw_target), "common/%s", game->installdir);
    }
    if (n < 0 || (size_t)n >= sizeof(sc->raw_target)) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }

    if (!kira_steam_is_safe_path(sc->proton_dir) ||
        !kira_steam_is_safe_path(sc->raw_compat_data) ||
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
 *   ensures:    accepts only canonical non-empty ASCII decimal integers in
 *               [1, UINT32_MAX] with no leading zeros within bounded length
 *               (< 64 bytes); writes *out_appid iff valid and out_appid != NULL.
 *   terminates: bounded by 64 bytes.
 *   effects:    writes *out_appid on success only.
 */
int kira_steam_compat_validate_appid_str(const char *appid_str,
                                         uint32_t *out_appid) {
    if (appid_str == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
    size_t len = strnlen(appid_str, 64U);
    if (len == 0U || len >= 64U || appid_str[0] == '0') {
        return KIRA_STEAM_ERR_FORMAT;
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
 *   ensures:    rejects empty paths, lengths >= KIRA_STEAM_MAX_PATH,
 *               control/non-ASCII/backslash bytes, and '..' segments.
 *   terminates: bounded by KIRA_STEAM_MAX_PATH.
 *   effects:    none (read-only validation).
 */
int kira_steam_compat_validate_prefix_path(const char *prefix_path) {
    if (prefix_path == NULL || prefix_path[0] == '\0') {
        return KIRA_STEAM_ERR_ARGS;
    }
    size_t len = strnlen(prefix_path, KIRA_STEAM_MAX_PATH);
    if (len >= KIRA_STEAM_MAX_PATH) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    if (!kira_steam_is_safe_path(prefix_path)) {
        return KIRA_STEAM_ERR_UNSAFE;
    }
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_compat_prefix_hardened_ok
 *   requires:   prefix_path != NULL.
 *   ensures:    verifies path safety, O_NOFOLLOW-pinned 0700 directory owned by
 *               geteuid(), and absence of dosdevices/z: or pfx/dosdevices/z:
 *               host exposure (with pfx owned by geteuid() when present).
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

    uid_t self_uid = geteuid();
    struct stat st;
    if (fstat(pfx_root_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_mode & 07777U) != 0700U || st.st_uid != self_uid) {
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
        if (S_ISLNK(pfx_st.st_mode) || !S_ISDIR(pfx_st.st_mode) ||
            pfx_st.st_uid != self_uid) {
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
 * Contract: kira_steam_parse_acf_n
 *   requires:   acf_text != NULL and out != NULL.
 *   ensures:    zero-initializes *out; parses AppState fields fail-closed within
 *               acf_text[0..acf_len) with 0 < acf_len <= KIRA_STEAM_MAX_ACF_BYTES,
 *               bounded token buffers, depth <= KIRA_STEAM_MAX_DEPTH,
 *               embedded NUL rejection, strict trailing-EOF check,
 *               duplicate canonical key rejection (ASCII case-insensitive),
 *               strict canonical unsigned decimal integer validation for
 *               appid ([1, UINT32_MAX]), StateFlags ([0, UINT32_MAX]),
 *               SizeOnDisk ([0, UINT64_MAX]), and LastPlayed ([0, UINT64_MAX])
 *               (no signs, whitespace, leading zeros on multi-digit values, or
 *               overflow), control-byte-free name, and safe relative installdir.
 *               On any error, *out is zeroed before returning.
 *   terminates: bounded by acf_len and KIRA_STEAM_MAX_DEPTH.
 *   effects:    writes *out only.
 */
int kira_steam_parse_acf_n(const char *acf_text, size_t acf_len, kira_steam_game_t *out) {
    if (acf_text == NULL || out == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }

    int err_rc = KIRA_STEAM_ERR_SYNTAX;

    memset(out, 0, sizeof(*out));
    if (acf_len == 0U) {
        return KIRA_STEAM_ERR_SYNTAX;
    }
    if (acf_len > KIRA_STEAM_MAX_ACF_BYTES) {
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    if (memchr(acf_text, '\0', acf_len) != NULL) {
        return KIRA_STEAM_ERR_SYNTAX;
    }

    kira_acf_lexer_t lex;
    lex.p = acf_text;
    lex.end = acf_text + acf_len;

    /* Strip optional UTF-8 BOM */
    if ((size_t)(lex.end - lex.p) >= 3U &&
        (unsigned char)lex.p[0] == 0xEFU &&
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

    bool seen_appid = false;
    bool seen_name = false;
    bool seen_installdir = false;
    bool seen_state_flags = false;
    bool seen_size_on_disk = false;
    bool seen_last_played = false;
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
            err_rc = KIRA_STEAM_ERR_BUFSIZE;
            goto fail;
        }
        if (tok != TOK_STRING) {
            err_rc = KIRA_STEAM_ERR_SYNTAX;
            goto fail;
        }

        kira_acf_tok_t vtok = kira_acf_next_token(&lex, val, sizeof(val));
        if (vtok == TOK_LBRACE) {
            int rc = kira_acf_skip_object(&lex, 2U);
            if (rc != KIRA_STEAM_OK) {
                err_rc = rc;
                goto fail;
            }
            continue;
        }
        if (vtok == TOK_TRUNCATED) {
            err_rc = KIRA_STEAM_ERR_BUFSIZE;
            goto fail;
        }
        if (vtok != TOK_STRING) {
            err_rc = KIRA_STEAM_ERR_SYNTAX;
            goto fail;
        }

        if (kira_steam_ascii_strcasecmp(key, "appid") == 0) {
            if (seen_appid) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            seen_appid = true;
            uint32_t appid = 0U;
            int rc = kira_steam_compat_validate_appid_str(val, &appid);
            if (rc != KIRA_STEAM_OK) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            out->appid = appid;
            has_appid = true;
        } else if (kira_steam_ascii_strcasecmp(key, "name") == 0) {
            if (seen_name) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            seen_name = true;
            if (strlen(val) >= sizeof(out->name)) {
                err_rc = KIRA_STEAM_ERR_BUFSIZE;
                goto fail;
            }
            if (!kira_steam_is_safe_display_name(val)) {
                err_rc = KIRA_STEAM_ERR_UNSAFE;
                goto fail;
            }
            kira_steam_copy_str(out->name, sizeof(out->name), val);
            has_name = (out->name[0] != '\0');
        } else if (kira_steam_ascii_strcasecmp(key, "installdir") == 0) {
            if (seen_installdir) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            seen_installdir = true;
            if (strlen(val) >= sizeof(out->installdir)) {
                err_rc = KIRA_STEAM_ERR_BUFSIZE;
                goto fail;
            }
            if (val[0] != '\0' && !kira_steam_is_safe_installdir(val)) {
                err_rc = KIRA_STEAM_ERR_UNSAFE;
                goto fail;
            }
            kira_steam_copy_str(out->installdir, sizeof(out->installdir), val);
            has_installdir = (out->installdir[0] != '\0');
        } else if (kira_steam_ascii_strcasecmp(key, "StateFlags") == 0) {
            if (seen_state_flags) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            seen_state_flags = true;
            if (val[0] == '\0' || (val[0] == '0' && val[1] != '\0')) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            uint32_t flags = 0U;
            int rc = kira_steam_parse_u32(val, &flags);
            if (rc != KIRA_STEAM_OK) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            out->state_flags = flags;
            out->is_fully_installed =
                ((flags & KIRA_STEAM_COMPAT_STATE_FULLY_INSTALLED) != 0U);
        } else if (kira_steam_ascii_strcasecmp(key, "SizeOnDisk") == 0) {
            if (seen_size_on_disk) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            seen_size_on_disk = true;
            if (val[0] == '\0' || (val[0] == '0' && val[1] != '\0')) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            uint64_t sz = 0U;
            int rc = kira_steam_parse_u64(val, &sz);
            if (rc != KIRA_STEAM_OK) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            out->size_on_disk = sz;
        } else if (kira_steam_ascii_strcasecmp(key, "LastPlayed") == 0) {
            if (seen_last_played) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            seen_last_played = true;
            if (val[0] == '\0' || (val[0] == '0' && val[1] != '\0')) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            uint64_t lp = 0U;
            int rc = kira_steam_parse_u64(val, &lp);
            if (rc != KIRA_STEAM_OK) {
                err_rc = KIRA_STEAM_ERR_FORMAT;
                goto fail;
            }
            out->last_played = lp;
        }
    }

    if (kira_acf_next_token(&lex, NULL, 0U) != TOK_EOF) {
        err_rc = KIRA_STEAM_ERR_SYNTAX;
        goto fail;
    }

    if (!has_appid || !has_name || !has_installdir) {
        err_rc = KIRA_STEAM_ERR_FORMAT;
        goto fail;
    }

    return KIRA_STEAM_OK;

fail:
    memset(out, 0, sizeof(*out));
    return err_rc;
}

/*
 * Contract: kira_steam_parse_acf
 *   requires:   acf_text != NULL and out != NULL.
 *   ensures:    bounds NUL-terminated string scan via strnlen to
 *               KIRA_STEAM_MAX_ACF_BYTES and delegates to kira_steam_parse_acf_n.
 *   terminates: bounded by min(strlen(acf_text), KIRA_STEAM_MAX_ACF_BYTES).
 *   effects:    writes *out only.
 */
int kira_steam_parse_acf(const char *acf_text, kira_steam_game_t *out) {
    if (acf_text == NULL || out == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
    size_t len = strnlen(acf_text, KIRA_STEAM_MAX_ACF_BYTES + 1U);
    if (len > KIRA_STEAM_MAX_ACF_BYTES) {
        memset(out, 0, sizeof(*out));
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    return kira_steam_parse_acf_n(acf_text, len, out);
}

/*
 * Contract: kira_steam_is_manifest_filename
 *   requires:   filename may be NULL or a NUL-terminated string.
 *   ensures:    returns true iff filename != NULL, matches
 *               "appmanifest_<appid>.acf" within the bounded prefix/suffix/id
 *               length limit with a valid non-zero uint32_t AppID, and outputs
 *               it when out_appid != NULL.
 *   terminates: bounded O(1) (at most pre_len + suf_len + 32 bytes scanned).
 *   effects:    writes *out_appid on success when non-NULL.
 */
static bool kira_steam_is_manifest_filename(const char *filename, uint32_t *out_appid) {
    static const char prefix[] = "appmanifest_";
    static const char suffix[] = ".acf";
    const size_t pre_len = sizeof(prefix) - 1U;
    const size_t suf_len = sizeof(suffix) - 1U;
    const size_t max_len = pre_len + suf_len + 32U;

    if (filename == NULL) {
        return false;
    }
    size_t len = strnlen(filename, max_len);
    if (len >= max_len || len <= pre_len + suf_len) {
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
 *               files via openat2(RESOLVE_NO_SYMLINKS) into a 2 MiB
 *               MADV_HUGEPAGE-backed kira_huge_alloc_tier arena,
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

    int root_fd = -1;
    int open_rc = kira_steam_openat2_nosym(AT_FDCWD, clean_dir, O_RDONLY | O_DIRECTORY, 0U, &root_fd);
    if (open_rc != KIRA_STEAM_OK || root_fd < 0) {
        return (open_rc != KIRA_STEAM_OK) ? open_rc : KIRA_STEAM_ERR_IO;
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

        int fd = -1;
        if (kira_steam_openat2_nosym(dfd, ent->d_name, O_RDONLY | O_NONBLOCK, 0U, &fd) != KIRA_STEAM_OK ||
            fd < 0) {
            continue;
        }

        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            continue;
        }
        if (st.st_size <= 0 ||
            (uint64_t)st.st_size > (uint64_t)KIRA_STEAM_MAX_ACF_BYTES ||
            (uint64_t)st.st_size > (uint64_t)(SIZE_MAX - 1U)) {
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
        if (kira_steam_parse_acf_n(buf, total, &parsed) == KIRA_STEAM_OK &&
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
            if (dst_sz <= 2U || pos >= dst_sz - 2U) {
                dst[0] = '\0';
                return KIRA_STEAM_ERR_BUFSIZE;
            }
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else {
            if (dst_sz <= 1U || pos >= dst_sz - 1U) {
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
        kira_steam_launch_desc_close(out_desc);
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    n = snprintf(out_desc->game_target, sizeof(out_desc->game_target), "%s", sc->raw_target);
    if (n < 0 || (size_t)n >= sizeof(out_desc->game_target)) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    n = snprintf(out_desc->env_compat_data, sizeof(out_desc->env_compat_data),
                 "STEAM_COMPAT_DATA_PATH=%s", sc->raw_compat_data);
    if (n < 0 || (size_t)n >= sizeof(out_desc->env_compat_data)) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
        return KIRA_STEAM_ERR_BUFSIZE;
    }
    n = snprintf(out_desc->env_client_install, sizeof(out_desc->env_client_install),
                 "STEAM_COMPAT_CLIENT_INSTALL_PATH=%s", sc->raw_client_path);
    if (n < 0 || (size_t)n >= sizeof(out_desc->env_client_install)) {
        kira_huge_free(&scratch_buf);
        kira_steam_launch_desc_close(out_desc);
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
 * Contract: kira_steam_library_arena_alloc
 *   requires:   arena != NULL.
 *   ensures:    zero-initializes *arena and allocates a zeroed
 *               kira_vdf_library_list_t buffer via kira_huge_alloc_tier
 *               (KIRA_HUGE_TIER_64K) so callers avoid 49.51 KiB stack frames.
 *   terminates: O(1) allocation.
 *   effects:    allocates arena memory and mutates *arena.
 */
int kira_steam_library_arena_alloc(kira_steam_library_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
    memset(arena, 0, sizeof(*arena));

    kira_huge_buf_t buf = { 0 };
    if (!kira_huge_alloc_tier(sizeof(kira_vdf_library_list_t),
                              KIRA_HUGE_TIER_64K,
                              true,
                              &buf) ||
        !kira_huge_truss_buf_valid(&buf, sizeof(kira_vdf_library_list_t))) {
        kira_huge_free(&buf);
        return KIRA_STEAM_ERR_NOMEM;
    }

    arena->list_ptr = buf.ptr;
    arena->mapped_len = buf.mapped_len;
    arena->hugepage_hint = buf.hugepage_hint;
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_library_arena_free
 *   requires:   arena may be NULL or a valid kira_steam_library_arena_t pointer.
 *   ensures:    releases arena->list_ptr via kira_huge_free and zeroes *arena.
 *   terminates: O(1).
 *   effects:    releases arena memory and mutates *arena.
 */
void kira_steam_library_arena_free(kira_steam_library_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    if (arena->list_ptr != NULL) {
        kira_huge_buf_t buf;
        buf.ptr = arena->list_ptr;
        buf.mapped_len = arena->mapped_len;
        buf.hugepage_hint = arena->hugepage_hint;
        kira_huge_free(&buf);
    }
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_steam_library_arena_ptr
 *   requires:   arena may be NULL or a valid kira_steam_library_arena_t pointer.
 *   ensures:    returns arena->list_ptr when arena != NULL, else NULL.
 *   terminates: O(1).
 *   effects:    none (pure read-only accessor).
 */
void *kira_steam_library_arena_ptr(const kira_steam_library_arena_t *arena) {
    if (arena == NULL) {
        return NULL;
    }
    return arena->list_ptr;
}

/*
 * Contract: kira_steam_probe_ntsync
 *   requires:   out_has_ntsync != NULL.
 *   ensures:    probes /dev/ntsync with O_NOFOLLOW | O_CLOEXEC and fstat S_ISCHR;
 *               sets *out_has_ntsync = 1 if present and accessible, else 0.
 *               Never hard-fails when /dev/ntsync is absent or unprivileged.
 *   terminates: O(1) (single open/fstat/close).
 *   effects:    mutates *out_has_ntsync.
 */
static int kira_steam_probe_ntsync(int *out_has_ntsync) {
    if (out_has_ntsync == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
    *out_has_ntsync = 0;

#if defined(__linux__)
    int fd = open("/dev/ntsync", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        int err = errno;
        if (err == ENOENT || err == ENODEV || err == ENXIO ||
            err == EACCES || err == EPERM || err == ELOOP ||
            err == ENOTDIR) {
            return KIRA_STEAM_OK;
        }
        return KIRA_STEAM_ERR_IO;
    }

    struct stat st;
    int rc = fstat(fd, &st);
    (void)close(fd);
    if (rc == 0 && S_ISCHR(st.st_mode)) {
        *out_has_ntsync = 1;
    }
#endif
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_ntsync_create_sem
 *   requires:   ntsync_fd >= 0, max > 0, count <= max, out_sem_fd != NULL.
 *   ensures:    issues KIRA_NTSYNC_IOC_CREATE_SEM when supported and stores
 *               returned semaphore fd in *out_sem_fd; sets *out_sem_fd = -1 on
 *               error or unsupported kernel.
 *   terminates: O(1) single ioctl.
 *   effects:    mutates *out_sem_fd; may allocate a kernel ntsync fd.
 */
static int kira_steam_ntsync_create_sem(int ntsync_fd,
                                        uint32_t count,
                                        uint32_t max,
                                        int *out_sem_fd) {
    if (out_sem_fd == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
    *out_sem_fd = -1;
    if (ntsync_fd < 0 || max == 0U || count > max) {
        return KIRA_STEAM_ERR_ARGS;
    }

#if defined(__linux__)
    kira_ntsync_sem_args_t args;
    memset(&args, 0, sizeof(args));
    args.count = count;
    args.max = max;

    int sem_fd = ioctl(ntsync_fd, KIRA_NTSYNC_IOC_CREATE_SEM, &args);
    if (sem_fd < 0) {
        return KIRA_STEAM_ERR_IO;
    }
    *out_sem_fd = sem_fd;
    return KIRA_STEAM_OK;
#else
    (void)ntsync_fd;
    (void)count;
    (void)max;
    return KIRA_STEAM_ERR_IO;
#endif
}

/*
 * Contract: kira_steam_ntsync_wait_any
 *   requires:   ntsync_fd >= 0, objs != NULL, 0 < count <= KIRA_NTSYNC_MAX_WAIT_OBJS,
 *               all objs[i] >= 0, out_index != NULL.
 *   ensures:    issues KIRA_NTSYNC_IOC_WAIT_ANY with stack-local bounded obj
 *               array (<= 256 bytes) and stores signaled index in *out_index.
 *   terminates: O(count) copy + single kernel ioctl.
 *   effects:    mutates *out_index on success.
 */
static int kira_steam_ntsync_wait_any(int ntsync_fd,
                                      const int *objs,
                                      uint32_t count,
                                      uint64_t timeout_ns,
                                      uint32_t *out_index) {
    if (ntsync_fd < 0 || objs == NULL || out_index == NULL ||
        count == 0U || count > KIRA_NTSYNC_MAX_WAIT_OBJS) {
        return KIRA_STEAM_ERR_ARGS;
    }
    *out_index = 0U;

#if defined(__linux__)
    uint32_t obj_ids[KIRA_NTSYNC_MAX_WAIT_OBJS];
    for (uint32_t i = 0U; i < count; i++) {
        if (objs[i] < 0) {
            return KIRA_STEAM_ERR_ARGS;
        }
        obj_ids[i] = (uint32_t)objs[i];
    }

    kira_ntsync_wait_args_t args;
    memset(&args, 0, sizeof(args));
    args.timeout = timeout_ns;
    args.objs = (uint64_t)(uintptr_t)obj_ids;
    args.count = count;

    if (ioctl(ntsync_fd, KIRA_NTSYNC_IOC_WAIT_ANY, &args) < 0) {
        return KIRA_STEAM_ERR_IO;
    }
    *out_index = args.index;
    return KIRA_STEAM_OK;
#else
    (void)timeout_ns;
    return KIRA_STEAM_ERR_IO;
#endif
}

/*
 * Contract: kira_steam_compat_selftest
 *   requires:   none.
 *   ensures:    verifies HugePage advise, bounded ACF parsing, library arena,
 *               shrunk launch_cmd, structured argv/envp, openat2(RESOLVE_NO_SYMLINKS)
 *               FD pinning, strict component-by-component symlink rejection, and
 *               graceful /dev/ntsync probe & wrapper fail-closed validation.
 *   terminates: bounded by temp directory creation, checks, and cleanup.
 *   effects:    creates and removes temporary files/dirs under /tmp.
 */
int kira_steam_compat_selftest(void) {
    if (!kira_huge_selftest()) {
        return KIRA_STEAM_ERR_IO;
    }

    /* Probe /dev/ntsync (graceful fallback when absent) and wrapper arg guards */
    {
        int has_ntsync = -1;
        int dummy_fd = -1;
        uint32_t wait_idx = 0U;
        const int bad_objs[1] = { -1 };
        kira_compat_verdict_t verdict;

        if (kira_steam_probe_ntsync(NULL) != KIRA_STEAM_ERR_ARGS ||
            kira_steam_probe_ntsync(&has_ntsync) != KIRA_STEAM_OK ||
            (has_ntsync != 0 && has_ntsync != 1)) {
            return KIRA_STEAM_ERR_IO;
        }
        if (kira_steam_ntsync_create_sem(-1, 0U, 1U, &dummy_fd) != KIRA_STEAM_ERR_ARGS ||
            kira_steam_ntsync_create_sem(0, 2U, 1U, &dummy_fd) != KIRA_STEAM_ERR_ARGS ||
            kira_steam_ntsync_wait_any(-1, bad_objs, 1U, 0ULL, &wait_idx) != KIRA_STEAM_ERR_ARGS ||
            kira_steam_ntsync_wait_any(0, bad_objs, 1U, 0ULL, &wait_idx) != KIRA_STEAM_ERR_ARGS) {
            return KIRA_STEAM_ERR_ARGS;
        }
        if (kira_steam_resolve_compat_verdict(
                KIRA_AC_NONE, 1, has_ntsync, &verdict) != KIRA_STEAM_OK ||
            verdict.launchable != 1 || verdict.needs_ntsync != has_ntsync) {
            return KIRA_STEAM_ERR_FORMAT;
        }
    }

    kira_steam_game_t g;

    /* Verify bounded ACF parser without trailing NUL and embedded-NUL rejection */
    {
        static const char raw_acf[] =
            "\"AppState\" { \"appid\" \"620\" \"name\" \"Portal 2\" \"installdir\" \"Portal 2\" }XXXX";
        if (kira_steam_parse_acf_n(raw_acf, sizeof(raw_acf) - 5U, &g) != KIRA_STEAM_OK ||
            g.appid != 620U) {
            return KIRA_STEAM_ERR_FORMAT;
        }
        static const char nul_acf[] =
            "\"AppState\" { \"appid\" \"620\"\0 \"name\" \"Portal 2\" \"installdir\" \"Portal 2\" }";
        if (kira_steam_parse_acf_n(nul_acf, sizeof(nul_acf) - 1U, &g) != KIRA_STEAM_ERR_SYNTAX) {
            return KIRA_STEAM_ERR_FORMAT;
        }
        /* Depth overflow beyond KIRA_STEAM_MAX_DEPTH must fail closed */
        char deep_acf[256];
        size_t pos = 0U;
        const char head[] = "\"AppState\" { \"appid\" \"620\" \"name\" \"P\" \"installdir\" \"P\" ";
        memcpy(deep_acf + pos, head, sizeof(head) - 1U);
        pos += sizeof(head) - 1U;
        for (unsigned int d = 0U; d < KIRA_STEAM_MAX_DEPTH; d++) {
            const char open[] = "\"s\"{";
            memcpy(deep_acf + pos, open, sizeof(open) - 1U);
            pos += sizeof(open) - 1U;
        }
        for (unsigned int d = 0U; d < KIRA_STEAM_MAX_DEPTH; d++) {
            deep_acf[pos++] = '}';
        }
        deep_acf[pos++] = '}';
        if (kira_steam_parse_acf_n(deep_acf, pos, &g) != KIRA_STEAM_ERR_SYNTAX ||
            g.appid != 0U) {
            return KIRA_STEAM_ERR_SYNTAX;
        }
        /* Duplicate canonical keys and malformed/overflow integers must fail closed */
        static const char *const bad_acfs[] = {
            "\"AppState\" { \"appid\" \"620\" \"AppID\" \"621\" \"name\" \"P\" \"installdir\" \"P\" }",
            "\"AppState\" { \"appid\" \"620\" \"name\" \"P\" \"installdir\" \"P\" \"StateFlags\" \"4\" \"stateflags\" \"4\" }",
            "\"AppState\" { \"appid\" \"620\" \"name\" \"P\" \"installdir\" \"P\" \"SizeOnDisk\" \"10\" \"SizeOnDisk\" \"20\" }",
            "\"AppState\" { \"appid\" \"620\" \"name\" \"P\" \"installdir\" \"P\" \"StateFlags\" \"4294967296\" }",
            "\"AppState\" { \"appid\" \"620\" \"name\" \"P\" \"installdir\" \"P\" \"StateFlags\" \"04\" }",
            "\"AppState\" { \"appid\" \"620\" \"name\" \"P\" \"installdir\" \"P\" \"SizeOnDisk\" \"18446744073709551616\" }",
            "\"AppState\" { \"appid\" \"620\" \"name\" \"P\" \"installdir\" \"P\" \"SizeOnDisk\" \"0123\" }",
            "\"AppState\" { \"appid\" \"0620\" \"name\" \"P\" \"installdir\" \"P\" }",
            "\"AppState\" { \"appid\" \"0\" \"name\" \"P\" \"installdir\" \"P\" }",
        };
        for (size_t i = 0U; i < sizeof(bad_acfs) / sizeof(bad_acfs[0]); i++) {
            if (kira_steam_parse_acf_n(bad_acfs[i], strlen(bad_acfs[i]), &g) != KIRA_STEAM_ERR_FORMAT ||
                g.appid != 0U || g.state_flags != 0U || g.size_on_disk != 0ULL) {
                return KIRA_STEAM_ERR_FORMAT;
            }
        }
    }

    /* Verify arena-backed kira_vdf_library_list_t allocation */
    {
        kira_steam_library_arena_t lib_arena;
        if (kira_steam_library_arena_alloc(&lib_arena) != KIRA_STEAM_OK ||
            kira_steam_library_arena_ptr(&lib_arena) == NULL) {
            kira_steam_library_arena_free(&lib_arena);
            return KIRA_STEAM_ERR_NOMEM;
        }
        kira_steam_library_arena_free(&lib_arena);
        if (kira_steam_library_arena_ptr(&lib_arena) != NULL) {
            return KIRA_STEAM_ERR_NOMEM;
        }
    }

    char tmpl[] = "/tmp/kira_steam_st_XXXXXX";
    char *root = mkdtemp(tmpl);
    if (root == NULL) {
        return KIRA_STEAM_ERR_IO;
    }

    int result = KIRA_STEAM_ERR_IO;
    char proton_dir[128];
    char proton_bin[128];
    char proton_evil[128];
    char steamapps[128];
    char common_dir[128];
    char game_dir[128];
    char sym_game_dir[128];
    char compat_dir[128];
    char app_compat[128];
    char sym_compat[128];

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
        const char stub[] = "#!/bin/sh\n";
        const size_t stub_len = sizeof(stub) - 1U;
        const char *targets[2] = { proton_bin, proton_evil };
        for (size_t i = 0U; i < 2U; i++) {
            int fd = open(targets[i], O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd < 0) {
                goto cleanup;
            }
            size_t off = 0U;
            while (off < stub_len) {
                ssize_t w = write(fd, stub + off, stub_len - off);
                if (w <= 0) {
                    if (w < 0 && errno == EINTR) {
                        continue;
                    }
                    (void)close(fd);
                    goto cleanup;
                }
                off += (size_t)w;
            }
            if (close(fd) != 0) {
                goto cleanup;
            }
        }
    }

    if (symlink(game_dir, sym_game_dir) != 0 ||
        symlink(app_compat, sym_compat) != 0) {
        goto cleanup;
    }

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

    /* NT/DOS lexical hazard rejections & legitimate Steam path preservation */
    {
        static const char *const bad_installdirs[] = {
            "Game:ads", "C:/Game", "TestGame.", "TestGame ",
            "sub./TestGame", "sub /TestGame", "CON", "con",
            "Prn.txt", "AUX.log", "NUL", "com1", "COM9.cfg",
            "lpt1", "LPT9.bin"
        };
        for (size_t i = 0U; i < sizeof(bad_installdirs) / sizeof(bad_installdirs[0]); i++) {
            if (kira_steam_is_safe_installdir(bad_installdirs[i]) ||
                kira_steam_is_safe_path(bad_installdirs[i])) {
                result = KIRA_STEAM_ERR_UNSAFE;
                goto cleanup;
            }
            kira_steam_copy_str(g.installdir, sizeof(g.installdir), bad_installdirs[i]);
            if (kira_steam_build_launch_desc(&g, proton_dir, compat_dir, &desc) != KIRA_STEAM_ERR_UNSAFE) {
                kira_steam_launch_desc_close(&desc);
                result = KIRA_STEAM_ERR_UNSAFE;
                goto cleanup;
            }
        }
        kira_steam_copy_str(g.installdir, sizeof(g.installdir), "TestGame");

        if (kira_steam_is_safe_path("/tmp/bad:proton") ||
            kira_steam_is_safe_path("/tmp/bad./proton") ||
            kira_steam_is_safe_path("/tmp/bad /proton") ||
            kira_steam_is_safe_path("/tmp/CON/proton")) {
            result = KIRA_STEAM_ERR_UNSAFE;
            goto cleanup;
        }

        static const char *const good_installdirs[] = {
            "Portal 2", "Control", "Conan Exiles", "Counter-Strike 2", "TestGame"
        };
        for (size_t i = 0U; i < sizeof(good_installdirs) / sizeof(good_installdirs[0]); i++) {
            if (!kira_steam_is_safe_installdir(good_installdirs[i]) ||
                !kira_steam_is_safe_path(good_installdirs[i])) {
                result = KIRA_STEAM_ERR_FORMAT;
                goto cleanup;
            }
        }
    }

    /* Verify fallback traversal with st_dev invariance on real vs symlink/hazard paths */
    {
        int trav_common_fd = -1;
        int trav_game_fd = -1;
        if (kira_steam_openat_nosym_traverse(AT_FDCWD, common_dir,
                                             O_RDONLY | O_DIRECTORY,
                                             &trav_common_fd) != KIRA_STEAM_OK ||
            trav_common_fd < 0) {
            result = KIRA_STEAM_ERR_IO;
            goto cleanup;
        }
        if (kira_steam_openat_nosym_traverse(trav_common_fd, "TestGame",
                                             O_RDONLY | O_DIRECTORY,
                                             &trav_game_fd) != KIRA_STEAM_OK ||
            trav_game_fd < 0) {
            close(trav_common_fd);
            result = KIRA_STEAM_ERR_IO;
            goto cleanup;
        }
        close(trav_game_fd);
        if (kira_steam_openat_nosym_traverse(trav_common_fd, "SymGame",
                                             O_RDONLY | O_DIRECTORY,
                                             &trav_game_fd) != KIRA_STEAM_ERR_UNSAFE ||
            kira_steam_openat_nosym_traverse(trav_common_fd, "CON",
                                             O_RDONLY | O_DIRECTORY,
                                             &trav_game_fd) != KIRA_STEAM_ERR_UNSAFE) {
            close(trav_common_fd);
            result = KIRA_STEAM_ERR_UNSAFE;
            goto cleanup;
        }
        close(trav_common_fd);
    }

    /* Verify iterative ObpLookupObjectName + RESOLVE_BENEATH containment helper */
    {
        char norm[128];
        uint64_t h1 = 0ULL;
        uint64_t h2 = 0ULL;

        if (kira_nt_resolve_beneath("\\??\\games\\foo\\.\\bar\\..\\baz", 4U, 1U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_OK ||
            strcmp(norm, "games/foo/baz") != 0 || h1 == 0ULL) {
            result = KIRA_STEAM_ERR_FORMAT;
            goto cleanup;
        }
        if (kira_nt_resolve_beneath("\\\\?\\games\\foo\\.\\bar\\..\\baz", 4U, 1U,
                                    norm, sizeof(norm), &h2) != KIRA_STEAM_OK ||
            strcmp(norm, "games/foo/baz") != 0 || h2 != h1) {
            result = KIRA_STEAM_ERR_FORMAT;
            goto cleanup;
        }
        if (kira_nt_resolve_beneath("\\??\\..\\escape", 4U, 0U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_ERR_UNSAFE ||
            kira_nt_resolve_beneath("a/../../escape", 4U, 0U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_ERR_UNSAFE ||
            kira_nt_resolve_beneath("games/CON.txt", 4U, 0U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_ERR_UNSAFE ||
            kira_nt_resolve_beneath("games/NUL:ads", 4U, 0U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_ERR_UNSAFE ||
            kira_nt_resolve_beneath("games/COM9", 4U, 0U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_ERR_UNSAFE ||
            kira_nt_resolve_beneath("games/LPT1.bin", 4U, 0U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_ERR_UNSAFE ||
            kira_nt_resolve_beneath("games/ok", 2U, 3U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_ERR_UNSAFE ||
            kira_nt_resolve_beneath("\\??\\a\\..\\..\\escape", 4U, 0U,
                                    norm, sizeof(norm), &h1) != KIRA_STEAM_ERR_UNSAFE ||
            norm[0] != '\0' || h1 != 0ULL) {
            result = KIRA_STEAM_ERR_UNSAFE;
            goto cleanup;
        }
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
 * 0-Float INT8 Proton Launch & Thermal/Sync Guard
 * ------------------------------------------------------------------------- */

#define KIRA_STEAM_TEMP_MIN_MC    (-50000)
#define KIRA_STEAM_TEMP_MAX_MC    200000
#define KIRA_STEAM_TEMP_CUTOFF_MC 92000

/*
 * Contract: kira_steam_score_launch_guard_i8
 *   requires:   verdict != NULL (fail-closed otherwise).
 *   ensures:    computes 0-float INT8 Q7 launch risk score in [0, 126] on allow
 *               (0 = hardened & ready, >= 64 = degraded/throttled), or strictly
 *               127 on fail-closed reject (NULL verdict, launchable != 1,
 *               invalid needs_ntsync outside {0, 1}, unhardened prefix, or
 *               out-of-range/cutoff temperature).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int8_t kira_steam_score_launch_guard_i8(const kira_compat_verdict_t *verdict,
                                        int32_t temp_mc,
                                        bool prefix_hardened,
                                        bool has_futex_waitv) {
    if (verdict == NULL || verdict->launchable != 1 ||
        (verdict->needs_ntsync != 0 && verdict->needs_ntsync != 1) ||
        !prefix_hardened ||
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
    if (score > 126) {
        return (int8_t)126;
    }
    return (int8_t)score;
}

/* -------------------------------------------------------------------------
 * Fail-Closed Win32/Proton Environment Block Validator
 * ------------------------------------------------------------------------- */

#define KIRA_STEAM_ENV_OK                  0U
#define KIRA_STEAM_ENV_ERR_NULL            1U
#define KIRA_STEAM_ENV_ERR_FRAMING         2U
#define KIRA_STEAM_ENV_ERR_FORMAT          3U
#define KIRA_STEAM_ENV_ERR_CTRL            4U
#define KIRA_STEAM_ENV_ERR_DRIVE_CWD       5U
#define KIRA_STEAM_ENV_ERR_DUP_KEY         6U
#define KIRA_STEAM_ENV_ERR_DENYLIST        7U
#define KIRA_STEAM_ENV_ERR_ALLOC           8U

#define KIRA_STEAM_ENV_FLAG_DRIVE_CWD_SEEN (1U << 0)
#define KIRA_STEAM_ENV_FLAG_DLL_OVERRIDES  (1U << 1)
#define KIRA_STEAM_ENV_FLAG_HUGE_PROMOTED  (1U << 2)
#define KIRA_STEAM_ENV_FLAG_EMPTY_BLOCK    (1U << 3)

#define KIRA_STEAM_ENV_STACK_SLOTS         128U
#define KIRA_STEAM_ENV_STACK_LIMIT         64U
#define KIRA_STEAM_ENV_FNV1A_OFFSET        14695981039346656037ULL
#define KIRA_STEAM_ENV_FNV1A_PRIME         1099511628211ULL

typedef struct {
    uint64_t proof_hash;       /* Deterministic FNV-1a 64-bit trace hash */
    uint32_t entry_count;      /* Validated key=value entries */
    uint32_t total_bytes;      /* Block length validated (saturating u32) */
    uint32_t flags;            /* KIRA_STEAM_ENV_FLAG_* bitmask */
    uint32_t huge_promoted;    /* 1 iff dup table promoted to kira_huge_alloc_tier */
    int8_t   env_risk_i8;      /* 0-float INT8 [0..127], 127 = fail-closed reject */
    uint8_t  status;           /* KIRA_STEAM_ENV_OK or KIRA_STEAM_ENV_ERR_* */
    uint8_t  reserved[6];      /* Zeroed padding */
    uint32_t reject_offset;    /* Offset of offending entry/byte on reject */
    uint32_t dup_probe_max;    /* Max linear-probe distance observed */
} kira_steam_env_audit_t;

_Static_assert(sizeof(kira_steam_env_audit_t) <= 64U,
               "kira_steam_env_audit_t must remain <= 64 bytes");

/*
 * Contract: kira_steam_score_prefix_env_anomaly_i8
 *   requires:   prefix_path may be NULL (fail-closed); env_audit may be NULL
 *               (fail-closed); hugepage_ready reflects active 2 MiB backing.
 *   ensures:    computes a 0-float fail-closed INT8 anomaly score in [0, 126]
 *               on allow combining compat prefix path validation, hardening
 *               flag, environment audit status/risk/probe-distance anomalies,
 *               and 2 MiB hugepage backing status. Returns sentinel 127 on any
 *               invalid prefix, unhardened state, NULL/failed/out-of-range
 *               env_audit, or score >= 127.
 *   terminates: O(min(strlen(prefix_path), KIRA_STEAM_MAX_PATH)).
 *   effects:    none (pure read-only evaluation).
 */
static int8_t kira_steam_score_prefix_env_anomaly_i8(
    const char *prefix_path,
    bool prefix_hardened,
    const kira_steam_env_audit_t *env_audit,
    bool hugepage_ready) {
    if (!prefix_hardened || env_audit == NULL ||
        env_audit->status != KIRA_STEAM_ENV_OK ||
        env_audit->env_risk_i8 < 0 ||
        env_audit->env_risk_i8 >= 127) {
        return (int8_t)127;
    }
    if (kira_steam_compat_validate_prefix_path(prefix_path) != KIRA_STEAM_OK) {
        return (int8_t)127;
    }

    int32_t score = (int32_t)env_audit->env_risk_i8;
    if ((env_audit->flags & KIRA_STEAM_ENV_FLAG_DRIVE_CWD_SEEN) != 0U) {
        score += 12;
    }
    if ((env_audit->flags & KIRA_STEAM_ENV_FLAG_DLL_OVERRIDES) != 0U) {
        score += 24;
    }
    if (env_audit->dup_probe_max > 8U) {
        uint32_t extra = env_audit->dup_probe_max - 8U;
        score += (extra > 32U) ? 32 : (int32_t)extra;
    }
    if (!hugepage_ready) {
        score += 8;
    }
    if (score < 0) {
        return (int8_t)0;
    }
    if (score >= 127) {
        return (int8_t)127;
    }
    return (int8_t)score;
}

typedef struct {
    size_t offset;
    size_t key_len;
} kira_steam_env_huge_slot_t;

/*
 * Contract: kira_steam_ascii_tolower_u8
 *   requires:   true (all unsigned char values in [0, 255] are valid).
 *   ensures:    returns (c + ('a' - 'A')) when c is in ['A', 'Z'],
 *               otherwise returns c unchanged.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static unsigned char kira_steam_ascii_tolower_u8(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

/*
 * Contract: kira_steam_env_hash_key_ci
 *   requires:   key != NULL when len > 0; [key, key + len) is readable.
 *   ensures:    returns deterministic 64-bit FNV-1a hash of key with ASCII
 *               uppercase bytes [A-Z] folded to lowercase [a-z].
 *   terminates: bounded O(len).
 *   effects:    none (pure).
 */
static uint64_t kira_steam_env_hash_key_ci(const char *key, size_t len) {
    uint64_t h = KIRA_STEAM_ENV_FNV1A_OFFSET;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint64_t)kira_steam_ascii_tolower_u8((unsigned char)key[i]);
        h *= KIRA_STEAM_ENV_FNV1A_PRIME;
    }
    return h;
}

/*
 * Contract: kira_steam_env_key_eq_ci
 *   requires:   a != NULL and b != NULL when len > 0; [a, a + len) and
 *               [b, b + len) are readable.
 *   ensures:    returns true iff the first len bytes of a and b match under
 *               ASCII case-insensitive comparison.
 *   terminates: bounded O(len).
 *   effects:    none (pure).
 */
static bool kira_steam_env_key_eq_ci(const char *a, const char *b, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        if (kira_steam_ascii_tolower_u8((unsigned char)a[i]) !=
            kira_steam_ascii_tolower_u8((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_steam_env_key_matches_lit_ci
 *   requires:   lit != NULL and NUL-terminated; key != NULL when key_len > 0;
 *               [key, key + key_len) is readable.
 *   ensures:    returns true iff key_len equals strlen(lit) and key matches lit
 *               under ASCII case-insensitive comparison.
 *   terminates: bounded O(strlen(lit)).
 *   effects:    none (pure).
 */
static bool kira_steam_env_key_matches_lit_ci(const char *key,
                                              size_t key_len,
                                              const char *lit) {
    size_t lit_len = strlen(lit);
    if (key_len != lit_len) {
        return false;
    }
    return kira_steam_env_key_eq_ci(key, lit, lit_len);
}

/*
 * Contract: kira_steam_env_is_denylisted
 *   requires:   key != NULL when key_len > 0; [key, key + key_len) is readable;
 *               flags_io may be NULL.
 *   ensures:    returns true iff key ASCII-CI matches a permanently denied
 *               loader/shell key or matches WINEDLLOVERRIDES while
 *               allow_dll_overrides == 0. When WINEDLLOVERRIDES is allowed and
 *               flags_io != NULL, sets KIRA_STEAM_ENV_FLAG_DLL_OVERRIDES.
 *   terminates: bounded O(key_len) over fixed denylist table.
 *   effects:    may set KIRA_STEAM_ENV_FLAG_DLL_OVERRIDES in *flags_io.
 */
static bool kira_steam_env_is_denylisted(const char *key,
                                         size_t key_len,
                                         uint8_t allow_dll_overrides,
                                         uint32_t *flags_io) {
    static const char *const k_always_denied[] = {
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_DEBUG",
        "LD_DEBUG_OUTPUT",
        "LD_DYNAMIC_WEAK",
        "LD_PROFILE",
        "LD_ORIGIN_PATH",
        "LD_SHOW_AUXV",
        "GLIBC_TUNABLES",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "VK_LAYER_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "GCONV_PATH",
        "HOSTALIASES",
        "COMSPEC",
        "BASH_ENV",
        "ENV",
        "IFS"
    };
    size_t count = sizeof(k_always_denied) / sizeof(k_always_denied[0]);
    for (size_t i = 0U; i < count; i++) {
        if (kira_steam_env_key_matches_lit_ci(key, key_len, k_always_denied[i])) {
            return true;
        }
    }
    if (kira_steam_env_key_matches_lit_ci(key, key_len, "WINEDLLOVERRIDES")) {
        if (allow_dll_overrides == 0U) {
            return true;
        }
        if (flags_io != NULL) {
            *flags_io |= KIRA_STEAM_ENV_FLAG_DLL_OVERRIDES;
        }
    }
    return false;
}

/*
 * Contract: kira_steam_env_is_valid_drive_cwd_key
 *   requires:   key != NULL when key_len > 0; [key, key + key_len) is readable.
 *   ensures:    returns true iff key matches the canonical Windows/Wine
 *               per-drive CWD variable key format "=<drive>:" (length 3,
 *               key[0] == '=', key[1] in ASCII [A-Za-z], key[2] == ':').
 *   terminates: O(1).
 *   effects:    none (pure read-only predicate).
 */
static bool kira_steam_env_is_valid_drive_cwd_key(const char *key,
                                                  size_t key_len) {
    if (key == NULL || key_len != 3U) {
        return false;
    }
    unsigned char d = (unsigned char)key[1];
    bool is_alpha = (d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z');
    return (key[0] == '=') && is_alpha && (key[2] == ':');
}

/*
 * Contract: kira_steam_env_stack_insert
 *   requires:   seen points to KIRA_STEAM_ENV_STACK_SLOTS zero-initialized or
 *               previously populated slots; block != NULL with [block + key_off,
 *               block + key_off + key_len) and all occupied slots readable;
 *               probe_max_io != NULL; is_dup_out != NULL.
 *   ensures:    inserts (key_len, key_off) into seen using linear probing and
 *               returns true on success; returns false with *is_dup_out == true
 *               if an ASCII-CI duplicate exists; returns false with
 *               *is_dup_out == false if key_len == 0, key_len or key_off
 *               exceeds UINT32_MAX (preventing slot truncation), or table full.
 *               Updates *probe_max_io with the max probe distance observed.
 *   terminates: bounded O(KIRA_STEAM_ENV_STACK_SLOTS * key_len).
 *   effects:    mutates seen, *probe_max_io, and *is_dup_out.
 */
static bool kira_steam_env_stack_insert(uint64_t seen[KIRA_STEAM_ENV_STACK_SLOTS],
                                        const char *block,
                                        size_t key_off,
                                        size_t key_len,
                                        uint32_t *probe_max_io,
                                        bool *is_dup_out) {
    *is_dup_out = false;
    if (key_len == 0U || key_len > (size_t)UINT32_MAX || key_off > (size_t)UINT32_MAX) {
        return false;
    }
    const uint64_t mask = (uint64_t)(KIRA_STEAM_ENV_STACK_SLOTS - 1U);
    uint64_t h = kira_steam_env_hash_key_ci(block + key_off, key_len);
    for (uint32_t probe = 0U; probe < KIRA_STEAM_ENV_STACK_SLOTS; probe++) {
        size_t idx = (size_t)((h + probe) & mask);
        uint64_t slot = seen[idx];
        uint32_t slot_len = (uint32_t)(slot >> 32);
        if (slot_len == 0U) {
            if (probe > *probe_max_io) {
                *probe_max_io = probe;
            }
            seen[idx] = (((uint64_t)(uint32_t)key_len) << 32) |
                        (uint64_t)(uint32_t)key_off;
            return true;
        }
        uint32_t slot_off = (uint32_t)(slot & 0xFFFFFFFFULL);
        if ((size_t)slot_len == key_len &&
            kira_steam_env_key_eq_ci(block + slot_off, block + key_off, key_len)) {
            if (probe > *probe_max_io) {
                *probe_max_io = probe;
            }
            *is_dup_out = true;
            return false;
        }
    }
    return false;
}

/*
 * Contract: kira_steam_env_huge_insert
 *   requires:   block != NULL with [block + key_off, block + key_off + key_len)
 *               and all occupied slots readable; probe_max_io != NULL;
 *               is_dup_out != NULL.
 *   ensures:    returns false with *is_dup_out == false if table == NULL,
 *               cap == 0, cap is not a power of two, key_len == 0, or table is
 *               full. Otherwise inserts (key_off, key_len) via linear probing
 *               and returns true, or returns false with *is_dup_out == true on
 *               ASCII-CI duplicate. Saturates *probe_max_io at UINT32_MAX.
 *   terminates: bounded O(cap * key_len).
 *   effects:    mutates table, *probe_max_io, and *is_dup_out.
 */
static bool kira_steam_env_huge_insert(kira_steam_env_huge_slot_t *table,
                                       size_t cap,
                                       const char *block,
                                       size_t key_off,
                                       size_t key_len,
                                       uint32_t *probe_max_io,
                                       bool *is_dup_out) {
    *is_dup_out = false;
    if (table == NULL || cap == 0U || (cap & (cap - 1U)) != 0U || key_len == 0U) {
        return false;
    }
    const uint64_t mask = (uint64_t)(cap - 1U);
    uint64_t h = kira_steam_env_hash_key_ci(block + key_off, key_len);
    for (size_t probe = 0U; probe < cap; probe++) {
        size_t idx = (size_t)((h + (uint64_t)probe) & mask);
        kira_steam_env_huge_slot_t slot = table[idx];
        if (slot.key_len == 0U) {
            if (probe > (size_t)*probe_max_io) {
                *probe_max_io = (probe > UINT32_MAX) ? UINT32_MAX : (uint32_t)probe;
            }
            table[idx].offset = key_off;
            table[idx].key_len = key_len;
            return true;
        }
        if (slot.key_len == key_len &&
            kira_steam_env_key_eq_ci(block + slot.offset, block + key_off, key_len)) {
            if (probe > (size_t)*probe_max_io) {
                *probe_max_io = (probe > UINT32_MAX) ? UINT32_MAX : (uint32_t)probe;
            }
            *is_dup_out = true;
            return false;
        }
    }
    return false;
}

/*
 * Contract: kira_steam_env_huge_promote_or_grow
 *   requires:   huge_buf, cap_io, block, and probe_max_io are non-NULL; if
 *               from_stack is true, stack_seen is non-NULL; if from_stack is
 *               false, huge_buf->ptr is non-NULL and *cap_io is a power of two.
 *               All occupied slot offsets/lengths reference readable ranges in
 *               block.
 *   ensures:    allocates a zeroed huge-tier table (256 slots when promoting
 *               from stack, or 2 * (*cap_io) when growing, using
 *               KIRA_HUGE_TIER_2M once bytes >= KIRA_HUGEPAGE_SIZE and
 *               KIRA_HUGE_TIER_64K otherwise), rehashes all occupied entries,
 *               frees the prior huge buffer on grow, updates *huge_buf and
 *               *cap_io, and returns true. Returns false without leaking or
 *               corrupting *huge_buf / *cap_io on invalid args, size_t overflow,
 *               allocation failure, or rehash error.
 *   terminates: bounded O(old_cap * rehash_probe_cost).
 *   effects:    allocates/frees via kira_huge_alloc_tier/kira_huge_free;
 *               mutates *huge_buf, *cap_io, and *probe_max_io on success.
 */
static bool kira_steam_env_huge_promote_or_grow(kira_huge_buf_t *huge_buf,
                                                size_t *cap_io,
                                                const uint64_t stack_seen[KIRA_STEAM_ENV_STACK_SLOTS],
                                                bool from_stack,
                                                const char *block,
                                                uint32_t *probe_max_io) {
    if (huge_buf == NULL || cap_io == NULL || block == NULL || probe_max_io == NULL) {
        return false;
    }
    if (from_stack && stack_seen == NULL) {
        return false;
    }
    size_t old_cap = *cap_io;
    if (!from_stack && (huge_buf->ptr == NULL || old_cap == 0U ||
                        (old_cap & (old_cap - 1U)) != 0U || old_cap > SIZE_MAX / 2U)) {
        return false;
    }
    size_t new_cap = from_stack ? 256U : (old_cap * 2U);
    if (new_cap == 0U || new_cap < old_cap ||
        new_cap > SIZE_MAX / sizeof(kira_steam_env_huge_slot_t)) {
        return false;
    }
    size_t bytes = new_cap * sizeof(kira_steam_env_huge_slot_t);
    kira_huge_tier_t tier = (bytes >= KIRA_HUGEPAGE_SIZE)
        ? KIRA_HUGE_TIER_2M
        : KIRA_HUGE_TIER_64K;
    kira_huge_buf_t next_buf = { NULL, 0U, false };
    if (!kira_huge_alloc_tier(bytes, tier, true, &next_buf) ||
        !kira_huge_truss_buf_valid(&next_buf, bytes)) {
        kira_huge_free(&next_buf);
        return false;
    }

    kira_steam_env_huge_slot_t *next_table =
        (kira_steam_env_huge_slot_t *)next_buf.ptr;
    bool is_dup = false;

    if (from_stack) {
        for (size_t i = 0U; i < KIRA_STEAM_ENV_STACK_SLOTS; i++) {
            uint64_t slot = stack_seen[i];
            uint32_t slot_len = (uint32_t)(slot >> 32);
            if (slot_len == 0U) {
                continue;
            }
            uint32_t slot_off = (uint32_t)(slot & 0xFFFFFFFFULL);
            if (!kira_steam_env_huge_insert(next_table, new_cap, block,
                                            (size_t)slot_off, (size_t)slot_len,
                                            probe_max_io, &is_dup)) {
                kira_huge_free(&next_buf);
                return false;
            }
        }
    } else {
        kira_steam_env_huge_slot_t *old_table =
            (kira_steam_env_huge_slot_t *)huge_buf->ptr;
        for (size_t i = 0U; i < old_cap; i++) {
            if (old_table[i].key_len == 0U) {
                continue;
            }
            if (!kira_steam_env_huge_insert(next_table, new_cap, block,
                                            old_table[i].offset, old_table[i].key_len,
                                            probe_max_io, &is_dup)) {
                kira_huge_free(&next_buf);
                return false;
            }
        }
        kira_huge_free(huge_buf);
    }

    *huge_buf = next_buf;
    *cap_io = new_cap;
    return true;
}

/*
 * Contract: kira_steam_validate_env_block_l3
 *   requires:   block may be NULL (fail-closed); out_audit may be NULL.
 *               If block != NULL, [block, block + block_len) is readable.
 *   ensures:    returns 0 iff block is strictly double-NUL framed with no trailing
 *               garbage, contains no ASCII control/DEL bytes in keys or values,
 *               rejects leading-'=' per-drive CWD vars unless allow_drive_cwd_vars != 0,
 *               has no ASCII case-insensitive duplicate keys, and contains no
 *               denylisted loader/shell keys (WINEDLLOVERRIDES allowed iff
 *               allow_dll_overrides != 0).
 *               Uses bounded uint64_t seen[128] (1 KiB stack) for <= 64 entries
 *               and promotes to kira_huge_alloc_tier() above 64 entries (no 32 KiB /
 *               4 MiB cap, < 64 KiB stack frame).
 *               Populates *out_audit with deterministic FNV-1a proof_hash and
 *               0-float INT8 env_risk_i8 (127 on any reject).
 *   terminates: bounded by O(block_len + entry_count * probe_cost).
 *   effects:    temporary kira_huge_alloc_tier/free only when promoted (> 64 entries
 *               or block_len > UINT32_MAX); mutates *out_audit if non-NULL.
 */
int kira_steam_validate_env_block_l3(const char *block,
                                     size_t block_len,
                                     uint8_t allow_drive_cwd_vars,
                                     uint8_t allow_dll_overrides,
                                     kira_steam_env_audit_t *out_audit) {
    uint64_t seen[KIRA_STEAM_ENV_STACK_SLOTS];
    memset(seen, 0, sizeof(seen));

    kira_huge_buf_t huge_buf = { NULL, 0U, false };
    size_t huge_cap = 0U;
    bool using_huge = false;

    uint64_t proof = KIRA_STEAM_ENV_FNV1A_OFFSET;
    uint32_t entry_count = 0U;
    uint32_t flags = 0U;
    uint32_t probe_max = 0U;
    uint32_t reject_off = 0U;
    uint8_t status = KIRA_STEAM_ENV_OK;

    if (block == NULL || block_len < 2U) {
        status = (block == NULL) ? KIRA_STEAM_ENV_ERR_NULL : KIRA_STEAM_ENV_ERR_FRAMING;
        goto done;
    }

    if (block[block_len - 2U] != '\0' || block[block_len - 1U] != '\0') {
        status = KIRA_STEAM_ENV_ERR_FRAMING;
        reject_off = (block_len > UINT32_MAX) ? UINT32_MAX : (uint32_t)(block_len - 1U);
        goto done;
    }

    if (block_len == 2U) {
        flags |= KIRA_STEAM_ENV_FLAG_EMPTY_BLOCK;
        proof = (proof ^ 0x00ULL) * KIRA_STEAM_ENV_FNV1A_PRIME;
        goto done;
    }

    if (block_len > (size_t)UINT32_MAX) {
        if (!kira_steam_env_huge_promote_or_grow(&huge_buf, &huge_cap, seen,
                                                 true, block, &probe_max)) {
            status = KIRA_STEAM_ENV_ERR_ALLOC;
            goto done;
        }
        using_huge = true;
        flags |= KIRA_STEAM_ENV_FLAG_HUGE_PROMOTED;
    }

    size_t pos = 0U;
    while (pos < block_len - 1U) {
        if (block[pos] == '\0') {
            if (pos == block_len - 2U) {
                break;
            }
            status = KIRA_STEAM_ENV_ERR_FRAMING;
            reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
            goto done;
        }

        size_t end = pos;
        while (end < block_len - 1U && block[end] != '\0') {
            unsigned char c = (unsigned char)block[end];
            if (c < 0x20U || c == 0x7FU) {
                status = KIRA_STEAM_ENV_ERR_CTRL;
                reject_off = (end > UINT32_MAX) ? UINT32_MAX : (uint32_t)end;
                goto done;
            }
            end++;
        }

        size_t entry_len = end - pos;
        const char *entry = block + pos;
        size_t eq_idx = 0U;
        if (entry[0] == '=') {
            if (allow_drive_cwd_vars == 0U) {
                status = KIRA_STEAM_ENV_ERR_DRIVE_CWD;
                reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
                goto done;
            }
            size_t s = 1U;
            while (s < entry_len && entry[s] != '=') {
                s++;
            }
            if (s < 2U || s >= entry_len ||
                !kira_steam_env_is_valid_drive_cwd_key(entry, s)) {
                status = KIRA_STEAM_ENV_ERR_FORMAT;
                reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
                goto done;
            }
            eq_idx = s;
            flags |= KIRA_STEAM_ENV_FLAG_DRIVE_CWD_SEEN;
        } else {
            size_t s = 0U;
            while (s < entry_len && entry[s] != '=') {
                s++;
            }
            if (s == 0U || s >= entry_len) {
                status = KIRA_STEAM_ENV_ERR_FORMAT;
                reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
                goto done;
            }
            eq_idx = s;
        }

        if (kira_steam_env_is_denylisted(entry, eq_idx, allow_dll_overrides, &flags)) {
            status = KIRA_STEAM_ENV_ERR_DENYLIST;
            reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
            goto done;
        }

        if (!using_huge && entry_count >= KIRA_STEAM_ENV_STACK_LIMIT) {
            if (!kira_steam_env_huge_promote_or_grow(&huge_buf, &huge_cap, seen,
                                                     true, block, &probe_max)) {
                status = KIRA_STEAM_ENV_ERR_ALLOC;
                reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
                goto done;
            }
            using_huge = true;
            flags |= KIRA_STEAM_ENV_FLAG_HUGE_PROMOTED;
        }

        bool is_dup = false;
        if (!using_huge) {
            if (!kira_steam_env_stack_insert(seen, block, pos, eq_idx,
                                             &probe_max, &is_dup)) {
                status = is_dup ? KIRA_STEAM_ENV_ERR_DUP_KEY : KIRA_STEAM_ENV_ERR_ALLOC;
                reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
                goto done;
            }
        } else {
            if (huge_cap < 2U || (size_t)entry_count >= (huge_cap / 2U) - 1U) {
                if (!kira_steam_env_huge_promote_or_grow(&huge_buf, &huge_cap, seen,
                                                         false, block, &probe_max)) {
                    status = KIRA_STEAM_ENV_ERR_ALLOC;
                    reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
                    goto done;
                }
            }
            kira_steam_env_huge_slot_t *table =
                (kira_steam_env_huge_slot_t *)huge_buf.ptr;
            if (!kira_steam_env_huge_insert(table, huge_cap, block, pos, eq_idx,
                                            &probe_max, &is_dup)) {
                status = is_dup ? KIRA_STEAM_ENV_ERR_DUP_KEY : KIRA_STEAM_ENV_ERR_ALLOC;
                reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
                goto done;
            }
        }

        for (size_t i = 0U; i < eq_idx; i++) {
            proof ^= (uint64_t)kira_steam_ascii_tolower_u8((unsigned char)entry[i]);
            proof *= KIRA_STEAM_ENV_FNV1A_PRIME;
        }
        proof ^= (uint64_t)'=';
        proof *= KIRA_STEAM_ENV_FNV1A_PRIME;
        for (size_t i = eq_idx + 1U; i < entry_len; i++) {
            proof ^= (uint64_t)(unsigned char)entry[i];
            proof *= KIRA_STEAM_ENV_FNV1A_PRIME;
        }
        proof ^= 0x00ULL;
        proof *= KIRA_STEAM_ENV_FNV1A_PRIME;

        if (entry_count == UINT32_MAX) {
            status = KIRA_STEAM_ENV_ERR_ALLOC;
            reject_off = (pos > UINT32_MAX) ? UINT32_MAX : (uint32_t)pos;
            goto done;
        }
        entry_count++;
        pos = end + 1U;
    }

    proof ^= 0xFFULL;
    proof *= KIRA_STEAM_ENV_FNV1A_PRIME;

done:
    if (huge_buf.ptr != NULL) {
        kira_huge_free(&huge_buf);
    }

    if (out_audit != NULL) {
        memset(out_audit, 0, sizeof(*out_audit));
        out_audit->proof_hash = proof;
        out_audit->entry_count = entry_count;
        out_audit->total_bytes = (block_len > UINT32_MAX) ? UINT32_MAX : (uint32_t)block_len;
        out_audit->flags = flags;
        out_audit->huge_promoted = using_huge ? 1U : 0U;
        out_audit->status = status;
        out_audit->reject_offset = reject_off;
        out_audit->dup_probe_max = probe_max;

        if (status != KIRA_STEAM_ENV_OK) {
            out_audit->env_risk_i8 = (int8_t)127;
        } else {
            int32_t risk = 0;
            if ((flags & KIRA_STEAM_ENV_FLAG_DRIVE_CWD_SEEN) != 0U) {
                risk += 12;
            }
            if ((flags & KIRA_STEAM_ENV_FLAG_DLL_OVERRIDES) != 0U) {
                risk += 24;
            }
            if (using_huge) {
                risk += 4;
            }
            if (risk > 126) {
                risk = 126;
            }
            out_audit->env_risk_i8 = (int8_t)risk;
        }
    }

    return (status == KIRA_STEAM_ENV_OK) ? 0 : -(int)status;
}

/* -------------------------------------------------------------------------
 * Dynamic Environment Block (checked size_t math, optional 2 MiB slab,
 * double-NUL verification, 0-float INT8 policy guard, hash-chained proof)
 * ------------------------------------------------------------------------- */

#define KIRA_ENV_BLOCK_DEFAULT_CAP        1024U
#define KIRA_ENV_BLOCK_FLAG_SLAB_2M       (1U << 0)
#define KIRA_ENV_BLOCK_FLAG_ALLOW_CWD     (1U << 1)
#define KIRA_ENV_BLOCK_FLAG_ALLOW_DLL     (1U << 2)
#define KIRA_ENV_BLOCK_FLAG_SORTED        (1U << 3)
#define KIRA_ENV_BLOCK_FLAG_DRIVE_CWD     (1U << 4)
#define KIRA_ENV_BLOCK_FLAG_DLL_SEEN      (1U << 5)

#define KIRA_ENV_OP_INIT                  0x01U
#define KIRA_ENV_OP_APPEND                0x02U
#define KIRA_ENV_OP_SORT_FINALIZE         0x03U
#define KIRA_ENV_OP_VERIFY                0x04U

typedef struct {
    kira_huge_buf_t slab;        /* Non-NULL ptr iff backed by kira_huge_alloc_tier */
    char           *data;        /* Double-NUL terminated "k=v\0...\0\0" buffer */
    size_t          len;         /* Used entry bytes excluding trailing double-NUL */
    size_t          cap;         /* Total allocated bytes including double-NUL room */
    uint32_t        entry_count; /* Number of validated key=value entries */
    uint32_t        flags;       /* KIRA_ENV_BLOCK_FLAG_* bitmask */
    uint64_t        chain_hash;  /* Hash-chained launch contract proof (FNV-1a 64) */
    uint64_t        chain_seq;   /* Monotonic sequence counter for chain steps */
    int8_t          policy_risk_i8; /* 0-float INT8 [0..127]; 127 = fail-closed */
    uint8_t         reserved[7]; /* Zeroed padding */
} kira_env_block_t;

typedef struct {
    size_t off;
    size_t key_len;
    size_t entry_len;
} kira_env_span_t;

/*
 * Contract: kira_env_checked_add
 *   requires:   out != NULL.
 *   ensures:    returns true and sets *out = a + b iff (a + b) does not overflow
 *               size_t; otherwise returns false without modifying *out.
 *   terminates: O(1).
 *   effects:    mutates *out on success only.
 */
static bool kira_env_checked_add(size_t a, size_t b, size_t *out) {
    if (out == NULL || a > SIZE_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
}

/*
 * Contract: kira_env_checked_mul
 *   requires:   out != NULL.
 *   ensures:    returns true and sets *out = a * b iff (a * b) does not overflow
 *               size_t; otherwise returns false without modifying *out.
 *   terminates: O(1).
 *   effects:    mutates *out on success only.
 */
static bool kira_env_checked_mul(size_t a, size_t b, size_t *out) {
    if (out == NULL) {
        return false;
    }
    if (a != 0U && b > SIZE_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
}

/*
 * Contract: kira_env_block_compute_risk_i8
 *   requires:   true.
 *   ensures:    computes 0-float INT8 risk score in [0, 127]; returns 127 iff
 *               status != KIRA_STEAM_ENV_OK, else bounded sum in [0, 126].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t kira_env_block_compute_risk_i8(uint32_t flags, uint8_t status) {
    if (status != KIRA_STEAM_ENV_OK) {
        return (int8_t)127;
    }
    int32_t risk = 0;
    if ((flags & KIRA_ENV_BLOCK_FLAG_DRIVE_CWD) != 0U) {
        risk += 12;
    }
    if ((flags & KIRA_ENV_BLOCK_FLAG_DLL_SEEN) != 0U) {
        risk += 24;
    }
    if ((flags & KIRA_ENV_BLOCK_FLAG_SLAB_2M) != 0U) {
        risk += 4;
    }
    if ((flags & KIRA_ENV_BLOCK_FLAG_SORTED) != 0U) {
        risk += 2;
    }
    if (risk > 126) {
        risk = 126;
    }
    return (int8_t)risk;
}

/*
 * Contract: kira_env_chain_step
 *   requires:   if key_len > 0 then key != NULL; if val_len > 0 then val != NULL.
 *   ensures:    returns deterministic 64-bit FNV-1a chained proof digest over
 *               (prev_hash, seq, op_tag, ASCII-lowered key, val, risk_i8).
 *   terminates: bounded O(key_len + val_len).
 *   effects:    none (pure).
 */
static uint64_t kira_env_chain_step(uint64_t prev_hash,
                                    uint64_t seq,
                                    uint8_t op_tag,
                                    const char *key,
                                    size_t key_len,
                                    const char *val,
                                    size_t val_len,
                                    int8_t risk_i8) {
    uint64_t h = (prev_hash == 0ULL) ? KIRA_STEAM_ENV_FNV1A_OFFSET : prev_hash;
    for (uint32_t shift = 0U; shift < 64U; shift += 8U) {
        h ^= (seq >> shift) & 0xFFULL;
        h *= KIRA_STEAM_ENV_FNV1A_PRIME;
    }
    h ^= (uint64_t)op_tag;
    h *= KIRA_STEAM_ENV_FNV1A_PRIME;
    h ^= (uint64_t)(unsigned char)risk_i8;
    h *= KIRA_STEAM_ENV_FNV1A_PRIME;
    if (key != NULL) {
        for (size_t i = 0U; i < key_len; i++) {
            h ^= (uint64_t)kira_steam_ascii_tolower_u8((unsigned char)key[i]);
            h *= KIRA_STEAM_ENV_FNV1A_PRIME;
        }
    }
    h ^= (uint64_t)'=';
    h *= KIRA_STEAM_ENV_FNV1A_PRIME;
    if (val != NULL) {
        for (size_t i = 0U; i < val_len; i++) {
            h ^= (uint64_t)(unsigned char)val[i];
            h *= KIRA_STEAM_ENV_FNV1A_PRIME;
        }
    }
    h ^= 0x00ULL;
    h *= KIRA_STEAM_ENV_FNV1A_PRIME;
    return h;
}

/*
 * Contract: kira_env_block_has_double_nul
 *   requires:   blk may be NULL or a valid kira_env_block_t pointer.
 *   ensures:    returns true iff blk != NULL, blk->data != NULL, blk->cap >= 2,
 *               blk->len <= blk->cap - 2, and the serialized terminator at
 *               [blk->len, blk->len + 2) is strictly "\0\0".
 *   terminates: O(1).
 *   effects:    none (pure read-only predicate).
 */
static bool kira_env_block_has_double_nul(const kira_env_block_t *blk) {
    if (blk == NULL || blk->data == NULL || blk->cap < 2U) {
        return false;
    }
    if (blk->len > blk->cap - 2U) {
        return false;
    }
    if (blk->len == 0U) {
        return (blk->data[0] == '\0' && blk->data[1] == '\0');
    }
    return (blk->data[blk->len - 1U] == '\0' &&
            blk->data[blk->len] == '\0' &&
            blk->data[blk->len + 1U] == '\0');
}

/*
 * Contract: kira_env_block_free
 *   requires:   blk may be NULL or a valid kira_env_block_t pointer.
 *   ensures:    releases backing storage via kira_huge_free and zeroes *blk.
 *   terminates: O(1).
 *   effects:    frees backing buffer via kira_huge_free; mutates *blk.
 */
static void kira_env_block_free(kira_env_block_t *blk) {
    if (blk == NULL) {
        return;
    }
    kira_huge_free(&blk->slab);
    memset(blk, 0, sizeof(*blk));
}

/*
 * Contract: kira_env_block_init
 *   requires:   blk != NULL.
 *   ensures:    initializes *blk with checked size_t capacity >= 2 bytes via
 *               kira_huge_alloc_tier (tier 2 MiB when use_2m_slab is true or
 *               alloc_cap >= KIRA_HUGEPAGE_SIZE, else kira_huge_select_tier),
 *               verifies kira_huge_truss_buf_valid, writes initial double-NUL
 *               terminator, and seeds chain_hash and policy_risk_i8. On failure
 *               tears down any partial allocation, zeroes *blk, and returns
 *               negative KIRA_STEAM_ENV_ERR_*.
 *   terminates: O(1) allocation.
 *   effects:    allocates backing memory via kira_huge_alloc_tier; mutates *blk.
 */
static int kira_env_block_init(kira_env_block_t *blk,
                               size_t initial_cap,
                               bool use_2m_slab,
                               uint8_t allow_drive_cwd,
                               uint8_t allow_dll_overrides) {
    if (blk == NULL) {
        return -(int)KIRA_STEAM_ENV_ERR_NULL;
    }
    memset(blk, 0, sizeof(*blk));

    size_t alloc_cap = (initial_cap == 0U) ? KIRA_ENV_BLOCK_DEFAULT_CAP : initial_cap;
    if (alloc_cap < 2U) {
        alloc_cap = 2U;
    }

    uint32_t flags = 0U;
    if (allow_drive_cwd != 0U) {
        flags |= KIRA_ENV_BLOCK_FLAG_ALLOW_CWD;
    }
    if (allow_dll_overrides != 0U) {
        flags |= KIRA_ENV_BLOCK_FLAG_ALLOW_DLL;
    }

    bool want_slab = use_2m_slab || (alloc_cap >= KIRA_HUGEPAGE_SIZE);
    size_t req = (want_slab && alloc_cap < KIRA_HUGEPAGE_SIZE)
                     ? KIRA_HUGEPAGE_SIZE
                     : alloc_cap;
    kira_huge_tier_t tier = want_slab
                                ? KIRA_HUGE_TIER_2M
                                : kira_huge_select_tier(req);
    kira_huge_buf_t buf = { NULL, 0U, false };
    if (!kira_huge_alloc_tier(req, tier, true, &buf) ||
        !kira_huge_truss_buf_valid(&buf, req)) {
        kira_huge_free(&buf);
        return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
    }
    blk->slab = buf;
    blk->data = (char *)buf.ptr;
    blk->cap = (buf.mapped_len > 0U) ? buf.mapped_len : req;
    if (want_slab) {
        flags |= KIRA_ENV_BLOCK_FLAG_SLAB_2M;
    }

    blk->data[0] = '\0';
    blk->data[1] = '\0';
    blk->len = 0U;
    blk->entry_count = 0U;
    blk->flags = flags;
    blk->policy_risk_i8 = kira_env_block_compute_risk_i8(flags, KIRA_STEAM_ENV_OK);
    blk->chain_seq = 0ULL;
    blk->chain_hash = kira_env_chain_step(KIRA_STEAM_ENV_FNV1A_OFFSET,
                                          0ULL,
                                          KIRA_ENV_OP_INIT,
                                          NULL, 0U,
                                          NULL, 0U,
                                          blk->policy_risk_i8);
    return (int)KIRA_STEAM_ENV_OK;
}

/*
 * Contract: kira_env_block_reserve
 *   requires:   blk != NULL && blk->data != NULL.
 *   ensures:    ensures blk->cap >= blk->len + extra_bytes + 2 using checked
 *               size_t arithmetic (no 32 KiB or 4 MiB cap) and reallocates
 *               exclusively via kira_huge_alloc_tier / kira_huge_free with
 *               kira_huge_truss_buf_valid verification. Promotes backing
 *               storage to KIRA_HUGE_TIER_2M once capacity reaches 2 MiB or
 *               when KIRA_ENV_BLOCK_FLAG_SLAB_2M is set. Leaves *blk unchanged
 *               and leak-free on overflow or allocation failure.
 *   terminates: O(blk->len) copy when growing; O(1) otherwise.
 *   effects:    may reallocate blk->slab / blk->data and update blk->cap/flags.
 */
static int kira_env_block_reserve(kira_env_block_t *blk, size_t extra_bytes) {
    if (blk == NULL || blk->data == NULL) {
        return -(int)KIRA_STEAM_ENV_ERR_NULL;
    }

    size_t used_plus_extra = 0U;
    size_t need = 0U;
    if (!kira_env_checked_add(blk->len, extra_bytes, &used_plus_extra) ||
        !kira_env_checked_add(used_plus_extra, 2U, &need)) {
        return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
    }
    if (need <= blk->cap) {
        return (int)KIRA_STEAM_ENV_OK;
    }

    size_t new_cap = need;
    if (blk->cap <= SIZE_MAX / 2U) {
        size_t doubled = blk->cap * 2U;
        if (doubled > new_cap) {
            new_cap = doubled;
        }
    }

    bool use_slab = ((blk->flags & KIRA_ENV_BLOCK_FLAG_SLAB_2M) != 0U) ||
                    (new_cap >= KIRA_HUGEPAGE_SIZE);
    size_t copy_bytes = 0U;
    if (!kira_env_checked_add(blk->len, 2U, &copy_bytes) || copy_bytes > blk->cap) {
        return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
    }

    size_t req = (use_slab && new_cap < KIRA_HUGEPAGE_SIZE)
                     ? KIRA_HUGEPAGE_SIZE
                     : new_cap;
    kira_huge_tier_t tier = use_slab
                                ? KIRA_HUGE_TIER_2M
                                : kira_huge_select_tier(req);
    kira_huge_buf_t next_buf = { NULL, 0U, false };
    if (!kira_huge_alloc_tier(req, tier, true, &next_buf) ||
        !kira_huge_truss_buf_valid(&next_buf, req)) {
        kira_huge_free(&next_buf);
        return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
    }
    memcpy(next_buf.ptr, blk->data, copy_bytes);
    kira_huge_free(&blk->slab);
    blk->slab = next_buf;
    blk->data = (char *)next_buf.ptr;
    blk->cap = (next_buf.mapped_len > 0U) ? next_buf.mapped_len : req;
    if (use_slab) {
        blk->flags |= KIRA_ENV_BLOCK_FLAG_SLAB_2M;
    }

    blk->policy_risk_i8 = kira_env_block_compute_risk_i8(blk->flags, KIRA_STEAM_ENV_OK);
    return (int)KIRA_STEAM_ENV_OK;
}

/*
 * Contract: kira_env_block_append_kv
 *   requires:   blk != NULL, key != NULL; val != NULL if val_len > 0.
 *   ensures:    fail-closed validates double-NUL framing, initialized non-poisoned
 *               block state (chain_hash != 0, 0 <= policy_risk_i8 < 127),
 *               non-wrapping chain_seq/entry_count, key/value control/DEL and
 *               embedded NUL freedom, leading-'=' drive-CWD policy,
 *               loader/shell denylist, well-formed existing entries without
 *               ASCII-CI duplicate keys, and checked size_t growth; appends
 *               "key=val\0" preserving trailing double-NUL, updates INT8
 *               policy_risk_i8, and advances hash-chained proof (chain_seq,
 *               chain_hash).
 *   terminates: bounded O(blk->len + key_len + val_len).
 *   effects:    may grow blk storage; mutates *blk on success only.
 */
static int kira_env_block_append_kv(kira_env_block_t *blk,
                                    const char *key,
                                    size_t key_len,
                                    const char *val,
                                    size_t val_len) {
    if (blk == NULL || blk->data == NULL || key == NULL || (val == NULL && val_len > 0U)) {
        return -(int)KIRA_STEAM_ENV_ERR_NULL;
    }
    if (!kira_env_block_has_double_nul(blk) || blk->chain_hash == 0ULL ||
        blk->policy_risk_i8 < 0 || blk->policy_risk_i8 >= 127) {
        return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
    }
    if (blk->chain_seq == UINT64_MAX) {
        return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
    }
    if (key_len == 0U || blk->entry_count == UINT32_MAX) {
        return -(int)KIRA_STEAM_ENV_ERR_FORMAT;
    }

    uint32_t next_flags = blk->flags;
    bool allow_cwd = ((blk->flags & KIRA_ENV_BLOCK_FLAG_ALLOW_CWD) != 0U);
    uint8_t allow_dll = ((blk->flags & KIRA_ENV_BLOCK_FLAG_ALLOW_DLL) != 0U) ? 1U : 0U;

    if (key[0] == '=') {
        if (!allow_cwd) {
            return -(int)KIRA_STEAM_ENV_ERR_DRIVE_CWD;
        }
        if (key_len < 2U || !kira_steam_env_is_valid_drive_cwd_key(key, key_len)) {
            return -(int)KIRA_STEAM_ENV_ERR_FORMAT;
        }
        for (size_t i = 1U; i < key_len; i++) {
            unsigned char c = (unsigned char)key[i];
            if (c < 0x20U || c == 0x7FU) {
                return -(int)KIRA_STEAM_ENV_ERR_CTRL;
            }
            if (c == '=') {
                return -(int)KIRA_STEAM_ENV_ERR_FORMAT;
            }
        }
        next_flags |= KIRA_ENV_BLOCK_FLAG_DRIVE_CWD;
    } else {
        for (size_t i = 0U; i < key_len; i++) {
            unsigned char c = (unsigned char)key[i];
            if (c < 0x20U || c == 0x7FU) {
                return -(int)KIRA_STEAM_ENV_ERR_CTRL;
            }
            if (c == '=') {
                return -(int)KIRA_STEAM_ENV_ERR_FORMAT;
            }
        }
    }

    for (size_t i = 0U; i < val_len; i++) {
        unsigned char c = (unsigned char)val[i];
        if (c < 0x20U || c == 0x7FU) {
            return -(int)KIRA_STEAM_ENV_ERR_CTRL;
        }
    }

    uint32_t audit_flags = 0U;
    if (kira_steam_env_is_denylisted(key, key_len, allow_dll, &audit_flags)) {
        return -(int)KIRA_STEAM_ENV_ERR_DENYLIST;
    }
    if ((audit_flags & KIRA_STEAM_ENV_FLAG_DLL_OVERRIDES) != 0U) {
        next_flags |= KIRA_ENV_BLOCK_FLAG_DLL_SEEN;
    }

    /* Check for ASCII case-insensitive duplicate key in existing entries */
    size_t scan = 0U;
    while (scan < blk->len) {
        const char *entry = blk->data + scan;
        size_t end = scan;
        while (end < blk->len && blk->data[end] != '\0') {
            end++;
        }
        size_t entry_len = end - scan;
        size_t eq_start = (entry_len > 0U && entry[0] == '=') ? 1U : 0U;
        size_t eq_idx = eq_start;
        while (eq_idx < entry_len && entry[eq_idx] != '=') {
            eq_idx++;
        }
        if (eq_idx == 0U || eq_idx >= entry_len || (entry[0] == '=' && eq_idx < 2U)) {
            return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
        }
        if (eq_idx == key_len && kira_steam_env_key_eq_ci(entry, key, key_len)) {
            return -(int)KIRA_STEAM_ENV_ERR_DUP_KEY;
        }
        if (end >= blk->len) {
            return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
        }
        scan = end + 1U;
    }

    size_t kv_plus_eq = 0U;
    size_t entry_bytes = 0U;
    if (!kira_env_checked_add(key_len, 1U, &kv_plus_eq) ||
        !kira_env_checked_add(kv_plus_eq, val_len, &kv_plus_eq) ||
        !kira_env_checked_add(kv_plus_eq, 1U, &entry_bytes)) {
        return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
    }

    int rc = kira_env_block_reserve(blk, entry_bytes);
    if (rc != (int)KIRA_STEAM_ENV_OK) {
        return rc;
    }

    size_t write_pos = blk->len;
    memcpy(blk->data + write_pos, key, key_len);
    write_pos += key_len;
    blk->data[write_pos++] = '=';
    if (val_len > 0U) {
        memcpy(blk->data + write_pos, val, val_len);
        write_pos += val_len;
    }
    blk->data[write_pos++] = '\0';
    blk->data[write_pos] = '\0';
    blk->data[write_pos + 1U] = '\0';

    blk->len = write_pos;
    blk->entry_count++;
    /* Preserve slab promotion flag if reserve() promoted to 2 MiB slab */
    blk->flags = next_flags | (blk->flags & KIRA_ENV_BLOCK_FLAG_SLAB_2M);
    blk->flags &= ~KIRA_ENV_BLOCK_FLAG_SORTED;
    blk->policy_risk_i8 = kira_env_block_compute_risk_i8(blk->flags, KIRA_STEAM_ENV_OK);
    blk->chain_seq++;
    blk->chain_hash = kira_env_chain_step(blk->chain_hash,
                                          blk->chain_seq,
                                          KIRA_ENV_OP_APPEND,
                                          key, key_len,
                                          val, val_len,
                                          blk->policy_risk_i8);
    return (int)KIRA_STEAM_ENV_OK;
}

/*
 * Contract: kira_env_block_verify
 *   requires:   blk may be NULL (fail-closed); out_audit may be NULL.
 *   ensures:    verifies strict double-NUL termination, non-zero hash chain,
 *               policy_risk_i8 < 127, and full kira_steam_validate_env_block_l3
 *               audit with matching entry_count.
 *   terminates: bounded O(blk->len + blk->entry_count * probe_cost).
 *   effects:    mutates *out_audit if non-NULL.
 */
static int kira_env_block_verify(const kira_env_block_t *blk,
                                 kira_steam_env_audit_t *out_audit) {
    if (blk == NULL || blk->data == NULL) {
        if (out_audit != NULL) {
            memset(out_audit, 0, sizeof(*out_audit));
            out_audit->status = KIRA_STEAM_ENV_ERR_NULL;
            out_audit->env_risk_i8 = (int8_t)127;
        }
        return -(int)KIRA_STEAM_ENV_ERR_NULL;
    }
    if (!kira_env_block_has_double_nul(blk) || blk->chain_hash == 0ULL ||
        blk->policy_risk_i8 < 0 || blk->policy_risk_i8 >= 127) {
        if (out_audit != NULL) {
            memset(out_audit, 0, sizeof(*out_audit));
            out_audit->status = KIRA_STEAM_ENV_ERR_FRAMING;
            out_audit->env_risk_i8 = (int8_t)127;
        }
        return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
    }

    size_t total_len = 0U;
    if (!kira_env_checked_add(blk->len, (blk->len == 0U) ? 2U : 1U, &total_len)) {
        if (out_audit != NULL) {
            memset(out_audit, 0, sizeof(*out_audit));
            out_audit->status = KIRA_STEAM_ENV_ERR_ALLOC;
            out_audit->env_risk_i8 = (int8_t)127;
        }
        return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
    }

    uint8_t allow_cwd = ((blk->flags & KIRA_ENV_BLOCK_FLAG_ALLOW_CWD) != 0U) ? 1U : 0U;
    uint8_t allow_dll = ((blk->flags & KIRA_ENV_BLOCK_FLAG_ALLOW_DLL) != 0U) ? 1U : 0U;
    kira_steam_env_audit_t local_audit;
    int rc = kira_steam_validate_env_block_l3(blk->data, total_len,
                                              allow_cwd, allow_dll,
                                              &local_audit);
    if (rc == 0 && local_audit.entry_count != blk->entry_count) {
        local_audit.status = KIRA_STEAM_ENV_ERR_FRAMING;
        local_audit.env_risk_i8 = (int8_t)127;
        rc = -(int)KIRA_STEAM_ENV_ERR_FRAMING;
    }
    if (out_audit != NULL) {
        *out_audit = local_audit;
    }
    return rc;
}

/*
 * Contract: kira_env_span_cmp_ci
 *   requires:   base != NULL; a and b reference readable keys inside base.
 *   ensures:    orders entries ascending by ASCII case-insensitive key,
 *               breaking ties by shorter key length then byte offset.
 *   terminates: bounded O(min(a.key_len, b.key_len)).
 *   effects:    none (pure).
 */
static int kira_env_span_cmp_ci(const char *base,
                                const kira_env_span_t *a,
                                const kira_env_span_t *b) {
    size_t min_len = (a->key_len < b->key_len) ? a->key_len : b->key_len;
    for (size_t i = 0U; i < min_len; i++) {
        unsigned char ca = kira_steam_ascii_tolower_u8((unsigned char)base[a->off + i]);
        unsigned char cb = kira_steam_ascii_tolower_u8((unsigned char)base[b->off + i]);
        if (ca != cb) {
            return (ca < cb) ? -1 : 1;
        }
    }
    if (a->key_len != b->key_len) {
        return (a->key_len < b->key_len) ? -1 : 1;
    }
    if (a->off != b->off) {
        return (a->off < b->off) ? -1 : 1;
    }
    return 0;
}

/*
 * Contract: kira_env_spans_heapsort
 *   requires:   if count > 1 then spans != NULL && base != NULL.
 *   ensures:    sorts spans[0..count) in-place ascending via kira_env_span_cmp_ci
 *               using iterative heapsort (O(N log N) worst-case, O(1) stack,
 *               zero globals/.bss).
 *   terminates: bounded O(count * log2(count)).
 *   effects:    reorders spans[0..count) in place.
 */
static void kira_env_spans_heapsort(kira_env_span_t *spans,
                                    size_t count,
                                    const char *base) {
    if (spans == NULL || base == NULL || count < 2U) {
        return;
    }
    for (size_t start = count / 2U; start > 0U; start--) {
        size_t root = start - 1U;
        while (root < count / 2U) {
            size_t child = root * 2U + 1U;
            if (child + 1U < count &&
                kira_env_span_cmp_ci(base, &spans[child], &spans[child + 1U]) < 0) {
                child++;
            }
            if (kira_env_span_cmp_ci(base, &spans[root], &spans[child]) >= 0) {
                break;
            }
            kira_env_span_t tmp = spans[root];
            spans[root] = spans[child];
            spans[child] = tmp;
            root = child;
        }
    }
    for (size_t end = count - 1U; end > 0U; end--) {
        kira_env_span_t tmp = spans[0];
        spans[0] = spans[end];
        spans[end] = tmp;
        size_t root = 0U;
        while (root < end / 2U) {
            size_t child = root * 2U + 1U;
            if (child + 1U < end &&
                kira_env_span_cmp_ci(base, &spans[child], &spans[child + 1U]) < 0) {
                child++;
            }
            if (kira_env_span_cmp_ci(base, &spans[root], &spans[child]) >= 0) {
                break;
            }
            tmp = spans[root];
            spans[root] = spans[child];
            spans[child] = tmp;
            root = child;
        }
    }
}

/*
 * Contract: kira_env_block_build_sorted
 *   requires:   src != NULL && dst != NULL && src != dst.
 *   ensures:    constructs a canonically ASCII-CI sorted, double-NUL terminated
 *               copy of src into dst using checked size_t math, rejecting
 *               poisoned/uninitialized src state (chain_hash == 0 or
 *               policy_risk_i8 out of [0, 126]), chain_seq wrap, control/DEL
 *               bytes, malformed keys/drive-CWD entries, and out-of-bounds
 *               copies; preserves 2 MiB slab backing when enabled, verifies
 *               kira_huge_truss_buf_valid on span allocation, sets
 *               KIRA_ENV_BLOCK_FLAG_SORTED, and hash-chains dst->chain_hash
 *               directly from src->chain_hash. Fails closed on any error
 *               without leaking.
 *   terminates: bounded O(src->len + src->entry_count * log2(src->entry_count)).
 *   effects:    allocates dst backing buffer and temporary index via
 *               kira_huge_alloc_tier; mutates *dst.
 */
static int kira_env_block_build_sorted(const kira_env_block_t *src,
                                       kira_env_block_t *dst) {
    if (src == NULL || dst == NULL || src == dst || src->data == NULL) {
        return -(int)KIRA_STEAM_ENV_ERR_NULL;
    }
    if (!kira_env_block_has_double_nul(src) || src->chain_hash == 0ULL ||
        src->policy_risk_i8 < 0 || src->policy_risk_i8 >= 127) {
        return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
    }
    if (src->chain_seq == UINT64_MAX) {
        return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
    }

    size_t req_cap = 0U;
    if (!kira_env_checked_add(src->len, 2U, &req_cap)) {
        return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
    }

    bool use_slab = ((src->flags & KIRA_ENV_BLOCK_FLAG_SLAB_2M) != 0U);
    uint8_t allow_cwd = ((src->flags & KIRA_ENV_BLOCK_FLAG_ALLOW_CWD) != 0U) ? 1U : 0U;
    uint8_t allow_dll = ((src->flags & KIRA_ENV_BLOCK_FLAG_ALLOW_DLL) != 0U) ? 1U : 0U;
    int rc = kira_env_block_init(dst, req_cap, use_slab, allow_cwd, allow_dll);
    if (rc != (int)KIRA_STEAM_ENV_OK) {
        return rc;
    }

    if (src->entry_count > 0U) {
        size_t span_bytes = 0U;
        if (!kira_env_checked_mul((size_t)src->entry_count, sizeof(kira_env_span_t), &span_bytes)) {
            kira_env_block_free(dst);
            return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
        }
        kira_huge_buf_t span_buf = { NULL, 0U, false };
        kira_huge_tier_t tier = (span_bytes >= KIRA_HUGEPAGE_SIZE)
            ? KIRA_HUGE_TIER_2M
            : KIRA_HUGE_TIER_64K;
        if (!kira_huge_alloc_tier(span_bytes, tier, false, &span_buf) ||
            !kira_huge_truss_buf_valid(&span_buf, span_bytes)) {
            kira_huge_free(&span_buf);
            kira_env_block_free(dst);
            return -(int)KIRA_STEAM_ENV_ERR_ALLOC;
        }
        kira_env_span_t *spans = (kira_env_span_t *)span_buf.ptr;

        size_t idx = 0U;
        size_t pos = 0U;
        while (pos < src->len) {
            if (idx >= (size_t)src->entry_count) {
                kira_huge_free(&span_buf);
                kira_env_block_free(dst);
                return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
            }
            size_t end = pos;
            while (end < src->len && src->data[end] != '\0') {
                unsigned char c = (unsigned char)src->data[end];
                if (c < 0x20U || c == 0x7FU) {
                    kira_huge_free(&span_buf);
                    kira_env_block_free(dst);
                    return -(int)KIRA_STEAM_ENV_ERR_CTRL;
                }
                end++;
            }
            size_t entry_len = end - pos;
            size_t eq_start = (entry_len > 0U && src->data[pos] == '=') ? 1U : 0U;
            size_t eq_idx = eq_start;
            while (eq_idx < entry_len && src->data[pos + eq_idx] != '=') {
                eq_idx++;
            }
            if (eq_idx == 0U || eq_idx >= entry_len || end >= src->len ||
                (src->data[pos] == '=' && eq_idx < 2U)) {
                kira_huge_free(&span_buf);
                kira_env_block_free(dst);
                return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
            }
            spans[idx].off = pos;
            spans[idx].key_len = eq_idx;
            spans[idx].entry_len = entry_len;
            idx++;
            pos = end + 1U;
        }
        if (idx != (size_t)src->entry_count) {
            kira_huge_free(&span_buf);
            kira_env_block_free(dst);
            return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
        }

        kira_env_spans_heapsort(spans, idx, src->data);

        size_t out_pos = 0U;
        for (size_t i = 0U; i < idx; i++) {
            if (dst->cap < 2U || out_pos > dst->cap - 2U ||
                spans[i].entry_len >= dst->cap - 2U - out_pos) {
                kira_huge_free(&span_buf);
                kira_env_block_free(dst);
                return -(int)KIRA_STEAM_ENV_ERR_FRAMING;
            }
            memcpy(dst->data + out_pos, src->data + spans[i].off, spans[i].entry_len);
            out_pos += spans[i].entry_len;
            dst->data[out_pos++] = '\0';
        }
        dst->data[out_pos] = '\0';
        dst->data[out_pos + 1U] = '\0';
        dst->len = out_pos;
        dst->entry_count = src->entry_count;
        kira_huge_free(&span_buf);
    }

    dst->flags = src->flags | KIRA_ENV_BLOCK_FLAG_SORTED |
                 (dst->flags & KIRA_ENV_BLOCK_FLAG_SLAB_2M);
    dst->policy_risk_i8 = kira_env_block_compute_risk_i8(dst->flags, KIRA_STEAM_ENV_OK);
    dst->chain_seq = src->chain_seq + 1ULL;
    dst->chain_hash = kira_env_chain_step(src->chain_hash,
                                          dst->chain_seq,
                                          KIRA_ENV_OP_SORT_FINALIZE,
                                          NULL, 0U,
                                          NULL, 0U,
                                          dst->policy_risk_i8);
    return (int)KIRA_STEAM_ENV_OK;
}

/* -------------------------------------------------------------------------
 * Dual-Pass Restricted-SID Token & LPC/ALPC Port Gate
 * ------------------------------------------------------------------------- */

enum {
    KIRA_LPCP_VALIDATE_REASON_OK = 0U,
    KIRA_LPCP_VALIDATE_REASON_BAD_SIZE = 1U,
    KIRA_LPCP_VALIDATE_REASON_BAD_TYPE = 2U,
    KIRA_LPCP_VALIDATE_REASON_BAD_QOS = 3U,
    KIRA_LPCP_VALIDATE_REASON_INHERIT_FORBIDDEN = 4U,
    KIRA_LPCP_VALIDATE_REASON_NULL = 5U
};

enum {
    KIRA_NT_GATE_OK = 0,
    KIRA_NT_GATE_ERR_ARGS = -1,
    KIRA_NT_GATE_ERR_DENY_ACE = -2,
    KIRA_NT_GATE_ERR_NO_ALLOW = -3,
    KIRA_NT_GATE_ERR_RESTRICTED_MISS = -4,
    KIRA_NT_GATE_ERR_LPC_FRAME = -5
};

enum {
    KIRA_NT_ACE_ALLOW = 0U,
    KIRA_NT_ACE_DENY = 1U
};

typedef struct kira_nt_ace_l3 {
    uint64_t sid_hash;
    uint32_t access_mask;
    uint8_t ace_type;
    uint8_t pad[3];
} kira_nt_ace_l3_t;

typedef struct kira_nt_token_l3 {
    const uint64_t *normal_sids;
    size_t normal_sid_count;
    const uint64_t *restricted_sids;
    size_t restricted_sid_count;
    uint8_t is_restricted;
    uint8_t pad[7];
} kira_nt_token_l3_t;

typedef struct kira_nt_lpc_frame_l3 {
    size_t header_len;
    size_t data_len;
    size_t total_len;
    size_t max_frame_len;
    uint16_t msg_type;
    uint8_t qos_impersonation_level;
    uint8_t qos_context_mode;
    uint8_t qos_effective_only;
    uint8_t port_inheritable;
    uint8_t pad[2];
} kira_nt_lpc_frame_l3_t;

typedef struct kira_nt_gate_audit_l3 {
    int32_t status;
    uint32_t lpcp_reason;
    uint32_t pass1_granted;
    uint32_t pass2_granted;
    uint32_t effective_granted;
    uint32_t deny_hit;
    int8_t sandbox_risk_i8;
    uint8_t pad[7];
    uint64_t proof_hash;
} kira_nt_gate_audit_l3_t;

/*
 * Contract: kira_nt_fnv1a_mix_u64
 *   requires:   none.
 *   ensures:    folds all 8 little-endian bytes of value into FNV-1a 64-bit hash.
 *   terminates: constant time (8 iterations).
 *   effects:    none (pure).
 */
static uint64_t kira_nt_fnv1a_mix_u64(uint64_t hash, uint64_t value) {
    const uint64_t fnv_prime = 1099511628211ULL;
    for (uint32_t i = 0U; i < 8U; i++) {
        hash = (hash ^ (uint64_t)((value >> (i * 8U)) & 0xFFU)) * fnv_prime;
    }
    return hash;
}

/*
 * Contract: kira_nt_sid_in_list
 *   requires:   if count > 0 then sids != NULL.
 *   ensures:    returns true iff target_sid appears in sids[0..count).
 *   terminates: bounded by count.
 *   effects:    none (pure read-only scan).
 */
static bool kira_nt_sid_in_list(const uint64_t *sids, size_t count, uint64_t target_sid) {
    if (sids == NULL) {
        return false;
    }
    for (size_t i = 0U; i < count; i++) {
        if (sids[i] == target_sid) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_nt_port_and_token_gate_l3
 *   requires:   out_audit != NULL; token, dacl, and frame may be NULL (fail-closed).
 *               if dacl_count > 0 then dacl != NULL; if token->normal_sid_count > 0
 *               then token->normal_sids != NULL; if token->restricted_sid_count > 0
 *               then token->restricted_sids != NULL.
 *   ensures:    validates LPC/ALPC frame geometry, message type, QoS policy, and
 *               non-inheritable port invariant (LPCP_VALIDATE_REASON_* semantics);
 *               performs dual-pass restricted-SID ACL evaluation (Pass 1 normal
 *               SIDs, Pass 2 RestrictedSids intersection, DenyAce fail-closed);
 *               computes 0-float INT8 sandbox_risk_i8 (127 strictly on deny,
 *               [0, 126] on allow) and deterministic FNV-1a 64-bit proof_hash.
 *               Uses <= 4 KiB stack, 0 B .bss, and zero floating-point ops.
 *   terminates: bounded by dacl_count * (normal_sid_count + restricted_sid_count).
 *   effects:    mutates *out_audit.
 */
static int kira_nt_port_and_token_gate_l3(const kira_nt_token_l3_t *token,
                                          const kira_nt_ace_l3_t *dacl,
                                          size_t dacl_count,
                                          uint32_t desired_access,
                                          const kira_nt_lpc_frame_l3_t *frame,
                                          kira_nt_gate_audit_l3_t *out_audit) {
    if (out_audit == NULL) {
        return KIRA_NT_GATE_ERR_ARGS;
    }
    memset(out_audit, 0, sizeof(*out_audit));
    out_audit->sandbox_risk_i8 = (int8_t)127;

    uint64_t hash = 14695981039346656037ULL;
    hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)desired_access);

    if (token == NULL || frame == NULL || (dacl_count > 0U && dacl == NULL) ||
        desired_access == 0U ||
        (token->normal_sid_count > 0U && token->normal_sids == NULL) ||
        (token->restricted_sid_count > 0U && token->restricted_sids == NULL)) {
        out_audit->status = KIRA_NT_GATE_ERR_ARGS;
        out_audit->lpcp_reason = KIRA_LPCP_VALIDATE_REASON_NULL;
        out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)out_audit->lpcp_reason);
        return KIRA_NT_GATE_ERR_ARGS;
    }

    /* LPC/ALPC frame & QoS validation (non-inheritable port policy) */
    if (frame->port_inheritable != 0U) {
        out_audit->status = KIRA_NT_GATE_ERR_LPC_FRAME;
        out_audit->lpcp_reason = KIRA_LPCP_VALIDATE_REASON_INHERIT_FORBIDDEN;
        out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)out_audit->lpcp_reason);
        return KIRA_NT_GATE_ERR_LPC_FRAME;
    }
    if (frame->header_len < 24U || frame->max_frame_len == 0U ||
        frame->data_len > frame->max_frame_len ||
        frame->header_len > SIZE_MAX - frame->data_len ||
        frame->total_len != frame->header_len + frame->data_len) {
        out_audit->status = KIRA_NT_GATE_ERR_LPC_FRAME;
        out_audit->lpcp_reason = KIRA_LPCP_VALIDATE_REASON_BAD_SIZE;
        out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)out_audit->lpcp_reason);
        return KIRA_NT_GATE_ERR_LPC_FRAME;
    }
    if (frame->msg_type == 0U || frame->msg_type > 12U) {
        out_audit->status = KIRA_NT_GATE_ERR_LPC_FRAME;
        out_audit->lpcp_reason = KIRA_LPCP_VALIDATE_REASON_BAD_TYPE;
        out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)out_audit->lpcp_reason);
        return KIRA_NT_GATE_ERR_LPC_FRAME;
    }
    if (frame->qos_impersonation_level > 3U ||
        frame->qos_context_mode > 1U ||
        frame->qos_effective_only > 1U) {
        out_audit->status = KIRA_NT_GATE_ERR_LPC_FRAME;
        out_audit->lpcp_reason = KIRA_LPCP_VALIDATE_REASON_BAD_QOS;
        out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)out_audit->lpcp_reason);
        return KIRA_NT_GATE_ERR_LPC_FRAME;
    }

    hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)frame->total_len);
    hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)frame->msg_type);
    hash = kira_nt_fnv1a_mix_u64(
        hash,
        ((uint64_t)frame->qos_impersonation_level << 16U) |
        ((uint64_t)frame->qos_context_mode << 8U) |
        (uint64_t)frame->qos_effective_only);

    /* Pass 1: normal SID evaluation (DenyAce fails closed immediately) */
    uint32_t pass1_granted = 0U;
    for (size_t i = 0U; i < dacl_count; i++) {
        const kira_nt_ace_l3_t *ace = &dacl[i];
        if (!kira_nt_sid_in_list(token->normal_sids, token->normal_sid_count, ace->sid_hash)) {
            continue;
        }
        uint32_t overlap = ace->access_mask & desired_access;
        if (overlap == 0U) {
            continue;
        }
        hash = kira_nt_fnv1a_mix_u64(hash, ace->sid_hash ^ ((uint64_t)ace->ace_type << 56U));
        if (ace->ace_type == KIRA_NT_ACE_DENY) {
            out_audit->status = KIRA_NT_GATE_ERR_DENY_ACE;
            out_audit->deny_hit = 1U;
            out_audit->pass1_granted = pass1_granted;
            out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)overlap);
            return KIRA_NT_GATE_ERR_DENY_ACE;
        }
        if (ace->ace_type == KIRA_NT_ACE_ALLOW) {
            pass1_granted |= overlap;
        } else {
            out_audit->status = KIRA_NT_GATE_ERR_ARGS;
            out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)ace->ace_type);
            return KIRA_NT_GATE_ERR_ARGS;
        }
    }

    out_audit->pass1_granted = pass1_granted;
    if ((pass1_granted & desired_access) != desired_access) {
        out_audit->status = KIRA_NT_GATE_ERR_NO_ALLOW;
        out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)pass1_granted);
        return KIRA_NT_GATE_ERR_NO_ALLOW;
    }

    /* Pass 2: RestrictedSids intersection (fail-closed if restricted list misses) */
    uint32_t pass2_granted = pass1_granted;
    if (token->is_restricted != 0U) {
        pass2_granted = 0U;
        if (token->restricted_sids == NULL || token->restricted_sid_count == 0U) {
            out_audit->status = KIRA_NT_GATE_ERR_RESTRICTED_MISS;
            out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, 0x52455354ULL);
            return KIRA_NT_GATE_ERR_RESTRICTED_MISS;
        }
        for (size_t i = 0U; i < dacl_count; i++) {
            const kira_nt_ace_l3_t *ace = &dacl[i];
            if (!kira_nt_sid_in_list(token->restricted_sids,
                                     token->restricted_sid_count,
                                     ace->sid_hash)) {
                continue;
            }
            uint32_t overlap = ace->access_mask & desired_access;
            if (overlap == 0U) {
                continue;
            }
            hash = kira_nt_fnv1a_mix_u64(hash, ace->sid_hash ^ ((uint64_t)ace->ace_type << 48U));
            if (ace->ace_type == KIRA_NT_ACE_DENY) {
                out_audit->status = KIRA_NT_GATE_ERR_DENY_ACE;
                out_audit->deny_hit = 1U;
                out_audit->pass2_granted = pass2_granted;
                out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)overlap);
                return KIRA_NT_GATE_ERR_DENY_ACE;
            }
            if (ace->ace_type == KIRA_NT_ACE_ALLOW) {
                pass2_granted |= overlap;
            } else {
                out_audit->status = KIRA_NT_GATE_ERR_ARGS;
                out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)ace->ace_type);
                return KIRA_NT_GATE_ERR_ARGS;
            }
        }
    }

    uint32_t effective_granted = pass1_granted & pass2_granted;
    out_audit->pass2_granted = pass2_granted;
    out_audit->effective_granted = effective_granted;
    if ((effective_granted & desired_access) != desired_access) {
        out_audit->status = KIRA_NT_GATE_ERR_RESTRICTED_MISS;
        out_audit->proof_hash = kira_nt_fnv1a_mix_u64(hash, (uint64_t)effective_granted);
        return KIRA_NT_GATE_ERR_RESTRICTED_MISS;
    }

    /* 0-float INT8 sandbox risk score in [0, 126] on allow (127 strictly on deny) */
    int32_t risk = 0;
    if (frame->qos_impersonation_level >= 3U) {
        risk += 40;
    } else if (frame->qos_impersonation_level == 2U) {
        risk += 20;
    }
    if (frame->qos_effective_only == 0U) {
        risk += 15;
    }
    if (token->is_restricted == 0U) {
        risk += 20;
    }
    if (risk > 126) {
        risk = 126;
    }

    out_audit->status = KIRA_NT_GATE_OK;
    out_audit->lpcp_reason = KIRA_LPCP_VALIDATE_REASON_OK;
    out_audit->sandbox_risk_i8 = (int8_t)risk;
    out_audit->proof_hash = kira_nt_fnv1a_mix_u64(
        hash,
        ((uint64_t)effective_granted << 32U) | (uint64_t)(uint8_t)risk);
    return KIRA_NT_GATE_OK;
}

/* -------------------------------------------------------------------------
 * Full dosdevices/ Prefix Device-Map Gate & Chained Proof
 * ------------------------------------------------------------------------- */

#define KIRA_PREFIX_DEVMAP_OK              0U
#define KIRA_PREFIX_DEVMAP_ERR_ARGS        1U
#define KIRA_PREFIX_DEVMAP_ERR_PATH        2U
#define KIRA_PREFIX_DEVMAP_ERR_OPEN        3U
#define KIRA_PREFIX_DEVMAP_ERR_ESCAPE      4U
#define KIRA_PREFIX_DEVMAP_ERR_DUP_DRIVE   5U
#define KIRA_PREFIX_DEVMAP_ERR_ENV         6U
#define KIRA_PREFIX_DEVMAP_ERR_ALLOC       7U

#define KIRA_PREFIX_DEVMAP_FLAG_NO_SHADOW  (1U << 0)
#define KIRA_PREFIX_DEVMAP_FLAG_HUGE_GROW  (1U << 1)
#define KIRA_PREFIX_DEVMAP_FLAG_PFX_SUB    (1U << 2)
#define KIRA_PREFIX_DEVMAP_FLAG_HAS_DRIVE  (1U << 3)

#define KIRA_PREFIX_DEVMAP_STACK_LIMIT     64U
#define KIRA_PREFIX_DEVMAP_FNV1A_OFFSET    14695981039346656037ULL
#define KIRA_PREFIX_DEVMAP_FNV1A_PRIME     1099511628211ULL

typedef struct {
    uint64_t chained_proof;     /* FNV-1a 64-bit proof chained over path, devmap, env */
    uint64_t env_proof_hash;    /* Chained env_audit->proof_hash */
    uint32_t entries_scanned;   /* Total dosdevices/ entries inspected */
    uint32_t symlink_entries;   /* Symlink entries resolved via readlinkat() */
    uint32_t rejected_entries;  /* Escaping, reserved, or duplicate entries */
    uint32_t huge_promoted;     /* 1 iff entry hash table grew to kira_huge_alloc_tier */
    uint32_t flags;             /* KIRA_PREFIX_DEVMAP_FLAG_* bitmask */
    int8_t   path_risk_i8;      /* 0-float INT8 [0..126], 127 = fail-closed */
    int8_t   env_risk_i8;       /* 0-float INT8 [0..126], 127 = fail-closed */
    int8_t   combined_risk_i8;  /* 0-float INT8 [0..126] allow, 127 = fail-closed */
    uint8_t  status;            /* KIRA_PREFIX_DEVMAP_OK or KIRA_PREFIX_DEVMAP_ERR_* */
    uint32_t reserved;          /* Zeroed padding */
} kira_prefix_devmap_audit_l3_t;

_Static_assert(sizeof(kira_prefix_devmap_audit_l3_t) <= 64U,
               "kira_prefix_devmap_audit_l3_t must remain <= 64 bytes");

/*
 * Contract: kira_prefix_devmap_fnv1a_bytes
 *   requires:   data != NULL when len > 0.
 *   ensures:    folds data[0..len) into FNV-1a 64-bit accumulator h.
 *   terminates: O(len).
 *   effects:    none (pure).
 */
static uint64_t kira_prefix_devmap_fnv1a_bytes(uint64_t h,
                                               const void *data,
                                               size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= KIRA_PREFIX_DEVMAP_FNV1A_PRIME;
    }
    return h;
}

/*
 * Contract: kira_prefix_devmap_is_drive_link
 *   requires:   name != NULL.
 *   ensures:    returns true iff name matches ASCII [A-Za-z]: and writes
 *               lowercase drive index [0..25] to *out_idx when non-NULL.
 *   terminates: O(1).
 *   effects:    writes *out_idx when matched and non-NULL.
 */
static bool kira_prefix_devmap_is_drive_link(const char *name, uint32_t *out_idx) {
    if (name == NULL) {
        return false;
    }
    unsigned char c0 = (unsigned char)name[0];
    if (name[1] != ':' || name[2] != '\0') {
        return false;
    }
    if (c0 >= 'A' && c0 <= 'Z') {
        if (out_idx != NULL) {
            *out_idx = (uint32_t)(c0 - 'A');
        }
        return true;
    }
    if (c0 >= 'a' && c0 <= 'z') {
        if (out_idx != NULL) {
            *out_idx = (uint32_t)(c0 - 'a');
        }
        return true;
    }
    return false;
}

/*
 * Contract: kira_prefix_devmap_target_escapes
 *   requires:   target != NULL && target_len > 0.
 *   ensures:    returns true iff a dosdevices/ symlink target escapes prefix
 *               containment (absolute '/', control/non-ASCII bytes, 'z:' root
 *               alias, or '..' traversal outside the single standard Wine
 *               '../drive_c' prefix root).
 *   terminates: O(target_len).
 *   effects:    none (pure).
 */
static bool kira_prefix_devmap_target_escapes(const char *target,
                                              size_t target_len) {
    if (target == NULL || target_len == 0U) {
        return true;
    }
    for (size_t i = 0U; i < target_len; i++) {
        unsigned char c = (unsigned char)target[i];
        if (c < 0x20U || c >= 0x7FU) {
            return true;
        }
    }
    if (target[0] == '/' || target[0] == '\\') {
        return true;
    }

    const char *rel = target;
    size_t rel_len = target_len;

    /* Permit standard Wine layout: dosdevices/c: -> ../drive_c (or subpaths). */
    if (rel_len >= 10U &&
        memcmp(rel, "../drive_c", 10U) == 0 &&
        (rel_len == 10U || rel[10] == '/' || rel[10] == '\\')) {
        if (rel_len == 10U) {
            return false;
        }
        rel += 11U;
        rel_len -= 11U;
        if (rel_len == 0U) {
            return false;
        }
    }

    uint64_t trace_hash = 0ULL;
    if (kira_nt_resolve_beneath(rel, 4U, 0U, NULL, 0U, &trace_hash) != KIRA_STEAM_OK) {
        return true;
    }
    return false;
}

typedef struct {
    uint64_t stack_hashes[KIRA_PREFIX_DEVMAP_STACK_LIMIT];
    uint64_t *heap_hashes;
    kira_huge_buf_t huge_buf;
    size_t count;
    size_t cap;
    bool huge_promoted;
} kira_devmap_seen_t;

/*
 * Contract: kira_devmap_seen_insert
 *   requires:   seen != NULL.
 *   ensures:    inserts FNV-1a entry name hash h; detects duplicates (sets
 *               *is_dup = true); grows via kira_huge_alloc_tier (no 4 MiB cap)
 *               when entry count exceeds KIRA_PREFIX_DEVMAP_STACK_LIMIT (64).
 *   terminates: O(count).
 *   effects:    may allocate/free via kira_huge_alloc_tier / kira_huge_free.
 */
static bool kira_devmap_seen_insert(kira_devmap_seen_t *seen,
                                    uint64_t h,
                                    bool *is_dup) {
    if (seen == NULL || is_dup == NULL) {
        return false;
    }
    *is_dup = false;

    const uint64_t *arr = (seen->heap_hashes != NULL)
                              ? seen->heap_hashes
                              : seen->stack_hashes;
    for (size_t i = 0U; i < seen->count; i++) {
        if (arr[i] == h) {
            *is_dup = true;
            return false;
        }
    }

    if (seen->heap_hashes == NULL && seen->count < KIRA_PREFIX_DEVMAP_STACK_LIMIT) {
        seen->stack_hashes[seen->count++] = h;
        return true;
    }

    if (seen->count >= seen->cap) {
        size_t new_cap = (seen->cap == 0U) ? 128U : (seen->cap * 2U);
        if (new_cap < seen->cap || new_cap > (SIZE_MAX / sizeof(uint64_t))) {
            return false;
        }
        size_t need_bytes = new_cap * sizeof(uint64_t);
        if (need_bytes < KIRA_MTHP_64K_SIZE) {
            need_bytes = KIRA_MTHP_64K_SIZE;
            new_cap = need_bytes / sizeof(uint64_t);
        }
        kira_huge_buf_t next_buf = { NULL, 0U, false };
        kira_huge_tier_t tier = (need_bytes >= KIRA_HUGEPAGE_SIZE)
            ? KIRA_HUGE_TIER_2M
            : KIRA_HUGE_TIER_64K;
        if (!kira_huge_alloc_tier(need_bytes, tier, true, &next_buf) ||
            !kira_huge_truss_buf_valid(&next_buf, need_bytes)) {
            kira_huge_free(&next_buf);
            return false;
        }
        uint64_t *dst = (uint64_t *)next_buf.ptr;
        if (seen->count > 0U) {
            memcpy(dst, arr, seen->count * sizeof(uint64_t));
        }
        if (seen->heap_hashes != NULL) {
            kira_huge_free(&seen->huge_buf);
        }
        seen->huge_buf = next_buf;
        seen->heap_hashes = dst;
        seen->cap = new_cap;
        seen->huge_promoted = true;
    }

    seen->heap_hashes[seen->count++] = h;
    return true;
}

/*
 * Contract: kira_devmap_seen_free
 *   requires:   seen may be NULL.
 *   ensures:    releases any heap/huge-tier hash buffer owned by seen and
 *               resets heap_hashes, count, cap, and huge_promoted to empty state.
 *   terminates: O(1).
 *   effects:    may call kira_huge_free; mutates *seen when non-NULL.
 */
static void kira_devmap_seen_free(kira_devmap_seen_t *seen) {
    if (seen != NULL) {
        if (seen->heap_hashes != NULL) {
            kira_huge_free(&seen->huge_buf);
            seen->heap_hashes = NULL;
        }
        seen->count = 0U;
        seen->cap = 0U;
        seen->huge_promoted = false;
    }
}

/*
 * Contract: kira_prefix_devmap_audit_dir
 *   requires:   parent_fd >= 0, subname != NULL, audit != NULL, hash_io != NULL.
 *   ensures:    enumerates all entries inside parent_fd/subname via
 *               openat2(RESOLVE_NO_SYMLINKS) + fdopendir() + readlinkat(),
 *               with no GlobalDosDevicesDirectory shadow fallback. Rejects
 *               any z:/Z: entry, duplicate CI drive letter, escaping symlink
 *               target, control/non-ASCII entry name, or non-regular/non-dir
 *               unexpected entry. Grows seen-entry storage via
 *               kira_huge_alloc_tier past 64 entries.
 *   terminates: bounded by directory entries in parent_fd/subname.
 *   effects:    read-only directory enumeration and readlinkat() calls;
 *               temporary huge-tier alloc if > 64 entries.
 */
static uint8_t kira_prefix_devmap_audit_dir(int parent_fd,
                                            const char *subname,
                                            kira_prefix_devmap_audit_l3_t *audit,
                                            uint64_t *hash_io,
                                            int32_t *extra_risk_io) {
    struct stat st;
    if (fstatat(parent_fd, subname, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return KIRA_PREFIX_DEVMAP_OK;
        }
        return KIRA_PREFIX_DEVMAP_ERR_OPEN;
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        audit->rejected_entries++;
        return KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
    }

    int dos_fd = -1;
    if (kira_steam_openat2_nosym(parent_fd, subname, O_RDONLY | O_DIRECTORY, 0U, &dos_fd) != KIRA_STEAM_OK ||
        dos_fd < 0) {
        return KIRA_PREFIX_DEVMAP_ERR_OPEN;
    }

    DIR *dir = fdopendir(dos_fd);
    if (dir == NULL) {
        close(dos_fd);
        return KIRA_PREFIX_DEVMAP_ERR_OPEN;
    }
    /* dir now owns dos_fd; closed via closedir(dir). */

    kira_devmap_seen_t seen;
    memset(&seen, 0, sizeof(seen));
    uint32_t drive_mask = 0U;
    uint8_t status = KIRA_PREFIX_DEVMAP_OK;
    char link_buf[KIRA_STEAM_MAX_PATH];

    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            if (errno != 0) {
                status = KIRA_PREFIX_DEVMAP_ERR_OPEN;
            }
            break;
        }
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            continue;
        }
        size_t name_len = strnlen(name, KIRA_STEAM_MAX_PATH);
        if (name_len == 0U || name_len >= KIRA_STEAM_MAX_PATH) {
            audit->rejected_entries++;
            status = KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
            break;
        }

        audit->entries_scanned++;
        *hash_io = kira_prefix_devmap_fnv1a_bytes(*hash_io, name, name_len);
        *hash_io = kira_prefix_devmap_fnv1a_bytes(*hash_io, "\0", 1U);

        /* Track CI-normalized entry hash with HugePage growth past 64 entries. */
        uint64_t name_hash = kira_steam_env_hash_key_ci(name, name_len);
        bool is_dup = false;
        if (!kira_devmap_seen_insert(&seen, name_hash, &is_dup)) {
            audit->rejected_entries++;
            status = is_dup ? KIRA_PREFIX_DEVMAP_ERR_DUP_DRIVE
                            : KIRA_PREFIX_DEVMAP_ERR_ALLOC;
            break;
        }

        /* Reject any non-printable / non-ASCII entry name. */
        for (size_t i = 0U; i < name_len; i++) {
            unsigned char c = (unsigned char)name[i];
            if (c < 0x20U || c >= 0x7FU || c == '/' || c == '\\') {
                audit->rejected_entries++;
                status = KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
                break;
            }
        }
        if (status != KIRA_PREFIX_DEVMAP_OK) {
            break;
        }

        uint32_t drive_idx = 0U;
        if (kira_prefix_devmap_is_drive_link(name, &drive_idx)) {
            audit->flags |= KIRA_PREFIX_DEVMAP_FLAG_HAS_DRIVE;
            /* z: / Z: unconditionally exposes host root. */
            if (drive_idx == 25U) {
                audit->rejected_entries++;
                status = KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
                break;
            }
            if ((drive_mask & (1U << drive_idx)) != 0U) {
                audit->rejected_entries++;
                status = KIRA_PREFIX_DEVMAP_ERR_DUP_DRIVE;
                break;
            }
            drive_mask |= (1U << drive_idx);
            /* Non-C: drive letters carry elevated review risk. */
            if (drive_idx != 2U) {
                *extra_risk_io += 8;
            }
        }

        struct stat est;
        if (fstatat(dos_fd, name, &est, AT_SYMLINK_NOFOLLOW) != 0) {
            audit->rejected_entries++;
            status = KIRA_PREFIX_DEVMAP_ERR_OPEN;
            break;
        }
        if (S_ISLNK(est.st_mode)) {
            audit->symlink_entries++;
            ssize_t rlen = readlinkat(dos_fd, name, link_buf, sizeof(link_buf) - 1U);
            if (rlen <= 0 || (size_t)rlen >= sizeof(link_buf) - 1U) {
                audit->rejected_entries++;
                status = KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
                break;
            }
            link_buf[rlen] = '\0';
            *hash_io = kira_prefix_devmap_fnv1a_bytes(*hash_io, link_buf, (size_t)rlen);
            if (kira_prefix_devmap_target_escapes(link_buf, (size_t)rlen)) {
                audit->rejected_entries++;
                status = KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
                break;
            }
        } else if (!S_ISREG(est.st_mode)) {
            /* Directories, FIFOs, sockets, and device nodes inside dosdevices/ are disallowed. */
            audit->rejected_entries++;
            status = KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
            break;
        }
    }

    if (seen.huge_promoted) {
        audit->huge_promoted = 1U;
        audit->flags |= KIRA_PREFIX_DEVMAP_FLAG_HUGE_GROW;
    }
    kira_devmap_seen_free(&seen);
    closedir(dir);
    return status;
}

/*
 * Contract: kira_prefix_devmap_gate_l3
 *   requires:   prefix_path != NULL && out_audit != NULL;
 *               env_audit != NULL for allow verdict.
 *   ensures:    audits all entries in <prefix_path>/dosdevices and
 *               <prefix_path>/pfx/dosdevices (if present) via openat2/fdopendir
 *               + readlinkat() with zero GlobalDosDevicesDirectory shadow
 *               fallback, pairs path_risk_i8 and env_risk_i8 into a unified
 *               combined_risk_i8 ([0..126] allow, 127 fail-closed), and records
 *               a deterministic FNV-1a 64-bit chained_proof.
 *   terminates: bounded by prefix length and dosdevices/ entry count.
 *   effects:    read-only directory/symlink inspection; mutates *out_audit.
 */
int kira_prefix_devmap_gate_l3(const char *prefix_path,
                               const kira_steam_env_audit_t *env_audit,
                               bool prefix_hardened,
                               kira_prefix_devmap_audit_l3_t *out_audit) {
    if (out_audit == NULL) {
        return -(int)KIRA_PREFIX_DEVMAP_ERR_ARGS;
    }
    memset(out_audit, 0, sizeof(*out_audit));
    out_audit->path_risk_i8 = (int8_t)127;
    out_audit->env_risk_i8 = (int8_t)127;
    out_audit->combined_risk_i8 = (int8_t)127;
    out_audit->flags = KIRA_PREFIX_DEVMAP_FLAG_NO_SHADOW;

    uint64_t proof = KIRA_PREFIX_DEVMAP_FNV1A_OFFSET;

    if (prefix_path == NULL || prefix_path[0] == '\0') {
        out_audit->status = KIRA_PREFIX_DEVMAP_ERR_ARGS;
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, "ARGS", 4U);
        return -(int)out_audit->status;
    }

    if (kira_steam_compat_validate_prefix_path(prefix_path) != KIRA_STEAM_OK) {
        out_audit->status = KIRA_PREFIX_DEVMAP_ERR_PATH;
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, "PATH", 4U);
        return -(int)out_audit->status;
    }

    uint64_t path_trace = 0ULL;
    if (kira_nt_resolve_beneath(prefix_path, 4U, 0U, NULL, 0U, &path_trace) != KIRA_STEAM_OK) {
        out_audit->status = KIRA_PREFIX_DEVMAP_ERR_PATH;
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, "RESV", 4U);
        return -(int)out_audit->status;
    }
    proof = kira_prefix_devmap_fnv1a_bytes(proof, &path_trace, sizeof(path_trace));

    int32_t path_risk = prefix_hardened ? 0 : 127;
    if (path_risk >= 127) {
        out_audit->status = KIRA_PREFIX_DEVMAP_ERR_PATH;
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, "HARD", 4U);
        return -(int)out_audit->status;
    }

    if (env_audit == NULL ||
        env_audit->status != KIRA_STEAM_ENV_OK ||
        env_audit->env_risk_i8 < 0 ||
        env_audit->env_risk_i8 >= 127) {
        out_audit->status = KIRA_PREFIX_DEVMAP_ERR_ENV;
        if (env_audit != NULL) {
            out_audit->env_proof_hash = env_audit->proof_hash;
            proof = kira_prefix_devmap_fnv1a_bytes(proof, &env_audit->proof_hash, sizeof(env_audit->proof_hash));
        }
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, "ENV", 3U);
        return -(int)out_audit->status;
    }

    out_audit->env_risk_i8 = env_audit->env_risk_i8;
    out_audit->env_proof_hash = env_audit->proof_hash;
    proof = kira_prefix_devmap_fnv1a_bytes(proof, &env_audit->proof_hash, sizeof(env_audit->proof_hash));

    char clean_prefix[KIRA_STEAM_MAX_PATH];
    if (kira_steam_trim_trailing_slashes(prefix_path, clean_prefix, sizeof(clean_prefix)) != KIRA_STEAM_OK ||
        strcmp(clean_prefix, "/") == 0) {
        out_audit->status = KIRA_PREFIX_DEVMAP_ERR_PATH;
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, "TRIM", 4U);
        return -(int)out_audit->status;
    }

    int pfx_root_fd = -1;
    if (kira_steam_openat2_nosym(AT_FDCWD, clean_prefix, O_RDONLY | O_DIRECTORY, 0U, &pfx_root_fd) != KIRA_STEAM_OK ||
        pfx_root_fd < 0) {
        out_audit->status = KIRA_PREFIX_DEVMAP_ERR_OPEN;
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, "OPEN", 4U);
        return -(int)out_audit->status;
    }

    int32_t extra_risk = 0;
    uint8_t rc = kira_prefix_devmap_audit_dir(pfx_root_fd, "dosdevices", out_audit, &proof, &extra_risk);
    if (rc == KIRA_PREFIX_DEVMAP_OK) {
        struct stat pfx_st;
        if (fstatat(pfx_root_fd, "pfx", &pfx_st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (S_ISLNK(pfx_st.st_mode) || !S_ISDIR(pfx_st.st_mode)) {
                out_audit->rejected_entries++;
                rc = KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
            } else {
                int pfx_sub_fd = -1;
                if (kira_steam_openat2_nosym(pfx_root_fd, "pfx", O_RDONLY | O_DIRECTORY, 0U, &pfx_sub_fd) != KIRA_STEAM_OK ||
                    pfx_sub_fd < 0) {
                    rc = KIRA_PREFIX_DEVMAP_ERR_OPEN;
                } else {
                    out_audit->flags |= KIRA_PREFIX_DEVMAP_FLAG_PFX_SUB;
                    rc = kira_prefix_devmap_audit_dir(pfx_sub_fd, "dosdevices", out_audit, &proof, &extra_risk);
                    close(pfx_sub_fd);
                }
            }
        } else if (errno != ENOENT && errno != ENOTDIR) {
            rc = KIRA_PREFIX_DEVMAP_ERR_OPEN;
        }
    }
    close(pfx_root_fd);

    if (out_audit->symlink_entries > 8U) {
        extra_risk += 4;
    }
    path_risk += extra_risk;
    if (rc != KIRA_PREFIX_DEVMAP_OK || path_risk >= 127) {
        out_audit->status = (rc != KIRA_PREFIX_DEVMAP_OK) ? rc : KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
        out_audit->path_risk_i8 = (int8_t)127;
        out_audit->combined_risk_i8 = (int8_t)127;
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, &out_audit->status, 1U);
        return -(int)out_audit->status;
    }

    int32_t combined = path_risk + (int32_t)out_audit->env_risk_i8;
    if (combined < 0) {
        combined = 0;
    }
    if (combined >= 127) {
        out_audit->status = KIRA_PREFIX_DEVMAP_ERR_ESCAPE;
        out_audit->path_risk_i8 = (int8_t)path_risk;
        out_audit->combined_risk_i8 = (int8_t)127;
        out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, "SAT", 3U);
        return -(int)out_audit->status;
    }

    out_audit->path_risk_i8 = (int8_t)path_risk;
    out_audit->combined_risk_i8 = (int8_t)combined;
    out_audit->status = KIRA_PREFIX_DEVMAP_OK;
    uint8_t risk_byte = (uint8_t)out_audit->combined_risk_i8;
    out_audit->chained_proof = kira_prefix_devmap_fnv1a_bytes(proof, &risk_byte, 1U);
    return (int)KIRA_PREFIX_DEVMAP_OK;
}

/* -------------------------------------------------------------------------
 * Dynamic MS-DOS environment slab & path canonicalizer with proof hash
 * ------------------------------------------------------------------------- */

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} kira_env_slab_t;

/*
 * Contract: kira_dos_buf_grow
 *   requires:   buf_io != NULL && cap_io != NULL.
 *   ensures:    grows *buf_io with checked size_t arithmetic (no 128 B / 32 KiB
 *               / 4 MiB ceiling) so that *cap_io >= need.
 *   terminates: O(1) doubling iterations bounded by SIZE_MAX.
 *   effects:    heap allocation via realloc; updates *buf_io and *cap_io on success.
 */
static int kira_dos_buf_grow(char **buf_io, size_t *cap_io, size_t need) {
    if (buf_io == NULL || cap_io == NULL) {
        return KIRA_STEAM_ERR_ARGS;
    }
    if (need <= *cap_io) {
        return KIRA_STEAM_OK;
    }
    size_t new_cap = (*cap_io > 0U) ? *cap_io : 256U;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = need;
            break;
        }
        new_cap *= 2U;
    }
    char *nb = (char *)realloc(*buf_io, new_cap);
    if (nb == NULL) {
        return -ENOMEM;
    }
    *buf_io = nb;
    *cap_io = new_cap;
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_dos_buf_append
 *   requires:   buf_io != NULL, len_io != NULL, cap_io != NULL;
 *               if data_len > 0 then data != NULL.
 *   ensures:    appends data[0..data_len) plus trailing NUL with checked growth.
 *   terminates: O(data_len).
 *   effects:    may reallocate *buf_io; mutates *len_io, *cap_io.
 */
static int kira_dos_buf_append(char **buf_io,
                               size_t *len_io,
                               size_t *cap_io,
                               const char *data,
                               size_t data_len) {
    if (buf_io == NULL || len_io == NULL || cap_io == NULL ||
        (data_len > 0U && data == NULL)) {
        return KIRA_STEAM_ERR_ARGS;
    }
    size_t next_len = 0U;
    size_t need = 0U;
    if (!kira_env_checked_add(*len_io, data_len, &next_len) ||
        !kira_env_checked_add(next_len, 1U, &need)) {
        return -ENOMEM;
    }
    int grc = kira_dos_buf_grow(buf_io, cap_io, need);
    if (grc != KIRA_STEAM_OK) {
        return grc;
    }
    if (data_len > 0U) {
        memcpy(*buf_io + *len_io, data, data_len);
    }
    *len_io = next_len;
    (*buf_io)[next_len] = '\0';
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_dos_resolve_path
 *   requires:   in != NULL, out != NULL, out_len != NULL, proof_hash != NULL;
 *               if env != NULL then env->len <= env->cap and
 *               (env->len == 0 || env->buf != NULL).
 *   ensures:    canonicalizes MS-DOS/NT paths using dynamic checked heap growth
 *               (no fixed 128 B / 32 KiB / 4 MiB ceiling), fails closed on
 *               embedded NUL framing corruption in env, raw 0x05/0xE5 byte
 *               smuggling in env or path, control bytes, ADS colons, reserved
 *               DOS device names, and '..' traversal escapes past root depth;
 *               stores caller-owned NUL-terminated result in *out, byte length
 *               in *out_len, and a deterministic 0-float FNV-1a 64-bit proof
 *               binding the canonicalized output to the environment snapshot
 *               in *proof_hash.
 *   terminates: O((env ? env->len : 0) + strlen(in)).
 *   effects:    heap allocates *out on success; zeroes outputs on failure.
 */
int kira_dos_resolve_path(const kira_env_slab_t *env,
                          const char *in,
                          char **out,
                          size_t *out_len,
                          uint64_t *proof_hash) {
    if (in == NULL || out == NULL || out_len == NULL || proof_hash == NULL) {
        if (out != NULL) {
            *out = NULL;
        }
        if (out_len != NULL) {
            *out_len = 0U;
        }
        if (proof_hash != NULL) {
            *proof_hash = 0ULL;
        }
        return KIRA_STEAM_ERR_ARGS;
    }

    *out = NULL;
    *out_len = 0U;
    *proof_hash = 0ULL;

    if (in[0] == '\0') {
        return KIRA_STEAM_ERR_UNSAFE;
    }

    /* Validate environment slab without artificial 32 KiB / 4 MiB ceilings */
    size_t env_len = 0U;
    if (env != NULL) {
        if (env->len > env->cap || (env->len > 0U && env->buf == NULL)) {
            return KIRA_STEAM_ERR_ARGS;
        }
        env_len = env->len;
        bool prev_nul = false;
        for (size_t i = 0U; i < env_len; i++) {
            uint8_t b = env->buf[i];
            if (b == 0x05U || b == 0xE5U) {
                return KIRA_STEAM_ERR_UNSAFE;
            }
            if (b == 0x00U) {
                /* Embedded NUL / trailing data after double-NUL terminator */
                if (prev_nul && (i + 1U) < env_len) {
                    return KIRA_STEAM_ERR_UNSAFE;
                }
                prev_nul = true;
            } else {
                if (b < 0x20U || b == 0x7FU) {
                    return KIRA_STEAM_ERR_UNSAFE;
                }
                prev_nul = false;
            }
        }
    }

    const char *p = in;
    bool has_drive = false;
    char drive_ch = '\0';
    bool is_abs = false;

    /* Strip at most one leading \??\ or \\?\ prefix */
    if (strncmp(p, "\\??\\", 4U) == 0 || strncmp(p, "\\\\?\\", 4U) == 0) {
        p += 4U;
        is_abs = true;
    }

    /* Optional DOS drive letter prefix (e.g. C:\ or c:/) */
    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':') {
        has_drive = true;
        drive_ch = (char)toupper((unsigned char)p[0]);
        p += 2U;
        if (*p == '/' || *p == '\\') {
            is_abs = true;
            while (*p == '/' || *p == '\\') {
                p++;
            }
        }
    } else if (*p == '/' || *p == '\\') {
        is_abs = true;
        while (*p == '/' || *p == '\\') {
            p++;
        }
    }

    char *res = NULL;
    size_t res_len = 0U;
    size_t res_cap = 0U;
    size_t root_len = 0U;

    if (has_drive) {
        char prefix[3] = { drive_ch, ':', '/' };
        int rc = kira_dos_buf_append(&res, &res_len, &res_cap, prefix, is_abs ? 3U : 2U);
        if (rc != KIRA_STEAM_OK) {
            free(res);
            return rc;
        }
        root_len = res_len;
    } else if (is_abs) {
        int rc = kira_dos_buf_append(&res, &res_len, &res_cap, "/", 1U);
        if (rc != KIRA_STEAM_OK) {
            free(res);
            return rc;
        }
        root_len = res_len;
    }

    size_t depth = 0U;
    while (*p != '\0') {
        const char *seg_start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c == 0x7FU || c == 0xE5U || c == ':') {
                free(res);
                return KIRA_STEAM_ERR_UNSAFE;
            }
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        while (*p == '/' || *p == '\\') {
            p++;
        }
        if (seg_len == 0U) {
            continue;
        }
        if (seg_len == 1U && seg_start[0] == '.') {
            continue;
        }
        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            if (depth == 0U) {
                free(res);
                return KIRA_STEAM_ERR_UNSAFE;
            }
            depth--;
            while (res_len > root_len && res[res_len - 1U] != '/') {
                res_len--;
            }
            if (res_len > root_len && res[res_len - 1U] == '/') {
                res_len--;
            }
            res[res_len] = '\0';
            continue;
        }
        if (seg_start[seg_len - 1U] == ' ' || seg_start[seg_len - 1U] == '.' ||
            kira_steam_is_reserved_dos_name(seg_start, seg_len)) {
            free(res);
            return KIRA_STEAM_ERR_UNSAFE;
        }
        if (res_len > root_len) {
            int rc = kira_dos_buf_append(&res, &res_len, &res_cap, "/", 1U);
            if (rc != KIRA_STEAM_OK) {
                free(res);
                return rc;
            }
        }
        int rc = kira_dos_buf_append(&res, &res_len, &res_cap, seg_start, seg_len);
        if (rc != KIRA_STEAM_OK) {
            free(res);
            return rc;
        }
        depth++;
    }

    if (res == NULL) {
        int rc = kira_dos_buf_append(&res, &res_len, &res_cap, is_abs ? "/" : ".", 1U);
        if (rc != KIRA_STEAM_OK) {
            free(res);
            return rc;
        }
    }

    /* Compute deterministic FNV-1a 64-bit proof binding output to env snapshot */
    uint64_t h = 14695981039346656037ULL;
    h = kira_prefix_devmap_fnv1a_bytes(h, "DOSPATH", 7U);
    uint64_t env_len_u64 = (uint64_t)env_len;
    h = kira_prefix_devmap_fnv1a_bytes(h, &env_len_u64, sizeof(env_len_u64));
    if (env != NULL && env_len > 0U) {
        h = kira_prefix_devmap_fnv1a_bytes(h, env->buf, env_len);
    }
    uint8_t sep = 0xFFU;
    h = kira_prefix_devmap_fnv1a_bytes(h, &sep, 1U);
    uint64_t out_len_u64 = (uint64_t)res_len;
    h = kira_prefix_devmap_fnv1a_bytes(h, &out_len_u64, sizeof(out_len_u64));
    h = kira_prefix_devmap_fnv1a_bytes(h, res, res_len);

    *out = res;
    *out_len = res_len;
    *proof_hash = h;
    return KIRA_STEAM_OK;
}

/*
 * Contract: kira_steam_l3_guard_selftest
 *   requires:   none.
 *   ensures:    verifies 0-float INT8 Proton launch guard fail-closed/ramp behavior,
 *               env block validator checks, and dynamic kira_env_block (checked
 *               size_t math, double-NUL invariant, optional 2 MiB slab, sorting,
 *               and hash-chained launch proof), dual-pass restricted-SID ACL
 *               and LPC/ALPC frame/QoS gate, and expanded denylist with
 *               kira_prefix_devmap_gate_l3 (0 = pass).
 *   terminates: bounded over fixed test vectors.
 *   effects:    temporary huge-tier/heap alloc & free during selftest checks.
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

    /* Environment block validation checks */
    kira_steam_env_audit_t audit;

    /* Valid double-NUL block */
    static const char k_env_ok[] = "PATH=/usr/bin\0HOME=/tmp\0";
    if (kira_steam_validate_env_block_l3(k_env_ok, sizeof(k_env_ok), 0U, 0U, &audit) != 0 ||
        audit.entry_count != 2U || audit.env_risk_i8 != 0 ||
        audit.status != KIRA_STEAM_ENV_OK || audit.proof_hash == 0ULL) {
        return -7;
    }

    /* Missing double-NUL terminator */
    static const char k_env_no_dnul[] = "PATH=/usr/bin";
    if (kira_steam_validate_env_block_l3(k_env_no_dnul, sizeof(k_env_no_dnul), 0U, 0U, &audit) >= 0 ||
        audit.status != KIRA_STEAM_ENV_ERR_FRAMING || audit.env_risk_i8 != 127) {
        return -8;
    }

    /* Trailing garbage after double-NUL */
    static const char k_env_trail[] = "PATH=/usr/bin\0\0X=1\0";
    if (kira_steam_validate_env_block_l3(k_env_trail, sizeof(k_env_trail), 0U, 0U, &audit) >= 0 ||
        audit.status != KIRA_STEAM_ENV_ERR_FRAMING || audit.env_risk_i8 != 127) {
        return -9;
    }

    /* Case-insensitive duplicate PATH / Path */
    static const char k_env_dup[] = "PATH=/a\0Path=/b\0";
    if (kira_steam_validate_env_block_l3(k_env_dup, sizeof(k_env_dup), 0U, 0U, &audit) >= 0 ||
        audit.status != KIRA_STEAM_ENV_ERR_DUP_KEY || audit.env_risk_i8 != 127) {
        return -10;
    }

    /* LD_PRELOAD loader denylist reject */
    static const char k_env_ld[] = "LD_PRELOAD=/tmp/evil.so\0";
    if (kira_steam_validate_env_block_l3(k_env_ld, sizeof(k_env_ld), 0U, 0U, &audit) >= 0 ||
        audit.status != KIRA_STEAM_ENV_ERR_DENYLIST || audit.env_risk_i8 != 127) {
        return -11;
    }

    /* Leading-'=' per-drive CWD variable reject unless explicitly allowed */
    static const char k_env_cwd[] = "=C:=C:\\Windows\0";
    if (kira_steam_validate_env_block_l3(k_env_cwd, sizeof(k_env_cwd), 0U, 0U, &audit) >= 0 ||
        audit.status != KIRA_STEAM_ENV_ERR_DRIVE_CWD || audit.env_risk_i8 != 127) {
        return -12;
    }
    if (kira_steam_validate_env_block_l3(k_env_cwd, sizeof(k_env_cwd), 1U, 0U, &audit) != 0 ||
        audit.entry_count != 1U || audit.env_risk_i8 <= 0) {
        return -13;
    }

    /* ASCII control byte reject */
    static const char k_env_ctrl[] = "FOO=bar\x01" "baz\0";
    if (kira_steam_validate_env_block_l3(k_env_ctrl, sizeof(k_env_ctrl), 0U, 0U, &audit) >= 0 ||
        audit.status != KIRA_STEAM_ENV_ERR_CTRL || audit.env_risk_i8 != 127) {
        return -14;
    }

    /* WINEDLLOVERRIDES gated by allow_dll_overrides */
    static const char k_env_dll[] = "WINEDLLOVERRIDES=dinput=n,b\0";
    if (kira_steam_validate_env_block_l3(k_env_dll, sizeof(k_env_dll), 0U, 0U, &audit) >= 0 ||
        audit.status != KIRA_STEAM_ENV_ERR_DENYLIST || audit.env_risk_i8 != 127) {
        return -15;
    }
    if (kira_steam_validate_env_block_l3(k_env_dll, sizeof(k_env_dll), 0U, 1U, &audit) != 0 ||
        audit.env_risk_i8 <= 0) {
        return -16;
    }

    /* >64 entries triggers kira_huge_alloc_tier promotion */
    char big_env[1024];
    size_t big_pos = 0U;
    for (uint32_t i = 0U; i < 80U; i++) {
        int n = snprintf(big_env + big_pos, sizeof(big_env) - big_pos, "V%02u=%u", i, i);
        if (n <= 0 || (size_t)n + 1U >= sizeof(big_env) - big_pos) {
            return -17;
        }
        big_pos += (size_t)n + 1U;
    }
    big_env[big_pos++] = '\0';
    if (kira_steam_validate_env_block_l3(big_env, big_pos, 0U, 0U, &audit) != 0 ||
        audit.entry_count != 80U || audit.huge_promoted != 1U ||
        (audit.flags & KIRA_STEAM_ENV_FLAG_HUGE_PROMOTED) == 0U) {
        return -18;
    }

    /* Dynamic kira_env_block: checked size_t math overflow guards */
    {
        size_t out_sz = 0U;
        if (kira_env_checked_add(SIZE_MAX, 1U, &out_sz) ||
            kira_env_checked_add(SIZE_MAX - 4U, 5U, &out_sz) ||
            kira_env_checked_mul(SIZE_MAX / 2U + 1U, 2U, &out_sz) ||
            !kira_env_checked_add(4096U, 2U, &out_sz) || out_sz != 4098U ||
            !kira_env_checked_mul(256U, 8U, &out_sz) || out_sz != 2048U) {
            return -19;
        }
    }

    /* Dynamic kira_env_block: heap growth, policy guards, sort, and hash chain */
    {
        kira_env_block_t blk;
        kira_env_block_t sorted;
        if (kira_env_block_init(&blk, 16U, false, 0U, 0U) != 0) {
            return -20;
        }
        uint64_t h0 = blk.chain_hash;
        if (!kira_env_block_has_double_nul(&blk) || h0 == 0ULL || blk.policy_risk_i8 != 0) {
            kira_env_block_free(&blk);
            return -21;
        }
        if (kira_env_block_append_kv(&blk, "ZETA", 4U, "3", 1U) != 0 ||
            kira_env_block_append_kv(&blk, "alpha", 5U, "1", 1U) != 0 ||
            kira_env_block_append_kv(&blk, "MID", 3U, "2", 1U) != 0) {
            kira_env_block_free(&blk);
            return -22;
        }
        if (blk.entry_count != 3U || blk.chain_seq != 3ULL || blk.chain_hash == h0) {
            kira_env_block_free(&blk);
            return -23;
        }
        /* Reject duplicate CI, denylist, control byte, drive-CWD, and reserve overflow */
        if (kira_env_block_append_kv(&blk, "ALPHA", 5U, "dup", 3U) != -(int)KIRA_STEAM_ENV_ERR_DUP_KEY ||
            kira_env_block_append_kv(&blk, "LD_PRELOAD", 10U, "x", 1U) != -(int)KIRA_STEAM_ENV_ERR_DENYLIST ||
            kira_env_block_append_kv(&blk, "BAD", 3U, "a\x01" "b", 3U) != -(int)KIRA_STEAM_ENV_ERR_CTRL ||
            kira_env_block_append_kv(&blk, "=C:", 3U, "C:\\", 3U) != -(int)KIRA_STEAM_ENV_ERR_DRIVE_CWD ||
            kira_env_block_reserve(&blk, SIZE_MAX) != -(int)KIRA_STEAM_ENV_ERR_ALLOC) {
            kira_env_block_free(&blk);
            return -24;
        }
        /* Verify live block and sorted copy */
        if (kira_env_block_verify(&blk, &audit) != 0 || audit.entry_count != 3U) {
            kira_env_block_free(&blk);
            return -25;
        }
        if (kira_env_block_build_sorted(&blk, &sorted) != 0 ||
            sorted.entry_count != 3U ||
            sorted.chain_seq != blk.chain_seq + 1ULL ||
            sorted.chain_hash == blk.chain_hash ||
            (sorted.flags & KIRA_ENV_BLOCK_FLAG_SORTED) == 0U ||
            strcmp(sorted.data, "alpha=1") != 0 ||
            kira_env_block_verify(&sorted, &audit) != 0) {
            kira_env_block_free(&sorted);
            kira_env_block_free(&blk);
            return -26;
        }
        /* Corrupt double-NUL terminator and verify fail-closed rejection */
        sorted.data[sorted.len + 1U] = 'X';
        if (kira_env_block_verify(&sorted, &audit) >= 0 || audit.env_risk_i8 != 127) {
            kira_env_block_free(&sorted);
            kira_env_block_free(&blk);
            return -27;
        }
        kira_env_block_free(&sorted);
        kira_env_block_free(&blk);
        if (blk.data != NULL || sorted.data != NULL) {
            return -28;
        }
    }

    /* Dynamic kira_env_block: optional 2 MiB slab + >64 entries + policy scoring */
    {
        kira_env_block_t slab_blk;
        if (kira_env_block_init(&slab_blk, 0U, true, 1U, 1U) != 0 ||
            (slab_blk.flags & KIRA_ENV_BLOCK_FLAG_SLAB_2M) == 0U ||
            slab_blk.cap < KIRA_HUGEPAGE_SIZE ||
            slab_blk.policy_risk_i8 <= 0) {
            kira_env_block_free(&slab_blk);
            return -29;
        }
        if (kira_env_block_append_kv(&slab_blk, "=C:", 3U, "C:\\Game", 7U) != 0 ||
            kira_env_block_append_kv(&slab_blk, "WINEDLLOVERRIDES", 16U, "dxgi=n,b", 8U) != 0) {
            kira_env_block_free(&slab_blk);
            return -30;
        }
        for (uint32_t i = 0U; i < 70U; i++) {
            char kbuf[16];
            char vbuf[16];
            int kn = snprintf(kbuf, sizeof(kbuf), "K%02u", i);
            int vn = snprintf(vbuf, sizeof(vbuf), "%u", i);
            if (kn <= 0 || vn <= 0 ||
                kira_env_block_append_kv(&slab_blk, kbuf, (size_t)kn, vbuf, (size_t)vn) != 0) {
                kira_env_block_free(&slab_blk);
                return -31;
            }
        }
        if (kira_env_block_verify(&slab_blk, &audit) != 0 ||
            audit.entry_count != 72U ||
            audit.huge_promoted != 1U ||
            slab_blk.policy_risk_i8 < 40) {
            kira_env_block_free(&slab_blk);
            return -32;
        }
        /* Fail-closed INT8 prefix & environment anomaly guard checks */
        if (kira_steam_score_prefix_env_anomaly_i8("/tmp/compatdata/1234", true, NULL, true) != 127 ||
            kira_steam_score_prefix_env_anomaly_i8("/tmp/compatdata/1234", false, &audit, true) != 127 ||
            kira_steam_score_prefix_env_anomaly_i8("/tmp/../escape", true, &audit, true) != 127) {
            kira_env_block_free(&slab_blk);
            return -33;
        }
        int8_t anomaly_ok = kira_steam_score_prefix_env_anomaly_i8(
            "/tmp/compatdata/1234", true, &audit,
            (slab_blk.flags & KIRA_ENV_BLOCK_FLAG_SLAB_2M) != 0U);
        int8_t anomaly_nohp = kira_steam_score_prefix_env_anomaly_i8(
            "/tmp/compatdata/1234", true, &audit, false);
        if (anomaly_ok < 0 || anomaly_ok >= 127 || anomaly_nohp < anomaly_ok) {
            kira_env_block_free(&slab_blk);
            return -34;
        }
        kira_steam_env_audit_t bad_audit = audit;
        bad_audit.status = KIRA_STEAM_ENV_ERR_DENYLIST;
        if (kira_steam_score_prefix_env_anomaly_i8("/tmp/compatdata/1234", true, &bad_audit, true) != 127) {
            kira_env_block_free(&slab_blk);
            return -35;
        }
        kira_env_block_free(&slab_blk);
    }

    /* Dual-pass restricted-SID ACL & LPC/ALPC frame/QoS gate */
    {
        static const uint64_t k_normal_sids[] = { 0x1001ULL, 0x2002ULL };
        static const uint64_t k_restr_ok[] = { 0x2002ULL };
        static const uint64_t k_restr_miss[] = { 0x9999ULL };
        static const kira_nt_ace_l3_t k_dacl_allow[] = {
            { 0x1001ULL, 0x0003U, KIRA_NT_ACE_ALLOW, { 0U, 0U, 0U } },
            { 0x2002ULL, 0x0003U, KIRA_NT_ACE_ALLOW, { 0U, 0U, 0U } }
        };
        static const kira_nt_ace_l3_t k_dacl_deny[] = {
            { 0x1001ULL, 0x0001U, KIRA_NT_ACE_DENY,  { 0U, 0U, 0U } },
            { 0x1001ULL, 0x0003U, KIRA_NT_ACE_ALLOW, { 0U, 0U, 0U } },
            { 0x2002ULL, 0x0003U, KIRA_NT_ACE_ALLOW, { 0U, 0U, 0U } }
        };
        const kira_nt_lpc_frame_l3_t frame_ok = {
            40U, 128U, 168U, 65536U, 1U, 1U, 1U, 1U, 0U, { 0U, 0U }
        };
        const kira_nt_lpc_frame_l3_t frame_big = {
            40U, 70000U, 70040U, 65536U, 1U, 1U, 1U, 1U, 0U, { 0U, 0U }
        };
        const kira_nt_lpc_frame_l3_t frame_bad_qos = {
            40U, 64U, 104U, 65536U, 1U, 9U, 1U, 1U, 0U, { 0U, 0U }
        };
        const kira_nt_token_l3_t tok_ok = {
            k_normal_sids, 2U, k_restr_ok, 1U, 1U, { 0U, 0U, 0U, 0U, 0U, 0U, 0U }
        };
        const kira_nt_token_l3_t tok_miss = {
            k_normal_sids, 2U, k_restr_miss, 1U, 1U, { 0U, 0U, 0U, 0U, 0U, 0U, 0U }
        };
        kira_nt_gate_audit_l3_t gate_audit;

        /* Normal dual-pass allow */
        if (kira_nt_port_and_token_gate_l3(&tok_ok, k_dacl_allow, 2U, 0x0003U,
                                           &frame_ok, &gate_audit) != KIRA_NT_GATE_OK ||
            gate_audit.effective_granted != 0x0003U ||
            gate_audit.sandbox_risk_i8 != 0 || gate_audit.proof_hash == 0ULL) {
            return -36;
        }
        /* DenyAce fail-closed */
        if (kira_nt_port_and_token_gate_l3(&tok_ok, k_dacl_deny, 3U, 0x0003U,
                                           &frame_ok, &gate_audit) != KIRA_NT_GATE_ERR_DENY_ACE ||
            gate_audit.deny_hit != 1U || gate_audit.sandbox_risk_i8 != 127) {
            return -37;
        }
        /* RestrictedSids intersection miss */
        if (kira_nt_port_and_token_gate_l3(&tok_miss, k_dacl_allow, 2U, 0x0003U,
                                           &frame_ok, &gate_audit) != KIRA_NT_GATE_ERR_RESTRICTED_MISS ||
            gate_audit.sandbox_risk_i8 != 127) {
            return -38;
        }
        /* Oversized LPC frame & bad QoS rejection */
        if (kira_nt_port_and_token_gate_l3(&tok_ok, k_dacl_allow, 2U, 0x0003U,
                                           &frame_big, &gate_audit) != KIRA_NT_GATE_ERR_LPC_FRAME ||
            gate_audit.lpcp_reason != KIRA_LPCP_VALIDATE_REASON_BAD_SIZE ||
            gate_audit.sandbox_risk_i8 != 127) {
            return -39;
        }
        if (kira_nt_port_and_token_gate_l3(&tok_ok, k_dacl_allow, 2U, 0x0003U,
                                           &frame_bad_qos, &gate_audit) != KIRA_NT_GATE_ERR_LPC_FRAME ||
            gate_audit.lpcp_reason != KIRA_LPCP_VALIDATE_REASON_BAD_QOS ||
            gate_audit.sandbox_risk_i8 != 127) {
            return -40;
        }
    }

    /* Hardened env-block denylist & canonical drive-CWD key checks */
    {
        static const char k_env_bad_cwd_name[] = "=LD_PRELOAD=/tmp/evil.so\0";
        static const char k_env_bad_cwd_digit[] = "=1:=C:\\\0";
        static const char k_env_dyld_path[] = "DYLD_LIBRARY_PATH=/tmp\0";
        static const char k_env_gconv[] = "GCONV_PATH=/tmp\0";
        kira_steam_env_audit_t h_audit;
        if (kira_steam_validate_env_block_l3(k_env_bad_cwd_name, sizeof(k_env_bad_cwd_name), 1U, 0U, &h_audit) >= 0 ||
            h_audit.status != KIRA_STEAM_ENV_ERR_FORMAT || h_audit.env_risk_i8 != 127) {
            return -41;
        }
        if (kira_steam_validate_env_block_l3(k_env_bad_cwd_digit, sizeof(k_env_bad_cwd_digit), 1U, 0U, &h_audit) >= 0 ||
            h_audit.status != KIRA_STEAM_ENV_ERR_FORMAT || h_audit.env_risk_i8 != 127) {
            return -42;
        }
        if (kira_steam_validate_env_block_l3(k_env_dyld_path, sizeof(k_env_dyld_path), 0U, 0U, &h_audit) >= 0 ||
            h_audit.status != KIRA_STEAM_ENV_ERR_DENYLIST || h_audit.env_risk_i8 != 127) {
            return -43;
        }
        if (kira_steam_validate_env_block_l3(k_env_gconv, sizeof(k_env_gconv), 0U, 0U, &h_audit) >= 0 ||
            h_audit.status != KIRA_STEAM_ENV_ERR_DENYLIST || h_audit.env_risk_i8 != 127) {
            return -44;
        }
        kira_env_block_t h_blk;
        if (kira_env_block_init(&h_blk, 64U, false, 1U, 0U) != 0) {
            return -45;
        }
        if (kira_env_block_append_kv(&h_blk, "=FOO", 4U, "bar", 3U) != -(int)KIRA_STEAM_ENV_ERR_FORMAT ||
            kira_env_block_append_kv(&h_blk, "=D:", 3U, "D:\\", 3U) != 0) {
            kira_env_block_free(&h_blk);
            return -46;
        }
        kira_env_block_free(&h_blk);
    }

    /* Expanded k_always_denied + kira_prefix_devmap_gate_l3 */
    {
        static const char *const k_s158_denied[] = {
            "LD_PROFILE=foo\0",
            "LD_ORIGIN_PATH=/tmp\0",
            "LD_SHOW_AUXV=1\0",
            "GLIBC_TUNABLES=glibc.malloc.check=1\0",
            "PYTHONSTARTUP=/tmp/s.py\0",
            "PYTHONPATH=/tmp\0",
            "VK_LAYER_PATH=/tmp\0"
        };
        kira_steam_env_audit_t d_audit;
        for (size_t i = 0U; i < sizeof(k_s158_denied) / sizeof(k_s158_denied[0]); i++) {
            size_t blen = strlen(k_s158_denied[i]) + 2U;
            if (kira_steam_validate_env_block_l3(k_s158_denied[i], blen, 0U, 0U, &d_audit) >= 0 ||
                d_audit.status != KIRA_STEAM_ENV_ERR_DENYLIST ||
                d_audit.env_risk_i8 != 127) {
                return -47;
            }
        }

        static const char k_s158_env_ok[] = "HOME=/tmp\0";
        if (kira_steam_validate_env_block_l3(k_s158_env_ok, sizeof(k_s158_env_ok), 0U, 0U, &d_audit) != 0) {
            return -48;
        }

        kira_prefix_devmap_audit_l3_t dm_audit;
        char tmp_tpl[] = "/tmp/kira_s158_XXXXXX";
        char *pfx_dir = mkdtemp(tmp_tpl);
        if (pfx_dir == NULL) {
            return -49;
        }
        char dos_dir[KIRA_STEAM_MAX_PATH];
        char drive_c[KIRA_STEAM_MAX_PATH];
        char link_c[KIRA_STEAM_MAX_PATH];
        char link_d[KIRA_STEAM_MAX_PATH];
        char link_z[KIRA_STEAM_MAX_PATH];
        int n_dos = snprintf(dos_dir, sizeof(dos_dir), "%s/dosdevices", pfx_dir);
        int n_dc  = snprintf(drive_c, sizeof(drive_c), "%s/drive_c", pfx_dir);
        int n_lc  = snprintf(link_c, sizeof(link_c), "%s/dosdevices/c:", pfx_dir);
        int n_ld  = snprintf(link_d, sizeof(link_d), "%s/dosdevices/d:", pfx_dir);
        int n_lz  = snprintf(link_z, sizeof(link_z), "%s/dosdevices/z:", pfx_dir);
        if (n_dos <= 0 || (size_t)n_dos >= sizeof(dos_dir) ||
            n_dc <= 0 || (size_t)n_dc >= sizeof(drive_c) ||
            n_lc <= 0 || (size_t)n_lc >= sizeof(link_c) ||
            n_ld <= 0 || (size_t)n_ld >= sizeof(link_d) ||
            n_lz <= 0 || (size_t)n_lz >= sizeof(link_z)) {
            rmdir(pfx_dir);
            return -50;
        }
        int s158_rc = 0;
        if (mkdir(dos_dir, 0700) != 0 || mkdir(drive_c, 0700) != 0 ||
            symlink("../drive_c", link_c) != 0) {
            s158_rc = -51;
        } else {
            /* Safe c: -> ../drive_c */
            if (kira_prefix_devmap_gate_l3(pfx_dir, &d_audit, true, &dm_audit) != 0 ||
                dm_audit.combined_risk_i8 < 0 || dm_audit.combined_risk_i8 >= 127 ||
                dm_audit.chained_proof == 0ULL || dm_audit.entries_scanned != 1U) {
                s158_rc = -52;
            }
            /* Non-z escaping drive d: -> /etc must fail closed */
            if (s158_rc == 0 && symlink("/etc", link_d) == 0) {
                if (kira_prefix_devmap_gate_l3(pfx_dir, &d_audit, true, &dm_audit) >= 0 ||
                    dm_audit.combined_risk_i8 != 127 ||
                    dm_audit.status != KIRA_PREFIX_DEVMAP_ERR_ESCAPE) {
                    s158_rc = -53;
                }
                unlink(link_d);
            }
            /* Root alias z: -> / must fail closed */
            if (s158_rc == 0 && symlink("/", link_z) == 0) {
                if (kira_prefix_devmap_gate_l3(pfx_dir, &d_audit, true, &dm_audit) >= 0 ||
                    dm_audit.combined_risk_i8 != 127 ||
                    dm_audit.status != KIRA_PREFIX_DEVMAP_ERR_ESCAPE) {
                    s158_rc = -54;
                }
                unlink(link_z);
            }
            /* Missing env_audit must fail closed */
            if (s158_rc == 0) {
                if (kira_prefix_devmap_gate_l3(pfx_dir, NULL, true, &dm_audit) >= 0 ||
                    dm_audit.combined_risk_i8 != 127 ||
                    dm_audit.status != KIRA_PREFIX_DEVMAP_ERR_ENV) {
                    s158_rc = -55;
                }
            }
        }
        unlink(link_d);
        unlink(link_z);
        unlink(link_c);
        rmdir(drive_c);
        rmdir(dos_dir);
        rmdir(pfx_dir);
        if (s158_rc != 0) {
            return s158_rc;
        }
    }

    /* Dynamic MS-DOS environment slab & path canonicalizer checks */
    {
        uint8_t env_a_bytes[] = "COMSPEC=C:\\COMMAND.COM\0PATH=C:\\DOS\0";
        uint8_t env_b_bytes[] = "COMSPEC=C:\\ALT.COM\0PATH=C:\\DOS\0";
        uint8_t env_nul_bytes[] = "PATH=C:\\DOS\0\0EXTRA=1\0";
        uint8_t env_05_bytes[] = "BAD=\x05" "NAME\0";
        uint8_t env_e5_bytes[] = { 'B', 'A', 'D', '=', 0xE5U, 0x00U, 0x00U };

        kira_env_slab_t env_a = { env_a_bytes, sizeof(env_a_bytes), sizeof(env_a_bytes) };
        kira_env_slab_t env_b = { env_b_bytes, sizeof(env_b_bytes), sizeof(env_b_bytes) };
        kira_env_slab_t env_nul = { env_nul_bytes, sizeof(env_nul_bytes), sizeof(env_nul_bytes) };
        kira_env_slab_t env_05 = { env_05_bytes, sizeof(env_05_bytes), sizeof(env_05_bytes) };
        kira_env_slab_t env_e5 = { env_e5_bytes, sizeof(env_e5_bytes), sizeof(env_e5_bytes) };

        char *out_a = NULL;
        char *out_b = NULL;
        size_t len_a = 0U;
        size_t len_b = 0U;
        uint64_t hash_a = 0ULL;
        uint64_t hash_a2 = 0ULL;
        uint64_t hash_b = 0ULL;

        if (kira_dos_resolve_path(&env_a, "c:\\games\\foo\\..\\bar\\./baz.exe",
                                  &out_a, &len_a, &hash_a) != KIRA_STEAM_OK ||
            out_a == NULL || strcmp(out_a, "C:/games/bar/baz.exe") != 0 ||
            len_a != strlen("C:/games/bar/baz.exe") || hash_a == 0ULL) {
            free(out_a);
            return -56;
        }
        /* Determinism and environment snapshot binding */
        if (kira_dos_resolve_path(&env_a, "C:/games/bar/baz.exe",
                                  &out_b, &len_b, &hash_a2) != KIRA_STEAM_OK ||
            hash_a2 != hash_a) {
            free(out_a);
            free(out_b);
            return -57;
        }
        free(out_b);
        out_b = NULL;
        if (kira_dos_resolve_path(&env_b, "C:/games/bar/baz.exe",
                                  &out_b, &len_b, &hash_b) != KIRA_STEAM_OK ||
            hash_b == hash_a) {
            free(out_a);
            free(out_b);
            return -58;
        }
        free(out_a);
        free(out_b);
        out_a = NULL;
        out_b = NULL;

        /* Fail-closed rejections: traversal escape, raw 0x05/0xE5, embedded NUL */
        if (kira_dos_resolve_path(&env_a, "C:\\..\\escape", &out_a, &len_a, &hash_a) >= 0 ||
            kira_dos_resolve_path(&env_a, "C:\\dir\\\x05" "bad", &out_a, &len_a, &hash_a) >= 0 ||
            kira_dos_resolve_path(&env_a, "C:\\dir\\\xe5" "bad", &out_a, &len_a, &hash_a) >= 0 ||
            kira_dos_resolve_path(&env_nul, "C:\\ok", &out_a, &len_a, &hash_a) >= 0 ||
            kira_dos_resolve_path(&env_05, "C:\\ok", &out_a, &len_a, &hash_a) >= 0 ||
            kira_dos_resolve_path(&env_e5, "C:\\ok", &out_a, &len_a, &hash_a) >= 0 ||
            out_a != NULL || len_a != 0U || hash_a != 0ULL) {
            free(out_a);
            return -59;
        }

        /* Dynamic growth beyond legacy 128-byte OpenBuf ceiling */
        char long_in[320];
        memcpy(long_in, "c:/", 3U);
        memset(long_in + 3U, 'a', 240U);
        long_in[243U] = '\0';
        if (kira_dos_resolve_path(&env_a, long_in, &out_a, &len_a, &hash_a) != KIRA_STEAM_OK ||
            out_a == NULL || len_a != 243U || hash_a == 0ULL) {
            free(out_a);
            return -60;
        }
        free(out_a);
    }

    return 0;
}
