#ifndef KIRA_LOCKDOWN_WEB_H
#define KIRA_LOCKDOWN_WEB_H

#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_LW_MAX_EXCLUSIONS 32U
#define KIRA_LW_ORIGIN_MAX     64U
#define KIRA_LW_CONF_PATH      "/etc/kira/pwa-lockdown.conf"

typedef struct {
    bool     lockdown_enabled;
    bool     disable_gpu;
    bool     apply_mdwe;
    uint32_t exclusion_count;
    char     exclusions[KIRA_LW_MAX_EXCLUSIONS][KIRA_LW_ORIGIN_MAX];
} kira_lw_policy_t;

_Static_assert(sizeof(kira_lw_policy_t) <= 2188U,
               "kira_lw_policy_t must be <= 2188 bytes");

static inline void kira_lw_policy_init(kira_lw_policy_t *p,
                                       bool enabled,
                                       bool disable_gpu) {
    if (p == NULL) {
        return;
    }
    memset(p, 0, sizeof(*p));
    p->lockdown_enabled = enabled;
    p->disable_gpu = disable_gpu;
    p->apply_mdwe = (enabled && disable_gpu);
}

static inline int kira_lw_load_root_config(kira_lw_policy_t *p,
                                           const char *path) {
    if (p == NULL) {
        return -EINVAL;
    }
    if (path == NULL) {
        path = KIRA_LW_CONF_PATH;
    }
    if (path[0] == '\0') {
        return -EINVAL;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        return err > 0 ? -err : -EIO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return err > 0 ? -err : -EIO;
    }

    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022) != 0) {
        close(fd);
        return -EACCES;
    }

    char buf[4096];
    if (st.st_size < 0 || (uint64_t)st.st_size >= (uint64_t)sizeof(buf)) {
        close(fd);
        return -EFBIG;
    }
    size_t nread = 0U;
    while (nread + 1U < sizeof(buf)) {
        ssize_t r = read(fd, buf + nread, sizeof(buf) - 1U - nread);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return err > 0 ? -err : -EIO;
        }
        if (r == 0) {
            break;
        }
        nread += (size_t)r;
    }
    close(fd);
    buf[nread] = '\0';

    size_t pos = 0U;
    while (pos < nread && p->exclusion_count < KIRA_LW_MAX_EXCLUSIONS) {
        size_t line_start = pos;
        while (pos < nread && buf[pos] != '\n') {
            pos++;
        }
        size_t line_end = pos;
        if (pos < nread && buf[pos] == '\n') {
            pos++;
        }

        while (line_start < line_end &&
               (buf[line_start] == ' ' || buf[line_start] == '\t' ||
                buf[line_start] == '\r')) {
            line_start++;
        }
        while (line_end > line_start &&
               (buf[line_end - 1U] == ' ' || buf[line_end - 1U] == '\t' ||
                buf[line_end - 1U] == '\r')) {
            line_end--;
        }

        if (line_start >= line_end || buf[line_start] == '#') {
            continue;
        }

        while (line_end > line_start && buf[line_end - 1U] == '/') {
            line_end--;
        }

        size_t len = line_end - line_start;
        if (len == 0U || len >= KIRA_LW_ORIGIN_MAX) {
            continue;
        }

        memcpy(p->exclusions[p->exclusion_count], buf + line_start, len);
        p->exclusions[p->exclusion_count][len] = '\0';
        p->exclusion_count++;
    }

    return 0;
}

static inline bool kira_lw_origin_is_excluded(const kira_lw_policy_t *p,
                                              const char *url) {
    if (p == NULL || url == NULL || url[0] == '\0') {
        return false;
    }

    uint32_t count = p->exclusion_count;
    if (count > KIRA_LW_MAX_EXCLUSIONS) {
        count = KIRA_LW_MAX_EXCLUSIONS;
    }

    for (uint32_t i = 0U; i < count; i++) {
        const char *orig = p->exclusions[i];
        size_t len = strlen(orig);
        while (len > 0U && orig[len - 1U] == '/') {
            len--;
        }
        if (len == 0U) {
            continue;
        }

        bool match = true;
        for (size_t j = 0U; j < len; j++) {
            if (url[j] == '\0' ||
                tolower((unsigned char)url[j]) != tolower((unsigned char)orig[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            char boundary = url[len];
            if (boundary == '\0' || boundary == '/' ||
                boundary == '?' || boundary == '#') {
                return true;
            }
        }
    }

    return false;
}

static inline bool kira_lw_should_apply_mdwe(const kira_lw_policy_t *p,
                                             const char *url) {
    return p != NULL &&
           p->lockdown_enabled &&
           p->disable_gpu &&
           p->apply_mdwe &&
           !kira_lw_origin_is_excluded(p, url);
}

static inline int kira_lw_apply_mdwe_if_gated(const kira_lw_policy_t *p,
                                              const char *url) {
    if (!kira_lw_should_apply_mdwe(p, url)) {
        return 0;
    }
    if (prctl(65 /* PR_SET_MDWE */,
              1UL /* PR_MDWE_REFUSE_EXEC_GAIN */,
              0UL, 0UL, 0UL) == 0) {
        return 0;
    }
    int err = errno;
    if (err == EINVAL || err == ENOSYS) {
        return 0;
    }
    return err > 0 ? -err : -EPERM;
}

static inline size_t kira_lw_extra_flags(const kira_lw_policy_t *p,
                                         const char *url,
                                         const char **out_flags,
                                         size_t cap) {
    if (p == NULL || !p->lockdown_enabled ||
        out_flags == NULL || cap == 0U ||
        kira_lw_origin_is_excluded(p, url)) {
        return 0U;
    }

    size_t n = 0U;
    if (n < cap) {
        out_flags[n++] = "--js-flags=--jitless";
    }
    if (n < cap) {
        out_flags[n++] = "--disable-features=WebAssembly,WebAssemblyBaseline,WebAssemblyTiering";
    }
    if (p->disable_gpu && n < cap) {
        out_flags[n++] = "--disable-gpu";
    }
    return n;
}

#endif /* KIRA_LOCKDOWN_WEB_H */
