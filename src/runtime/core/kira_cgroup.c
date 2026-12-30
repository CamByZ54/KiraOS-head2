#define _DEFAULT_SOURCE

#include "kira_cgroup.h"
#include "kira_hugepage.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define KIRA_MIB (1024ULL * 1024ULL)
#define KIRA_GIB (1024ULL * 1024ULL * 1024ULL)
#define KIRA_CGROUP_MAX_PROCS 1048576U

/*
 * Contract: write_all_fd
 *   requires:   fd >= 0; buf points to len readable bytes.
 *   ensures:    returns 0 iff all len bytes written (retrying EINTR, failing on n<=0); -1 otherwise.
 *   terminates: always (each non-EINTR write advances p or fails).
 *   effects:    writes to fd.
 */
static int write_all_fd(int fd, const void *buf, size_t len);

/*
 * Contract: open_cgroup_dir
 *   requires:   path == NULL or NUL-terminated directory path.
 *   ensures:    returns O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC fd verified via fstat(S_ISDIR), or -1.
 *   terminates: always (O(1) syscalls).
 *   effects:    opens directory fd on success.
 */
static int open_cgroup_dir(const char *path) {
    if (!path || path[0] == '\0') {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(fd);
        return -1;
    }
    return fd;
}

/*
 * Contract: read_small_file_at
 *   requires:   dirfd >= 0, leaf != NULL, buf != NULL, buf_size >= 2.
 *   ensures:    reads up to buf_size-1 bytes from regular file leaf beneath dirfd with O_NOFOLLOW,
 *               NUL-terminates and trims trailing whitespace; returns length or -1.
 *   terminates: always (bounded by buf_size - 1).
 *   effects:    reads file beneath dirfd and writes buf.
 */
static int read_small_file_at(int dirfd, const char *leaf, char *buf, size_t buf_size) {
    if (dirfd < 0 || !leaf || leaf[0] == '\0' ||
        strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0 ||
        strchr(leaf, '/') != NULL || !buf || buf_size < 2) {
        return -1;
    }
    int fd = openat(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    size_t total = 0;
    while (total < buf_size - 1) {
        ssize_t r = read(fd, buf + total, (buf_size - 1) - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }
    close(fd);
    buf[total] = '\0';
    while (total > 0 && (buf[total - 1] == '\n' || buf[total - 1] == '\r' ||
                         buf[total - 1] == ' '  || buf[total - 1] == '\t')) {
        buf[--total] = '\0';
    }
    return (int)total;
}

/*
 * Contract: write_small_file_at
 *   requires:   dirfd >= 0, leaf != NULL, content != NULL.
 *   ensures:    writes content to regular file leaf beneath dirfd with O_NOFOLLOW; returns 0 or -1.
 *   terminates: always (bounded by strlen(content)).
 *   effects:    creates/truncates/writes file beneath dirfd.
 */
static int write_small_file_at(int dirfd, const char *leaf, const char *content) {
    if (dirfd < 0 || !leaf || leaf[0] == '\0' ||
        strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0 ||
        strchr(leaf, '/') != NULL || !content) {
        return -1;
    }
    int fd = openat(dirfd, leaf, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    size_t len = strlen(content);
    int wrc = write_all_fd(fd, content, len);
    int crc = close(fd);
    if (wrc != 0 || crc != 0) {
        return -1;
    }
    return 0;
}

/*
 * Contract: parse_u64_or_max
 *   requires:   text != NULL, val_out != NULL, unlimited_out != NULL.
 *   ensures:    parses "max" or unsigned base-10 integer with no trailing non-whitespace; returns 0 or -1.
 *   terminates: always (O(strlen(text))).
 *   effects:    writes *val_out and *unlimited_out on 0.
 */
static int parse_u64_or_max(const char *text, uint64_t *val_out, bool *unlimited_out) {
    if (!text || !val_out || !unlimited_out) {
        return -1;
    }
    while (*text != '\0' && isspace((unsigned char)*text)) {
        text++;
    }
    if (strcmp(text, "max") == 0) {
        *val_out = KIRA_CGROUP_UNLIMITED;
        *unlimited_out = true;
        return 0;
    }
    if (*text == '\0' || !isdigit((unsigned char)*text)) {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno != 0 || end == text) {
        return -1;
    }
    while (*end != '\0' && isspace((unsigned char)*end)) {
        end++;
    }
    if (*end != '\0') {
        return -1;
    }
    *val_out = (uint64_t)parsed;
    *unlimited_out = false;
    return 0;
}

/*
 * Contract: parse_cpu_max
 *   requires:   text != NULL, quota_out != NULL, period_out != NULL, unlimited_out != NULL.
 *   ensures:    parses "<quota|max> <period>" rejecting quota==0 or unlimited period; returns 0 or -1.
 *   terminates: always (O(1) bounded sscanf).
 *   effects:    writes *quota_out, *period_out, *unlimited_out on 0.
 */
static int parse_cpu_max(const char *text,
                         uint64_t *quota_out,
                         uint64_t *period_out,
                         bool *unlimited_out) {
    if (!text || !quota_out || !period_out || !unlimited_out) {
        return -1;
    }
    char tok1[64];
    char tok2[64];
    if (sscanf(text, "%63s %63s", tok1, tok2) != 2) {
        return -1;
    }
    if (parse_u64_or_max(tok1, quota_out, unlimited_out) != 0) {
        return -1;
    }
    if (!(*unlimited_out) && *quota_out == 0ULL) {
        return -1;
    }
    bool period_unlim = false;
    if (parse_u64_or_max(tok2, period_out, &period_unlim) != 0 || period_unlim) {
        return -1;
    }
    return 0;
}

/*
 * Contract: parse_cpu_stat_usage_at
 *   requires:   dirfd >= 0, leaf != NULL, usage_usec_out != NULL.
 *   ensures:    extracts "usage_usec <val>" from regular file leaf with O_NOFOLLOW; returns 0 or -1.
 *   terminates: always (bounded by file lines).
 *   effects:    reads file beneath dirfd and writes *usage_usec_out on 0.
 */
static int parse_cpu_stat_usage_at(int dirfd, const char *leaf, uint64_t *usage_usec_out) {
    if (dirfd < 0 || !leaf || !usage_usec_out) {
        return -1;
    }
    int fd = openat(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return -1;
    }
    char line[128];
    int rc = -1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char key[64];
        unsigned long long val = 0;
        if (sscanf(line, "%63s %llu", key, &val) == 2 &&
            strcmp(key, "usage_usec") == 0) {
            *usage_usec_out = (uint64_t)val;
            rc = 0;
            break;
        }
    }
    fclose(fp);
    return rc;
}

/*
 * Contract: valid_group_name
 *   requires:   name == NULL or NUL-terminated string.
 *   ensures:    returns true iff name is non-empty, does not start with '.', and contains no '/', '\\',
 *               control chars, or '..' substring.
 *   terminates: always (O(strlen(name))).
 *   effects:    none (pure).
 */
static bool valid_group_name(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '.') {
        return false;
    }
    for (const char *p = name; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '/' || c == '\\' || c < 0x20 || c == 0x7f) {
            return false;
        }
        if (c == '.' && p[1] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_cgroup_parse_controllers
 *   requires:   text == NULL or NUL-terminated controller list.
 *   ensures:    returns bitmask of recognized cgroup v2 controllers in text (0 if NULL/empty).
 *   terminates: always (O(strlen(text))).
 *   effects:    none (pure).
 */
uint32_t kira_cgroup_parse_controllers(const char *text) {
    if (!text) {
        return KIRA_CGROUP_CTRL_NONE;
    }
    uint32_t mask = KIRA_CGROUP_CTRL_NONE;
    const char *p = text;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len == 3 && strncmp(start, "cpu", 3) == 0) {
            mask |= KIRA_CGROUP_CTRL_CPU;
        } else if (len == 6 && strncmp(start, "cpuset", 6) == 0) {
            mask |= KIRA_CGROUP_CTRL_CPUSET;
        } else if (len == 6 && strncmp(start, "memory", 6) == 0) {
            mask |= KIRA_CGROUP_CTRL_MEMORY;
        } else if (len == 2 && strncmp(start, "io", 2) == 0) {
            mask |= KIRA_CGROUP_CTRL_IO;
        } else if (len == 4 && strncmp(start, "pids", 4) == 0) {
            mask |= KIRA_CGROUP_CTRL_PIDS;
        } else if (len == 7 && strncmp(start, "hugetlb", 7) == 0) {
            mask |= KIRA_CGROUP_CTRL_HUGETLB;
        } else if (len == 4 && strncmp(start, "rdma", 4) == 0) {
            mask |= KIRA_CGROUP_CTRL_RDMA;
        } else if (len == 4 && strncmp(start, "misc", 4) == 0) {
            mask |= KIRA_CGROUP_CTRL_MISC;
        }
    }
    return mask;
}

/*
 * Contract: kira_cgroup_probe
 *   requires:   out != NULL.
 *   ensures:    populates *out from cgroup v2 root (or KIRA_CGROUP_DEFAULT_ROOT); returns 0 or -1.
 *   terminates: always (bounded file reads).
 *   effects:    reads cgroupfs files and writes *out.
 */
int kira_cgroup_probe(const char *root, kira_cgroup_info_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->memory_max_bytes = KIRA_CGROUP_UNLIMITED;
    out->pids_max = KIRA_CGROUP_UNLIMITED;
    out->cpu_quota_usec = KIRA_CGROUP_UNLIMITED;
    out->cpu_weight = 100U;

    const char *effective_root = (root && root[0] != '\0') ? root : KIRA_CGROUP_DEFAULT_ROOT;
    int rn = snprintf(out->root_path, sizeof(out->root_path), "%s", effective_root);
    if (rn < 0 || (size_t)rn >= sizeof(out->root_path)) {
        return -1;
    }

    int dirfd = open_cgroup_dir(effective_root);
    if (dirfd < 0) {
        return -1;
    }

    char buf[KIRA_CGROUP_CTRL_BUF_MAX];
    if (read_small_file_at(dirfd, "cgroup.controllers",
                           out->raw_controllers, sizeof(out->raw_controllers)) < 0) {
        close(dirfd);
        return -1;
    }

    out->available = true;
    out->writable = (faccessat(dirfd, ".", W_OK | X_OK, 0) == 0);
    out->controllers = kira_cgroup_parse_controllers(out->raw_controllers);

    if (read_small_file_at(dirfd, "cgroup.subtree_control", buf, sizeof(buf)) >= 0) {
        out->subtree_controllers = kira_cgroup_parse_controllers(buf);
    }

    if (read_small_file_at(dirfd, "memory.current", buf, sizeof(buf)) > 0) {
        bool unlim = false;
        uint64_t val = 0;
        if (parse_u64_or_max(buf, &val, &unlim) == 0 && !unlim) {
            out->memory_current_bytes = val;
        }
    }

    if (read_small_file_at(dirfd, "memory.max", buf, sizeof(buf)) > 0) {
        (void)parse_u64_or_max(buf, &out->memory_max_bytes, &out->memory_max_unlimited);
    }

    if (read_small_file_at(dirfd, "pids.current", buf, sizeof(buf)) > 0) {
        bool unlim = false;
        uint64_t val = 0;
        if (parse_u64_or_max(buf, &val, &unlim) == 0 && !unlim) {
            out->pids_current = val;
        }
    }

    if (read_small_file_at(dirfd, "pids.max", buf, sizeof(buf)) > 0) {
        (void)parse_u64_or_max(buf, &out->pids_max, &out->pids_max_unlimited);
    }

    (void)parse_cpu_stat_usage_at(dirfd, "cpu.stat", &out->cpu_usage_usec);

    if (read_small_file_at(dirfd, "cpu.max", buf, sizeof(buf)) > 0) {
        (void)parse_cpu_max(buf, &out->cpu_quota_usec,
                            &out->cpu_period_usec, &out->cpu_max_unlimited);
    }

    if (read_small_file_at(dirfd, "cpu.weight", buf, sizeof(buf)) > 0) {
        bool unlim = false;
        uint64_t val = 0;
        if (parse_u64_or_max(buf, &val, &unlim) == 0 && !unlim && val <= 10000ULL) {
            out->cpu_weight = (uint32_t)val;
        }
    }

    close(dirfd);
    return 0;
}

/*
 * Contract: kira_cgroup_profile_name
 *   requires:   true.
 *   ensures:    returns static NUL-terminated profile name or "unknown".
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
const char *kira_cgroup_profile_name(kira_quota_profile_id_t profile) {
    switch (profile) {
    case PROFILE_SANDBOX_APP:
        return "sandbox_app";
    case PROFILE_GAME_HIGH:
        return "game_high";
    case PROFILE_SYSTEM_DAEMON:
        return "system_daemon";
    default:
        return "unknown";
    }
}

/*
 * Contract: kira_cgroup_get_profile
 *   requires:   out != NULL.
 *   ensures:    populates *out for known profile enum and returns 0; returns -1 otherwise.
 *   terminates: always (O(1)).
 *   effects:    writes *out.
 */
int kira_cgroup_get_profile(kira_quota_profile_id_t profile, kira_quota_spec_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    switch (profile) {
    case PROFILE_SANDBOX_APP:
        out->profile         = PROFILE_SANDBOX_APP;
        out->name            = "sandbox_app";
        out->memory_bytes    = 512ULL * KIRA_MIB;
        out->max_fds         = 256ULL;
        out->max_procs       = 64ULL;
        out->max_fsize_bytes = 256ULL * KIRA_MIB;
        out->cpu_weight      = 50U;
        out->cpu_quota_usec  = 50000ULL;
        out->cpu_period_usec = 100000ULL;
        return 0;

    case PROFILE_GAME_HIGH:
        out->profile         = PROFILE_GAME_HIGH;
        out->name            = "game_high";
        out->memory_bytes    = 8ULL * KIRA_GIB;
        out->max_fds         = 4096ULL;
        out->max_procs       = 512ULL;
        out->max_fsize_bytes = 4ULL * KIRA_GIB;
        out->cpu_weight      = 200U;
        out->cpu_quota_usec  = KIRA_CGROUP_UNLIMITED;
        out->cpu_period_usec = 100000ULL;
        return 0;

    case PROFILE_SYSTEM_DAEMON:
        out->profile         = PROFILE_SYSTEM_DAEMON;
        out->name            = "system_daemon";
        out->memory_bytes    = 1ULL * KIRA_GIB;
        out->max_fds         = 1024ULL;
        out->max_procs       = 128ULL;
        out->max_fsize_bytes = 512ULL * KIRA_MIB;
        out->cpu_weight      = 100U;
        out->cpu_quota_usec  = 100000ULL;
        out->cpu_period_usec = 100000ULL;
        return 0;

    default:
        return -1;
    }
}

/*
 * Contract: read_one_rlimit
 *   requires:   soft != NULL, hard != NULL, unlimited != NULL.
 *   ensures:    queries getrlimit(resource) and writes *soft, *hard, *unlimited; returns 0 or -1.
 *   terminates: always (O(1)).
 *   effects:    writes *soft, *hard, *unlimited.
 */
static int read_one_rlimit(int resource, uint64_t *soft, uint64_t *hard, bool *unlimited) {
    struct rlimit rl;
    if (getrlimit(resource, &rl) != 0) {
        return -1;
    }
    if (rl.rlim_cur == RLIM_INFINITY) {
        *soft = KIRA_CGROUP_UNLIMITED;
        *unlimited = true;
    } else {
        *soft = (uint64_t)rl.rlim_cur;
        *unlimited = false;
    }
    *hard = (rl.rlim_max == RLIM_INFINITY) ? KIRA_CGROUP_UNLIMITED : (uint64_t)rl.rlim_max;
    return 0;
}

/*
 * Contract: kira_cgroup_read_rlimits
 *   requires:   out != NULL.
 *   ensures:    snapshots RLIMIT_AS, RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_FSIZE into *out; returns 0 or -1.
 *   terminates: always (O(1)).
 *   effects:    writes *out.
 */
int kira_cgroup_read_rlimits(kira_rlimit_snapshot_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (read_one_rlimit(RLIMIT_AS, &out->as_soft, &out->as_hard, &out->as_unlimited) != 0) {
        return -1;
    }
    if (read_one_rlimit(RLIMIT_NOFILE, &out->nofile_soft, &out->nofile_hard, &out->nofile_unlimited) != 0) {
        return -1;
    }
    if (read_one_rlimit(RLIMIT_NPROC, &out->nproc_soft, &out->nproc_hard, &out->nproc_unlimited) != 0) {
        return -1;
    }
    if (read_one_rlimit(RLIMIT_FSIZE, &out->fsize_soft, &out->fsize_hard, &out->fsize_unlimited) != 0) {
        return -1;
    }
    return 0;
}

/*
 * Contract: apply_one_rlimit
 *   requires:   true.
 *   ensures:    sets soft/hard rlimit for resource, clamping to cur.rlim_max if needed; returns 0 or -1.
 *   terminates: always (O(1)).
 *   effects:    modifies process rlimit and sets *clamped_out if non-NULL and clamped.
 */
static int apply_one_rlimit(int resource, uint64_t requested, bool *clamped_out) {
    struct rlimit cur;
    if (getrlimit(resource, &cur) != 0) {
        return -1;
    }

    struct rlimit next = cur;
    if (requested == KIRA_CGROUP_UNLIMITED) {
        next.rlim_cur = cur.rlim_max;
        next.rlim_max = cur.rlim_max;
    } else {
        rlim_t target = (rlim_t)requested;
        if (cur.rlim_max != RLIM_INFINITY && target > cur.rlim_max) {
            next.rlim_cur = cur.rlim_max;
            next.rlim_max = cur.rlim_max;
            if (clamped_out) {
                *clamped_out = true;
            }
        } else {
            next.rlim_cur = target;
            next.rlim_max = target;
        }
    }

    if (setrlimit(resource, &next) != 0) {
        return -1;
    }
    return 0;
}

/*
 * Contract: kira_cgroup_apply_rlimits
 *   requires:   spec != NULL.
 *   ensures:    applies spec rlimits and records before/after snapshots in *out if non-NULL; returns 0 or -1.
 *   terminates: always (O(1)).
 *   effects:    modifies process rlimits and writes *out.
 */
int kira_cgroup_apply_rlimits(const kira_quota_spec_t *spec,
                              kira_quota_apply_result_t *out) {
    if (!spec) {
        return -1;
    }

    kira_quota_apply_result_t local;
    memset(&local, 0, sizeof(local));

    if (kira_cgroup_read_rlimits(&local.before) != 0) {
        return -1;
    }

    local.rlimit_as_rc     = apply_one_rlimit(RLIMIT_AS, spec->memory_bytes, &local.clamped_to_hard_limit);
    local.rlimit_nofile_rc = apply_one_rlimit(RLIMIT_NOFILE, spec->max_fds, &local.clamped_to_hard_limit);
    local.rlimit_nproc_rc  = apply_one_rlimit(RLIMIT_NPROC, spec->max_procs, &local.clamped_to_hard_limit);
    local.rlimit_fsize_rc  = apply_one_rlimit(RLIMIT_FSIZE, spec->max_fsize_bytes, &local.clamped_to_hard_limit);

    int after_rc = kira_cgroup_read_rlimits(&local.after);
    if (out) {
        *out = local;
    }

    if (after_rc != 0 ||
        local.rlimit_as_rc != 0 ||
        local.rlimit_nofile_rc != 0 ||
        local.rlimit_nproc_rc != 0 ||
        local.rlimit_fsize_rc != 0) {
        return -1;
    }
    return 0;
}

/*
 * Contract: kira_cgroup_apply_profile
 *   requires:   true.
 *   ensures:    looks up profile spec and applies rlimits; returns 0 or -1.
 *   terminates: always (O(1)).
 *   effects:    modifies process rlimits and writes *out if non-NULL.
 */
int kira_cgroup_apply_profile(kira_quota_profile_id_t profile,
                              kira_quota_apply_result_t *out) {
    kira_quota_spec_t spec;
    if (kira_cgroup_get_profile(profile, &spec) != 0) {
        return -1;
    }
    return kira_cgroup_apply_rlimits(&spec, out);
}

/*
 * Contract: limit_satisfies
 *   requires:   true.
 *   ensures:    returns true iff spec_val is unlimited or (!unlimited && soft <= hard <= spec_val).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool limit_satisfies(uint64_t spec_val, uint64_t soft, uint64_t hard, bool unlimited) {
    if (spec_val == KIRA_CGROUP_UNLIMITED) {
        return true;
    }
    if (unlimited) {
        return false;
    }
    return (soft <= spec_val && hard <= spec_val && soft <= hard);
}

/*
 * Contract: kira_cgroup_verify_rlimits
 *   requires:   spec != NULL && snap != NULL.
 *   ensures:    returns 0 iff all four rlimit dimensions in snap satisfy spec; -1 otherwise.
 *   terminates: always (O(1)).
 *   effects:    none (pure read-only).
 */
int kira_cgroup_verify_rlimits(const kira_quota_spec_t *spec,
                               const kira_rlimit_snapshot_t *snap) {
    if (!spec || !snap) {
        return -1;
    }
    if (!limit_satisfies(spec->memory_bytes, snap->as_soft, snap->as_hard, snap->as_unlimited)) {
        return -1;
    }
    if (!limit_satisfies(spec->max_fds, snap->nofile_soft, snap->nofile_hard, snap->nofile_unlimited)) {
        return -1;
    }
    if (!limit_satisfies(spec->max_procs, snap->nproc_soft, snap->nproc_hard, snap->nproc_unlimited)) {
        return -1;
    }
    if (!limit_satisfies(spec->max_fsize_bytes, snap->fsize_soft, snap->fsize_hard, snap->fsize_unlimited)) {
        return -1;
    }
    return 0;
}

/*
 * Contract: write_all_fd
 *   requires:   fd >= 0 and (len == 0 || buf != NULL).
 *   ensures:    returns 0 iff all len bytes are written (retrying EINTR); -1 on error (sets EIO on 0-byte write).
 *   terminates: always (each non-EINTR write advances p or fails).
 *   effects:    writes to fd.
 */
static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = write(fd, p, remaining);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        p += (size_t)n;
        remaining -= (size_t)n;
    }
    return 0;
}

/*
 * Contract: read_all_fd
 *   requires:   fd >= 0; buf points to len writable bytes.
 *   ensures:    returns 0 iff exactly len bytes read (retrying EINTR); -1 on EOF or error.
 *   terminates: always (each non-EINTR read advances p or fails).
 *   effects:    reads from fd and writes buf.
 */
static int read_all_fd(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = read(fd, p, remaining);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        p += (size_t)n;
        remaining -= (size_t)n;
    }
    return 0;
}

/*
 * Contract: kira_cgroup_verify_in_child
 *   requires:   true.
 *   ensures:    forks child to apply and verify profile rlimits without mutating parent; returns 0 or -1.
 *   terminates: always (waits for child exit).
 *   effects:    forks/waits child process and writes *out if non-NULL.
 */
int kira_cgroup_verify_in_child(kira_quota_profile_id_t profile,
                                kira_quota_apply_result_t *out) {
    kira_quota_spec_t spec;
    if (kira_cgroup_get_profile(profile, &spec) != 0) {
        return -1;
    }

    int fds[2];
    if (pipe(fds) != 0) {
        return -1;
    }

    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    if (pid == 0) {
        close(fds[0]);
        kira_quota_apply_result_t res;
        memset(&res, 0, sizeof(res));
        int apply_rc = kira_cgroup_apply_rlimits(&spec, &res);
        int verify_rc = (apply_rc == 0) ? kira_cgroup_verify_rlimits(&spec, &res.after) : -1;
        (void)write_all_fd(fds[1], &res, sizeof(res));
        close(fds[1]);
        _exit((apply_rc == 0 && verify_rc == 0) ? 0 : 1);
    }

    close(fds[1]);
    kira_quota_apply_result_t child_res;
    memset(&child_res, 0, sizeof(child_res));
    int read_rc = read_all_fd(fds[0], &child_res, sizeof(child_res));
    close(fds[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }

    if (out && read_rc == 0) {
        *out = child_res;
    }

    if (read_rc != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return -1;
    }
    return 0;
}

/*
 * Contract: kira_cgroup_create_group
 *   requires:   spec != NULL, valid_group_name(group_name), spec->cpu_quota_usec != 0.
 *   ensures:    creates subgroup under root with O_NOFOLLOW and writes memory.max, pids.max, cpu.weight, cpu.max.
 *   terminates: always (bounded syscalls).
 *   effects:    creates cgroup directory and writes controller files.
 */
int kira_cgroup_create_group(const char *root,
                             const char *group_name,
                             const kira_quota_spec_t *spec) {
    if (!spec || !valid_group_name(group_name) || spec->cpu_quota_usec == 0ULL) {
        return -1;
    }
    const char *effective_root = (root && root[0] != '\0') ? root : KIRA_CGROUP_DEFAULT_ROOT;

    int root_fd = open_cgroup_dir(effective_root);
    if (root_fd < 0) {
        return -1;
    }

    if (mkdirat(root_fd, group_name, 0755) != 0 && errno != EEXIST) {
        close(root_fd);
        return -1;
    }

    int group_fd = openat(root_fd, group_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(root_fd);
    if (group_fd < 0) {
        return -1;
    }

    struct stat gst;
    if (fstat(group_fd, &gst) != 0 || !S_ISDIR(gst.st_mode)) {
        close(group_fd);
        return -1;
    }

    char val_buf[64];

    /* memory.max */
    if (spec->memory_bytes == KIRA_CGROUP_UNLIMITED) {
        snprintf(val_buf, sizeof(val_buf), "max\n");
    } else {
        snprintf(val_buf, sizeof(val_buf), "%llu\n", (unsigned long long)spec->memory_bytes);
    }
    if (write_small_file_at(group_fd, "memory.max", val_buf) != 0) {
        close(group_fd);
        return -1;
    }

    /* pids.max */
    if (spec->max_procs == KIRA_CGROUP_UNLIMITED) {
        snprintf(val_buf, sizeof(val_buf), "max\n");
    } else {
        snprintf(val_buf, sizeof(val_buf), "%llu\n", (unsigned long long)spec->max_procs);
    }
    if (write_small_file_at(group_fd, "pids.max", val_buf) != 0) {
        close(group_fd);
        return -1;
    }

    /* cpu.weight */
    uint32_t weight = spec->cpu_weight;
    if (weight < 1U) {
        weight = 1U;
    } else if (weight > 10000U) {
        weight = 10000U;
    }
    snprintf(val_buf, sizeof(val_buf), "%u\n", weight);
    if (write_small_file_at(group_fd, "cpu.weight", val_buf) != 0) {
        close(group_fd);
        return -1;
    }

    /* cpu.max */
    uint64_t period = (spec->cpu_period_usec > 0ULL) ? spec->cpu_period_usec : 100000ULL;
    if (spec->cpu_quota_usec == KIRA_CGROUP_UNLIMITED) {
        snprintf(val_buf, sizeof(val_buf), "max %llu\n", (unsigned long long)period);
    } else {
        snprintf(val_buf, sizeof(val_buf), "%llu %llu\n",
                 (unsigned long long)spec->cpu_quota_usec,
                 (unsigned long long)period);
    }
    if (write_small_file_at(group_fd, "cpu.max", val_buf) != 0) {
        close(group_fd);
        return -1;
    }

    close(group_fd);
    return 0;
}

/*
 * Contract: kira_cgroup_attach_pid
 *   requires:   pid > 0, valid_group_name(group_name).
 *   ensures:    writes pid to cgroup.procs inside group_name with O_NOFOLLOW; returns 0 or -1.
 *   terminates: always (bounded syscalls).
 *   effects:    writes cgroup.procs.
 */
int kira_cgroup_attach_pid(const char *root,
                           const char *group_name,
                           int32_t pid) {
    if (pid <= 0 || !valid_group_name(group_name)) {
        return -1;
    }
    const char *effective_root = (root && root[0] != '\0') ? root : KIRA_CGROUP_DEFAULT_ROOT;

    int root_fd = open_cgroup_dir(effective_root);
    if (root_fd < 0) {
        return -1;
    }
    int group_fd = openat(root_fd, group_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(root_fd);
    if (group_fd < 0) {
        return -1;
    }

    char pid_buf[32];
    snprintf(pid_buf, sizeof(pid_buf), "%d\n", (int)pid);
    int rc = write_small_file_at(group_fd, "cgroup.procs", pid_buf);
    close(group_fd);
    return rc;
}

/*
 * Contract: kira_cgroup_format_summary
 *   requires:   info != NULL, buf != NULL, buf_size > 0.
 *   ensures:    formats cgroup summary into buf via snprintf; returns snprintf count or -1 on error.
 *   terminates: always (O(1)).
 *   effects:    writes buf.
 */
int kira_cgroup_format_summary(const kira_cgroup_info_t *info,
                               char *buf,
                               size_t buf_size) {
    if (!info || !buf || buf_size == 0) {
        return -1;
    }
    int n = snprintf(buf, buf_size,
                     "CGROUPv2 root=%s avail=%d writable=%d ctrls=[%s] mem=%lluB pids=%llu cpu_wt=%u",
                     info->root_path,
                     info->available ? 1 : 0,
                     info->writable ? 1 : 0,
                     info->raw_controllers[0] ? info->raw_controllers : "none",
                     (unsigned long long)info->memory_current_bytes,
                     (unsigned long long)info->pids_current,
                     info->cpu_weight);
    if (n < 0) {
        return -1;
    }
    return n;
}

/* =========================================================================
 * KiraAppFreeze
 * ========================================================================= */

/*
 * Contract: cmp_pid_t
 *   requires:   a != NULL && b != NULL pointing to valid pid_t values.
 *   ensures:    returns -1, 0, or 1 for strict weak ordering of *(const pid_t *)a vs *(const pid_t *)b.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static int cmp_pid_t(const void *a, const void *b) {
    pid_t pa = *(const pid_t *)a;
    pid_t pb = *(const pid_t *)b;
    if (pa < pb) {
        return -1;
    }
    if (pa > pb) {
        return 1;
    }
    return 0;
}

/*
 * Contract: monotonic_now_ms
 *   requires:   true.
 *   ensures:    returns CLOCK_MONOTONIC timestamp in milliseconds, or 0ULL on clock_gettime failure.
 *   terminates: always (O(1)).
 *   effects:    reads CLOCK_MONOTONIC.
 */
static uint64_t monotonic_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
}

/*
 * Contract: read_cgroup_frozen_state
 *   requires:   ev_fd >= 0, frozen_out != NULL.
 *   ensures:    reads cgroup.events from offset 0 and parses "frozen <0|1>" into *frozen_out; returns 0 or -1.
 *   terminates: always (bounded by 511-byte read and line scan).
 *   effects:    seeks/reads ev_fd and writes *frozen_out on 0.
 */
static int read_cgroup_frozen_state(int ev_fd, int *frozen_out) {
    if (ev_fd < 0 || !frozen_out) {
        return -1;
    }
    if (lseek(ev_fd, 0, SEEK_SET) == (off_t)-1) {
        return -1;
    }
    char buf[512];
    size_t total = 0;
    while (total < sizeof(buf) - 1) {
        ssize_t r = read(ev_fd, buf + total, (sizeof(buf) - 1) - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }
    buf[total] = '\0';

    const char *p = buf;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        char key[32];
        int val = -1;
        if (sscanf(p, "%31s %d", key, &val) == 2 &&
            strcmp(key, "frozen") == 0 &&
            (val == 0 || val == 1)) {
            *frozen_out = val;
            return 0;
        }
        if (!nl) {
            break;
        }
        p = nl + 1;
    }
    return -1;
}

/*
 * Contract: kira_cgroup_kill
 *   requires:   dirfd >= 0.
 *   ensures:    writes "1" to cgroup.kill beneath dirfd with O_NOFOLLOW; returns 0 or -1.
 *   terminates: always (O(1) syscalls).
 *   effects:    kills cgroup processes via cgroup.kill.
 */
int kira_cgroup_kill(int dirfd) {
    if (dirfd < 0) {
        errno = EINVAL;
        return -1;
    }
    int fd = openat(dirfd, "cgroup.kill", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    int wrc = write_all_fd(fd, "1", 1);
    int saved_errno = errno;
    int crc = close(fd);
    if (wrc != 0) {
        errno = saved_errno;
        return -1;
    }
    if (crc != 0) {
        return -1;
    }
    return 0;
}

/*
 * Contract: kira_cgroup_has_proc_locks
 *   requires:   cg_dirfd >= 0.
 *   ensures:    returns 1 if any PID in cgroup.procs (up to KIRA_CGROUP_MAX_PROCS) holds a lock in /proc/locks,
 *               0 if none, or -1 on error.
 *   terminates: always (bounded by KIRA_CGROUP_MAX_PROCS and /proc/locks lines).
 *   effects:    allocates temporary sorted PID array and reads cgroup.procs + /proc/locks.
 */
int kira_cgroup_has_proc_locks(int cg_dirfd) {
    if (cg_dirfd < 0) {
        errno = EINVAL;
        return -1;
    }

    int pfd = openat(cg_dirfd, "cgroup.procs", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) {
        return -1;
    }
    struct stat pst;
    if (fstat(pfd, &pst) != 0 || !S_ISREG(pst.st_mode)) {
        close(pfd);
        errno = EINVAL;
        return -1;
    }

    FILE *pfp = fdopen(pfd, "r");
    if (!pfp) {
        close(pfd);
        return -1;
    }

    pid_t *pids = NULL;
    size_t pid_count = 0;
    size_t pid_cap = 0;
    char line[256];

    while (fgets(line, sizeof(line), pfp) != NULL) {
        const char *p = line;
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            continue;
        }
        errno = 0;
        char *end = NULL;
        long val = strtol(p, &end, 10);
        if (errno != 0 || end == p || val <= 0 || val > INT_MAX) {
            continue;
        }
        if (pid_count >= KIRA_CGROUP_MAX_PROCS) {
            free(pids);
            fclose(pfp);
            errno = EOVERFLOW;
            return -1;
        }
        if (pid_count == pid_cap) {
            size_t new_cap = (pid_cap == 0U) ? 64U : (pid_cap * 2U);
            if (new_cap < pid_cap || new_cap > KIRA_CGROUP_MAX_PROCS) {
                new_cap = KIRA_CGROUP_MAX_PROCS;
            }
            if (new_cap <= pid_cap || new_cap > ((size_t)-1) / sizeof(pid_t)) {
                free(pids);
                fclose(pfp);
                errno = EOVERFLOW;
                return -1;
            }
            pid_t *grown = (pid_t *)realloc(pids, new_cap * sizeof(pid_t));
            if (!grown) {
                free(pids);
                fclose(pfp);
                return -1;
            }
            pids = grown;
            pid_cap = new_cap;
        }
        pids[pid_count++] = (pid_t)val;
    }

    if (ferror(pfp)) {
        free(pids);
        fclose(pfp);
        return -1;
    }
    fclose(pfp);

    if (pid_count == 0) {
        free(pids);
        return 0;
    }

    qsort(pids, pid_count, sizeof(pid_t), cmp_pid_t);

    int lfd = open("/proc/locks", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (lfd < 0) {
        free(pids);
        return -1;
    }
    FILE *lfp = fdopen(lfd, "r");
    if (!lfp) {
        close(lfd);
        free(pids);
        return -1;
    }

    int found = 0;
    while (fgets(line, sizeof(line), lfp) != NULL) {
        char ord[32];
        char cls[32];
        char mode[32];
        char access_type[32];
        long lock_pid = 0;
        if (sscanf(line, "%31s %31s %31s %31s %ld",
                   ord, cls, mode, access_type, &lock_pid) != 5) {
            continue;
        }
        if (strcmp(cls, "->") == 0) {
            continue;
        }
        if (strcmp(cls, "POSIX") == 0 ||
            strcmp(cls, "FLOCK") == 0 ||
            strcmp(cls, "OFDLCK") == 0 ||
            strcmp(cls, "OFD") == 0) {
            if (lock_pid > 0 && lock_pid <= INT_MAX) {
                pid_t key = (pid_t)lock_pid;
                if (bsearch(&key, pids, pid_count, sizeof(pid_t), cmp_pid_t) != NULL) {
                    found = 1;
                    break;
                }
            }
        }
    }

    int read_err = (!found && ferror(lfp)) ? 1 : 0;
    fclose(lfp);
    free(pids);

    if (read_err) {
        return -1;
    }
    return found;
}

/*
 * Contract: kira_cgroup_freeze
 *   requires:   dirfd >= 0.
 *   ensures:    when freeze==true, rejects with -EBUSY if proc locks held; writes cgroup.freeze and
 *               polls cgroup.events until frozen state matches target or timeout_ms elapses (-ETIMEDOUT).
 *   terminates: always (bounded by timeout_ms).
 *   effects:    writes cgroup.freeze and reads cgroup.events.
 */
int kira_cgroup_freeze(int dirfd, bool freeze, uint32_t timeout_ms) {
    if (dirfd < 0) {
        return -EINVAL;
    }

    if (freeze) {
        int lock_rc = kira_cgroup_has_proc_locks(dirfd);
        if (lock_rc == 1) {
            return -EBUSY;
        }
        if (lock_rc < 0) {
            return (errno != 0) ? -errno : -1;
        }
    }

    int ev_fd = openat(dirfd, "cgroup.events", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (ev_fd < 0) {
        return -errno;
    }
    struct stat ev_st;
    if (fstat(ev_fd, &ev_st) != 0 || !S_ISREG(ev_st.st_mode)) {
        close(ev_fd);
        return -EINVAL;
    }

    int fr_fd = openat(dirfd, "cgroup.freeze", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fr_fd < 0) {
        int err = errno;
        close(ev_fd);
        return -err;
    }
    struct stat fr_st;
    if (fstat(fr_fd, &fr_st) != 0 || !S_ISREG(fr_st.st_mode)) {
        close(fr_fd);
        close(ev_fd);
        return -EINVAL;
    }

    const char *val_str = freeze ? "1" : "0";
    int wrc = write_all_fd(fr_fd, val_str, 1);
    int saved_errno = errno;
    int crc = close(fr_fd);
    if (wrc != 0) {
        close(ev_fd);
        return -saved_errno;
    }
    if (crc != 0) {
        int err = errno;
        close(ev_fd);
        return -err;
    }

    int target = freeze ? 1 : 0;
    int cur_frozen = -1;
    if (read_cgroup_frozen_state(ev_fd, &cur_frozen) == 0 && cur_frozen == target) {
        close(ev_fd);
        return 0;
    }

    uint64_t start_ms = monotonic_now_ms();
    uint64_t deadline_ms = (UINT64_MAX - start_ms < (uint64_t)timeout_ms)
                               ? UINT64_MAX
                               : (start_ms + (uint64_t)timeout_ms);

    for (;;) {
        uint64_t now_ms = monotonic_now_ms();
        if (now_ms >= deadline_ms) {
            close(ev_fd);
            return -ETIMEDOUT;
        }

        uint64_t rem = deadline_ms - now_ms;
        int slice_ms = (rem > 20ULL) ? 20 : (int)rem;

        struct pollfd pfd;
        pfd.fd = ev_fd;
        pfd.events = POLLPRI;
        pfd.revents = 0;

        int prc = poll(&pfd, 1, slice_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(ev_fd);
            return -err;
        }

        if (read_cgroup_frozen_state(ev_fd, &cur_frozen) == 0 && cur_frozen == target) {
            close(ev_fd);
            return 0;
        }
    }
}

/*
 * Contract: kira_cgroup_reclaim
 *   requires:   dirfd >= 0.
 *   ensures:    writes bytes to memory.reclaim beneath dirfd with O_NOFOLLOW; returns 0 or -1.
 *   terminates: always (O(1) syscalls).
 *   effects:    triggers cgroup memory reclaim via memory.reclaim.
 */
int kira_cgroup_reclaim(int dirfd, uint64_t bytes) {
    if (dirfd < 0) {
        errno = EINVAL;
        return -1;
    }
    int fd = openat(dirfd, "memory.reclaim", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%llu", (unsigned long long)bytes);
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    int wrc = write_all_fd(fd, buf, (size_t)n);
    int saved_errno = errno;
    int crc = close(fd);
    if (wrc != 0) {
        errno = saved_errno;
        return -1;
    }
    if (crc != 0) {
        return -1;
    }
    return 0;
}

/* =========================================================================
 * Lock-Free Atomic Quota Ledger & Zero-Float INT8 Pressure/Starvation Guard
 * ========================================================================= */

#define KIRA_QUOTA_LEDGER_BUCKETS 4U
#define KIRA_QUOTA_MAX_RETRIES    64U
#define KIRA_QUOTA_GUARD_DIM      8U
#define KIRA_QUOTA_GUARD_MAX      ((int8_t)126)
#define KIRA_QUOTA_GUARD_FAIL     ((int8_t)127)
#define KIRA_QUOTA_GUARD_DIV      128

typedef struct kira_quota_entry {
    _Atomic uint64_t used;
    _Atomic uint64_t peak;
    _Atomic uint64_t limit;
    _Atomic uint64_t charges_ok;
    _Atomic uint64_t charges_rej;
    _Atomic uint64_t returns_ok;
    _Atomic uint64_t returns_rej;
    _Atomic uint64_t cas_retries;
} kira_quota_entry_t;

typedef struct kira_quota_ledger {
    kira_quota_entry_t buckets[KIRA_QUOTA_LEDGER_BUCKETS];
    _Atomic uint32_t   initialized;
    _Atomic uint32_t   reserved;
} kira_quota_ledger_t;

typedef struct kira_guard_weights {
    int8_t w[KIRA_QUOTA_GUARD_DIM]; /* each weight in [-126..126] */
    int8_t bias;                    /* bias in [-126..126] */
    int8_t threshold;               /* pressure threshold in [0..126] */
} kira_guard_weights_t;

typedef struct kira_guard_sample {
    int8_t feat[KIRA_QUOTA_GUARD_DIM]; /* normalized features in [0..126] */
    bool   valid;                      /* false triggers fail-closed 127 */
} kira_guard_sample_t;

/*
 * Contract: kira_quota_ledger_init
 *   requires:   ledger != NULL; limits == NULL or points to KIRA_QUOTA_LEDGER_BUCKETS entries.
 *   ensures:    zeroes all bucket counters, installs per-bucket limits (KIRA_CGROUP_UNLIMITED if
 *               limits == NULL), publishes initialized=1 with release ordering; returns 0 or -EINVAL.
 *   terminates: always (fixed loop of KIRA_QUOTA_LEDGER_BUCKETS iterations).
 *   effects:    initializes *ledger atomics.
 */
int kira_quota_ledger_init(kira_quota_ledger_t *ledger,
                           const uint64_t limits[KIRA_QUOTA_LEDGER_BUCKETS]) {
    if (!ledger) {
        return -EINVAL;
    }
    atomic_store_explicit(&ledger->initialized, 0U, memory_order_relaxed);
    atomic_store_explicit(&ledger->reserved, 0U, memory_order_relaxed);
    for (uint32_t i = 0U; i < KIRA_QUOTA_LEDGER_BUCKETS; i++) {
        kira_quota_entry_t *e = &ledger->buckets[i];
        uint64_t lim = limits ? limits[i] : KIRA_CGROUP_UNLIMITED;
        atomic_store_explicit(&e->used, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&e->peak, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&e->limit, lim, memory_order_relaxed);
        atomic_store_explicit(&e->charges_ok, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&e->charges_rej, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&e->returns_ok, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&e->returns_rej, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&e->cas_retries, 0ULL, memory_order_relaxed);
    }
    atomic_store_explicit(&ledger->initialized, 1U, memory_order_release);
    return 0;
}

/*
 * Contract: kira_quota_charge
 *   requires:   ledger != NULL, initialized, bucket < KIRA_QUOTA_LEDGER_BUCKETS.
 *   ensures:    atomically adds amount to bucket->used without unsigned overflow or exceeding
 *               bucket->limit; updates peak and counters; writes *new_used_out on success when non-NULL.
 *               Returns 0 on success, -EINVAL on bad args/uninitialized, -EOVERFLOW on uint64 wrap,
 *               -EDQUOT when limit would be exceeded, or -EAGAIN if bounded CAS retries exhaust.
 *   terminates: always (bounded by KIRA_QUOTA_MAX_RETRIES CAS attempts).
 *   effects:    updates atomic fields of ledger->buckets[bucket] and *new_used_out on 0.
 */
int kira_quota_charge(kira_quota_ledger_t *ledger,
                      uint32_t bucket,
                      uint64_t amount,
                      uint64_t *new_used_out) {
    if (!ledger || bucket >= KIRA_QUOTA_LEDGER_BUCKETS) {
        return -EINVAL;
    }
    if (atomic_load_explicit(&ledger->initialized, memory_order_acquire) != 1U) {
        return -EINVAL;
    }

    kira_quota_entry_t *e = &ledger->buckets[bucket];
    if (amount == 0ULL) {
        if (new_used_out) {
            *new_used_out = atomic_load_explicit(&e->used, memory_order_acquire);
        }
        return 0;
    }

    for (uint32_t attempt = 0U; attempt < KIRA_QUOTA_MAX_RETRIES; attempt++) {
        uint64_t cur = atomic_load_explicit(&e->used, memory_order_acquire);
        uint64_t lim = atomic_load_explicit(&e->limit, memory_order_acquire);

        if (amount > UINT64_MAX - cur) {
            atomic_fetch_add_explicit(&e->charges_rej, 1ULL, memory_order_relaxed);
            return -EOVERFLOW;
        }
        uint64_t next = cur + amount;
        if (lim != KIRA_CGROUP_UNLIMITED && next > lim) {
            atomic_fetch_add_explicit(&e->charges_rej, 1ULL, memory_order_relaxed);
            return -EDQUOT;
        }
        if (atomic_compare_exchange_weak_explicit(&e->used, &cur, next,
                                                  memory_order_acq_rel,
                                                  memory_order_acquire)) {
            for (uint32_t p = 0U; p < KIRA_QUOTA_MAX_RETRIES; p++) {
                uint64_t cur_peak = atomic_load_explicit(&e->peak, memory_order_acquire);
                if (next <= cur_peak) {
                    break;
                }
                if (atomic_compare_exchange_weak_explicit(&e->peak, &cur_peak, next,
                                                          memory_order_acq_rel,
                                                          memory_order_acquire)) {
                    break;
                }
            }
            atomic_fetch_add_explicit(&e->charges_ok, 1ULL, memory_order_relaxed);
            if (new_used_out) {
                *new_used_out = next;
            }
            return 0;
        }
        atomic_fetch_add_explicit(&e->cas_retries, 1ULL, memory_order_relaxed);
    }

    atomic_fetch_add_explicit(&e->charges_rej, 1ULL, memory_order_relaxed);
    return -EAGAIN;
}

/*
 * Contract: kira_quota_return
 *   requires:   ledger != NULL, initialized, bucket < KIRA_QUOTA_LEDGER_BUCKETS.
 *   ensures:    atomically subtracts amount from bucket->used without unsigned underflow; updates
 *               counters and writes *new_used_out on success when non-NULL.
 *               Returns 0 on success, -EINVAL on bad args/uninitialized, -ERANGE on underflow,
 *               or -EAGAIN if bounded CAS retries exhaust.
 *   terminates: always (bounded by KIRA_QUOTA_MAX_RETRIES CAS attempts).
 *   effects:    updates atomic fields of ledger->buckets[bucket] and *new_used_out on 0.
 */
int kira_quota_return(kira_quota_ledger_t *ledger,
                      uint32_t bucket,
                      uint64_t amount,
                      uint64_t *new_used_out) {
    if (!ledger || bucket >= KIRA_QUOTA_LEDGER_BUCKETS) {
        return -EINVAL;
    }
    if (atomic_load_explicit(&ledger->initialized, memory_order_acquire) != 1U) {
        return -EINVAL;
    }

    kira_quota_entry_t *e = &ledger->buckets[bucket];
    if (amount == 0ULL) {
        if (new_used_out) {
            *new_used_out = atomic_load_explicit(&e->used, memory_order_acquire);
        }
        return 0;
    }

    for (uint32_t attempt = 0U; attempt < KIRA_QUOTA_MAX_RETRIES; attempt++) {
        uint64_t cur = atomic_load_explicit(&e->used, memory_order_acquire);
        if (amount > cur) {
            atomic_fetch_add_explicit(&e->returns_rej, 1ULL, memory_order_relaxed);
            return -ERANGE;
        }
        uint64_t next = cur - amount;
        if (atomic_compare_exchange_weak_explicit(&e->used, &cur, next,
                                                  memory_order_acq_rel,
                                                  memory_order_acquire)) {
            atomic_fetch_add_explicit(&e->returns_ok, 1ULL, memory_order_relaxed);
            if (new_used_out) {
                *new_used_out = next;
            }
            return 0;
        }
        atomic_fetch_add_explicit(&e->cas_retries, 1ULL, memory_order_relaxed);
    }

    atomic_fetch_add_explicit(&e->returns_rej, 1ULL, memory_order_relaxed);
    return -EAGAIN;
}

/*
 * Contract: kira_cgroup_eval_guard
 *   requires:   weights == NULL or valid pointer; sample == NULL or valid pointer.
 *   ensures:    computes zero-float INT8 pressure/starvation score strictly in [0..126] for valid
 *               inputs (weights in [-126..126], bias in [-126..126], threshold in [0..126],
 *               sample->valid == true, features in [0..126]); returns fail-closed 127 otherwise.
 *   terminates: always (fixed loop of KIRA_QUOTA_GUARD_DIM iterations).
 *   effects:    none (pure integer arithmetic, zero floating-point operations).
 */
int8_t kira_cgroup_eval_guard(const kira_guard_weights_t *weights,
                              const kira_guard_sample_t *sample) {
    if (!weights || !sample || !sample->valid) {
        return KIRA_QUOTA_GUARD_FAIL;
    }
    if (weights->bias < -KIRA_QUOTA_GUARD_MAX || weights->bias > KIRA_QUOTA_GUARD_MAX) {
        return KIRA_QUOTA_GUARD_FAIL;
    }
    if (weights->threshold < 0 || weights->threshold > KIRA_QUOTA_GUARD_MAX) {
        return KIRA_QUOTA_GUARD_FAIL;
    }

    int32_t acc = 0;
    for (uint32_t i = 0U; i < KIRA_QUOTA_GUARD_DIM; i++) {
        int8_t wi = weights->w[i];
        int8_t fi = sample->feat[i];
        if (wi < -KIRA_QUOTA_GUARD_MAX || wi > KIRA_QUOTA_GUARD_MAX) {
            return KIRA_QUOTA_GUARD_FAIL;
        }
        if (fi < 0 || fi > KIRA_QUOTA_GUARD_MAX) {
            return KIRA_QUOTA_GUARD_FAIL;
        }
        acc += (int32_t)wi * (int32_t)fi;
    }

    int32_t scaled = (acc / KIRA_QUOTA_GUARD_DIV) + (int32_t)weights->bias;
    if (scaled < 0) {
        scaled = 0;
    } else if (scaled > (int32_t)KIRA_QUOTA_GUARD_MAX) {
        scaled = (int32_t)KIRA_QUOTA_GUARD_MAX;
    }
    return (int8_t)scaled;
}

/*
 * Contract: kira_quota_slab_alloc
 *   requires:   out != NULL, bytes > 0.
 *   ensures:    rounds bytes up to a multiple of 2 MiB (KIRA_HUGEPAGE_SIZE) with no artificial
 *               4 MiB cap, allocates via kira_huge_alloc (zero-initialized), and validates
 *               kira_huge_truss_buf_valid postconditions. Returns 0 on success, -EINVAL on bad
 *               args, -EOVERFLOW on size wrap, or -ENOMEM on allocation failure.
 *   terminates: always (O(1) allocation).
 *   effects:    allocates backing slab memory and populates *out.
 */
int kira_quota_slab_alloc(size_t bytes, kira_huge_buf_t *out) {
    if (!out || bytes == 0U) {
        return -EINVAL;
    }
    size_t req = (bytes < KIRA_HUGEPAGE_SIZE)
                     ? KIRA_HUGEPAGE_SIZE
                     : kira_huge_align_up(bytes, KIRA_HUGEPAGE_SIZE);
    if (req == 0U) {
        return -EOVERFLOW;
    }
    if (!kira_huge_alloc(req, true, out)) {
        return -ENOMEM;
    }
    if (!kira_huge_truss_buf_valid(out, req)) {
        kira_huge_free(out);
        return -ENOMEM;
    }
    return 0;
}

/*
 * Contract: kira_quota_slab_free
 *   requires:   buf == NULL or points to a kira_huge_buf_t populated by kira_quota_slab_alloc.
 *   ensures:    releases slab backing via kira_huge_free and zeroes buf->ptr/mapped_len/hugepage_hint.
 *   terminates: always (O(1) deallocation).
 *   effects:    frees memory/unmaps region and clears *buf.
 */
void kira_quota_slab_free(kira_huge_buf_t *buf) {
    kira_huge_free(buf);
}

/*
 * Contract: kira_cgroup_quota_selftest
 *   requires:   none.
 *   ensures:    replays deterministic verification cases covering charge/limit-reject/return
 *               conservation, underflow reject, overflow reject, INT8 guard normal & fail-closed
 *               127, and 2 MiB slab alloc/free (including >4 MiB allocation). Returns 0 iff all pass.
 *   terminates: always (bounded operations).
 *   effects:    uses stack-local ledger and temporarily allocates/frees 2 MiB and 6 MiB slabs.
 */
int kira_cgroup_quota_selftest(void) {
    const uint64_t limits[KIRA_QUOTA_LEDGER_BUCKETS] = {
        1024ULL,
        512ULL,
        KIRA_CGROUP_UNLIMITED,
        256ULL
    };
    kira_quota_ledger_t ledger;
    if (kira_quota_ledger_init(&ledger, limits) != 0) {
        return -1;
    }

    uint64_t used = 0ULL;

    /* Case 1: charge / limit-reject / return conservation */
    if (kira_quota_charge(&ledger, 0U, 400ULL, &used) != 0 || used != 400ULL) {
        return -2;
    }
    if (kira_quota_charge(&ledger, 0U, 700ULL, &used) != -EDQUOT) {
        return -3;
    }
    if (atomic_load_explicit(&ledger.buckets[0].used, memory_order_acquire) != 400ULL) {
        return -4;
    }
    if (kira_quota_charge(&ledger, 0U, 624ULL, &used) != 0 || used != 1024ULL) {
        return -5;
    }
    if (atomic_load_explicit(&ledger.buckets[0].peak, memory_order_acquire) != 1024ULL) {
        return -6;
    }
    if (kira_quota_return(&ledger, 0U, 1024ULL, &used) != 0 || used != 0ULL) {
        return -7;
    }
    if (atomic_load_explicit(&ledger.buckets[0].charges_ok, memory_order_acquire) != 2ULL ||
        atomic_load_explicit(&ledger.buckets[0].charges_rej, memory_order_acquire) != 1ULL ||
        atomic_load_explicit(&ledger.buckets[0].returns_ok, memory_order_acquire) != 1ULL) {
        return -8;
    }

    /* Case 2: underflow reject */
    if (kira_quota_return(&ledger, 0U, 1ULL, &used) != -ERANGE) {
        return -9;
    }
    if (kira_quota_charge(&ledger, 1U, 50ULL, &used) != 0 || used != 50ULL) {
        return -10;
    }
    if (kira_quota_return(&ledger, 1U, 51ULL, &used) != -ERANGE) {
        return -11;
    }
    if (atomic_load_explicit(&ledger.buckets[1].used, memory_order_acquire) != 50ULL) {
        return -12;
    }
    if (kira_quota_return(&ledger, 1U, 50ULL, &used) != 0 || used != 0ULL) {
        return -13;
    }

    /* Case 3: overflow reject */
    if (kira_quota_charge(&ledger, 2U, UINT64_MAX, &used) != 0 || used != UINT64_MAX) {
        return -14;
    }
    if (kira_quota_charge(&ledger, 2U, 1ULL, &used) != -EOVERFLOW) {
        return -15;
    }
    if (atomic_load_explicit(&ledger.buckets[2].used, memory_order_acquire) != UINT64_MAX) {
        return -16;
    }
    if (kira_quota_return(&ledger, 2U, UINT64_MAX, &used) != 0 || used != 0ULL) {
        return -17;
    }

    /* Case 4: zero-float INT8 guard normal & fail-closed 127 */
    kira_guard_weights_t w;
    memset(&w, 0, sizeof(w));
    w.w[0] = 64;
    w.w[1] = 64;
    w.bias = 10;
    w.threshold = 80;

    kira_guard_sample_t s;
    memset(&s, 0, sizeof(s));
    s.feat[0] = 100;
    s.feat[1] = 100;
    s.valid = true;

    int8_t score = kira_cgroup_eval_guard(&w, &s);
    if (score < 0 || score > KIRA_QUOTA_GUARD_MAX || score != 110) {
        return -18;
    }

    s.valid = false;
    if (kira_cgroup_eval_guard(&w, &s) != KIRA_QUOTA_GUARD_FAIL) {
        return -19;
    }
    s.valid = true;
    s.feat[0] = 127;
    if (kira_cgroup_eval_guard(&w, &s) != KIRA_QUOTA_GUARD_FAIL) {
        return -20;
    }
    s.feat[0] = 100;
    w.w[0] = 127;
    if (kira_cgroup_eval_guard(&w, &s) != KIRA_QUOTA_GUARD_FAIL) {
        return -21;
    }
    if (kira_cgroup_eval_guard(NULL, &s) != KIRA_QUOTA_GUARD_FAIL ||
        kira_cgroup_eval_guard(&w, NULL) != KIRA_QUOTA_GUARD_FAIL) {
        return -22;
    }

    /* Case 5: 2 MiB slab alloc/free & >4 MiB no-cap check */
    kira_huge_buf_t slab2;
    memset(&slab2, 0, sizeof(slab2));
    if (kira_quota_slab_alloc(0U, &slab2) != -EINVAL) {
        return -23;
    }
    if (kira_quota_slab_alloc(KIRA_HUGEPAGE_SIZE, &slab2) != 0) {
        return -24;
    }
    if (slab2.ptr == NULL || !kira_huge_truss_buf_valid(&slab2, KIRA_HUGEPAGE_SIZE)) {
        kira_quota_slab_free(&slab2);
        return -25;
    }
    volatile uint8_t *p2 = (volatile uint8_t *)slab2.ptr;
    p2[0] = 0xA5U;
    p2[KIRA_HUGEPAGE_SIZE - 1U] = 0x5AU;
    if (p2[0] != 0xA5U || p2[KIRA_HUGEPAGE_SIZE - 1U] != 0x5AU) {
        kira_quota_slab_free(&slab2);
        return -26;
    }
    kira_quota_slab_free(&slab2);
    if (slab2.ptr != NULL || slab2.mapped_len != 0U) {
        return -27;
    }

    kira_huge_buf_t slab6;
    memset(&slab6, 0, sizeof(slab6));
    size_t req6 = 6U * 1024U * 1024U;
    if (kira_quota_slab_alloc(req6, &slab6) != 0) {
        return -28;
    }
    if (!kira_huge_truss_buf_valid(&slab6, req6)) {
        kira_quota_slab_free(&slab6);
        return -29;
    }
    kira_quota_slab_free(&slab6);
    if (slab6.ptr != NULL || slab6.mapped_len != 0U) {
        return -30;
    }

    return 0;
}
