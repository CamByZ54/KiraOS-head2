#define _DEFAULT_SOURCE

#include "kira_cgroup.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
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
    if (dirfd < 0 || !leaf || !buf || buf_size < 2) {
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
    if (dirfd < 0 || !leaf || !content) {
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
