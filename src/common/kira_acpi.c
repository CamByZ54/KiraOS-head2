#define _POSIX_C_SOURCE 200809L

#include "kira_acpi.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void copy_str(char *dst, size_t dst_sz, const char *src) {
    size_t len;
    if (!dst || dst_sz == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= dst_sz) {
        len = dst_sz - 1U;
    }
    if (len > 0U) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

static char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool ascii_ieq_n(const char *a, size_t a_len, const char *b) {
    size_t b_len = strlen(b);
    size_t i;
    if (a_len != b_len) {
        return false;
    }
    for (i = 0U; i < a_len; i++) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return false;
        }
    }
    return true;
}

static int read_small_file_nofollow(const char *path,
                                    char *buf,
                                    size_t buf_sz,
                                    size_t *out_len,
                                    int *out_errno) {
    int         fd;
    struct stat st;
    size_t      total = 0U;

    if (out_errno) {
        *out_errno = 0;
    }
    if (!path || path[0] == '\0' || !buf || buf_sz < 2U) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (out_errno) {
            *out_errno = errno;
        }
        return KIRA_ACPI_ERR_IO;
    }

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int saved = errno;
        close(fd);
        if (out_errno) {
            *out_errno = (saved != 0) ? saved : EINVAL;
        }
        return KIRA_ACPI_ERR_IO;
    }

    while (total < buf_sz - 1U) {
        ssize_t n = read(fd, buf + total, (buf_sz - 1U) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (out_errno) {
                *out_errno = errno;
            }
            close(fd);
            return KIRA_ACPI_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    close(fd);
    buf[total] = '\0';
    if (out_len) {
        *out_len = total;
    }
    return KIRA_ACPI_OK;
}

static int write_small_file_nofollow(const char *path, const char *buf, size_t len) {
    struct stat st;
    int         fd;
    size_t      written = 0U;

    if (!path || path[0] == '\0' || !buf || len == 0U) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_ACPI_ERR_IO;
    }

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_ACPI_ERR_IO;
    }

    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return KIRA_ACPI_ERR_IO;
        }
        if (n == 0) {
            close(fd);
            return KIRA_ACPI_ERR_IO;
        }
        written += (size_t)n;
    }

    if (close(fd) != 0) {
        return KIRA_ACPI_ERR_IO;
    }

    return KIRA_ACPI_OK;
}

static int join_rel_path(const char *dir,
                         const char *rel,
                         char *out_path,
                         size_t out_sz) {
    size_t dir_len;
    size_t rel_len;
    size_t pos = 0U;
    bool   need_slash;
    size_t total_len;

    if (!dir || !rel || !out_path || out_sz == 0U) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    dir_len = strlen(dir);
    rel_len = strlen(rel);
    if (dir_len == 0U || rel_len == 0U) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    need_slash = (dir[dir_len - 1U] != '/');
    total_len  = dir_len + (need_slash ? 1U : 0U) + rel_len;
    if (total_len >= out_sz) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    memcpy(out_path + pos, dir, dir_len);
    pos += dir_len;
    if (need_slash) {
        out_path[pos++] = '/';
    }
    memcpy(out_path + pos, rel, rel_len);
    pos += rel_len;
    out_path[pos] = '\0';
    return KIRA_ACPI_OK;
}

static int parse_u64_strict(const char *text, uint64_t *out_val) {
    const char         *p;
    char               *endp = NULL;
    unsigned long long  val;

    if (!text || !out_val) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    p = text;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '\0' || !isdigit((unsigned char)*p)) {
        return KIRA_ACPI_ERR_PARSE;
    }

    errno = 0;
    val   = strtoull(p, &endp, 10);
    if (errno == ERANGE || endp == p) {
        return KIRA_ACPI_ERR_PARSE;
    }

    while (*endp != '\0') {
        if (!isspace((unsigned char)*endp)) {
            return KIRA_ACPI_ERR_PARSE;
        }
        endp++;
    }

    *out_val = (uint64_t)val;
    return KIRA_ACPI_OK;
}

static int join_lid_state_path(const char *lid_dir,
                               const char *dev_name,
                               char *out_path,
                               size_t out_sz) {
    size_t dir_len;
    size_t dev_len;
    size_t pos = 0U;
    bool   need_slash;
    const char suffix[] = "/state";
    size_t suffix_len = sizeof(suffix) - 1U;
    size_t total_len;

    if (!lid_dir || !dev_name || !out_path || out_sz == 0U) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    dir_len = strlen(lid_dir);
    dev_len = strlen(dev_name);
    if (dir_len == 0U || dev_len == 0U) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    need_slash = (lid_dir[dir_len - 1U] != '/');
    total_len  = dir_len + (need_slash ? 1U : 0U) + dev_len + suffix_len;
    if (total_len >= out_sz) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    memcpy(out_path + pos, lid_dir, dir_len);
    pos += dir_len;
    if (need_slash) {
        out_path[pos++] = '/';
    }
    memcpy(out_path + pos, dev_name, dev_len);
    pos += dev_len;
    memcpy(out_path + pos, suffix, suffix_len);
    pos += suffix_len;
    out_path[pos] = '\0';
    return KIRA_ACPI_OK;
}

void kira_acpi_paths_default(kira_acpi_paths_t *paths) {
    if (!paths) {
        return;
    }
    memset(paths, 0, sizeof(*paths));
    copy_str(paths->lid_dir, sizeof(paths->lid_dir), KIRA_ACPI_DEFAULT_LID_DIR);
    paths->lid_state_file[0] = '\0';
    copy_str(paths->power_state_path, sizeof(paths->power_state_path),
             KIRA_ACPI_DEFAULT_POWER_STATE_PATH);
}

void kira_acpi_policy_default(kira_acpi_policy_t *policy) {
    if (!policy) {
        return;
    }
    memset(policy, 0, sizeof(*policy));
    policy->lid_close_on_battery                  = KIRA_ACPI_ACTION_SUSPEND;
    policy->lid_close_on_ac                       = KIRA_ACPI_ACTION_SUSPEND;
    policy->lid_close_when_docked                 = KIRA_ACPI_ACTION_IGNORE;
    policy->power_button_short                    = KIRA_ACPI_ACTION_SUSPEND;
    policy->power_button_long                     = KIRA_ACPI_ACTION_HIBERNATE;
    policy->sleep_button                          = KIRA_ACPI_ACTION_SUSPEND;
    policy->ignore_lid_when_external_display      = true;
    policy->require_dock_for_external_ignore      = true;
    policy->lock_on_lid_open                      = false;
    policy->lock_before_sleep                     = true;
    policy->fallback_to_lock_if_sleep_unsupported = true;
    policy->prefer_mem_over_freeze                = true;
    policy->critical_battery_pct                  = KIRA_ACPI_DEFAULT_CRITICAL_BAT_PCT;
    policy->lid_debounce_ms                       = KIRA_ACPI_DEFAULT_LID_DEBOUNCE_MS;
}

void kira_acpi_env_default(kira_acpi_env_t *env) {
    if (!env) {
        return;
    }
    memset(env, 0, sizeof(*env));
    env->power_source               = KIRA_ACPI_POWER_BATTERY;
    env->docked                     = false;
    env->external_display_connected = false;
    env->battery_pct                = KIRA_ACPI_BATTERY_UNKNOWN;
    env->inhibit_lid_switch         = false;
    env->inhibit_sleep              = false;
    env->timestamp_ms               = 0ULL;
}

int kira_acpi_manager_init(kira_acpi_manager_t *mgr,
                           const kira_acpi_paths_t *paths,
                           const kira_acpi_policy_t *policy) {
    if (!mgr) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    memset(mgr, 0, sizeof(*mgr));

    if (paths) {
        mgr->paths = *paths;
        mgr->paths.lid_dir[KIRA_ACPI_PATH_MAX - 1U]          = '\0';
        mgr->paths.lid_state_file[KIRA_ACPI_PATH_MAX - 1U]   = '\0';
        mgr->paths.power_state_path[KIRA_ACPI_PATH_MAX - 1U] = '\0';
    } else {
        kira_acpi_paths_default(&mgr->paths);
    }

    if (policy) {
        mgr->policy = *policy;
    } else {
        kira_acpi_policy_default(&mgr->policy);
    }

    mgr->lid.state = KIRA_ACPI_LID_UNKNOWN;
    return KIRA_ACPI_OK;
}

void kira_acpi_set_sleep_caps(kira_acpi_manager_t *mgr, uint32_t sleep_caps) {
    if (!mgr) {
        return;
    }
    mgr->sleep_caps        = sleep_caps;
    mgr->sleep_caps_loaded = true;
}

int kira_acpi_parse_lid_state_str(const char *text, kira_acpi_lid_state_t *out_state) {
    const char *p;
    const char *tok_start;
    size_t      tok_len;

    if (!text || !out_state) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    *out_state = KIRA_ACPI_LID_UNKNOWN;
    p          = text;

    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '\0') {
        return KIRA_ACPI_ERR_PARSE;
    }

    /* Optional "state:" prefix as emitted by /proc/acpi/button/lid/<dev>/state */
    tok_start = p;
    while (*p != '\0' && !isspace((unsigned char)*p) && *p != ':') {
        p++;
    }
    tok_len = (size_t)(p - tok_start);

    if (ascii_ieq_n(tok_start, tok_len, "state")) {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p != ':') {
            return KIRA_ACPI_ERR_PARSE;
        }
        p++;
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        tok_start = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        tok_len = (size_t)(p - tok_start);
    }

    /* Reject unexpected trailing non-whitespace tokens */
    while (*p != '\0') {
        if (!isspace((unsigned char)*p)) {
            return KIRA_ACPI_ERR_PARSE;
        }
        p++;
    }

    if (ascii_ieq_n(tok_start, tok_len, "open")) {
        *out_state = KIRA_ACPI_LID_OPEN;
        return KIRA_ACPI_OK;
    }
    if (ascii_ieq_n(tok_start, tok_len, "closed")) {
        *out_state = KIRA_ACPI_LID_CLOSED;
        return KIRA_ACPI_OK;
    }

    return KIRA_ACPI_ERR_PARSE;
}

int kira_acpi_parse_power_states_str(const char *text, uint32_t *out_caps) {
    const char *p;
    uint32_t    caps = KIRA_ACPI_SLEEP_CAP_NONE;

    if (!text || !out_caps) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    *out_caps = KIRA_ACPI_SLEEP_CAP_NONE;
    p         = text;

    while (*p != '\0') {
        const char *tok_start;
        size_t      tok_len;

        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }

        tok_start = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        tok_len = (size_t)(p - tok_start);

        if (ascii_ieq_n(tok_start, tok_len, "freeze")) {
            caps |= KIRA_ACPI_SLEEP_CAP_FREEZE;
        } else if (ascii_ieq_n(tok_start, tok_len, "standby")) {
            caps |= KIRA_ACPI_SLEEP_CAP_STANDBY;
        } else if (ascii_ieq_n(tok_start, tok_len, "mem")) {
            caps |= KIRA_ACPI_SLEEP_CAP_MEM;
        } else if (ascii_ieq_n(tok_start, tok_len, "disk")) {
            caps |= KIRA_ACPI_SLEEP_CAP_DISK;
        }
    }

    if (caps == KIRA_ACPI_SLEEP_CAP_NONE) {
        return KIRA_ACPI_ERR_PARSE;
    }

    *out_caps = caps;
    return KIRA_ACPI_OK;
}

int kira_acpi_parse_mem_sleep_str(const char *text,
                                  uint32_t *out_mask,
                                  kira_acpi_mem_sleep_t *out_active) {
    const char            *p;
    uint32_t               mask        = KIRA_ACPI_MEM_SLEEP_MASK_NONE;
    kira_acpi_mem_sleep_t  active      = KIRA_ACPI_MEM_SLEEP_UNKNOWN;
    bool                   active_seen = false;

    if (!text || !out_mask || !out_active) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    *out_mask   = KIRA_ACPI_MEM_SLEEP_MASK_NONE;
    *out_active = KIRA_ACPI_MEM_SLEEP_UNKNOWN;
    p           = text;

    while (*p != '\0') {
        const char            *tok_start;
        size_t                 tok_len;
        bool                   is_active = false;
        uint32_t               bit       = KIRA_ACPI_MEM_SLEEP_MASK_NONE;
        kira_acpi_mem_sleep_t  mode      = KIRA_ACPI_MEM_SLEEP_UNKNOWN;

        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }

        tok_start = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        tok_len = (size_t)(p - tok_start);

        if (tok_start[0] == '[' || tok_start[tok_len - 1U] == ']') {
            if (tok_len < 3U || tok_start[0] != '[' || tok_start[tok_len - 1U] != ']') {
                return KIRA_ACPI_ERR_PARSE;
            }
            tok_start++;
            tok_len -= 2U;
            is_active = true;
        }

        if (ascii_ieq_n(tok_start, tok_len, "s2idle")) {
            bit  = KIRA_ACPI_MEM_SLEEP_MASK_S2IDLE;
            mode = KIRA_ACPI_MEM_SLEEP_S2IDLE;
        } else if (ascii_ieq_n(tok_start, tok_len, "shallow")) {
            bit  = KIRA_ACPI_MEM_SLEEP_MASK_SHALLOW;
            mode = KIRA_ACPI_MEM_SLEEP_SHALLOW;
        } else if (ascii_ieq_n(tok_start, tok_len, "deep")) {
            bit  = KIRA_ACPI_MEM_SLEEP_MASK_DEEP;
            mode = KIRA_ACPI_MEM_SLEEP_DEEP;
        } else if (is_active) {
            return KIRA_ACPI_ERR_PARSE;
        }

        if (bit != KIRA_ACPI_MEM_SLEEP_MASK_NONE) {
            mask |= bit;
            if (is_active) {
                if (active_seen) {
                    return KIRA_ACPI_ERR_PARSE;
                }
                active      = mode;
                active_seen = true;
            }
        }
    }

    if (mask == KIRA_ACPI_MEM_SLEEP_MASK_NONE) {
        return KIRA_ACPI_ERR_PARSE;
    }

    *out_mask   = mask;
    *out_active = active;
    return KIRA_ACPI_OK;
}

int kira_acpi_read_lid_state_file(const char *state_file_path,
                                  kira_acpi_lid_state_t *out_state) {
    char buf[256];
    int  rc;

    if (!state_file_path || !out_state) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    *out_state = KIRA_ACPI_LID_UNKNOWN;
    rc         = read_small_file_nofollow(state_file_path, buf, sizeof(buf), NULL, NULL);
    if (rc != KIRA_ACPI_OK) {
        return rc;
    }
    return kira_acpi_parse_lid_state_str(buf, out_state);
}

int kira_acpi_read_lid_dir(const char *lid_dir, kira_acpi_lid_info_t *out_info) {
    DIR                  *dir;
    struct dirent        *ent;
    bool                  found = false;
    kira_acpi_lid_info_t  best;

    if (!lid_dir || lid_dir[0] == '\0' || !out_info) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    memset(out_info, 0, sizeof(*out_info));
    out_info->state = KIRA_ACPI_LID_UNKNOWN;

    dir = opendir(lid_dir);
    if (!dir) {
        return KIRA_ACPI_ERR_IO;
    }

    memset(&best, 0, sizeof(best));
    best.state = KIRA_ACPI_LID_UNKNOWN;

    while ((ent = readdir(dir)) != NULL) {
        char                  candidate_path[KIRA_ACPI_PATH_MAX];
        kira_acpi_lid_state_t state = KIRA_ACPI_LID_UNKNOWN;

        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (join_lid_state_path(lid_dir, ent->d_name, candidate_path,
                                sizeof(candidate_path)) != KIRA_ACPI_OK) {
            continue;
        }
        if (kira_acpi_read_lid_state_file(candidate_path, &state) != KIRA_ACPI_OK) {
            continue;
        }

        if (!found || strcmp(ent->d_name, best.device_name) < 0) {
            found      = true;
            best.state = state;
            copy_str(best.device_name, sizeof(best.device_name), ent->d_name);
            copy_str(best.resolved_path, sizeof(best.resolved_path), candidate_path);
        }
    }

    closedir(dir);

    if (!found) {
        return KIRA_ACPI_ERR_NOT_FOUND;
    }

    *out_info = best;
    return KIRA_ACPI_OK;
}

int kira_acpi_read_power_states(const char *power_state_path, uint32_t *out_caps) {
    char buf[256];
    int  rc;

    if (!power_state_path || !out_caps) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    *out_caps = KIRA_ACPI_SLEEP_CAP_NONE;
    rc        = read_small_file_nofollow(power_state_path, buf, sizeof(buf), NULL, NULL);
    if (rc != KIRA_ACPI_OK) {
        return rc;
    }
    return kira_acpi_parse_power_states_str(buf, out_caps);
}

int kira_acpi_write_power_state(const char *power_state_path,
                                kira_acpi_sleep_target_t target) {
    const char *token;

    if (!power_state_path || power_state_path[0] == '\0') {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    switch (target) {
        case KIRA_ACPI_SLEEP_FREEZE:
            token = "freeze\n";
            break;
        case KIRA_ACPI_SLEEP_STANDBY:
            token = "standby\n";
            break;
        case KIRA_ACPI_SLEEP_MEM:
            token = "mem\n";
            break;
        case KIRA_ACPI_SLEEP_DISK:
            token = "disk\n";
            break;
        case KIRA_ACPI_SLEEP_NONE:
        default:
            return KIRA_ACPI_ERR_INVALID_ARG;
    }

    return write_small_file_nofollow(power_state_path, token, strlen(token));
}

int kira_acpi_write_wakeup_count(const char *wakeup_count_path, uint64_t count) {
    char buf[32];
    int  n;

    if (!wakeup_count_path || wakeup_count_path[0] == '\0') {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    n = snprintf(buf, sizeof(buf), "%llu\n", (unsigned long long)count);
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        return KIRA_ACPI_ERR_IO;
    }

    return write_small_file_nofollow(wakeup_count_path, buf, (size_t)n);
}

static bool disk_mode_is_disabled(const char *text) {
    const char *p = text;

    while (p && *p != '\0') {
        const char *tok_start;
        size_t      tok_len;

        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        tok_start = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        tok_len = (size_t)(p - tok_start);
        if (ascii_ieq_n(tok_start, tok_len, "[disabled]")) {
            return true;
        }
    }
    return false;
}

static bool resume_dev_is_zero(const char *text) {
    const char *p = text;
    const char *colon;
    char        maj_buf[32];
    char        min_buf[32];
    size_t      maj_len;
    uint64_t    maj = 0ULL;
    uint64_t    min = 0ULL;

    if (!p) {
        return true;
    }
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '\0') {
        return true;
    }
    colon = strchr(p, ':');
    if (!colon) {
        return true;
    }
    maj_len = (size_t)(colon - p);
    if (maj_len == 0U || maj_len >= sizeof(maj_buf)) {
        return true;
    }
    memcpy(maj_buf, p, maj_len);
    maj_buf[maj_len] = '\0';
    copy_str(min_buf, sizeof(min_buf), colon + 1);

    if (parse_u64_strict(maj_buf, &maj) != KIRA_ACPI_OK ||
        parse_u64_strict(min_buf, &min) != KIRA_ACPI_OK) {
        return true;
    }
    return (maj == 0ULL && min == 0ULL);
}

bool kira_acpi_s4_precondition_ok(const char *sys_power_dir,
                                  bool swap_dm_crypt,
                                  bool lockdown_active) {
    char     path[KIRA_ACPI_PATH_MAX];
    char     buf[256];
    uint32_t caps   = KIRA_ACPI_SLEEP_CAP_NONE;
    int      err_no = 0;

    if (!sys_power_dir || sys_power_dir[0] == '\0') {
        return false;
    }
    if (!swap_dm_crypt || lockdown_active) {
        return false;
    }

    if (join_rel_path(sys_power_dir, "state", path, sizeof(path)) != KIRA_ACPI_OK) {
        return false;
    }
    if (read_small_file_nofollow(path, buf, sizeof(buf), NULL, &err_no) != KIRA_ACPI_OK) {
        return false;
    }
    if (kira_acpi_parse_power_states_str(buf, &caps) != KIRA_ACPI_OK) {
        return false;
    }
    if ((caps & KIRA_ACPI_SLEEP_CAP_DISK) == 0U) {
        return false;
    }

    if (join_rel_path(sys_power_dir, "disk", path, sizeof(path)) == KIRA_ACPI_OK) {
        int rc_d = read_small_file_nofollow(path, buf, sizeof(buf), NULL, &err_no);
        if (rc_d == KIRA_ACPI_OK) {
            if (disk_mode_is_disabled(buf)) {
                return false;
            }
        } else if (err_no != ENOENT) {
            return false;
        }
    }

    if (join_rel_path(sys_power_dir, "resume", path, sizeof(path)) == KIRA_ACPI_OK) {
        int rc_r = read_small_file_nofollow(path, buf, sizeof(buf), NULL, &err_no);
        if (rc_r == KIRA_ACPI_OK) {
            if (resume_dev_is_zero(buf)) {
                return false;
            }
        } else if (err_no != ENOENT) {
            return false;
        }
    }

    return true;
}

static void parse_suspend_stats_flat(const char *text, kira_acpi_s0ix_telemetry_t *tel) {
    const char *line = text;

    while (line && *line != '\0') {
        const char *nl = strchr(line, '\n');
        const char *p  = line;
        const char *colon;
        size_t      key_len;
        uint64_t    val = 0ULL;

        while (*p != '\0' && *p != '\n' && isspace((unsigned char)*p)) {
            p++;
        }
        colon = strchr(p, ':');
        if (colon && (!nl || colon < nl)) {
            key_len = (size_t)(colon - p);
            while (key_len > 0U && isspace((unsigned char)p[key_len - 1U])) {
                key_len--;
            }
            {
                char   val_buf[64];
                size_t val_len = nl ? (size_t)(nl - (colon + 1)) : strlen(colon + 1);
                if (val_len >= sizeof(val_buf)) {
                    val_len = sizeof(val_buf) - 1U;
                }
                memcpy(val_buf, colon + 1, val_len);
                val_buf[val_len] = '\0';
                if (parse_u64_strict(val_buf, &val) == KIRA_ACPI_OK) {
                    if (ascii_ieq_n(p, key_len, "success")) {
                        tel->suspend_success_count = val;
                    } else if (ascii_ieq_n(p, key_len, "fail")) {
                        tel->suspend_fail_count = val;
                    }
                }
            }
        }
        if (!nl) {
            break;
        }
        line = nl + 1;
    }
}

int kira_acpi_read_s0ix_telemetry(const char *sys_power_dir,
                                  kira_acpi_s0ix_telemetry_t *out_tel) {
    char     path[KIRA_ACPI_PATH_MAX];
    char     buf[512];
    int      rc;
    int      err_no = 0;
    uint64_t val    = 0ULL;

    if (!sys_power_dir || sys_power_dir[0] == '\0' || !out_tel) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    memset(out_tel, 0, sizeof(*out_tel));
    out_tel->active = KIRA_ACPI_MEM_SLEEP_UNKNOWN;

    rc = join_rel_path(sys_power_dir, "mem_sleep", path, sizeof(path));
    if (rc != KIRA_ACPI_OK) {
        return rc;
    }
    rc = read_small_file_nofollow(path, buf, sizeof(buf), NULL, &err_no);
    if (rc != KIRA_ACPI_OK) {
        return rc;
    }
    rc = kira_acpi_parse_mem_sleep_str(buf, &out_tel->supported_mask, &out_tel->active);
    if (rc != KIRA_ACPI_OK) {
        return rc;
    }

    /* Read /sys/power/suspend_stats/success and /sys/power/suspend_stats/fail */
    rc = join_rel_path(sys_power_dir, "suspend_stats/success", path, sizeof(path));
    if (rc == KIRA_ACPI_OK) {
        int rc_s = read_small_file_nofollow(path, buf, sizeof(buf), NULL, &err_no);
        if (rc_s == KIRA_ACPI_OK) {
            if (parse_u64_strict(buf, &val) != KIRA_ACPI_OK) {
                return KIRA_ACPI_ERR_PARSE;
            }
            out_tel->suspend_success_count = val;
        } else if (err_no == ELOOP) {
            return KIRA_ACPI_ERR_IO;
        } else if (err_no == ENOTDIR) {
            /* Legacy flat suspend_stats file fallback */
            if (join_rel_path(sys_power_dir, "suspend_stats", path, sizeof(path)) == KIRA_ACPI_OK) {
                int rc_flat = read_small_file_nofollow(path, buf, sizeof(buf), NULL, &err_no);
                if (rc_flat == KIRA_ACPI_OK) {
                    parse_suspend_stats_flat(buf, out_tel);
                    return KIRA_ACPI_OK;
                }
                if (err_no == ELOOP) {
                    return KIRA_ACPI_ERR_IO;
                }
            }
        }
    }

    rc = join_rel_path(sys_power_dir, "suspend_stats/fail", path, sizeof(path));
    if (rc == KIRA_ACPI_OK) {
        int rc_f = read_small_file_nofollow(path, buf, sizeof(buf), NULL, &err_no);
        if (rc_f == KIRA_ACPI_OK) {
            if (parse_u64_strict(buf, &val) != KIRA_ACPI_OK) {
                return KIRA_ACPI_ERR_PARSE;
            }
            out_tel->suspend_fail_count = val;
        } else if (err_no == ELOOP) {
            return KIRA_ACPI_ERR_IO;
        }
    }

    return KIRA_ACPI_OK;
}

static int read_manager_lid(const kira_acpi_manager_t *mgr, kira_acpi_lid_info_t *out_info) {
    if (mgr->paths.lid_state_file[0] != '\0') {
        kira_acpi_lid_state_t state = KIRA_ACPI_LID_UNKNOWN;
        int rc = kira_acpi_read_lid_state_file(mgr->paths.lid_state_file, &state);
        if (rc != KIRA_ACPI_OK) {
            return rc;
        }
        memset(out_info, 0, sizeof(*out_info));
        out_info->state = state;
        copy_str(out_info->device_name, sizeof(out_info->device_name), "direct");
        copy_str(out_info->resolved_path, sizeof(out_info->resolved_path),
                 mgr->paths.lid_state_file);
        return KIRA_ACPI_OK;
    }
    return kira_acpi_read_lid_dir(mgr->paths.lid_dir, out_info);
}

int kira_acpi_refresh(kira_acpi_manager_t *mgr) {
    kira_acpi_lid_info_t lid_info;
    uint32_t             caps = KIRA_ACPI_SLEEP_CAP_NONE;
    int                  rc_lid;
    int                  rc_pwr;

    if (!mgr) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    rc_lid = read_manager_lid(mgr, &lid_info);
    if (rc_lid == KIRA_ACPI_OK) {
        mgr->lid = lid_info;
    } else if (rc_lid == KIRA_ACPI_ERR_IO || rc_lid == KIRA_ACPI_ERR_NOT_FOUND) {
        /* RFC-W13: Degrade gracefully on lidless hosts/containers without failing /sys/power/state */
        memset(&mgr->lid, 0, sizeof(mgr->lid));
        mgr->lid.state = KIRA_ACPI_LID_UNKNOWN;
    }

    rc_pwr = kira_acpi_read_power_states(mgr->paths.power_state_path, &caps);
    if (rc_pwr == KIRA_ACPI_OK) {
        mgr->sleep_caps        = caps;
        mgr->sleep_caps_loaded = true;
    }

    if (rc_pwr != KIRA_ACPI_OK) {
        return rc_pwr;
    }
    if (rc_lid != KIRA_ACPI_OK &&
        rc_lid != KIRA_ACPI_ERR_IO &&
        rc_lid != KIRA_ACPI_ERR_NOT_FOUND) {
        return rc_lid;
    }
    return KIRA_ACPI_OK;
}

kira_acpi_sleep_target_t kira_acpi_select_sleep_target(kira_acpi_action_t action,
                                                       uint32_t sleep_caps,
                                                       bool prefer_mem_over_freeze) {
    if (action == KIRA_ACPI_ACTION_HIBERNATE) {
        if ((sleep_caps & KIRA_ACPI_SLEEP_CAP_DISK) != 0U) {
            return KIRA_ACPI_SLEEP_DISK;
        }
        return KIRA_ACPI_SLEEP_NONE;
    }

    if (action == KIRA_ACPI_ACTION_SUSPEND) {
        if (prefer_mem_over_freeze) {
            if ((sleep_caps & KIRA_ACPI_SLEEP_CAP_MEM) != 0U) {
                return KIRA_ACPI_SLEEP_MEM;
            }
            if ((sleep_caps & KIRA_ACPI_SLEEP_CAP_FREEZE) != 0U) {
                return KIRA_ACPI_SLEEP_FREEZE;
            }
        } else {
            if ((sleep_caps & KIRA_ACPI_SLEEP_CAP_FREEZE) != 0U) {
                return KIRA_ACPI_SLEEP_FREEZE;
            }
            if ((sleep_caps & KIRA_ACPI_SLEEP_CAP_MEM) != 0U) {
                return KIRA_ACPI_SLEEP_MEM;
            }
        }
        if ((sleep_caps & KIRA_ACPI_SLEEP_CAP_STANDBY) != 0U) {
            return KIRA_ACPI_SLEEP_STANDBY;
        }
        return KIRA_ACPI_SLEEP_NONE;
    }

    return KIRA_ACPI_SLEEP_NONE;
}

static bool is_docked_external_ignore(const kira_acpi_policy_t *policy,
                                      const kira_acpi_env_t *env) {
    if (!policy->ignore_lid_when_external_display) {
        return false;
    }
    if (!env->external_display_connected) {
        return false;
    }
    if (policy->require_dock_for_external_ignore && !env->docked) {
        return false;
    }
    return true;
}

static void record_decision_stats(kira_acpi_manager_t *mgr,
                                  const kira_acpi_decision_t *dec) {
    if (dec->event == KIRA_ACPI_EVENT_LID_CLOSE) {
        mgr->total_lid_closes++;
    } else if (dec->event == KIRA_ACPI_EVENT_LID_OPEN) {
        mgr->total_lid_opens++;
    }

    switch (dec->effective_action) {
        case KIRA_ACPI_ACTION_SUSPEND:
            mgr->total_suspends++;
            break;
        case KIRA_ACPI_ACTION_HIBERNATE:
            mgr->total_hibernates++;
            break;
        case KIRA_ACPI_ACTION_LOCK:
            mgr->total_locks++;
            break;
        case KIRA_ACPI_ACTION_POWEROFF:
            mgr->total_poweroffs++;
            break;
        case KIRA_ACPI_ACTION_IGNORE:
        default:
            mgr->total_ignores++;
            break;
    }
}

int kira_acpi_evaluate_event(kira_acpi_manager_t *mgr,
                             kira_acpi_event_t event,
                             const kira_acpi_env_t *env,
                             kira_acpi_decision_t *out_decision) {
    kira_acpi_env_t      local_env;
    kira_acpi_decision_t dec;
    bool                 sleep_inhibited;

    if (!mgr || !out_decision) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    if (env) {
        local_env = *env;
    } else {
        kira_acpi_env_default(&local_env);
    }

    memset(&dec, 0, sizeof(dec));
    dec.event            = event;
    dec.requested_action = KIRA_ACPI_ACTION_IGNORE;
    dec.effective_action = KIRA_ACPI_ACTION_IGNORE;
    dec.sleep_target     = KIRA_ACPI_SLEEP_NONE;
    dec.should_lock_first = false;
    dec.reason           = KIRA_ACPI_REASON_DEFAULT_POLICY;

    sleep_inhibited = local_env.inhibit_sleep || (mgr->inhibitor_count > 0U);

    switch (event) {
        case KIRA_ACPI_EVENT_NONE:
            *out_decision = dec;
            return KIRA_ACPI_OK;

        case KIRA_ACPI_EVENT_LID_OPEN:
            dec.requested_action = mgr->policy.lock_on_lid_open
                                       ? KIRA_ACPI_ACTION_LOCK
                                       : KIRA_ACPI_ACTION_IGNORE;
            dec.effective_action = dec.requested_action;
            dec.reason           = KIRA_ACPI_REASON_LID_OPEN_WAKE;
            break;

        case KIRA_ACPI_EVENT_LID_CLOSE:
            if (is_docked_external_ignore(&mgr->policy, &local_env)) {
                dec.requested_action = mgr->policy.lid_close_when_docked;
                dec.effective_action = dec.requested_action;
                dec.reason           = KIRA_ACPI_REASON_DOCKED_EXTERNAL_DISPLAY;
            } else {
                dec.requested_action = (local_env.power_source == KIRA_ACPI_POWER_AC)
                                           ? mgr->policy.lid_close_on_ac
                                           : mgr->policy.lid_close_on_battery;
                dec.effective_action = dec.requested_action;
                dec.reason           = KIRA_ACPI_REASON_DEFAULT_POLICY;

                /* Critical battery upgrade: SUSPEND -> HIBERNATE when disk is supported */
                if (local_env.power_source == KIRA_ACPI_POWER_BATTERY &&
                    local_env.battery_pct != KIRA_ACPI_BATTERY_UNKNOWN &&
                    mgr->policy.critical_battery_pct > 0U &&
                    local_env.battery_pct <= mgr->policy.critical_battery_pct &&
                    dec.effective_action == KIRA_ACPI_ACTION_SUSPEND &&
                    (mgr->sleep_caps & KIRA_ACPI_SLEEP_CAP_DISK) != 0U) {
                    dec.effective_action = KIRA_ACPI_ACTION_HIBERNATE;
                    dec.reason           = KIRA_ACPI_REASON_CRITICAL_BATTERY_OVERRIDE;
                }
            }

            if (local_env.inhibit_lid_switch &&
                (dec.effective_action == KIRA_ACPI_ACTION_SUSPEND ||
                 dec.effective_action == KIRA_ACPI_ACTION_HIBERNATE ||
                 dec.effective_action == KIRA_ACPI_ACTION_LOCK)) {
                dec.effective_action = KIRA_ACPI_ACTION_IGNORE;
                dec.reason           = KIRA_ACPI_REASON_INHIBITED;
            } else if (sleep_inhibited &&
                       (dec.effective_action == KIRA_ACPI_ACTION_SUSPEND ||
                        dec.effective_action == KIRA_ACPI_ACTION_HIBERNATE)) {
                dec.effective_action = mgr->policy.lock_before_sleep
                                           ? KIRA_ACPI_ACTION_LOCK
                                           : KIRA_ACPI_ACTION_IGNORE;
                dec.reason           = KIRA_ACPI_REASON_INHIBITED;
            }
            break;

        case KIRA_ACPI_EVENT_POWER_BUTTON_SHORT:
            dec.requested_action = mgr->policy.power_button_short;
            dec.effective_action = dec.requested_action;
            if (sleep_inhibited &&
                (dec.effective_action == KIRA_ACPI_ACTION_SUSPEND ||
                 dec.effective_action == KIRA_ACPI_ACTION_HIBERNATE)) {
                dec.effective_action = mgr->policy.lock_before_sleep
                                           ? KIRA_ACPI_ACTION_LOCK
                                           : KIRA_ACPI_ACTION_IGNORE;
                dec.reason           = KIRA_ACPI_REASON_INHIBITED;
            }
            break;

        case KIRA_ACPI_EVENT_POWER_BUTTON_LONG:
            dec.requested_action = mgr->policy.power_button_long;
            dec.effective_action = dec.requested_action;
            break;

        case KIRA_ACPI_EVENT_SLEEP_BUTTON:
            dec.requested_action = mgr->policy.sleep_button;
            dec.effective_action = dec.requested_action;
            if (sleep_inhibited &&
                (dec.effective_action == KIRA_ACPI_ACTION_SUSPEND ||
                 dec.effective_action == KIRA_ACPI_ACTION_HIBERNATE)) {
                dec.effective_action = mgr->policy.lock_before_sleep
                                           ? KIRA_ACPI_ACTION_LOCK
                                           : KIRA_ACPI_ACTION_IGNORE;
                dec.reason           = KIRA_ACPI_REASON_INHIBITED;
            }
            break;

        default:
            return KIRA_ACPI_ERR_INVALID_ARG;
    }

    /* Resolve concrete kernel sleep state & apply capability fallbacks */
    if (dec.effective_action == KIRA_ACPI_ACTION_HIBERNATE) {
        dec.sleep_target = kira_acpi_select_sleep_target(
            KIRA_ACPI_ACTION_HIBERNATE, mgr->sleep_caps,
            mgr->policy.prefer_mem_over_freeze);

        if (dec.sleep_target == KIRA_ACPI_SLEEP_NONE) {
            /* Fall back to SUSPEND if supported, else LOCK/IGNORE */
            kira_acpi_sleep_target_t fallback_suspend = kira_acpi_select_sleep_target(
                KIRA_ACPI_ACTION_SUSPEND, mgr->sleep_caps,
                mgr->policy.prefer_mem_over_freeze);
            dec.reason = KIRA_ACPI_REASON_SLEEP_UNSUPPORTED_FALLBACK;
            if (fallback_suspend != KIRA_ACPI_SLEEP_NONE) {
                dec.effective_action = KIRA_ACPI_ACTION_SUSPEND;
                dec.sleep_target     = fallback_suspend;
            } else {
                dec.effective_action = mgr->policy.fallback_to_lock_if_sleep_unsupported
                                           ? KIRA_ACPI_ACTION_LOCK
                                           : KIRA_ACPI_ACTION_IGNORE;
            }
        }
    } else if (dec.effective_action == KIRA_ACPI_ACTION_SUSPEND) {
        dec.sleep_target = kira_acpi_select_sleep_target(
            KIRA_ACPI_ACTION_SUSPEND, mgr->sleep_caps,
            mgr->policy.prefer_mem_over_freeze);

        if (dec.sleep_target == KIRA_ACPI_SLEEP_NONE) {
            dec.reason           = KIRA_ACPI_REASON_SLEEP_UNSUPPORTED_FALLBACK;
            dec.effective_action = mgr->policy.fallback_to_lock_if_sleep_unsupported
                                       ? KIRA_ACPI_ACTION_LOCK
                                       : KIRA_ACPI_ACTION_IGNORE;
        }
    }

    dec.should_lock_first = mgr->policy.lock_before_sleep &&
                            (dec.effective_action == KIRA_ACPI_ACTION_SUSPEND ||
                             dec.effective_action == KIRA_ACPI_ACTION_HIBERNATE);

    record_decision_stats(mgr, &dec);
    *out_decision = dec;
    return KIRA_ACPI_OK;
}

int kira_acpi_poll_lid(kira_acpi_manager_t *mgr,
                       const kira_acpi_env_t *env,
                       kira_acpi_decision_t *out_decision) {
    kira_acpi_lid_info_t  next_lid;
    kira_acpi_lid_state_t prev_state;
    kira_acpi_env_t       local_env;
    kira_acpi_event_t     ev;
    int                   rc;

    if (!mgr || !out_decision) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    if (env) {
        local_env = *env;
    } else {
        kira_acpi_env_default(&local_env);
    }

    rc = read_manager_lid(mgr, &next_lid);
    if (rc != KIRA_ACPI_OK) {
        return rc;
    }

    prev_state = mgr->lid.state;
    mgr->lid   = next_lid;

    if (prev_state == KIRA_ACPI_LID_UNKNOWN || prev_state == next_lid.state) {
        return kira_acpi_evaluate_event(mgr, KIRA_ACPI_EVENT_NONE, &local_env, out_decision);
    }

    ev = (next_lid.state == KIRA_ACPI_LID_CLOSED)
             ? KIRA_ACPI_EVENT_LID_CLOSE
             : KIRA_ACPI_EVENT_LID_OPEN;

    /* Debounce rapid lid chatter */
    if (mgr->has_last_lid_change &&
        mgr->policy.lid_debounce_ms > 0U &&
        local_env.timestamp_ms >= mgr->last_lid_change_ms &&
        (local_env.timestamp_ms - mgr->last_lid_change_ms) < (uint64_t)mgr->policy.lid_debounce_ms) {
        memset(out_decision, 0, sizeof(*out_decision));
        out_decision->event            = ev;
        out_decision->requested_action = KIRA_ACPI_ACTION_IGNORE;
        out_decision->effective_action = KIRA_ACPI_ACTION_IGNORE;
        out_decision->sleep_target     = KIRA_ACPI_SLEEP_NONE;
        out_decision->should_lock_first = false;
        out_decision->reason           = KIRA_ACPI_REASON_DEBOUNCED;
        mgr->total_ignores++;
        return KIRA_ACPI_OK;
    }

    mgr->last_lid_change_ms  = local_env.timestamp_ms;
    mgr->has_last_lid_change = true;

    return kira_acpi_evaluate_event(mgr, ev, &local_env, out_decision);
}

int kira_acpi_add_inhibitor(kira_acpi_manager_t *mgr, const char *name) {
    uint32_t i;

    if (!mgr || !name || name[0] == '\0') {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    /* Idempotent if already present */
    for (i = 0U; i < mgr->inhibitor_count; i++) {
        if (strcmp(mgr->inhibitors[i], name) == 0) {
            return KIRA_ACPI_OK;
        }
    }

    if (mgr->inhibitor_count >= KIRA_ACPI_INHIBITOR_MAX) {
        return KIRA_ACPI_ERR_FULL;
    }

    copy_str(mgr->inhibitors[mgr->inhibitor_count],
             KIRA_ACPI_INHIBITOR_NAME_MAX, name);
    mgr->inhibitor_count++;
    return KIRA_ACPI_OK;
}

int kira_acpi_remove_inhibitor(kira_acpi_manager_t *mgr, const char *name) {
    uint32_t i;

    if (!mgr || !name || name[0] == '\0') {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }

    for (i = 0U; i < mgr->inhibitor_count; i++) {
        if (strcmp(mgr->inhibitors[i], name) == 0) {
            uint32_t j;
            for (j = i + 1U; j < mgr->inhibitor_count; j++) {
                copy_str(mgr->inhibitors[j - 1U],
                         KIRA_ACPI_INHIBITOR_NAME_MAX, mgr->inhibitors[j]);
            }
            mgr->inhibitor_count--;
            mgr->inhibitors[mgr->inhibitor_count][0] = '\0';
            return KIRA_ACPI_OK;
        }
    }

    return KIRA_ACPI_ERR_NOT_FOUND;
}

uint32_t kira_acpi_inhibitor_count(const kira_acpi_manager_t *mgr) {
    return mgr ? mgr->inhibitor_count : 0U;
}

const char *kira_acpi_lid_state_str(kira_acpi_lid_state_t state) {
    switch (state) {
        case KIRA_ACPI_LID_OPEN:
            return "open";
        case KIRA_ACPI_LID_CLOSED:
            return "closed";
        case KIRA_ACPI_LID_UNKNOWN:
        default:
            return "unknown";
    }
}

const char *kira_acpi_sleep_target_str(kira_acpi_sleep_target_t target) {
    switch (target) {
        case KIRA_ACPI_SLEEP_FREEZE:
            return "freeze";
        case KIRA_ACPI_SLEEP_STANDBY:
            return "standby";
        case KIRA_ACPI_SLEEP_MEM:
            return "mem";
        case KIRA_ACPI_SLEEP_DISK:
            return "disk";
        case KIRA_ACPI_SLEEP_NONE:
        default:
            return "none";
    }
}

const char *kira_acpi_mem_sleep_str(kira_acpi_mem_sleep_t mode) {
    switch (mode) {
        case KIRA_ACPI_MEM_SLEEP_S2IDLE:
            return "s2idle";
        case KIRA_ACPI_MEM_SLEEP_SHALLOW:
            return "shallow";
        case KIRA_ACPI_MEM_SLEEP_DEEP:
            return "deep";
        case KIRA_ACPI_MEM_SLEEP_UNKNOWN:
        default:
            return "unknown";
    }
}

const char *kira_acpi_action_str(kira_acpi_action_t action) {
    switch (action) {
        case KIRA_ACPI_ACTION_IGNORE:
            return "IGNORE";
        case KIRA_ACPI_ACTION_LOCK:
            return "LOCK";
        case KIRA_ACPI_ACTION_SUSPEND:
            return "SUSPEND";
        case KIRA_ACPI_ACTION_HIBERNATE:
            return "HIBERNATE";
        case KIRA_ACPI_ACTION_POWEROFF:
            return "POWEROFF";
        default:
            return "UNKNOWN";
    }
}

const char *kira_acpi_event_str(kira_acpi_event_t event) {
    switch (event) {
        case KIRA_ACPI_EVENT_NONE:
            return "NONE";
        case KIRA_ACPI_EVENT_LID_CLOSE:
            return "LID_CLOSE";
        case KIRA_ACPI_EVENT_LID_OPEN:
            return "LID_OPEN";
        case KIRA_ACPI_EVENT_POWER_BUTTON_SHORT:
            return "POWER_BUTTON_SHORT";
        case KIRA_ACPI_EVENT_POWER_BUTTON_LONG:
            return "POWER_BUTTON_LONG";
        case KIRA_ACPI_EVENT_SLEEP_BUTTON:
            return "SLEEP_BUTTON";
        default:
            return "UNKNOWN";
    }
}

const char *kira_acpi_reason_str(kira_acpi_policy_reason_t reason) {
    switch (reason) {
        case KIRA_ACPI_REASON_DEFAULT_POLICY:
            return "default_policy";
        case KIRA_ACPI_REASON_DOCKED_EXTERNAL_DISPLAY:
            return "docked_external_display";
        case KIRA_ACPI_REASON_INHIBITED:
            return "inhibited";
        case KIRA_ACPI_REASON_SLEEP_UNSUPPORTED_FALLBACK:
            return "sleep_unsupported_fallback";
        case KIRA_ACPI_REASON_CRITICAL_BATTERY_OVERRIDE:
            return "critical_battery_override";
        case KIRA_ACPI_REASON_LID_OPEN_WAKE:
            return "lid_open_wake";
        case KIRA_ACPI_REASON_DEBOUNCED:
            return "debounced";
        default:
            return "unknown";
    }
}

const char *kira_acpi_epp_for_profile(kira_pwr_profile_t profile, int on_ac_power) {
    switch (profile) {
        case KIRA_PWR_LOW_POWER:
            return "power";
        case KIRA_PWR_BALANCED:
            return on_ac_power ? "balance_performance" : "balance_power";
        case KIRA_PWR_PERFORMANCE:
            /* Cap performance EPP on battery to prevent thermal runaway */
            return on_ac_power ? "performance" : "balance_performance";
        default:
            return on_ac_power ? "balance_performance" : "balance_power";
    }
}

const char *kira_acpi_platform_profile_str(kira_pwr_profile_t profile) {
    switch (profile) {
        case KIRA_PWR_LOW_POWER:
            return "low-power";
        case KIRA_PWR_BALANCED:
            return "balanced";
        case KIRA_PWR_PERFORMANCE:
            return "performance";
        default:
            return "balanced";
    }
}

int kira_acpi_validate_epp_str(const char *epp) {
    if (!epp) {
        return KIRA_ACPI_ERR_INVALID_ARG;
    }
    if (strcmp(epp, "power") == 0 ||
        strcmp(epp, "balance_power") == 0 ||
        strcmp(epp, "balance_performance") == 0 ||
        strcmp(epp, "performance") == 0) {
        return KIRA_ACPI_OK;
    }
    return KIRA_ACPI_ERR_INVALID_ARG;
}
