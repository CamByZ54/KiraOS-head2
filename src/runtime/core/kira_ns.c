#define _GNU_SOURCE

#include "kira_ns.h"
#include "kira_hugepage.h"

_Static_assert(sizeof(kira_ns_snapshot_t) < 65536U,
               "kira_ns_snapshot_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_ns_jail_t) < 65536U,
               "kira_ns_jail_t must remain below 64 KiB stack limit");

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <linux/mount.h>
#include <sys/ioctl.h>

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif

#ifndef OPEN_TREE_CLOEXEC
#define OPEN_TREE_CLOEXEC O_CLOEXEC
#endif

#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#endif

#ifndef MOVE_MOUNT_T_EMPTY_PATH
#define MOVE_MOUNT_T_EMPTY_PATH 0x00000040
#endif

#ifndef MOUNT_ATTR_RDONLY
#define MOUNT_ATTR_RDONLY 0x00000001
#endif

#ifndef MOUNT_ATTR_NOSUID
#define MOUNT_ATTR_NOSUID 0x00000002
#endif

#ifndef MOUNT_ATTR_NODEV
#define MOUNT_ATTR_NODEV 0x00000004
#endif

#ifndef MOUNT_ATTR_NOEXEC
#define MOUNT_ATTR_NOEXEC 0x00000008
#endif

#ifndef MOVE_MOUNT_BENEATH
#define MOVE_MOUNT_BENEATH 0x00000200
#endif

#ifndef MNT_DETACH
#define MNT_DETACH 0x00000002
#endif

#ifndef SYS_umount2
#ifdef __NR_umount2
#define SYS_umount2 __NR_umount2
#elif defined(__x86_64__)
#define SYS_umount2 166
#elif defined(__aarch64__) || defined(__riscv)
#define SYS_umount2 39
#endif
#endif

#ifndef MOUNT_ATTR_IDMAP
#define MOUNT_ATTR_IDMAP 0x00100000
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif

#ifndef PIDFS_IOCTL_MAGIC
#define PIDFS_IOCTL_MAGIC 0xFF
#endif

#ifndef PIDFD_GET_USER_NAMESPACE
#define PIDFD_GET_USER_NAMESPACE _IO(PIDFS_IOCTL_MAGIC, 9)
#endif

#ifndef SYS_open_tree
#ifdef __NR_open_tree
#define SYS_open_tree __NR_open_tree
#elif defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_open_tree 428
#endif
#endif

#ifndef SYS_move_mount
#ifdef __NR_move_mount
#define SYS_move_mount __NR_move_mount
#elif defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_move_mount 429
#endif
#endif

#ifndef SYS_mount_setattr
#ifdef __NR_mount_setattr
#define SYS_mount_setattr __NR_mount_setattr
#elif defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_mount_setattr 442
#endif
#endif

#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000ULL
#endif

#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP 0x200000000ULL
#endif

#ifndef SYS_clone3
#ifdef __NR_clone3
#define SYS_clone3 __NR_clone3
#elif defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_clone3 435
#endif
#endif

#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif

#ifndef MS_BIND
#define MS_BIND 4096UL
#endif

#ifndef MS_REC
#define MS_REC 16384UL
#endif

#ifndef MS_PRIVATE
#define MS_PRIVATE (1UL << 18)
#endif

#ifndef SYS_mount
#ifdef __NR_mount
#define SYS_mount __NR_mount
#elif defined(__x86_64__)
#define SYS_mount 165
#elif defined(__aarch64__) || defined(__riscv)
#define SYS_mount 40
#endif
#endif

#ifndef SYS_pivot_root
#ifdef __NR_pivot_root
#define SYS_pivot_root __NR_pivot_root
#elif defined(__x86_64__)
#define SYS_pivot_root 155
#elif defined(__aarch64__) || defined(__riscv)
#define SYS_pivot_root 41
#endif
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * Contract: kira_ns_module
 *   requires:   valid namespace flags and non-NULL root/epoch symlink state.
 *   ensures:    enforces epoch-pinned symlink & mount namespace containment.
 *   terminates: bounded path/epoch check.
 *   effects:    writes namespace plan/state only.
 */

static const char *const k_ns_names[KIRA_NS_COUNT] = {
    [KIRA_NS_MNT]  = "mnt",
    [KIRA_NS_PID]  = "pid",
    [KIRA_NS_NET]  = "net",
    [KIRA_NS_UTS]  = "uts",
    [KIRA_NS_IPC]  = "ipc",
    [KIRA_NS_USER] = "user",
};

/*
 * Contract: kira_ns_type_name
 *   requires:   true.
 *   ensures:    returns static namespace name for valid type, or "unknown".
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
const char *kira_ns_type_name(kira_ns_type_t type) {
    if ((int)type < 0 || type >= KIRA_NS_COUNT) {
        return "unknown";
    }
    return k_ns_names[type];
}

/*
 * Contract: kira_ns_parse_target_inode
 *   requires:   target != NULL && out_inode != NULL.
 *   ensures:    parses "<prefix>:[<inode>]" into *out_inode; returns 0 on valid format, -1 otherwise.
 *   terminates: always (bounded by target string length).
 *   effects:    writes *out_inode on success.
 */
int kira_ns_parse_target_inode(const char *target,
                               const char *expected_prefix,
                               uint64_t *out_inode) {
    if (target == NULL || out_inode == NULL) {
        return -1;
    }

    const char *p = target;
    if (expected_prefix != NULL && expected_prefix[0] != '\0') {
        size_t plen = strlen(expected_prefix);
        if (strncmp(p, expected_prefix, plen) != 0) {
            return -1;
        }
        p += plen;
    } else {
        while (*p != '\0' && *p != ':') {
            p++;
        }
    }

    if (p[0] != ':' || p[1] != '[') {
        return -1;
    }
    p += 2;

    if (!isdigit((unsigned char)*p)) {
        return -1;
    }

    errno = 0;
    char *endp = NULL;
    unsigned long long val = strtoull(p, &endp, 10);
    if (errno == ERANGE || endp == p || endp == NULL) {
        return -1;
    }
    if (endp[0] != ']' || endp[1] != '\0') {
        return -1;
    }

    *out_inode = (uint64_t)val;
    return 0;
}

/*
 * Contract: kira_ns_inspect_dir
 *   requires:   ns_dir != NULL && ns_dir[0] != '\0' && out != NULL.
 *   ensures:    populates *out with namespace inodes from ns_dir; returns 0 if >=1 present, else -1.
 *   terminates: always (bounded by KIRA_NS_COUNT).
 *   effects:    reads procfs/ns symlinks and writes *out.
 */
int kira_ns_inspect_dir(const char *ns_dir, int32_t pid, kira_ns_snapshot_t *out) {
    if (ns_dir == NULL || ns_dir[0] == '\0' || out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->pid = pid;

    for (int i = 0; i < KIRA_NS_COUNT; i++) {
        kira_ns_type_t type = (kira_ns_type_t)i;
        const char *name = k_ns_names[i];
        kira_ns_entry_t *entry = &out->entries[i];
        entry->type = type;

        char full_path[KIRA_NS_PATH_MAX];
        int n = snprintf(full_path, sizeof(full_path), "%s/%s", ns_dir, name);
        if (n < 0 || (size_t)n >= sizeof(full_path)) {
            continue;
        }

        char link_buf[KIRA_NS_TARGET_MAX];
        ssize_t rlen = readlink(full_path, link_buf, sizeof(link_buf) - 1);
        if (rlen > 0) {
            link_buf[rlen] = '\0';
            uint64_t inode = 0;
            if (kira_ns_parse_target_inode(link_buf, name, &inode) == 0) {
                entry->present = true;
                entry->inode = inode;
                snprintf(entry->target, sizeof(entry->target), "%s", link_buf);
                out->present_mask |= (1U << type);
                continue;
            }
        }

        /* Fallback to stat() inode if entry exists as a regular/pseudo file */
        struct stat st;
        if (stat(full_path, &st) == 0 && st.st_ino != 0) {
            entry->present = true;
            entry->inode = (uint64_t)st.st_ino;
            snprintf(entry->target, sizeof(entry->target), "%s:[%llu]",
                     name, (unsigned long long)entry->inode);
            out->present_mask |= (1U << type);
        }
    }

    return (out->present_mask != 0U) ? 0 : -1;
}

/*
 * Contract: kira_ns_inspect_self
 *   requires:   out != NULL.
 *   ensures:    inspects /proc/self/ns for current pid into *out; returns 0 or -1.
 *   terminates: always (bounded by KIRA_NS_COUNT).
 *   effects:    reads /proc/self/ns and writes *out.
 */
int kira_ns_inspect_self(kira_ns_snapshot_t *out) {
    return kira_ns_inspect_dir("/proc/self/ns", (int32_t)getpid(), out);
}

/*
 * Contract: kira_ns_diff
 *   requires:   true.
 *   ensures:    returns bitmask of namespaces differing in presence or inode between a and b, or 0 if NULL.
 *   terminates: always (bounded by KIRA_NS_COUNT).
 *   effects:    none (pure).
 */
uint32_t kira_ns_diff(const kira_ns_snapshot_t *a, const kira_ns_snapshot_t *b) {
    if (a == NULL || b == NULL) {
        return 0U;
    }

    uint32_t diff_mask = 0U;
    for (int i = 0; i < KIRA_NS_COUNT; i++) {
        if (a->entries[i].present != b->entries[i].present ||
            a->entries[i].inode != b->entries[i].inode) {
            diff_mask |= (1U << i);
        }
    }
    return diff_mask;
}

/*
 * Contract: read_int64_file
 *   requires:   path != NULL && out_val != NULL.
 *   ensures:    reads a single signed 64-bit integer from path into *out_val; returns 0 or -1.
 *   terminates: always (bounded 64-byte read).
 *   effects:    opens/reads/closes path; writes *out_val on 0.
 */
static int read_int64_file(const char *path, int64_t *out_val) {
    if (path == NULL || out_val == NULL) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }
    char buf[64];
    if (fgets(buf, (int)sizeof(buf), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    errno = 0;
    char *endp = NULL;
    long long v = strtoll(buf, &endp, 10);
    if (errno == ERANGE || endp == buf) {
        return -1;
    }
    while (*endp != '\0' && isspace((unsigned char)*endp)) {
        endp++;
    }
    if (*endp != '\0') {
        return -1;
    }
    *out_val = (int64_t)v;
    return 0;
}

/*
 * Contract: kira_ns_check_userns_from
 *   requires:   proc_sys_root != NULL && proc_sys_root[0] != '\0' && out != NULL.
 *   ensures:    reads sysctl knobs under proc_sys_root into *out; returns 0 or -1.
 *   terminates: always (O(1) bounded file reads).
 *   effects:    reads sysctl files and writes *out.
 */
int kira_ns_check_userns_from(const char *proc_sys_root,
                              kira_ns_userns_status_t *out) {
    if (proc_sys_root == NULL || proc_sys_root[0] == '\0' || out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));

    char path[KIRA_NS_PATH_MAX];
    int64_t val = 0;

    int n = snprintf(path, sizeof(path), "%s/kernel/unprivileged_userns_clone",
                     proc_sys_root);
    if (n > 0 && (size_t)n < sizeof(path) && read_int64_file(path, &val) == 0) {
        out->has_unpriv_clone_sysctl = true;
        out->unpriv_clone_val = (int32_t)val;
    }

    n = snprintf(path, sizeof(path), "%s/user/max_user_namespaces",
                 proc_sys_root);
    if (n > 0 && (size_t)n < sizeof(path) && read_int64_file(path, &val) == 0) {
        out->has_max_user_ns_sysctl = true;
        out->max_user_namespaces = val;
    }

    n = snprintf(path, sizeof(path),
                 "%s/kernel/apparmor_restrict_unprivileged_userns",
                 proc_sys_root);
    if (n > 0 && (size_t)n < sizeof(path) && read_int64_file(path, &val) == 0) {
        out->has_apparmor_restrict = true;
        out->apparmor_restrict_val = (int32_t)val;
    }

    bool allowed = (out->has_unpriv_clone_sysctl || out->has_max_user_ns_sysctl);
    if (out->has_unpriv_clone_sysctl && out->unpriv_clone_val == 0) {
        allowed = false;
    }
    if (out->has_max_user_ns_sysctl && out->max_user_namespaces <= 0) {
        allowed = false;
    }
    if (out->has_apparmor_restrict && out->apparmor_restrict_val != 0) {
        allowed = false;
    }

    out->sysctl_allows_unpriv = allowed;
    out->available = allowed;
    return 0;
}

/*
 * Contract: write_all_fd
 *   requires:   fd >= 0 && (len == 0 || buf != NULL).
 *   ensures:    writes exactly len bytes to fd handling EINTR; returns 0 on full write, -1 on error/EOF.
 *   terminates: always (bounded by len bytes).
 *   effects:    writes to file descriptor fd.
 */
static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t remaining = len;
    while (remaining > 0U) {
        ssize_t n = write(fd, p, remaining);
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
 * Contract: read_all_fd
 *   requires:   fd >= 0 && (len == 0 || buf != NULL).
 *   ensures:    reads exactly len bytes from fd handling EINTR; returns 0 on full read, -1 on error/EOF.
 *   terminates: always (bounded by len bytes).
 *   effects:    reads from fd and writes buf.
 */
static int read_all_fd(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t remaining = len;
    while (remaining > 0U) {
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

typedef struct {
    int32_t  ok;
    int32_t  err;
    uint64_t inode;
} probe_result_t;

/*
 * Contract: kira_ns_check_userns
 *   requires:   out != NULL.
 *   ensures:    checks /proc/sys and optionally forks a child to probe unshare(CLONE_NEWUSER); returns 0 or -1.
 *   terminates: always (waits for probe child).
 *   effects:    reads /proc/sys, optionally forks/waits child, writes *out.
 */
int kira_ns_check_userns(kira_ns_userns_status_t *out, bool run_live_probe) {
    if (out == NULL) {
        return -1;
    }

    if (kira_ns_check_userns_from("/proc/sys", out) != 0) {
        return -1;
    }

    if (!run_live_probe) {
        return 0;
    }

    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) != 0) {
        out->live_probe_attempted = true;
        out->live_probe_succeeded = false;
        out->live_probe_errno = errno;
        return 0;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(pipefd[0]);
        close(pipefd[1]);
        out->live_probe_attempted = true;
        out->live_probe_succeeded = false;
        out->live_probe_errno = saved;
        return 0;
    }

    if (pid == 0) {
        close(pipefd[0]);
        probe_result_t res;
        memset(&res, 0, sizeof(res));

        if (unshare(CLONE_NEWUSER) == 0) {
            res.ok = 1;
            res.err = 0;
            char link_buf[KIRA_NS_TARGET_MAX];
            ssize_t rlen = readlink("/proc/self/ns/user", link_buf,
                                    sizeof(link_buf) - 1);
            if (rlen > 0) {
                link_buf[rlen] = '\0';
                (void)kira_ns_parse_target_inode(link_buf, "user", &res.inode);
            }
        } else {
            res.ok = 0;
            res.err = errno;
            res.inode = 0;
        }

        (void)write_all_fd(pipefd[1], &res, sizeof(res));
        close(pipefd[1]);
        _exit(0);
    }

    close(pipefd[1]);
    probe_result_t res;
    memset(&res, 0, sizeof(res));
    int read_rc = read_all_fd(pipefd[0], &res, sizeof(res));
    close(pipefd[0]);

    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {
        /* retry */
    }

    out->live_probe_attempted = true;
    if (read_rc == 0 && res.ok == 1) {
        out->live_probe_succeeded = true;
        out->live_probe_errno = 0;
        out->live_probe_new_inode = res.inode;
        out->available = true;
    } else {
        out->live_probe_succeeded = false;
        out->live_probe_errno = (read_rc == 0) ? res.err : EIO;
        out->live_probe_new_inode = 0;
        out->available = false;
    }

    return 0;
}

/*
 * Contract: kira_ns_validate_app_id
 *   requires:   app_id == NULL or NUL-terminated string.
 *   ensures:    returns true iff app_id is 1..KIRA_NS_APP_ID_MAX-1 chars of [alnum._-],
 *               not starting with '.' or '-', and containing no '..'.
 *   terminates: always (bounded by KIRA_NS_APP_ID_MAX).
 *   effects:    none (pure).
 */
bool kira_ns_validate_app_id(const char *app_id) {
    if (app_id == NULL || app_id[0] == '\0') {
        return false;
    }
    if (app_id[0] == '.' || app_id[0] == '-') {
        return false;
    }

    size_t len = 0;
    for (size_t i = 0; app_id[i] != '\0'; i++) {
        unsigned char c = (unsigned char)app_id[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) {
            return false;
        }
        if (c == '.' && app_id[i + 1] == '.') {
            return false;
        }
        len++;
        if (len >= KIRA_NS_APP_ID_MAX) {
            return false;
        }
    }

    return len > 0U;
}

/*
 * Contract: has_control_chars
 *   requires:   s == NULL or NUL-terminated string.
 *   ensures:    returns true iff s is NULL or contains ASCII control chars (< 0x20 or 0x7f).
 *   terminates: always (bounded by string length).
 *   effects:    none (pure).
 */
static bool has_control_chars(const char *s) {
    if (s == NULL) {
        return true;
    }
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7fU) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: mkdir_p
 *   requires:   path != NULL && path[0] == '/'.
 *   ensures:    creates missing directory components and verifies each is a directory via lstat; returns 0 or -1.
 *   terminates: always (bounded by KIRA_NS_PATH_MAX).
 *   effects:    creates directories on filesystem.
 */
static int mkdir_p(const char *path, mode_t mode) {
    if (path == NULL || path[0] != '/') {
        return -1;
    }

    char tmp[KIRA_NS_PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }

    size_t len = (size_t)n;
    while (len > 1U && tmp[len - 1U] == '/') {
        tmp[len - 1U] = '\0';
        len--;
    }

    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                return -1;
            }
            struct stat st;
            if (lstat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
                return -1;
            }
            tmp[i] = '/';
        }
    }

    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        return -1;
    }
    struct stat st;
    if (lstat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }
    return 0;
}

/*
 * Contract: resolve_canonical_path
 *   requires:   input_path != NULL && input_path[0] == '/' && out != NULL && out_size >= 2.
 *   ensures:    resolves input_path lexically and follows existing symlinks up to KIRA_NS_MAX_SYMLINK_HOPS;
 *               returns 0 and writes canonical path to out, or -1 on error/loop.
 *   terminates: always (bounded by path length and KIRA_NS_MAX_SYMLINK_HOPS).
 *   effects:    read-only lstat/readlink syscalls; writes out on 0.
 */
static int resolve_canonical_path(const char *input_path,
                                  char *out,
                                  size_t out_size,
                                  int hops) {
    if (input_path == NULL || input_path[0] != '/' ||
        out == NULL || out_size < 2U) {
        return -1;
    }
    if (hops > KIRA_NS_MAX_SYMLINK_HOPS) {
        return -1;
    }
    if (has_control_chars(input_path)) {
        return -1;
    }

    char cur[KIRA_NS_PATH_MAX];
    cur[0] = '/';
    cur[1] = '\0';
    size_t cur_len = 1U;

    const char *p = input_path;
    bool missing_prefix = false;

    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }

        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);

        if (seg_len == 1U && seg_start[0] == '.') {
            continue;
        }

        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            if (cur_len > 1U) {
                while (cur_len > 1U && cur[cur_len - 1U] != '/') {
                    cur_len--;
                }
                if (cur_len > 1U) {
                    cur_len--;
                }
                cur[cur_len] = '\0';
            }
            continue;
        }

        size_t prev_len = cur_len;
        size_t need = (cur_len == 1U ? 0U : 1U) + seg_len;
        if (cur_len + need >= sizeof(cur)) {
            return -1;
        }
        if (cur_len > 1U) {
            cur[cur_len++] = '/';
        }
        memcpy(cur + cur_len, seg_start, seg_len);
        cur_len += seg_len;
        cur[cur_len] = '\0';

        if (!missing_prefix) {
            struct stat st;
            if (lstat(cur, &st) == 0) {
                if (S_ISLNK(st.st_mode)) {
                    char target[KIRA_NS_PATH_MAX];
                    ssize_t tlen = readlink(cur, target, sizeof(target) - 1U);
                    if (tlen < 0) {
                        return -1;
                    }
                    target[tlen] = '\0';

                    char next_path[KIRA_NS_PATH_MAX];
                    int written = 0;
                    if (target[0] == '/') {
                        written = snprintf(next_path, sizeof(next_path), "%s%s",
                                           target, p);
                    } else {
                        cur[prev_len] = '\0';
                        if (prev_len == 1U) {
                            written = snprintf(next_path, sizeof(next_path),
                                               "/%s%s", target, p);
                        } else {
                            written = snprintf(next_path, sizeof(next_path),
                                               "%s/%s%s", cur, target, p);
                        }
                    }
                    if (written < 0 || (size_t)written >= sizeof(next_path)) {
                        return -1;
                    }
                    return resolve_canonical_path(next_path, out, out_size,
                                                  hops + 1);
                }
            } else if (errno == ENOENT || errno == ENOTDIR) {
                missing_prefix = true;
            } else {
                return -1;
            }
        }
    }

    if (cur_len + 1U > out_size) {
        return -1;
    }
    memcpy(out, cur, cur_len + 1U);
    return 0;
}

/*
 * Contract: path_is_within
 *   requires:   canon_root != NULL && canon_cand != NULL (canonicalized absolute paths).
 *   ensures:    returns true iff canon_cand equals canon_root or is a strict descendant path.
 *   terminates: always (bounded by strlen).
 *   effects:    none (pure).
 */
static bool path_is_within(const char *canon_root, const char *canon_cand) {
    size_t rlen = strlen(canon_root);
    size_t clen = strlen(canon_cand);
    if (rlen == 0U || clen < rlen) {
        return false;
    }
    if (strcmp(canon_root, "/") == 0) {
        return canon_cand[0] == '/';
    }
    if (strncmp(canon_cand, canon_root, rlen) != 0) {
        return false;
    }
    return (canon_cand[rlen] == '\0' || canon_cand[rlen] == '/');
}

/*
 * Contract: kira_ns_is_path_confined
 *   requires:   jail_root != NULL && candidate_host_path != NULL (both absolute).
 *   ensures:    canonicalizes both paths (following symlinks) and returns true iff candidate is within jail_root.
 *   terminates: always (bounded by KIRA_NS_MAX_SYMLINK_HOPS and path length).
 *   effects:    read-only lstat/readlink syscalls.
 */
bool kira_ns_is_path_confined(const char *jail_root,
                              const char *candidate_host_path) {
    if (jail_root == NULL || candidate_host_path == NULL) {
        return false;
    }
    if (jail_root[0] != '/' || candidate_host_path[0] != '/') {
        return false;
    }

    char canon_root[KIRA_NS_PATH_MAX];
    char canon_cand[KIRA_NS_PATH_MAX];
    if (resolve_canonical_path(jail_root, canon_root, sizeof(canon_root), 0) != 0) {
        return false;
    }
    if (resolve_canonical_path(candidate_host_path, canon_cand,
                               sizeof(canon_cand), 0) != 0) {
        return false;
    }
    return path_is_within(canon_root, canon_cand);
}

/*
 * Contract: kira_ns_resolve_confined
 *   requires:   jail != NULL && jail->initialized, virtual_path != NULL, out_host_path != NULL, out_size >= 2.
 *   ensures:    rejects control chars and '..' climbing above jail root; resolves canonical path within jail->root_dir
 *               into out_host_path; returns 0 or -1.
 *   terminates: always (bounded by path length and KIRA_NS_MAX_SYMLINK_HOPS).
 *   effects:    read-only lstat/readlink syscalls; writes out_host_path on 0.
 */
int kira_ns_resolve_confined(const kira_ns_jail_t *jail,
                             const char *virtual_path,
                             char *out_host_path,
                             size_t out_size) {
    if (jail == NULL || !jail->initialized ||
        virtual_path == NULL || out_host_path == NULL || out_size < 2U) {
        return -1;
    }
    if (has_control_chars(virtual_path)) {
        return -1;
    }

    /* Validate lexical depth so any attempt to climb above jail root via '..'
     * is explicitly rejected rather than silently clamped. */
    int depth = 0;
    const char *p = virtual_path;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 1U && seg_start[0] == '.') {
            continue;
        }
        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            depth--;
            if (depth < 0) {
                return -1;
            }
        } else {
            depth++;
        }
    }

    char combined[KIRA_NS_PATH_MAX];
    int n = 0;
    if (virtual_path[0] == '/') {
        n = snprintf(combined, sizeof(combined), "%s%s",
                     jail->root_dir, virtual_path);
    } else if (virtual_path[0] == '\0') {
        n = snprintf(combined, sizeof(combined), "%s", jail->root_dir);
    } else {
        n = snprintf(combined, sizeof(combined), "%s/%s",
                     jail->root_dir, virtual_path);
    }
    if (n < 0 || (size_t)n >= sizeof(combined)) {
        return -1;
    }

    char canon_root[KIRA_NS_PATH_MAX];
    char canon_target[KIRA_NS_PATH_MAX];
    if (resolve_canonical_path(jail->root_dir, canon_root,
                               sizeof(canon_root), 0) != 0) {
        return -1;
    }
    if (resolve_canonical_path(combined, canon_target,
                               sizeof(canon_target), 0) != 0) {
        return -1;
    }
    if (!path_is_within(canon_root, canon_target)) {
        return -1;
    }

    size_t len = strlen(canon_target);
    if (len + 1U > out_size) {
        return -1;
    }
    memcpy(out_host_path, canon_target, len + 1U);
    return 0;
}

/*
 * Contract: kira_ns_jail_create
 *   requires:   base_dir != NULL (abs, != "/"), kira_ns_validate_app_id(app_id), out_jail != NULL.
 *   ensures:    creates confined jail directory tree and manifest.env with O_NOFOLLOW, verifies confinement,
 *               and sets out_jail->initialized=true on 0; -1 on failure.
 *   terminates: always (fixed layout of 8 directories).
 *   effects:    creates directories and manifest.env; writes *out_jail.
 */
int kira_ns_jail_create(const char *base_dir,
                        const char *app_id,
                        uint32_t policy_flags,
                        kira_ns_jail_t *out_jail) {
    if (base_dir == NULL || base_dir[0] != '/' ||
        !kira_ns_validate_app_id(app_id) || out_jail == NULL) {
        return -1;
    }
    if (strcmp(base_dir, "/") == 0 || has_control_chars(base_dir)) {
        return -1;
    }

    memset(out_jail, 0, sizeof(*out_jail));

    if (mkdir_p(base_dir, 0755) != 0) {
        return -1;
    }

    char canon_base[KIRA_NS_PATH_MAX];
    if (resolve_canonical_path(base_dir, canon_base,
                               sizeof(canon_base), 0) != 0) {
        return -1;
    }
    if (strcmp(canon_base, "/") == 0) {
        return -1;
    }

    snprintf(out_jail->app_id, sizeof(out_jail->app_id), "%s", app_id);
    snprintf(out_jail->base_dir, sizeof(out_jail->base_dir), "%s", canon_base);

    int n = snprintf(out_jail->jail_dir, sizeof(out_jail->jail_dir),
                     "%s/%s", canon_base, app_id);
    if (n < 0 || (size_t)n >= sizeof(out_jail->jail_dir)) {
        return -1;
    }

    struct {
        char  *dest;
        size_t cap;
        const char *sub;
        mode_t mode;
    } layout[] = {
        { out_jail->root_dir,  sizeof(out_jail->root_dir),  "root",       0755 },
        { out_jail->data_dir,  sizeof(out_jail->data_dir),  "root/data",  0700 },
        { out_jail->cache_dir, sizeof(out_jail->cache_dir), "root/cache", 0700 },
        { out_jail->tmp_dir,   sizeof(out_jail->tmp_dir),   "root/tmp",   0700 },
        { out_jail->run_dir,   sizeof(out_jail->run_dir),   "root/run",   0700 },
        { out_jail->etc_dir,   sizeof(out_jail->etc_dir),   "root/etc",   0755 },
        { out_jail->dev_dir,   sizeof(out_jail->dev_dir),   "root/dev",   0755 },
        { out_jail->proc_dir,  sizeof(out_jail->proc_dir),  "root/proc",  0755 },
    };

    if (mkdir_p(out_jail->jail_dir, 0750) != 0) {
        return -1;
    }

    for (size_t i = 0; i < sizeof(layout) / sizeof(layout[0]); i++) {
        int wn = snprintf(layout[i].dest, layout[i].cap, "%s/%s",
                          out_jail->jail_dir, layout[i].sub);
        if (wn < 0 || (size_t)wn >= layout[i].cap) {
            return -1;
        }
        if (mkdir_p(layout[i].dest, layout[i].mode) != 0) {
            return -1;
        }
    }

    out_jail->policy_flags = policy_flags;
    out_jail->mapped_uid = (uint32_t)getuid();
    out_jail->mapped_gid = (uint32_t)getgid();
    out_jail->initialized = true;

    /* Write sandbox manifest metadata */
    char manifest_path[KIRA_NS_PATH_MAX];
    int mn = snprintf(manifest_path, sizeof(manifest_path),
                      "%s/manifest.env", out_jail->jail_dir);
    if (mn < 0 || (size_t)mn >= sizeof(manifest_path)) {
        out_jail->initialized = false;
        return -1;
    }

    int mfd = open(manifest_path,
                   O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                   0600);
    if (mfd < 0) {
        out_jail->initialized = false;
        return -1;
    }
    struct stat mst;
    if (fstat(mfd, &mst) != 0 || !S_ISREG(mst.st_mode)) {
        close(mfd);
        out_jail->initialized = false;
        return -1;
    }
    (void)fchmod(mfd, 0600);

    char manifest_buf[512];
    int mlen = snprintf(manifest_buf, sizeof(manifest_buf),
                        "KIRA_APP_ID=%s\n"
                        "KIRA_POLICY_MASK=0x%02x\n"
                        "KIRA_MAPPED_UID=%u\n"
                        "KIRA_MAPPED_GID=%u\n"
                        "KIRA_CREATED_EPOCH=%lld\n",
                        out_jail->app_id,
                        out_jail->policy_flags,
                        out_jail->mapped_uid,
                        out_jail->mapped_gid,
                        (long long)time(NULL));
    if (mlen < 0 || (size_t)mlen >= sizeof(manifest_buf) ||
        write_all_fd(mfd, manifest_buf, (size_t)mlen) != 0) {
        close(mfd);
        out_jail->initialized = false;
        return -1;
    }
    if (close(mfd) != 0) {
        out_jail->initialized = false;
        return -1;
    }

    if (kira_ns_jail_verify(out_jail) != 0) {
        out_jail->initialized = false;
        return -1;
    }

    return 0;
}

/*
 * Contract: is_real_dir_confined
 *   requires:   jail_dir != NULL && dir_path != NULL.
 *   ensures:    returns true iff dir_path is an actual directory (lstat S_ISDIR) confined within jail_dir.
 *   terminates: always (bounded by path resolution).
 *   effects:    read-only lstat/readlink syscalls.
 */
static bool is_real_dir_confined(const char *jail_dir, const char *dir_path) {
    struct stat st;
    if (lstat(dir_path, &st) != 0) {
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        return false;
    }
    return kira_ns_is_path_confined(jail_dir, dir_path);
}

/*
 * Contract: kira_ns_jail_verify
 *   requires:   jail != NULL.
 *   ensures:    returns 0 iff jail->initialized, app_id valid, all 8 subdirs are real dirs confined in jail_dir,
 *               and manifest.env is a regular file; -1 otherwise.
 *   terminates: always (fixed layout check).
 *   effects:    read-only lstat/readlink syscalls.
 */
int kira_ns_jail_verify(const kira_ns_jail_t *jail) {
    if (jail == NULL || !jail->initialized) {
        return -1;
    }
    if (!kira_ns_validate_app_id(jail->app_id)) {
        return -1;
    }
    if (!is_real_dir_confined(jail->base_dir, jail->jail_dir)) {
        return -1;
    }

    const char *dirs[] = {
        jail->root_dir,
        jail->data_dir,
        jail->cache_dir,
        jail->tmp_dir,
        jail->run_dir,
        jail->etc_dir,
        jail->dev_dir,
        jail->proc_dir,
    };

    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        if (!is_real_dir_confined(jail->jail_dir, dirs[i])) {
            return -1;
        }
    }

    char manifest_path[KIRA_NS_PATH_MAX];
    int n = snprintf(manifest_path, sizeof(manifest_path),
                     "%s/manifest.env", jail->jail_dir);
    if (n < 0 || (size_t)n >= sizeof(manifest_path)) {
        return -1;
    }
    struct stat st;
    if (lstat(manifest_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return -1;
    }

    return 0;
}

/*
 * Contract: remove_dir_contents_fd
 *   requires:   dirfd >= 0 (open directory descriptor).
 *   ensures:    recursively unlinks directory entries using O_NOFOLLOW without following symlinks; returns 0 or -1.
 *   terminates: always (bounded by finite directory tree).
 *   effects:    unlinks files and directories under dirfd.
 */
static int remove_dir_contents_fd(int dirfd) {
    int dup_fd = dup(dirfd);
    if (dup_fd < 0) {
        return -1;
    }
    DIR *dir = fdopendir(dup_fd);
    if (dir == NULL) {
        close(dup_fd);
        return -1;
    }

    int rc = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        struct stat st;
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            rc = -1;
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            int subfd = openat(dirfd, ent->d_name,
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (subfd >= 0) {
                if (remove_dir_contents_fd(subfd) != 0) {
                    rc = -1;
                }
                close(subfd);
            } else {
                rc = -1;
            }
            if (unlinkat(dirfd, ent->d_name, AT_REMOVEDIR) != 0) {
                rc = -1;
            }
        } else {
            if (unlinkat(dirfd, ent->d_name, 0) != 0) {
                rc = -1;
            }
        }
    }

    closedir(dir);
    return rc;
}

/*
 * Contract: path_depth
 *   requires:   path != NULL.
 *   ensures:    returns number of non-empty '/' separated path components.
 *   terminates: always (bounded by strlen(path)).
 *   effects:    none (pure).
 */
static int path_depth(const char *path) {
    int depth = 0;
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        depth++;
        while (*p != '\0' && *p != '/') {
            p++;
        }
    }
    return depth;
}

/*
 * Contract: kira_ns_jail_destroy
 *   requires:   jail != NULL && jail->jail_dir[0] == '/'.
 *   ensures:    refuses path_depth < 2; removes jail contents via O_NOFOLLOW dirfd traversal and sets initialized=false.
 *   terminates: always (bounded by directory tree).
 *   effects:    unlinks files/subdirs inside jail->jail_dir and mutates jail->initialized.
 */
int kira_ns_jail_destroy(kira_ns_jail_t *jail) {
    if (jail == NULL || jail->jail_dir[0] != '/') {
        return -1;
    }
    /* Refuse dangerous shallow targets like "/" or "/tmp" */
    if (path_depth(jail->jail_dir) < 2) {
        return -1;
    }

    int fd = open(jail->jail_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            jail->initialized = false;
            return 0;
        }
        return -1;
    }

    int rc = remove_dir_contents_fd(fd);
    close(fd);

    if (rmdir(jail->jail_dir) != 0 && errno != ENOENT) {
        rc = -1;
    }

    jail->initialized = false;
    return rc;
}

/*
 * Contract: kira_ns_format_id_map
 *   requires:   length > 0 && out_buf != NULL && out_size > 0.
 *   ensures:    formats "inside outside length\n" into out_buf; returns length or -1 on truncation/error.
 *   terminates: always (O(1)).
 *   effects:    writes out_buf.
 */
int kira_ns_format_id_map(uint32_t inside_id,
                          uint32_t outside_id,
                          uint32_t length,
                          char *out_buf,
                          size_t out_size) {
    if (length == 0U || out_buf == NULL || out_size == 0U) {
        return -1;
    }
    if (inside_id > UINT32_MAX - length || outside_id > UINT32_MAX - length) {
        return -1;
    }
    int n = snprintf(out_buf, out_size, "%u %u %u\n",
                     inside_id, outside_id, length);
    if (n < 0 || (size_t)n >= out_size) {
        return -1;
    }
    return n;
}

/*
 * Contract: kira_ns_format_summary
 *   requires:   snap != NULL && out_buf != NULL && out_size > 0.
 *   ensures:    formats namespace inode summary into out_buf; returns length or -1 on truncation/error.
 *   terminates: always (O(1)).
 *   effects:    writes out_buf.
 */
int kira_ns_format_summary(const kira_ns_snapshot_t *snap,
                           char *out_buf,
                           size_t out_size) {
    if (snap == NULL || out_buf == NULL || out_size == 0U) {
        return -1;
    }
    int n = snprintf(
        out_buf, out_size,
        "PID=%d mnt=%llu pid=%llu net=%llu uts=%llu ipc=%llu user=%llu",
        (int)snap->pid,
        (unsigned long long)snap->entries[KIRA_NS_MNT].inode,
        (unsigned long long)snap->entries[KIRA_NS_PID].inode,
        (unsigned long long)snap->entries[KIRA_NS_NET].inode,
        (unsigned long long)snap->entries[KIRA_NS_UTS].inode,
        (unsigned long long)snap->entries[KIRA_NS_IPC].inode,
        (unsigned long long)snap->entries[KIRA_NS_USER].inode);
    if (n < 0 || (size_t)n >= out_size) {
        return -1;
    }
    return n;
}

/*
 * Contract: kira_ns_probe_clone3_cgroup
 *   requires:   true.
 *   ensures:    probes kernel clone3 CLONE_INTO_CGROUP support; returns 1 if supported, 0 otherwise.
 *   terminates: always (O(1) syscall).
 *   effects:    none (or reaps probe child if unexpectedly forked).
 */
int kira_ns_probe_clone3_cgroup(void) {
#ifdef SYS_clone3
    struct clone_args args;
    memset(&args, 0, sizeof(args));
    args.flags = (uint64_t)CLONE_INTO_CGROUP;
    args.exit_signal = (uint64_t)SIGCHLD;
    args.cgroup = (uint64_t)INT_MAX;

    errno = 0;
    long rc = syscall(SYS_clone3, &args, sizeof(args));
    if (rc == 0) {
        _exit(0);
    }
    if (rc > 0) {
        int wstatus = 0;
        while (waitpid((pid_t)rc, &wstatus, 0) < 0 && errno == EINTR) {
            /* retry */
        }
        return 1;
    }

    if (errno == ENOSYS || errno == EPERM || errno == EACCES || errno == E2BIG) {
        return 0;
    }
    if (errno == EBADF) {
        return 1;
    }
    return 0;
#else
    return 0;
#endif
}

/*
 * Contract: kira_ns_clone_into_cgroup
 *   requires:   cg_fd >= -1, (extra_flags & 0xff) == 0.
 *   ensures:    validates cg_fd is a directory if >= 0 and invokes clone3; returns child pid, 0 in child, or -errno.
 *   terminates: always (O(1) syscall).
 *   effects:    spawns child process and writes *out_pidfd if non-NULL.
 */
pid_t kira_ns_clone_into_cgroup(int cg_fd, uint64_t extra_flags, int *out_pidfd) {
    if (out_pidfd != NULL) {
        *out_pidfd = -1;
    }

    if (cg_fd < -1) {
        return (pid_t)(-EINVAL);
    }

    /* clone3 carries exit_signal separately; reject low CSIGNAL bits in flags */
    if ((extra_flags & 0xffULL) != 0ULL) {
        return (pid_t)(-EINVAL);
    }

    if (cg_fd >= 0) {
        struct stat st;
        if (fstat(cg_fd, &st) != 0) {
            int saved_errno = (errno != 0) ? errno : EBADF;
            return (pid_t)(-saved_errno);
        }
        if (!S_ISDIR(st.st_mode)) {
            return (pid_t)(-EINVAL);
        }
    }

#ifdef SYS_clone3
    struct clone_args args;
    memset(&args, 0, sizeof(args));

    int pidfd = -1;
    args.flags = extra_flags;
    args.exit_signal = (uint64_t)SIGCHLD;

    if (out_pidfd != NULL) {
        args.flags |= (uint64_t)CLONE_PIDFD;
        args.pidfd = (uint64_t)(uintptr_t)&pidfd;
    }

    if (cg_fd >= 0) {
        args.flags |= (uint64_t)CLONE_INTO_CGROUP;
        args.cgroup = (uint64_t)cg_fd;
    }

    errno = 0;
    long rc = syscall(SYS_clone3, &args, sizeof(args));
    if (rc < 0) {
        int saved_errno = (errno != 0) ? errno : EINVAL;
        if (pidfd >= 0) {
            close(pidfd);
        }
        if (out_pidfd != NULL) {
            *out_pidfd = -1;
        }
        return (pid_t)(-saved_errno);
    }

    if (rc == 0) {
        if (out_pidfd != NULL) {
            *out_pidfd = -1;
        }
        return 0;
    }

    if (out_pidfd != NULL) {
        *out_pidfd = pidfd;
    }
    return (pid_t)rc;
#else
    (void)cg_fd;
    (void)extra_flags;
    return (pid_t)(-ENOSYS);
#endif
}

typedef struct {
    uint64_t attr_set;
    uint64_t attr_clr;
    uint64_t propagation;
    uint64_t userns_fd;
} kira_mount_attr_abi_t;

_Static_assert(sizeof(kira_mount_attr_abi_t) == 32U,
               "kira_mount_attr_abi_t must match Linux MOUNT_ATTR_SIZE_VER0");

/*
 * Contract: validate_relpath_beneath
 *   requires:   relpath == NULL or NUL-terminated string.
 *   ensures:    returns 0 iff relpath is non-empty, relative, control-char-free, and contains no '..' segments;
 *               else -EINVAL or -EXDEV.
 *   terminates: always (bounded by strlen(relpath)).
 *   effects:    none (pure).
 */
static int validate_relpath_beneath(const char *relpath) {
    if (relpath == NULL || relpath[0] == '\0') {
        return -EINVAL;
    }
    if (has_control_chars(relpath)) {
        return -EINVAL;
    }
    if (relpath[0] == '/') {
        return -EXDEV;
    }

    const char *p = relpath;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            return -EXDEV;
        }
    }
    return 0;
}

/*
 * Contract: kira_ns_mount_idmap_beneath
 *   requires:   req != NULL with valid fds and safe relative src_relpath.
 *   ensures:    rejects absolute/'..' paths (-EXDEV), clones tree with AT_SYMLINK_NOFOLLOW, applies IDMAP,
 *               and attaches beneath dst_dirfd; writes *out_idmapped if non-NULL.
 *   terminates: always (O(1) syscalls).
 *   effects:    performs mount namespace syscalls and writes *out_idmapped.
 */
int kira_ns_mount_idmap_beneath(const kira_ns_idmap_req_t *req,
                                bool *out_idmapped) {
    if (out_idmapped != NULL) {
        *out_idmapped = false;
    }

    if (req == NULL ||
        req->src_parent_dirfd < 0 ||
        req->dst_dirfd < 0 ||
        req->target_pidfd < 0) {
        return -EINVAL;
    }

    int vrc = validate_relpath_beneath(req->src_relpath);
    if (vrc != 0) {
        return vrc;
    }

#if defined(SYS_open_tree) && defined(SYS_mount_setattr) && defined(SYS_move_mount)
    errno = 0;
    long tree_fd_l = syscall(SYS_open_tree,
                             req->src_parent_dirfd,
                             req->src_relpath,
                             (unsigned int)(OPEN_TREE_CLONE |
                                            OPEN_TREE_CLOEXEC |
                                            AT_SYMLINK_NOFOLLOW));
    if (tree_fd_l < 0) {
        int saved_errno = (errno != 0) ? errno : EPERM;
        return -saved_errno;
    }
    int tree_fd = (int)tree_fd_l;

    errno = 0;
    int userns_fd = ioctl(req->target_pidfd, PIDFD_GET_USER_NAMESPACE);
    if (userns_fd < 0) {
        int saved_errno = (errno != 0) ? errno : ENOSYS;
        close(tree_fd);
        return -saved_errno;
    }

    kira_mount_attr_abi_t attr;
    memset(&attr, 0, sizeof(attr));
    attr.attr_set = (uint64_t)MOUNT_ATTR_IDMAP |
                    (req->read_only ? (uint64_t)MOUNT_ATTR_RDONLY : 0ULL);
    attr.attr_clr = 0ULL;
    attr.propagation = 0ULL;
    attr.userns_fd = (uint64_t)userns_fd;

    errno = 0;
    long set_rc = syscall(SYS_mount_setattr,
                          tree_fd,
                          "",
                          (unsigned int)(AT_EMPTY_PATH | AT_RECURSIVE),
                          &attr,
                          sizeof(attr));
    int set_errno = errno;
    close(userns_fd);
    if (set_rc < 0) {
        close(tree_fd);
        return -((set_errno != 0) ? set_errno : EPERM);
    }

    errno = 0;
    long mv_rc = syscall(SYS_move_mount,
                         tree_fd,
                         "",
                         req->dst_dirfd,
                         "",
                         (unsigned int)(MOVE_MOUNT_F_EMPTY_PATH |
                                        MOVE_MOUNT_T_EMPTY_PATH));
    int mv_errno = errno;
    close(tree_fd);
    if (mv_rc < 0) {
        return -((mv_errno != 0) ? mv_errno : EPERM);
    }

    if (out_idmapped != NULL) {
        *out_idmapped = true;
    }
    return 0;
#else
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ns_format_tmpfs_noswap_opts
 *   requires:   size_mb in [1, 4096], out_buf != NULL, out_cap > 0.
 *   ensures:    formats hardened tmpfs mount options with noswap into out_buf; returns 0, -EINVAL, or -ENOSPC.
 *   terminates: always (O(1)).
 *   effects:    writes out_buf.
 */
int kira_ns_format_tmpfs_noswap_opts(size_t size_mb,
                                     char *out_buf,
                                     size_t out_cap) {
    if (out_buf == NULL || out_cap == 0U) {
        return -EINVAL;
    }
    if (size_mb < 1U || size_mb > 4096U) {
        out_buf[0] = '\0';
        return -EINVAL;
    }

    char tmp[64];
    int n = snprintf(tmp, sizeof(tmp),
                     "size=%zuM,mode=0700,nodev,nosuid,noexec,noswap",
                     size_mb);
    if (n < 0 || (size_t)n >= sizeof(tmp) || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -ENOSPC;
    }
    memcpy(out_buf, tmp, (size_t)n + 1U);
    return 0;
}

/*
 * Contract: kira_ns_w29_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff idmap validation, traversal rejection, and tmpfs option formatting checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    none outside stack frame.
 */
int kira_ns_w29_selftest(void) {
    bool idmapped = true;

    /* NULL request */
    if (kira_ns_mount_idmap_beneath(NULL, &idmapped) != -EINVAL || idmapped) {
        return -1;
    }

    /* Negative fds */
    kira_ns_idmap_req_t req;
    memset(&req, 0, sizeof(req));
    req.src_parent_dirfd = -1;
    req.src_relpath = "sub";
    req.dst_dirfd = 1;
    req.target_pidfd = 2;
    req.read_only = true;
    idmapped = true;
    if (kira_ns_mount_idmap_beneath(&req, &idmapped) != -EINVAL || idmapped) {
        return -1;
    }

    req.src_parent_dirfd = 0;
    req.dst_dirfd = -1;
    idmapped = true;
    if (kira_ns_mount_idmap_beneath(&req, &idmapped) != -EINVAL || idmapped) {
        return -1;
    }

    req.dst_dirfd = 1;
    req.target_pidfd = -1;
    idmapped = true;
    if (kira_ns_mount_idmap_beneath(&req, &idmapped) != -EINVAL || idmapped) {
        return -1;
    }

    /* NULL / empty / control-char src_relpath */
    req.target_pidfd = 2;
    req.src_relpath = NULL;
    if (kira_ns_mount_idmap_beneath(&req, &idmapped) != -EINVAL || idmapped) {
        return -1;
    }
    req.src_relpath = "";
    if (kira_ns_mount_idmap_beneath(&req, &idmapped) != -EINVAL || idmapped) {
        return -1;
    }
    req.src_relpath = "sub\npath";
    if (kira_ns_mount_idmap_beneath(&req, &idmapped) != -EINVAL || idmapped) {
        return -1;
    }

    /* Absolute path and '..' traversal rejections */
    const char *bad_paths[] = {
        "/etc",
        "/",
        "..",
        "../",
        "../secret",
        "a/../b",
        "a/b/.."
    };
    for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        req.src_relpath = bad_paths[i];
        idmapped = true;
        int rc = kira_ns_mount_idmap_beneath(&req, &idmapped);
        if ((rc != -EXDEV && rc != -EINVAL) || idmapped) {
            return -1;
        }
    }

    /* tmpfs noswap formatting */
    char opts[128];
    if (kira_ns_format_tmpfs_noswap_opts(64U, opts, sizeof(opts)) != 0 ||
        strcmp(opts, "size=64M,mode=0700,nodev,nosuid,noexec,noswap") != 0) {
        return -1;
    }
    if (kira_ns_format_tmpfs_noswap_opts(1U, opts, sizeof(opts)) != 0 ||
        strcmp(opts, "size=1M,mode=0700,nodev,nosuid,noexec,noswap") != 0) {
        return -1;
    }
    if (kira_ns_format_tmpfs_noswap_opts(4096U, opts, sizeof(opts)) != 0 ||
        strcmp(opts, "size=4096M,mode=0700,nodev,nosuid,noexec,noswap") != 0) {
        return -1;
    }
    if (kira_ns_format_tmpfs_noswap_opts(0U, opts, sizeof(opts)) != -EINVAL) {
        return -1;
    }
    if (kira_ns_format_tmpfs_noswap_opts(4097U, opts, sizeof(opts)) != -EINVAL) {
        return -1;
    }
    if (kira_ns_format_tmpfs_noswap_opts(64U, NULL, sizeof(opts)) != -EINVAL) {
        return -1;
    }
    if (kira_ns_format_tmpfs_noswap_opts(64U, opts, 0U) != -EINVAL) {
        return -1;
    }
    if (kira_ns_format_tmpfs_noswap_opts(64U, opts, 8U) != -ENOSPC) {
        return -1;
    }

    if (kira_ns_hardening_selftest() != 0) {
        return -1;
    }

    return 0;
}

/* ==================== Kira-MountArk ==================== */

/*
 * Contract: kira_ns_mountark_validate_slot_name
 *   requires:   slot_name == NULL or NUL-terminated string.
 *   ensures:    returns 0 iff slot_name has length 3..38 of [a-z0-9_-]; -EINVAL otherwise.
 *   terminates: always (bounded by 39 chars).
 *   effects:    none (pure).
 */
int kira_ns_mountark_validate_slot_name(const char *slot_name) {
    if (slot_name == NULL) {
        return -EINVAL;
    }
    size_t len = 0U;
    for (; slot_name[len] != '\0'; len++) {
        if (len >= 39U) {
            return -EINVAL;
        }
        unsigned char c = (unsigned char)slot_name[len];
        bool ok = (c >= (unsigned char)'a' && c <= (unsigned char)'z') ||
                  (c >= (unsigned char)'0' && c <= (unsigned char)'9') ||
                  c == (unsigned char)'_' ||
                  c == (unsigned char)'-';
        if (!ok) {
            return -EINVAL;
        }
    }
    return (len >= 3U) ? 0 : -EINVAL;
}

/*
 * Contract: kira_ns_mountark_attach
 *   requires:   media_root_fd >= 0, src_tree_fd >= 0, valid slot_name.
 *   ensures:    clones src_tree_fd with NOSUID|NODEV|NOEXEC (and RDONLY if flagged) and mounts onto slot_name.
 *   terminates: always (O(1) syscalls).
 *   effects:    performs mount syscalls.
 */
int kira_ns_mountark_attach(int media_root_fd,
                            const char *slot_name,
                            uint32_t locked_flags,
                            int src_tree_fd) {
    if (media_root_fd < 0 || src_tree_fd < 0) {
        return -EINVAL;
    }
    int vrc = kira_ns_mountark_validate_slot_name(slot_name);
    if (vrc != 0) {
        return vrc;
    }

#if defined(SYS_open_tree) && defined(SYS_mount_setattr) && defined(SYS_move_mount)
    errno = 0;
    long tree_fd_l = syscall(SYS_open_tree,
                             src_tree_fd,
                             "",
                             (unsigned int)(OPEN_TREE_CLONE |
                                            OPEN_TREE_CLOEXEC |
                                            AT_EMPTY_PATH));
    if (tree_fd_l < 0) {
        return -((errno != 0) ? errno : EPERM);
    }
    int tree_fd = (int)tree_fd_l;

    kira_mount_attr_abi_t attr;
    memset(&attr, 0, sizeof(attr));
    attr.attr_set = (uint64_t)MOUNT_ATTR_NOSUID |
                    (uint64_t)MOUNT_ATTR_NODEV |
                    (uint64_t)MOUNT_ATTR_NOEXEC;
    if ((locked_flags & KIRA_MOUNTARK_FLAG_RDONLY) != 0U) {
        attr.attr_set |= (uint64_t)MOUNT_ATTR_RDONLY;
    }

    errno = 0;
    long set_rc = syscall(SYS_mount_setattr,
                          tree_fd,
                          "",
                          (unsigned int)(AT_EMPTY_PATH | AT_RECURSIVE),
                          &attr,
                          sizeof(attr));
    if (set_rc < 0) {
        int saved_errno = (errno != 0) ? errno : EPERM;
        close(tree_fd);
        return -saved_errno;
    }

    errno = 0;
    long mv_rc = syscall(SYS_move_mount,
                         tree_fd,
                         "",
                         media_root_fd,
                         slot_name,
                         (unsigned int)MOVE_MOUNT_F_EMPTY_PATH);
    int mv_errno = errno;
    close(tree_fd);
    if (mv_rc < 0) {
        return -((mv_errno != 0) ? mv_errno : EPERM);
    }
    return 0;
#else
    (void)locked_flags;
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ns_mountark_tombstone_swap
 *   requires:   tombstone_tmpl_fd >= 0, target_dirfd >= 0, valid slot_name.
 *   ensures:    mounts tombstone beneath slot_name (MOVE_MOUNT_BENEATH) and detaches upper mount (MNT_DETACH).
 *   terminates: always (O(1) syscalls).
 *   effects:    performs mount/umount2 syscalls.
 */
int kira_ns_mountark_tombstone_swap(int tombstone_tmpl_fd,
                                    int target_dirfd,
                                    const char *slot_name) {
    if (tombstone_tmpl_fd < 0 || target_dirfd < 0) {
        return -EINVAL;
    }
    int vrc = kira_ns_mountark_validate_slot_name(slot_name);
    if (vrc != 0) {
        return vrc;
    }

#if defined(SYS_open_tree) && defined(SYS_move_mount) && defined(SYS_umount2)
    errno = 0;
    long clone_fd_l = syscall(SYS_open_tree,
                              tombstone_tmpl_fd,
                              "",
                              (unsigned int)(OPEN_TREE_CLONE |
                                             OPEN_TREE_CLOEXEC |
                                             AT_EMPTY_PATH));
    if (clone_fd_l < 0) {
        return -((errno != 0) ? errno : EPERM);
    }
    int clone_fd = (int)clone_fd_l;

    errno = 0;
    long mv_rc = syscall(SYS_move_mount,
                         clone_fd,
                         "",
                         target_dirfd,
                         slot_name,
                         (unsigned int)(MOVE_MOUNT_F_EMPTY_PATH |
                                        MOVE_MOUNT_BENEATH));
    int mv_errno = errno;
    close(clone_fd);
    if (mv_rc < 0) {
        return -((mv_errno != 0) ? mv_errno : EPERM);
    }

    char umount_path[96];
    int n = snprintf(umount_path, sizeof(umount_path),
                     "/proc/self/fd/%d/%s", target_dirfd, slot_name);
    if (n < 0 || (size_t)n >= sizeof(umount_path)) {
        return -ENAMETOOLONG;
    }

    errno = 0;
    long um_rc = syscall(SYS_umount2, umount_path, (int)MNT_DETACH);
    if (um_rc < 0) {
        return -((errno != 0) ? errno : EPERM);
    }
    return 0;
#else
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ns_mountark_w30_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff slot name validation and attach/tombstone negative-arg guards pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    opens and closes /tmp fd temporarily.
 */
int kira_ns_mountark_w30_selftest(void) {
    static const char *const good[] = {
        "usb0",
        "sd_card-1",
        "abc",
        "a12345678901234567890123456789012345678"
    };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        if (kira_ns_mountark_validate_slot_name(good[i]) != 0) {
            return -1;
        }
    }

    static const char *const bad[] = {
        NULL,
        "",
        "ab",
        "a123456789012345678901234567890123456789",
        "../evil",
        "a/b",
        "foo.bar",
        "..",
        ".",
        "USB0",
        "bad name"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (kira_ns_mountark_validate_slot_name(bad[i]) != -EINVAL) {
            return -1;
        }
    }

    if (kira_ns_mountark_attach(-1, "usb0", KIRA_MOUNTARK_FLAG_RDONLY, 0) != -EINVAL ||
        kira_ns_mountark_attach(0, "usb0", 0U, -1) != -EINVAL ||
        kira_ns_mountark_attach(0, "../x", 0U, 0) != -EINVAL ||
        kira_ns_mountark_tombstone_swap(-1, 0, "usb0") != -EINVAL ||
        kira_ns_mountark_tombstone_swap(0, -1, "usb0") != -EINVAL ||
        kira_ns_mountark_tombstone_swap(0, 0, "a/b") != -EINVAL) {
        return -1;
    }

    int dirfd = open("/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd >= 0) {
        int rc1 = kira_ns_mountark_attach(dirfd, "selftest_slot",
                                          KIRA_MOUNTARK_FLAG_NOSUID |
                                          KIRA_MOUNTARK_FLAG_NODEV |
                                          KIRA_MOUNTARK_FLAG_NOEXEC |
                                          KIRA_MOUNTARK_FLAG_RDONLY,
                                          dirfd);
        int rc2 = kira_ns_mountark_tombstone_swap(dirfd, dirfd, "selftest_slot");
        close(dirfd);
        if (rc1 == 0 || rc2 == 0) {
            return -1;
        }
    }
    return 0;
}

/* ==================== Hardened Isolation & 0-Float INT8 Risk Scorer ==================== */

/*
 * Contract: kira_ns_unshare_isolated
 *   requires:   ns_flags != 0 and contains only valid KIRA_NS_FLAG_* bits.
 *   ensures:    maps flags to Linux CLONE_NEW* bits and invokes unshare(); returns 0 or -errno.
 *   terminates: always (O(1) syscall).
 *   effects:    disassociates caller process from requested kernel namespaces on 0.
 */
int kira_ns_unshare_isolated(uint32_t ns_flags) {
    uint32_t allowed_mask = KIRA_NS_POLICY_HARDENED;
    if (ns_flags == 0U || (ns_flags & ~allowed_mask) != 0U) {
        return -EINVAL;
    }

    int clone_flags = 0;
    if ((ns_flags & KIRA_NS_FLAG_USER) != 0U) {
        clone_flags |= CLONE_NEWUSER;
    }
    if ((ns_flags & KIRA_NS_FLAG_MNT) != 0U) {
        clone_flags |= CLONE_NEWNS;
    }
    if ((ns_flags & KIRA_NS_FLAG_PID) != 0U) {
        clone_flags |= CLONE_NEWPID;
    }
    if ((ns_flags & KIRA_NS_FLAG_NET) != 0U) {
        clone_flags |= CLONE_NEWNET;
    }
    if ((ns_flags & KIRA_NS_FLAG_UTS) != 0U) {
        clone_flags |= CLONE_NEWUTS;
    }
    if ((ns_flags & KIRA_NS_FLAG_IPC) != 0U) {
        clone_flags |= CLONE_NEWIPC;
    }
    if ((ns_flags & KIRA_NS_FLAG_CGROUP) != 0U) {
        clone_flags |= CLONE_NEWCGROUP;
    }

    errno = 0;
    if (unshare(clone_flags) != 0) {
        int saved_errno = (errno != 0) ? errno : EPERM;
        return -saved_errno;
    }
    return 0;
}

/*
 * Contract: write_proc_file_nofollow
 *   requires:   dirfd >= 0, filename != NULL, data != NULL, len > 0.
 *   ensures:    opens filename under dirfd with O_WRONLY|O_NOFOLLOW|O_CLOEXEC and writes len bytes;
 *               returns 0 or -errno.
 *   terminates: always (bounded by len bytes).
 *   effects:    writes kernel procfs or test file under dirfd.
 */
static int write_proc_file_nofollow(int dirfd,
                                    const char *filename,
                                    const char *data,
                                    size_t len) {
    if (dirfd < 0 || filename == NULL || data == NULL || len == 0U) {
        return -EINVAL;
    }
    errno = 0;
    int fd = openat(dirfd, filename, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int saved_errno = (errno != 0) ? errno : EACCES;
        return -saved_errno;
    }
    int wrc = write_all_fd(fd, data, len);
    int w_errno = errno;
    close(fd);
    if (wrc != 0) {
        return -((w_errno != 0) ? w_errno : EIO);
    }
    return 0;
}

/*
 * Contract: kira_ns_write_id_maps_at
 *   requires:   proc_pid_dir != NULL && proc_pid_dir[0] == '/', uid_len > 0, gid_len > 0,
 *               no uint32_t overflow in inside/outside ID ranges.
 *   ensures:    writes "deny\n" to setgroups BEFORE writing gid_map when deny_setgroups is true;
 *               formats and writes uid_map and gid_map via O_NOFOLLOW; returns 0 or -errno.
 *   terminates: always (O(1) bounded file writes).
 *   effects:    writes setgroups, uid_map, and gid_map under proc_pid_dir.
 */
int kira_ns_write_id_maps_at(const char *proc_pid_dir,
                             uint32_t inside_uid,
                             uint32_t outside_uid,
                             uint32_t uid_len,
                             uint32_t inside_gid,
                             uint32_t outside_gid,
                             uint32_t gid_len,
                             bool deny_setgroups) {
    if (proc_pid_dir == NULL || proc_pid_dir[0] != '/' ||
        has_control_chars(proc_pid_dir)) {
        return -EINVAL;
    }

    char uid_line[64];
    int ulen = kira_ns_format_id_map(inside_uid, outside_uid, uid_len,
                                     uid_line, sizeof(uid_line));
    if (ulen <= 0) {
        return -EOVERFLOW;
    }

    char gid_line[64];
    int glen = kira_ns_format_id_map(inside_gid, outside_gid, gid_len,
                                     gid_line, sizeof(gid_line));
    if (glen <= 0) {
        return -EOVERFLOW;
    }

    errno = 0;
    int dirfd = open(proc_pid_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        int saved_errno = (errno != 0) ? errno : ENOENT;
        return -saved_errno;
    }

    /* Mandatory Linux security ordering: setgroups="deny" MUST precede gid_map */
    if (deny_setgroups) {
        int src = write_proc_file_nofollow(dirfd, "setgroups", "deny\n", 5U);
        if (src != 0) {
            close(dirfd);
            return src;
        }
    }

    int urc = write_proc_file_nofollow(dirfd, "uid_map", uid_line, (size_t)ulen);
    if (urc != 0) {
        close(dirfd);
        return urc;
    }

    int grc = write_proc_file_nofollow(dirfd, "gid_map", gid_line, (size_t)glen);
    close(dirfd);
    return grc;
}

/*
 * Contract: kira_ns_harden_mount_ns
 *   requires:   new_root != NULL (abs, != "/", real dir), put_old_rel != NULL (safe relative path).
 *   ensures:    applies MS_REC|MS_PRIVATE on "/", bind-mounts new_root onto itself, calls pivot_root,
 *               chdir("/"), and detaches old root via MNT_DETACH; returns 0 or -errno.
 *   terminates: always (O(1) syscalls).
 *   effects:    mutates caller mount namespace and current working directory.
 */
int kira_ns_harden_mount_ns(const char *new_root, const char *put_old_rel) {
    if (new_root == NULL || new_root[0] != '/' ||
        strcmp(new_root, "/") == 0 || has_control_chars(new_root)) {
        return -EINVAL;
    }
    int vrc = validate_relpath_beneath(put_old_rel);
    if (vrc != 0) {
        return vrc;
    }

    struct stat st;
    if (lstat(new_root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -ENOTDIR;
    }

#if defined(SYS_mount) && defined(SYS_pivot_root) && defined(SYS_umount2)
    errno = 0;
    if (syscall(SYS_mount, NULL, "/", NULL,
                (unsigned long)(MS_REC | MS_PRIVATE), NULL) != 0) {
        int saved_errno = (errno != 0) ? errno : EPERM;
        return -saved_errno;
    }

    errno = 0;
    if (syscall(SYS_mount, new_root, new_root, NULL,
                (unsigned long)(MS_BIND | MS_REC), NULL) != 0) {
        int saved_errno = (errno != 0) ? errno : EPERM;
        return -saved_errno;
    }

    if (chdir(new_root) != 0) {
        int saved_errno = (errno != 0) ? errno : EACCES;
        return -saved_errno;
    }

    errno = 0;
    if (syscall(SYS_pivot_root, ".", put_old_rel) != 0) {
        int saved_errno = (errno != 0) ? errno : EPERM;
        return -saved_errno;
    }

    if (chdir("/") != 0) {
        int saved_errno = (errno != 0) ? errno : EACCES;
        return -saved_errno;
    }

    char old_mount[KIRA_NS_PATH_MAX];
    int n = snprintf(old_mount, sizeof(old_mount), "/%s", put_old_rel);
    if (n < 0 || (size_t)n >= sizeof(old_mount)) {
        return -ENAMETOOLONG;
    }

    errno = 0;
    if (syscall(SYS_umount2, old_mount, (int)MNT_DETACH) != 0) {
        int saved_errno = (errno != 0) ? errno : EPERM;
        return -saved_errno;
    }
    return 0;
#else
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ns_score_escape_risk_i8
 *   requires:   profile != NULL (or returns -1).
 *   ensures:    computes 0-float INT8 risk score in [0, 100] and populates *out_findings_mask if non-NULL.
 *   terminates: always (O(1)).
 *   effects:    writes *out_findings_mask if non-NULL.
 */
int8_t kira_ns_score_escape_risk_i8(const kira_ns_risk_profile_t *profile,
                                    uint32_t *out_findings_mask) {
    if (out_findings_mask != NULL) {
        *out_findings_mask = 0U;
    }
    if (profile == NULL) {
        return (int8_t)-1;
    }

    int32_t score = 0;
    uint32_t findings = 0U;

    if ((profile->isolated_ns_mask & KIRA_NS_FLAG_USER) == 0U) {
        score += 20;
        findings |= KIRA_NS_RISK_NO_USERNS;
    }
    if ((profile->isolated_ns_mask & KIRA_NS_FLAG_MNT) == 0U) {
        score += 15;
        findings |= KIRA_NS_RISK_NO_MNTNS;
    }
    if ((profile->isolated_ns_mask & KIRA_NS_FLAG_PID) == 0U) {
        score += 10;
        findings |= KIRA_NS_RISK_NO_PIDNS;
    }
    if ((profile->isolated_ns_mask & KIRA_NS_FLAG_NET) == 0U) {
        score += 8;
        findings |= KIRA_NS_RISK_NO_NETNS;
    }
    if ((profile->isolated_ns_mask & KIRA_NS_FLAG_IPC) == 0U) {
        score += 5;
        findings |= KIRA_NS_RISK_NO_IPCNS;
    }
    if ((profile->isolated_ns_mask & KIRA_NS_FLAG_UTS) == 0U) {
        score += 3;
        findings |= KIRA_NS_RISK_NO_UTSNS;
    }
    if ((profile->isolated_ns_mask & KIRA_NS_FLAG_CGROUP) == 0U) {
        score += 5;
        findings |= KIRA_NS_RISK_NO_CGROUPNS;
    }

    if (!profile->setgroups_denied) {
        score += 8;
        findings |= KIRA_NS_RISK_SETGROUPS_OPEN;
    }
    if (!profile->id_map_overflow_safe) {
        score += 8;
        findings |= KIRA_NS_RISK_IDMAP_UNSAFE;
    }
    if (!profile->mount_private_rec) {
        score += 6;
        findings |= KIRA_NS_RISK_MOUNT_SHARED;
    }
    if (!profile->pivot_root_active) {
        score += 6;
        findings |= KIRA_NS_RISK_NO_PIVOT_ROOT;
    }
    if (!profile->no_new_privs) {
        score += 4;
        findings |= KIRA_NS_RISK_NO_NO_NEW_PRIVS;
    }
    if (!profile->seccomp_active) {
        score += 4;
    }
    if (profile->host_proc_or_sys_rw) {
        score += 8;
        findings |= KIRA_NS_RISK_HOST_PROC_RW;
    }
    if (profile->cap_bounding_remaining > 0U) {
        int32_t cap_pen = (int32_t)profile->cap_bounding_remaining / 4;
        if (cap_pen < 1) {
            cap_pen = 1;
        }
        if (cap_pen > 10) {
            cap_pen = 10;
        }
        score += cap_pen;
        findings |= KIRA_NS_RISK_CAPS_RETAINED;
    }

    if (score < 0) {
        score = 0;
    } else if (score > 100) {
        score = 100;
    }

    if (out_findings_mask != NULL) {
        *out_findings_mask = findings;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_ns_score_snapshot_risk_i8
 *   requires:   host_snap != NULL && target_snap != NULL (or returns -1).
 *   ensures:    computes 0-float INT8 risk score in [0, 100] from namespace diff and posture flags.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
int8_t kira_ns_score_snapshot_risk_i8(const kira_ns_snapshot_t *host_snap,
                                      const kira_ns_snapshot_t *target_snap,
                                      bool cgroup_isolated,
                                      bool pivot_active,
                                      bool setgroups_denied) {
    if (host_snap == NULL || target_snap == NULL) {
        return (int8_t)-1;
    }

    uint32_t diff_mask = kira_ns_diff(host_snap, target_snap);
    if (cgroup_isolated) {
        diff_mask |= KIRA_NS_FLAG_CGROUP;
    }

    kira_ns_risk_profile_t prof;
    memset(&prof, 0, sizeof(prof));
    prof.isolated_ns_mask = diff_mask;
    prof.setgroups_denied = setgroups_denied;
    prof.id_map_overflow_safe = ((diff_mask & KIRA_NS_FLAG_USER) != 0U);
    prof.mount_private_rec = pivot_active;
    prof.pivot_root_active = pivot_active;
    prof.seccomp_active = false;
    prof.no_new_privs = true;
    prof.host_proc_or_sys_rw = !pivot_active;
    prof.cap_bounding_remaining = 0U;

    return kira_ns_score_escape_risk_i8(&prof, NULL);
}

/*
 * Contract: kira_ns_hardening_selftest
 *   requires:   true.
 *   ensures:    verifies id_map overflow rejection, setgroups=deny ordering before gid_map,
 *               unshare/mount hardening guards, and 0-float INT8 risk scorer; returns 0 or -1.
 *   terminates: always (fixed finite sequence).
 *   effects:    creates/removes a temporary directory under /tmp and a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_ns_hardening_selftest(void) {
    /* 1. uid_map / gid_map uint32_t overflow checks */
    char buf[64];
    if (kira_ns_format_id_map(0U, 1000U, 1U, buf, sizeof(buf)) <= 0 ||
        strcmp(buf, "0 1000 1\n") != 0) {
        return -1;
    }
    if (kira_ns_format_id_map(UINT32_MAX, 0U, 1U, buf, sizeof(buf)) != -1 ||
        kira_ns_format_id_map(0U, UINT32_MAX, 1U, buf, sizeof(buf)) != -1 ||
        kira_ns_format_id_map(100U, 1000U, UINT32_MAX - 50U, buf, sizeof(buf)) != -1) {
        return -1;
    }

    /* 2. Deterministic setgroups="deny" ordering & O_NOFOLLOW check in /tmp */
    char tmp_dir[128];
    int n = snprintf(tmp_dir, sizeof(tmp_dir),
                     "/tmp/kira_ns_idmap_selftest_%ld", (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp_dir)) {
        return -1;
    }
    if (mkdir_p(tmp_dir, 0700) != 0) {
        return -1;
    }

    /* Create regular files for setgroups, uid_map, gid_map */
    const char *names[3] = { "setgroups", "uid_map", "gid_map" };
    for (size_t i = 0; i < 3U; i++) {
        char fpath[256];
        int fn = snprintf(fpath, sizeof(fpath), "%s/%s", tmp_dir, names[i]);
        if (fn < 0 || (size_t)fn >= sizeof(fpath)) {
            return -1;
        }
        int fd = open(fpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) {
            return -1;
        }
        close(fd);
    }

    int wrc = kira_ns_write_id_maps_at(tmp_dir, 0U, 1000U, 1U,
                                       0U, 1000U, 1U, true);
    if (wrc != 0) {
        return -1;
    }

    /* Verify setgroups contains "deny\n" */
    char sg_path[256];
    snprintf(sg_path, sizeof(sg_path), "%s/setgroups", tmp_dir);
    int sfd = open(sg_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        return -1;
    }
    char sg_buf[16];
    ssize_t sg_r = read(sfd, sg_buf, sizeof(sg_buf) - 1U);
    close(sfd);
    if (sg_r <= 0) {
        return -1;
    }
    sg_buf[sg_r] = '\0';
    if (strcmp(sg_buf, "deny\n") != 0) {
        return -1;
    }

    /* Overflow must fail-closed before touching files */
    if (kira_ns_write_id_maps_at(tmp_dir, UINT32_MAX, 1000U, 1U,
                                 0U, 1000U, 1U, true) != -EOVERFLOW) {
        return -1;
    }

    /* Missing setgroups must abort BEFORE writing gid_map */
    unlink(sg_path);
    char gid_path[256];
    snprintf(gid_path, sizeof(gid_path), "%s/gid_map", tmp_dir);
    if (unlink(gid_path) != 0) {
        return -1;
    }
    int gfd = open(gid_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (gfd < 0) {
        return -1;
    }
    close(gfd);
    if (kira_ns_write_id_maps_at(tmp_dir, 0U, 1000U, 1U,
                                 0U, 1000U, 1U, true) >= 0) {
        return -1;
    }
    struct stat gst;
    if (lstat(gid_path, &gst) != 0 || gst.st_size != 0) {
        return -1;
    }

    /* Cleanup temp files */
    for (size_t i = 0; i < 3U; i++) {
        char fpath[256];
        snprintf(fpath, sizeof(fpath), "%s/%s", tmp_dir, names[i]);
        unlink(fpath);
    }
    rmdir(tmp_dir);

    /* 3. Unshare & mount hardening argument validation */
    if (kira_ns_unshare_isolated(0U) != -EINVAL ||
        kira_ns_unshare_isolated(1U << 30) != -EINVAL) {
        return -1;
    }
    if (kira_ns_harden_mount_ns(NULL, "old_root") != -EINVAL ||
        kira_ns_harden_mount_ns("/", "old_root") != -EINVAL ||
        kira_ns_harden_mount_ns("relative/root", "old_root") != -EINVAL ||
        kira_ns_harden_mount_ns("/tmp", "../escape") != -EXDEV ||
        kira_ns_harden_mount_ns("/tmp", "/abs") != -EXDEV) {
        return -1;
    }

    /* 4. 0-float INT8 namespace-escape risk scorer */
    uint32_t findings = 0U;
    if (kira_ns_score_escape_risk_i8(NULL, &findings) != (int8_t)-1 ||
        findings != 0U) {
        return -1;
    }

    kira_ns_risk_profile_t hardened;
    memset(&hardened, 0, sizeof(hardened));
    hardened.isolated_ns_mask = KIRA_NS_POLICY_HARDENED;
    hardened.setgroups_denied = true;
    hardened.id_map_overflow_safe = true;
    hardened.mount_private_rec = true;
    hardened.pivot_root_active = true;
    hardened.seccomp_active = true;
    hardened.no_new_privs = true;
    hardened.host_proc_or_sys_rw = false;
    hardened.cap_bounding_remaining = 0U;
    if (kira_ns_score_escape_risk_i8(&hardened, &findings) != 0 ||
        findings != 0U) {
        return -1;
    }

    kira_ns_risk_profile_t exposed;
    memset(&exposed, 0, sizeof(exposed));
    exposed.cap_bounding_remaining = 40U;
    exposed.host_proc_or_sys_rw = true;
    int8_t exposed_score = kira_ns_score_escape_risk_i8(&exposed, &findings);
    if (exposed_score != 100 ||
        (findings & KIRA_NS_RISK_NO_USERNS) == 0U ||
        (findings & KIRA_NS_RISK_SETGROUPS_OPEN) == 0U ||
        (findings & KIRA_NS_RISK_NO_PIVOT_ROOT) == 0U) {
        return -1;
    }

    kira_huge_buf_t arena;
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&arena);
        return -1;
    }
    kira_ns_snapshot_t *snaps = (kira_ns_snapshot_t *)arena.ptr;
    kira_ns_snapshot_t *snap_a = &snaps[0];
    kira_ns_snapshot_t *snap_b = &snaps[1];
    for (int i = 0; i < KIRA_NS_COUNT; i++) {
        snap_a->entries[i].type = (kira_ns_type_t)i;
        snap_a->entries[i].present = true;
        snap_a->entries[i].inode = 1000ULL + (uint64_t)i;
    }
    *snap_b = *snap_a;
    int8_t same_score = kira_ns_score_snapshot_risk_i8(snap_a, snap_b,
                                                       false, false, false);
    for (int i = 0; i < KIRA_NS_COUNT; i++) {
        snap_b->entries[i].inode += 100ULL;
    }
    int8_t iso_score = kira_ns_score_snapshot_risk_i8(snap_a, snap_b,
                                                      true, true, true);
    kira_huge_free(&arena);
    if (same_score <= iso_score || iso_score < 0 || same_score > 100) {
        return -1;
    }

    return 0;
}
