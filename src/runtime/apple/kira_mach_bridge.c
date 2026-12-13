/*
 * KiraOS Apple Runtime — Mach Port Bridge & Authenticated XPC Transport
 *
 * Implements:
 * - Clean-room Mach port table, bootstrap check-in/lookup, fail-closed
 *   task_for_pid(), and POSIX signal-to-Mach exception translation.
 * - Authenticated XPC transport over AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS with
 *   Linux 6.9+ pidfs verification (fstatfs PID_FS_MAGIC), /proc/self/fdinfo
 *   PID binding verification, /proc/<pid>/stat starttime fallback, and strict
 *   capability gating.
 *
 * Constraints: ISO C11, zero static .bss, zero heap allocations, no VLAs,
 * bounded stack usage (< 4096 B per function).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_mach_bridge.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

/*
 * Contract: kira_mach_bridge_module
 *   requires:   non-NULL Mach port/voucher message descriptor.
 *   ensures:    enforces port-right bounds and zero OOB descriptor overflow.
 *   terminates: bounded by descriptor count.
 *   effects:    updates Mach bridge port table only.
 */

#define KIRA_MACH_PORT_MIN       0x100u
#define KIRA_MACH_PORT_MAX       (UINT32_MAX - 1u)
#define KIRA_MACH_TASK_SELF_PORT 0x10u
#define KIRA_MACH_RIGHTS_ALL                                                   \
    (KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND |                          \
     KIRA_MACH_RIGHT_SEND_ONCE)

static bool is_valid_port_handle(uint32_t port) {
    return port >= KIRA_MACH_PORT_MIN && port <= KIRA_MACH_PORT_MAX;
}

static bool is_valid_svc_name(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    size_t len = 0u;
    for (; s[len] != '\0'; ++len) {
        if (len >= KIRA_MACH_SVC_NAME_MAX - 1u) {
            return false;
        }
        unsigned char c = (unsigned char)s[len];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return len > 0u;
}

static kira_mach_port_t *find_by_name(kira_mach_table_t *tbl, const char *svc) {
    if (tbl == NULL || svc == NULL) {
        return NULL;
    }
    for (uint32_t i = 0u; i < KIRA_MACH_MAX_PORTS; ++i) {
        if (tbl->ports[i].active &&
            tbl->ports[i].service_name[KIRA_MACH_SVC_NAME_MAX - 1u] == '\0' &&
            strncmp(tbl->ports[i].service_name, svc, KIRA_MACH_SVC_NAME_MAX) == 0) {
            return &tbl->ports[i];
        }
    }
    return NULL;
}

static kira_mach_port_t *find_by_port(kira_mach_table_t *tbl, uint32_t port) {
    if (tbl == NULL || !is_valid_port_handle(port)) {
        return NULL;
    }
    for (uint32_t i = 0u; i < KIRA_MACH_MAX_PORTS; ++i) {
        if (tbl->ports[i].active && tbl->ports[i].port_name == port) {
            return &tbl->ports[i];
        }
    }
    return NULL;
}

void kira_mach_init(kira_mach_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
    tbl->next_port_name = KIRA_MACH_PORT_MIN;
}

kira_mach_err_t kira_mach_bootstrap_check_in(kira_mach_table_t *tbl,
                                             const char *service_name,
                                             uint32_t owner_uid,
                                             int32_t owner_pid,
                                             uint32_t *out_port) {
    if (tbl == NULL || out_port == NULL || owner_pid <= 0 || !is_valid_svc_name(service_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (find_by_name(tbl, service_name) != NULL) {
        return KIRA_MACH_ERR_EXISTS;
    }

    uint32_t active_count = 0u;
    int32_t free_slot = -1;
    for (uint32_t i = 0u; i < KIRA_MACH_MAX_PORTS; ++i) {
        if (tbl->ports[i].active) {
            active_count++;
        } else if (free_slot < 0) {
            free_slot = (int32_t)i;
        }
    }
    if (tbl->active_ports >= KIRA_MACH_MAX_PORTS ||
        active_count >= KIRA_MACH_MAX_PORTS ||
        free_slot < 0) {
        return KIRA_MACH_ERR_FULL;
    }

    uint32_t candidate = tbl->next_port_name;
    if (!is_valid_port_handle(candidate)) {
        candidate = KIRA_MACH_PORT_MIN;
    }
    bool found_name = false;
    for (uint32_t tries = 0u; tries <= KIRA_MACH_MAX_PORTS; ++tries) {
        if (find_by_port(tbl, candidate) == NULL) {
            found_name = true;
            break;
        }
        candidate = (candidate >= KIRA_MACH_PORT_MAX) ? KIRA_MACH_PORT_MIN : (candidate + 1u);
    }
    if (!found_name) {
        return KIRA_MACH_ERR_FULL;
    }

    kira_mach_port_t *p = &tbl->ports[(uint32_t)free_slot];
    memset(p, 0, sizeof(*p));
    p->port_name = candidate;
    tbl->next_port_name =
        (candidate >= KIRA_MACH_PORT_MAX) ? KIRA_MACH_PORT_MIN : (candidate + 1u);
    p->owner_uid = owner_uid;
    p->owner_pid = owner_pid;
    p->rights_mask = KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND;
    p->send_refs = 1u;
    size_t nlen = strlen(service_name);
    memcpy(p->service_name, service_name, nlen + 1u);
    p->active = true;
    tbl->active_ports = active_count + 1u;
    *out_port = p->port_name;
    return KIRA_MACH_OK;
}

kira_mach_err_t kira_mach_bootstrap_look_up(kira_mach_table_t *tbl,
                                            const char *service_name,
                                            uint32_t caller_uid,
                                            uint32_t *out_port) {
    if (tbl == NULL || out_port == NULL || !is_valid_svc_name(service_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_port_t *p = find_by_name(tbl, service_name);
    if (p == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if (!is_valid_port_handle(p->port_name) || p->owner_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    /* Same-UID or system service (uid 0) lookup only */
    if (p->owner_uid != 0u && p->owner_uid != caller_uid) {
        return KIRA_MACH_ERR_EPERM;
    }
    if ((p->rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u ||
        (p->rights_mask & KIRA_MACH_RIGHT_SEND) == 0u ||
        p->send_refs == 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (p->send_refs == UINT32_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    p->send_refs++;
    *out_port = p->port_name;
    return KIRA_MACH_OK;
}

kira_mach_err_t kira_mach_task_for_pid(kira_mach_table_t *tbl,
                                       uint32_t caller_uid,
                                       int32_t caller_pid,
                                       uint32_t target_uid,
                                       int32_t target_pid,
                                       uint32_t *out_task_port) {
    if (tbl == NULL || out_task_port == NULL || caller_pid <= 0 || target_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    /* Fail closed on cross-UID or non-self task_for_pid to protect W^X & Landlock */
    if (caller_uid != target_uid || caller_pid != target_pid) {
        if (tbl->denied_tfp < UINT32_MAX) {
            tbl->denied_tfp++;
        }
        return KIRA_MACH_ERR_EPERM;
    }
    *out_task_port = KIRA_MACH_TASK_SELF_PORT; /* synthetic mach_task_self() port */
    return KIRA_MACH_OK;
}

kira_mach_err_t kira_mach_signal_to_exception(int linux_sig,
                                              uint32_t *out_exc_type) {
    if (out_exc_type == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    /* Standard Linux signal numbers: SIGILL=4, SIGBUS=7, SIGFPE=8, SIGSEGV=11 */
    if (linux_sig == 11 || linux_sig == 7) {
        *out_exc_type = KIRA_MACH_EXC_BAD_ACCESS;
        return KIRA_MACH_OK;
    }
    if (linux_sig == 4) {
        *out_exc_type = KIRA_MACH_EXC_BAD_INSTR;
        return KIRA_MACH_OK;
    }
    if (linux_sig == 8) {
        *out_exc_type = KIRA_MACH_EXC_ARITHMETIC;
        return KIRA_MACH_OK;
    }
    return KIRA_MACH_ERR_INVALID;
}

kira_mach_err_t kira_mach_deliver_exception(kira_mach_table_t *tbl,
                                            uint32_t port_name,
                                            int linux_sig) {
    if (tbl == NULL || !is_valid_port_handle(port_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    uint32_t exc = 0u;
    if (kira_mach_signal_to_exception(linux_sig, &exc) != KIRA_MACH_OK) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_port_t *p = find_by_port(tbl, port_name);
    if (p == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if (p->owner_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    if ((p->rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u ||
        (p->rights_mask & KIRA_MACH_RIGHT_RECEIVE) == 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (p->exc_count == UINT32_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    p->exc_count++;
    return KIRA_MACH_OK;
}

int kira_mach_bridge_selftest(void) {
    kira_mach_table_t tbl;
    kira_mach_init(&tbl);
    uint32_t port = 0u, looked = 0u, task_port = 0u;
    if (kira_mach_bootstrap_check_in(&tbl, "com.apple.windowserver", 1000u, 200, &port) != KIRA_MACH_OK) {
        return -1;
    }
    if (kira_mach_bootstrap_check_in(&tbl, "com.apple.windowserver", 1000u, 200, &port) != KIRA_MACH_ERR_EXISTS) {
        return -2;
    }
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 2000u, &looked) != KIRA_MACH_ERR_EPERM) {
        return -3;
    }
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, &looked) != KIRA_MACH_OK || looked != port) {
        return -4;
    }
    if (kira_mach_task_for_pid(&tbl, 1000u, 200, 1000u, 201, &task_port) != KIRA_MACH_ERR_EPERM) {
        return -5;
    }
    if (kira_mach_task_for_pid(&tbl, 1000u, 200, 1000u, 200, &task_port) != KIRA_MACH_OK ||
        task_port != KIRA_MACH_TASK_SELF_PORT) {
        return -6;
    }
    if (kira_mach_deliver_exception(&tbl, port, 11) != KIRA_MACH_OK) {
        return -7;
    }

    /* Adversarial checks: invalid/dead handles, refcount overflow/underflow, unknown rights */
    if (kira_mach_deliver_exception(&tbl, 0u, 11) != KIRA_MACH_ERR_INVALID ||
        kira_mach_deliver_exception(&tbl, KIRA_MACH_TASK_SELF_PORT, 11) != KIRA_MACH_ERR_INVALID ||
        kira_mach_deliver_exception(&tbl, UINT32_MAX, 11) != KIRA_MACH_ERR_INVALID ||
        kira_mach_bootstrap_check_in(NULL, "com.apple.x", 1000u, 200, &port) != KIRA_MACH_ERR_INVALID ||
        kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, NULL) != KIRA_MACH_ERR_INVALID) {
        return -8;
    }
    kira_mach_port_t *entry = find_by_port(&tbl, port);
    if (entry == NULL) {
        return -9;
    }
    uint32_t saved_refs = entry->send_refs;
    uint32_t saved_rights = entry->rights_mask;
    uint32_t saved_exc = entry->exc_count;

    entry->send_refs = UINT32_MAX;
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, &looked) != KIRA_MACH_ERR_FULL) {
        return -10;
    }
    entry->send_refs = 0u;
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, &looked) != KIRA_MACH_ERR_NO_RIGHT) {
        return -11;
    }
    entry->send_refs = saved_refs;

    entry->rights_mask = saved_rights | (1u << 16);
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, &looked) != KIRA_MACH_ERR_NO_RIGHT ||
        kira_mach_deliver_exception(&tbl, port, 11) != KIRA_MACH_ERR_NO_RIGHT) {
        return -12;
    }
    entry->rights_mask = saved_rights;

    entry->exc_count = UINT32_MAX;
    if (kira_mach_deliver_exception(&tbl, port, 11) != KIRA_MACH_ERR_FULL) {
        return -13;
    }
    entry->exc_count = saved_exc;

    return 0;
}

/* ============================================================================
 * Authenticated XPC Transport (AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS + pidfd)
 * ============================================================================ */

#define KIRA_ANON_INODE_FS_MAGIC 0x09041934UL
#define KIRA_XPC_MAX_PAYLOAD     65536u
#define KIRA_XPC_CAP_ALL                                                       \
    (KIRA_W47_XPC_CAP_IPC | KIRA_W47_XPC_CAP_SHM | KIRA_W47_XPC_CAP_GPU |      \
     KIRA_W47_XPC_CAP_SANDBOX)

static int read_proc_starttime(int32_t pid, uint64_t *out_ticks) {
    if (pid <= 0 || out_ticks == NULL) {
        return -EINVAL;
    }
    *out_ticks = 0u;

    char path[64];
    int n = snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return -EINVAL;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    char buf[512];
    ssize_t r;
    do {
        r = read(fd, buf, sizeof(buf) - 1u);
    } while (r < 0 && errno == EINTR);
    int saved_err = errno;
    close(fd);
    if (r <= 0) {
        return (r < 0) ? -saved_err : -EIO;
    }
    buf[(size_t)r] = '\0';

    /* Verify leading PID matches expected_pid */
    errno = 0;
    char *endp = NULL;
    long parsed_pid = strtol(buf, &endp, 10);
    if (endp == buf || errno == ERANGE || *endp != ' ' || parsed_pid != (long)pid) {
        return -ESRCH;
    }

    /* Field 2 (comm) may contain spaces/parens; anchor on the final ')' */
    char *rparen = strrchr(buf, ')');
    if (rparen == NULL || rparen[1] != ' ') {
        return -EIO;
    }

    /* Field 3 starts at rparen + 2; field 22 (starttime) is 19 tokens later */
    const char *p = rparen + 2;
    for (unsigned int field = 3u; field < 22u; ++field) {
        while (*p == ' ') {
            ++p;
        }
        if (*p == '\0') {
            return -EIO;
        }
        while (*p != '\0' && *p != ' ') {
            ++p;
        }
    }
    while (*p == ' ') {
        ++p;
    }
    if (*p < '0' || *p > '9') {
        return -EIO;
    }

    errno = 0;
    char *st_end = NULL;
    unsigned long long ticks = strtoull(p, &st_end, 10);
    if (st_end == p || errno == ERANGE ||
        (*st_end != ' ' && *st_end != '\n' && *st_end != '\0')) {
        return -EIO;
    }

    *out_ticks = (uint64_t)ticks;
    return 0;
}

static int read_pidfd_pid(int pidfd, int32_t *out_pid) {
    if (pidfd < 0 || out_pid == NULL) {
        return -EINVAL;
    }
    *out_pid = 0;

    char path[64];
    int n = snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", pidfd);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return -EINVAL;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    char buf[512];
    ssize_t r;
    do {
        r = read(fd, buf, sizeof(buf) - 1u);
    } while (r < 0 && errno == EINTR);
    int saved_err = errno;
    close(fd);
    if (r <= 0) {
        return (r < 0) ? -saved_err : -EIO;
    }
    buf[(size_t)r] = '\0';

    const char *line = buf;
    while (*line != '\0') {
        if (strncmp(line, "Pid:", 4u) == 0) {
            const char *p = line + 4;
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            if (*p == '-') {
                return -ESRCH;
            }
            if (*p < '0' || *p > '9') {
                return -EINVAL;
            }
            errno = 0;
            char *endp = NULL;
            long parsed = strtol(p, &endp, 10);
            if (endp == p || errno == ERANGE || parsed <= 0 || parsed > (long)INT32_MAX) {
                return -EINVAL;
            }
            if (*endp != '\n' && *endp != '\r' && *endp != '\0' &&
                *endp != ' ' && *endp != '\t') {
                return -EINVAL;
            }
            *out_pid = (int32_t)parsed;
            return 0;
        }
        const char *nl = strchr(line, '\n');
        if (nl == NULL) {
            break;
        }
        line = nl + 1;
    }

    /* Non-pidfd anon_inodefs descriptors (eventfd, epoll, timerfd) lack a Pid: field */
    return -EINVAL;
}

int kira_w47_xpc_verify_pidfd(int pidfd,
                              int32_t expected_pid,
                              kira_w47_xpc_peer_t *out) {
    if (out == NULL || expected_pid <= 0) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->pidfd = -1;

    if (pidfd < 0) {
        return -EBADF;
    }

    struct statfs stfs;
    if (fstatfs(pidfd, &stfs) < 0) {
        return -errno;
    }

    unsigned long fs_magic = (unsigned long)stfs.f_type;
    bool is_pidfs = (fs_magic == (unsigned long)KIRA_W47_PIDFS_MAGIC);
    bool is_anon_inode = (fs_magic == KIRA_ANON_INODE_FS_MAGIC);
    if (!is_pidfs && !is_anon_inode) {
        return -EINVAL;
    }

    int32_t actual_pid = 0;
    int fdinfo_rc = read_pidfd_pid(pidfd, &actual_pid);
    if (fdinfo_rc == 0) {
        if (actual_pid != expected_pid) {
            return -EPERM;
        }
    } else if (fdinfo_rc == -ENOENT || fdinfo_rc == -EACCES ||
               fdinfo_rc == -EPERM || fdinfo_rc == -ENOTDIR) {
        /* If /proc is mounted, failure to read fdinfo is an error; otherwise only pidfs suffices */
        if (access("/proc/self/stat", F_OK) == 0 || !is_pidfs) {
            return fdinfo_rc;
        }
    } else {
        return fdinfo_rc;
    }

    uint64_t ticks = 0u;
    int prc = read_proc_starttime(expected_pid, &ticks);
    if (prc == 0) {
        out->starttime_ticks = ticks;
    } else if (is_pidfs) {
        /* Opportunistically omit starttime_ticks if /proc/<pid>/stat is unavailable */
        out->starttime_ticks = 0u;
    } else {
        /* On < 6.9 anon_inodefs, require valid starttime (do not silently ignore missing PID) */
        return (prc == -ENOENT) ? -ESRCH : prc;
    }

    out->pidfd = pidfd;
    out->pid = expected_pid;
    out->verified_pidfs = is_pidfs ? 1u : 0u;
    return 0;
}

int kira_w47_xpc_check_caps(const kira_w47_xpc_peer_t *peer,
                            uint32_t required_caps) {
    if (peer == NULL || peer->pid <= 0 || required_caps == 0u) {
        return -EINVAL;
    }
    if ((required_caps & ~KIRA_XPC_CAP_ALL) != 0u ||
        (peer->caps & ~KIRA_XPC_CAP_ALL) != 0u) {
        return -EINVAL;
    }
    uint32_t eff_caps = peer->caps & KIRA_XPC_CAP_ALL;
    if ((eff_caps & required_caps) != required_caps) {
        return -EPERM;
    }
    return 0;
}

static void close_received_fds(struct msghdr *msg, size_t control_cap) {
    if (msg == NULL || msg->msg_control == NULL || msg->msg_controllen == 0u ||
        control_cap == 0u) {
        return;
    }
    size_t clen = (size_t)msg->msg_controllen;
    if (clen > control_cap) {
        clen = control_cap;
    }
    const unsigned char *ctrl_start = (const unsigned char *)msg->msg_control;
    const unsigned char *ctrl_end = ctrl_start + clen;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(msg);
         cm != NULL;
         cm = CMSG_NXTHDR(msg, cm)) {
        const unsigned char *cm_ptr = (const unsigned char *)cm;
        if (cm_ptr < ctrl_start || cm_ptr >= ctrl_end) {
            break;
        }
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            if (cm->cmsg_len >= CMSG_LEN(0)) {
                const unsigned char *src = CMSG_DATA(cm);
                size_t data_bytes = (size_t)(cm->cmsg_len - CMSG_LEN(0));
                if (src >= ctrl_start && src <= ctrl_end) {
                    size_t max_bytes = (size_t)(ctrl_end - src);
                    if (data_bytes > max_bytes) {
                        data_bytes = max_bytes;
                    }
                    size_t n = data_bytes / sizeof(int);
                    for (size_t i = 0u; i < n; ++i) {
                        int fd = -1;
                        memcpy(&fd, src + i * sizeof(int), sizeof(int));
                        if (fd >= 0) {
                            close(fd);
                        }
                    }
                }
            }
        }
    }
}

int kira_w47_xpc_send_recv_seqpacket(int sock_fd,
                                     const void *payload,
                                     size_t len,
                                     const int *fds,
                                     size_t nfds,
                                     uint8_t *out_buf,
                                     size_t out_cap,
                                     size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (sock_fd < 0) {
        return -EBADF;
    }
    if (payload == NULL || len == 0u || len > KIRA_XPC_MAX_PAYLOAD) {
        return -EINVAL;
    }
    if (nfds > KIRA_W47_XPC_MAX_FDS || (nfds > 0u && fds == NULL)) {
        return -EINVAL;
    }
    if ((out_buf == NULL && out_cap > 0u) ||
        (out_buf != NULL && (out_cap == 0u || out_cap > KIRA_XPC_MAX_PAYLOAD || out_len == NULL))) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < nfds; ++i) {
        if (fds[i] < 0) {
            return -EBADF;
        }
        if (fds[i] == sock_fd) {
            return -EINVAL;
        }
        if (fcntl(fds[i], F_GETFD) < 0) {
            return -EBADF;
        }
    }

    int stype = 0;
    socklen_t slen = (socklen_t)sizeof(stype);
    if (getsockopt(sock_fd, SOL_SOCKET, SO_TYPE, &stype, &slen) < 0) {
        return -errno;
    }
    if (stype != SOCK_SEQPACKET) {
        return -EPROTOTYPE;
    }

    int sdom = 0;
    socklen_t dlen = (socklen_t)sizeof(sdom);
    if (getsockopt(sock_fd, SOL_SOCKET, SO_DOMAIN, &sdom, &dlen) < 0) {
        return -errno;
    }
    if (sdom != AF_UNIX) {
        return -EAFNOSUPPORT;
    }

    struct iovec send_iov;
    memset(&send_iov, 0, sizeof(send_iov));
    send_iov.iov_base = (void *)(uintptr_t)payload;
    send_iov.iov_len = len;

    union {
        struct cmsghdr align;
        uint8_t buf[CMSG_SPACE(sizeof(int) * KIRA_W47_XPC_MAX_FDS)];
    } cmsg_send;
    memset(&cmsg_send, 0, sizeof(cmsg_send));

    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = &send_iov;
    smsg.msg_iovlen = 1u;

    if (nfds > 0u) {
        size_t fd_bytes = sizeof(int) * nfds;
        size_t cmsg_space = CMSG_SPACE(fd_bytes);
        size_t cmsg_len = CMSG_LEN(fd_bytes);
        if (cmsg_space > sizeof(cmsg_send.buf) || cmsg_len > cmsg_space) {
            return -EMSGSIZE;
        }
        smsg.msg_control = cmsg_send.buf;
        smsg.msg_controllen = cmsg_space;

        struct cmsghdr *cm = CMSG_FIRSTHDR(&smsg);
        if (cm == NULL) {
            return -EINVAL;
        }
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = cmsg_len;
        memcpy(CMSG_DATA(cm), fds, fd_bytes);
    }

    ssize_t sent;
    do {
        sent = sendmsg(sock_fd, &smsg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        return -errno;
    }
    if ((size_t)sent != len) {
        return -EIO;
    }

    if (out_buf != NULL) {
        struct iovec recv_iov;
        memset(&recv_iov, 0, sizeof(recv_iov));
        recv_iov.iov_base = out_buf;
        recv_iov.iov_len = out_cap;

        union {
            struct cmsghdr align;
            uint8_t buf[CMSG_SPACE(sizeof(int) * KIRA_W47_XPC_MAX_FDS)];
        } cmsg_recv;
        memset(&cmsg_recv, 0, sizeof(cmsg_recv));

        struct msghdr rmsg;
        memset(&rmsg, 0, sizeof(rmsg));
        rmsg.msg_iov = &recv_iov;
        rmsg.msg_iovlen = 1u;
        rmsg.msg_control = cmsg_recv.buf;
        rmsg.msg_controllen = sizeof(cmsg_recv.buf);

        ssize_t recvd;
        do {
            recvd = recvmsg(sock_fd, &rmsg, MSG_CMSG_CLOEXEC);
        } while (recvd < 0 && errno == EINTR);
        if (recvd < 0) {
            return -errno;
        }
        close_received_fds(&rmsg, sizeof(cmsg_recv.buf));
        if ((rmsg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
            (size_t)recvd > out_cap) {
            return -EMSGSIZE;
        }
        if (recvd == 0) {
            return -ECONNRESET;
        }
        *out_len = (size_t)recvd;
    }

    return 0;
}

int kira_w47_mach_xpc_selftest(void) {
    int sv[2] = { -1, -1 };
    int pfd[2] = { -1, -1 };
    int recv_fd = -1;
    int pidfd = -1;
    int rc = 0;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
        return -1;
    }
    if (pipe2(pfd, O_CLOEXEC) < 0) {
        rc = -2;
        goto cleanup;
    }

    const char marker[4] = { 'K', 'I', 'R', 'A' };
    if (write(pfd[1], marker, sizeof(marker)) != (ssize_t)sizeof(marker)) {
        rc = -3;
        goto cleanup;
    }

    /* Pre-queue peer reply on sv[1] so single-thread send+recv round-trip completes */
    const char ack_msg[7] = { 'X', 'P', 'C', '_', 'A', 'C', 'K' };
    if (send(sv[1], ack_msg, sizeof(ack_msg), MSG_NOSIGNAL) != (ssize_t)sizeof(ack_msg)) {
        rc = -4;
        goto cleanup;
    }

    const char req_msg[7] = { 'X', 'P', 'C', '_', 'R', 'E', 'Q' };
    uint8_t reply_buf[32];
    size_t reply_len = 0u;
    if (kira_w47_xpc_send_recv_seqpacket(sv[0],
                                         req_msg,
                                         sizeof(req_msg),
                                         &pfd[0],
                                         1u,
                                         reply_buf,
                                         sizeof(reply_buf),
                                         &reply_len) != 0) {
        rc = -5;
        goto cleanup;
    }
    if (reply_len != sizeof(ack_msg) || memcmp(reply_buf, ack_msg, sizeof(ack_msg)) != 0) {
        rc = -6;
        goto cleanup;
    }

    /* Receive request + SCM_RIGHTS fd on sv[1] and verify passed pipe data */
    uint8_t rx_buf[32];
    struct iovec rx_iov;
    memset(&rx_iov, 0, sizeof(rx_iov));
    rx_iov.iov_base = rx_buf;
    rx_iov.iov_len = sizeof(rx_buf);

    union {
        struct cmsghdr align;
        uint8_t buf[CMSG_SPACE(sizeof(int) * KIRA_W47_XPC_MAX_FDS)];
    } rx_cmsg;
    memset(&rx_cmsg, 0, sizeof(rx_cmsg));

    struct msghdr rx_msg;
    memset(&rx_msg, 0, sizeof(rx_msg));
    rx_msg.msg_iov = &rx_iov;
    rx_msg.msg_iovlen = 1u;
    rx_msg.msg_control = rx_cmsg.buf;
    rx_msg.msg_controllen = sizeof(rx_cmsg.buf);

    ssize_t rx_n = recvmsg(sv[1], &rx_msg, MSG_CMSG_CLOEXEC);
    if (rx_n != (ssize_t)sizeof(req_msg) || memcmp(rx_buf, req_msg, sizeof(req_msg)) != 0) {
        rc = -7;
        goto cleanup;
    }

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&rx_msg);
         cm != NULL;
         cm = CMSG_NXTHDR(&rx_msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(&recv_fd, CMSG_DATA(cm), sizeof(int));
            break;
        }
    }
    if (recv_fd < 0) {
        rc = -8;
        goto cleanup;
    }

    char passed_marker[4];
    if (read(recv_fd, passed_marker, sizeof(passed_marker)) != (ssize_t)sizeof(passed_marker) ||
        memcmp(passed_marker, marker, sizeof(marker)) != 0) {
        rc = -9;
        goto cleanup;
    }

    /* Bounds & descriptor rejection: OOL count, message/reply size, cyclic fd, NULL buffers */
    int too_many[5] = { pfd[0], pfd[0], pfd[0], pfd[0], pfd[0] };
    if (kira_w47_xpc_send_recv_seqpacket(sv[0], req_msg, sizeof(req_msg),
                                         too_many, 5u, NULL, 0u, NULL) >= 0) {
        rc = -10;
        goto cleanup;
    }
    if (kira_w47_xpc_send_recv_seqpacket(sv[0], req_msg, 0u,
                                         NULL, 0u, NULL, 0u, NULL) >= 0 ||
        kira_w47_xpc_send_recv_seqpacket(sv[0], NULL, sizeof(req_msg),
                                         NULL, 0u, NULL, 0u, NULL) >= 0 ||
        kira_w47_xpc_send_recv_seqpacket(sv[0], req_msg, KIRA_XPC_MAX_PAYLOAD + 1u,
                                         NULL, 0u, NULL, 0u, NULL) >= 0 ||
        kira_w47_xpc_send_recv_seqpacket(sv[0], req_msg, sizeof(req_msg),
                                         NULL, 0u, reply_buf, KIRA_XPC_MAX_PAYLOAD + 1u, &reply_len) >= 0 ||
        kira_w47_xpc_send_recv_seqpacket(sv[0], req_msg, sizeof(req_msg),
                                         &sv[0], 1u, NULL, 0u, NULL) >= 0) {
        rc = -11;
        goto cleanup;
    }

    /* pidfd / fallback verification */
    int32_t self_pid = (int32_t)getpid();
    kira_w47_xpc_peer_t peer;
    memset(&peer, 0, sizeof(peer));

#ifdef SYS_pidfd_open
    pidfd = (int)syscall(SYS_pidfd_open, self_pid, 0u);
#endif
    if (pidfd >= 0) {
        if (kira_w47_xpc_verify_pidfd(pidfd, self_pid, &peer) != 0 ||
            peer.pid != self_pid) {
            rc = -12;
            goto cleanup;
        }
    } else {
        /* Fallback check if pidfd_open is unavailable in host kernel/sandbox */
        peer.pid = self_pid;
        (void)read_proc_starttime(self_pid, &peer.starttime_ticks);
    }

    if (kira_w47_xpc_verify_pidfd(-1, self_pid, &peer) >= 0 || peer.pid != 0 ||
        kira_w47_xpc_verify_pidfd(pfd[0], self_pid, &peer) >= 0 || peer.pid != 0) {
        rc = -13;
        goto cleanup;
    }

    /* Capability bitmask allow/deny checks */
    peer.pid = self_pid;
    peer.caps = KIRA_W47_XPC_CAP_IPC | KIRA_W47_XPC_CAP_SHM;
    if (kira_w47_xpc_check_caps(&peer, KIRA_W47_XPC_CAP_IPC) != 0 ||
        kira_w47_xpc_check_caps(&peer, KIRA_W47_XPC_CAP_IPC | KIRA_W47_XPC_CAP_SHM) != 0) {
        rc = -14;
        goto cleanup;
    }
    kira_w47_xpc_peer_t bad_caps = peer;
    bad_caps.caps |= (1u << 20);
    if (kira_w47_xpc_check_caps(&peer, KIRA_W47_XPC_CAP_GPU) >= 0 ||
        kira_w47_xpc_check_caps(&peer, KIRA_W47_XPC_CAP_IPC | KIRA_W47_XPC_CAP_SANDBOX) >= 0 ||
        kira_w47_xpc_check_caps(&peer, 0u) >= 0 ||
        kira_w47_xpc_check_caps(&peer, (1u << 10)) >= 0 ||
        kira_w47_xpc_check_caps(&bad_caps, KIRA_W47_XPC_CAP_IPC) >= 0 ||
        kira_w47_xpc_check_caps(NULL, KIRA_W47_XPC_CAP_IPC) >= 0) {
        rc = -15;
        goto cleanup;
    }

cleanup:
    if (pidfd >= 0) {
        close(pidfd);
    }
    if (recv_fd >= 0) {
        close(recv_fd);
    }
    if (pfd[0] >= 0) {
        close(pfd[0]);
    }
    if (pfd[1] >= 0) {
        close(pfd[1]);
    }
    if (sv[0] >= 0) {
        close(sv[0]);
    }
    if (sv[1] >= 0) {
        close(sv[1]);
    }
    return rc;
}
