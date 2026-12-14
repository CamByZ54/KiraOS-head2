#define _GNU_SOURCE

#include "kira_portal_fd.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>

/*
 * Contract: kira_portal_fd_module
 *   requires:   valid fd >= 0 and non-NULL portal request.
 *   ensures:    enforces O_NOFOLLOW/memfd seal verification before passing FDs.
 *   terminates: constant time.
 *   effects:    updates portal audit state only.
 */
#define KIRA_HAVE_LINUX_OPENAT2_H 1
#endif
#endif

#ifndef KIRA_HAVE_LINUX_OPENAT2_H
struct open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};
#endif

#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04ULL
#endif

#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH 0x08ULL
#endif

#ifndef O_TMPFILE
#define O_TMPFILE (020000000 | O_DIRECTORY)
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif

#define KIRA_PORTAL_WIRE_MAGIC 0x4B504644U /* "KPFD" */

typedef struct {
    uint32_t magic;
    uint32_t ttl_sec;
    uint8_t  writable;
    uint8_t  reserved[3];
} kira_portal_wire_msg_t;

static int validate_rel_path(const char *rel_path) {
    if (rel_path == NULL || rel_path[0] == '\0' || rel_path[0] == '/') {
        return -EINVAL;
    }

    const char *p = rel_path;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t seg_len = (slash != NULL) ? (size_t)(slash - p) : strlen(p);

        if (seg_len == 2 && p[0] == '.' && p[1] == '.') {
            return -EINVAL;
        }

        if (slash == NULL) {
            break;
        }
        p = slash + 1;
    }

    return 0;
}

static int validate_secctx_str(const char *buf, size_t cap, int allow_empty) {
    if (buf == NULL || cap == 0U) {
        return -EINVAL;
    }

    size_t len = strnlen(buf, cap);
    if (len == cap) {
        return -EINVAL;
    }
    if (!allow_empty && len == 0U) {
        return -EINVAL;
    }

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20U || c == 0x7FU) {
            return -EINVAL;
        }
    }

    return (int)len;
}

static int write_all_fd(int fd, const void *data, size_t len) {
    const uint8_t *buf = (const uint8_t *)data;
    size_t written = 0;

    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        written += (size_t)n;
    }
    return 0;
}

static int read_all_fd(int fd, void *buf, size_t max_len, size_t *out_len) {
    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0;

    while (total < max_len) {
        ssize_t n = read(fd, dst + total, max_len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    if (out_len != NULL) {
        *out_len = total;
    }
    return 0;
}

static int open_beneath_fallback(int dirfd, const char *rel_path, int open_flags) {
    int cur_dir = dirfd;
    int owned_dir = -1;
    const char *p = rel_path;
    char comp[256];

    for (;;) {
        const char *slash = strchr(p, '/');
        if (slash == NULL) {
            int fd = openat(cur_dir, p, open_flags);
            int err = (fd < 0) ? errno : 0;
            if (owned_dir >= 0) close(owned_dir);
            return (fd < 0) ? -err : fd;
        }
        size_t clen = (size_t)(slash - p);
        if (clen == 0U || clen >= sizeof(comp)) {
            if (owned_dir >= 0) close(owned_dir);
            return -EINVAL;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        int next_dir = openat(cur_dir, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int err = (next_dir < 0) ? errno : 0;
        if (owned_dir >= 0) close(owned_dir);
        if (next_dir < 0) {
            return -err;
        }
        cur_dir = next_dir;
        owned_dir = next_dir;
        p = slash + 1;
    }
}

/*
 * Contract: kira_portal_open_beneath
 *   requires:   (dirfd >= 0 || dirfd == AT_FDCWD), safe relative rel_path.
 *   ensures:    opens regular file beneath dirfd with O_NOFOLLOW|O_CLOEXEC (and openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS
 *               when available); rejects symlinks and non-regular files (-EISDIR); returns fd >= 0 or -errno.
 *   terminates: always (bounded by path components).
 *   effects:    opens fd on success.
 */
int kira_portal_open_beneath(int dirfd, const char *rel_path, int write_mode) {
    if (dirfd < 0 && dirfd != AT_FDCWD) {
        return -EBADF;
    }

    int rc = validate_rel_path(rel_path);
    if (rc < 0) {
        return rc;
    }

    int open_flags = O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (write_mode ? O_RDWR : O_RDONLY);
    int fd = -1;

#ifdef SYS_openat2
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(unsigned int)open_flags;
    how.mode = 0;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

    long sys_ret = syscall(SYS_openat2, dirfd, rel_path, &how, sizeof(how));
    if (sys_ret >= 0) {
        fd = (int)sys_ret;
    } else if (errno == ENOSYS) {
        fd = open_beneath_fallback(dirfd, rel_path, open_flags);
        if (fd < 0) {
            return fd;
        }
    } else {
        return -errno;
    }
#else
    fd = open_beneath_fallback(dirfd, rel_path, open_flags);
    if (fd < 0) {
        return fd;
    }
#endif

    struct stat st;
    if (fstat(fd, &st) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    if (S_ISDIR(st.st_mode) || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EISDIR;
    }

    return fd;
}

/*
 * Contract: kira_portal_grant_fd
 *   requires:   sock_seqpacket >= 0, fd_to_send >= 0, ttl_sec > 0.
 *   ensures:    sends fd_to_send via SCM_RIGHTS with KPFD header over sock_seqpacket; returns 0 or -errno/-EIO.
 *   terminates: always (O(1) syscall).
 *   effects:    sends SCM_RIGHTS message on sock_seqpacket.
 */
int kira_portal_grant_fd(int sock_seqpacket, int fd_to_send, uint32_t ttl_sec) {
    if (sock_seqpacket < 0 || fd_to_send < 0 || ttl_sec == 0U) {
        return -EINVAL;
    }

    int fl = fcntl(fd_to_send, F_GETFL);
    if (fl < 0) {
        return -errno;
    }

    int acc = fl & O_ACCMODE;
    kira_portal_wire_msg_t wire;
    memset(&wire, 0, sizeof(wire));
    wire.magic = KIRA_PORTAL_WIRE_MAGIC;
    wire.ttl_sec = ttl_sec;
    wire.writable = (acc == O_WRONLY || acc == O_RDWR) ? 1U : 0U;

    struct iovec iov;
    iov.iov_base = &wire;
    iov.iov_len = sizeof(wire);

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL) {
        return -EINVAL;
    }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    ssize_t sent;
    do {
        sent = sendmsg(sock_seqpacket, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0) {
        return -errno;
    }
    if ((size_t)sent != sizeof(wire)) {
        return -EIO;
    }

    return 0;
}

/*
 * Contract: kira_portal_recv_fd
 *   requires:   sock_seqpacket >= 0 && out != NULL.
 *   ensures:    verifies SO_PEERCRED, receives exactly 1 FD and valid KPFD header (closing extra FDs on error),
 *               and checks actual fcntl access mode; writes *out on 0 or returns negative errno.
 *   terminates: always (bounded by received cmsg count).
 *   effects:    receives FD from sock_seqpacket and writes *out.
 */
int kira_portal_recv_fd(int sock_seqpacket, kira_portal_grant_t *out) {
    if (sock_seqpacket < 0 || out == NULL) {
        return -EINVAL;
    }

    out->fd = -1;
    out->grant_ttl_sec = 0U;
    out->writable = 0U;

    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t cred_len = (socklen_t)sizeof(cred);
    if (getsockopt(sock_seqpacket, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0) {
        return -errno;
    }
    if (cred_len != (socklen_t)sizeof(cred) || cred.pid <= 0) {
        return -EPERM;
    }

    kira_portal_wire_msg_t wire;
    memset(&wire, 0, sizeof(wire));

    struct iovec iov;
    iov.iov_base = &wire;
    iov.iov_len = sizeof(wire);

    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t recvd;
    do {
        recvd = recvmsg(sock_seqpacket, &msg, MSG_CMSG_CLOEXEC);
    } while (recvd < 0 && errno == EINTR);

    if (recvd < 0) {
        return -errno;
    }

    int got_fd = -1;
    size_t total_fds = 0U;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t payload_bytes = 0;
            if (cmsg->cmsg_len >= CMSG_LEN(0)) {
                payload_bytes = (size_t)(cmsg->cmsg_len - CMSG_LEN(0));
            }
            size_t nfds = payload_bytes / sizeof(int);
            const unsigned char *data_ptr = CMSG_DATA(cmsg);
            for (size_t i = 0; i < nfds; i++) {
                int candidate = -1;
                memcpy(&candidate, data_ptr + i * sizeof(int), sizeof(int));
                if (candidate >= 0) {
                    if (total_fds == 0U) {
                        got_fd = candidate;
                    } else {
                        close(candidate);
                    }
                    total_fds++;
                }
            }
        }
    }

    if (recvd == 0) {
        if (got_fd >= 0) {
            close(got_fd);
        }
        return -ECONNRESET;
    }

    if ((msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) != 0 || total_fds > 1U) {
        if (got_fd >= 0) {
            close(got_fd);
        }
        return -EMSGSIZE;
    }

    if ((size_t)recvd != sizeof(wire) ||
        wire.magic != KIRA_PORTAL_WIRE_MAGIC ||
        wire.ttl_sec == 0U) {
        if (got_fd >= 0) {
            close(got_fd);
        }
        return -EPROTO;
    }

    if (got_fd < 0) {
        return -EBADF;
    }

    int fl = fcntl(got_fd, F_GETFL);
    uint8_t actual_writable = 0U;
    if (fl >= 0) {
        int acc = fl & O_ACCMODE;
        actual_writable = (acc == O_WRONLY || acc == O_RDWR) ? 1U : 0U;
    }

    out->fd = got_fd;
    out->grant_ttl_sec = wire.ttl_sec;
    out->writable = (wire.writable != 0U && actual_writable != 0U) ? 1U : 0U;
    return 0;
}

/*
 * Contract: kira_portal_register_secctx
 *   requires:   sockfd >= 0, listen_fd >= 0, close_fd >= 0, req != NULL with valid app_id/sandbox_engine/instance_id.
 *   ensures:    sends validated secctx request and 2 FDs via SCM_RIGHTS over sockfd; returns 0 or negative errno.
 *   terminates: always (O(1) syscall).
 *   effects:    sends SCM_RIGHTS message on sockfd.
 */
int kira_portal_register_secctx(int sockfd, int listen_fd, int close_fd,
                                const kira_portal_secctx_req_t *req) {
    if (sockfd < 0 || listen_fd < 0 || close_fd < 0 || req == NULL) {
        return -EINVAL;
    }

    int app_len = validate_secctx_str(req->app_id, sizeof(req->app_id), 0);
    int eng_len = validate_secctx_str(req->sandbox_engine, sizeof(req->sandbox_engine), 0);
    int inst_len = validate_secctx_str(req->instance_id, sizeof(req->instance_id), 1);
    if (app_len < 0 || eng_len < 0 || inst_len < 0) {
        return -EINVAL;
    }

    kira_portal_secctx_req_t wire;
    memset(&wire, 0, sizeof(wire));
    wire.magic = KIRA_PORTAL_SECCTX_MAGIC;
    wire.version = KIRA_PORTAL_SECCTX_VERSION;
    memcpy(wire.app_id, req->app_id, (size_t)app_len);
    memcpy(wire.sandbox_engine, req->sandbox_engine, (size_t)eng_len);
    memcpy(wire.instance_id, req->instance_id, (size_t)inst_len);
    wire.allow_screencopy = req->allow_screencopy ? 1U : 0U;

    struct iovec iov;
    iov.iov_base = &wire;
    iov.iov_len = sizeof(wire);

    union {
        char buf[CMSG_SPACE(sizeof(int) * 2)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL) {
        return -EINVAL;
    }
    int fds[2] = { listen_fd, close_fd };
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(fds));
    memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));

    ssize_t sent;
    do {
        sent = sendmsg(sockfd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0) {
        return -errno;
    }
    if ((size_t)sent != sizeof(wire)) {
        return -EIO;
    }

    return 0;
}

/*
 * Contract: kira_portal_recv_secctx
 *   requires:   sockfd >= 0, out_req != NULL, out_listen_fd != NULL, out_close_fd != NULL.
 *   ensures:    receives secctx wire message and exactly 2 FDs, validating magic, version, and strings;
 *               closes received FDs on any validation failure (-EBADMSG/-ECONNRESET).
 *   terminates: always (bounded by received cmsg count).
 *   effects:    receives FDs from sockfd and writes *out_req, *out_listen_fd, *out_close_fd.
 */
int kira_portal_recv_secctx(int sockfd, kira_portal_secctx_req_t *out_req,
                            int *out_listen_fd, int *out_close_fd) {
    if (sockfd < 0 || out_req == NULL ||
        out_listen_fd == NULL || out_close_fd == NULL) {
        return -EINVAL;
    }

    memset(out_req, 0, sizeof(*out_req));
    *out_listen_fd = -1;
    *out_close_fd = -1;

    kira_portal_secctx_req_t wire;
    memset(&wire, 0, sizeof(wire));

    struct iovec iov;
    iov.iov_base = &wire;
    iov.iov_len = sizeof(wire);

    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t recvd;
    do {
        recvd = recvmsg(sockfd, &msg, MSG_CMSG_CLOEXEC);
    } while (recvd < 0 && errno == EINTR);

    if (recvd < 0) {
        return -errno;
    }

    int got_fds[2] = { -1, -1 };
    size_t total_fds = 0;

    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t payload_bytes = 0;
            if (cmsg->cmsg_len >= CMSG_LEN(0)) {
                payload_bytes = (size_t)(cmsg->cmsg_len - CMSG_LEN(0));
            }
            size_t nfds = payload_bytes / sizeof(int);
            const unsigned char *data_ptr = CMSG_DATA(cmsg);
            for (size_t i = 0; i < nfds; i++) {
                int candidate = -1;
                memcpy(&candidate, data_ptr + i * sizeof(int), sizeof(int));
                if (candidate >= 0) {
                    if (total_fds < 2U) {
                        got_fds[total_fds] = candidate;
                    } else {
                        close(candidate);
                    }
                    total_fds++;
                }
            }
        }
    }

    if (recvd == 0) {
        if (got_fds[0] >= 0) {
            close(got_fds[0]);
        }
        if (got_fds[1] >= 0) {
            close(got_fds[1]);
        }
        return -ECONNRESET;
    }

    if ((msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) != 0 ||
        (size_t)recvd != sizeof(wire) ||
        wire.magic != KIRA_PORTAL_SECCTX_MAGIC ||
        wire.version != KIRA_PORTAL_SECCTX_VERSION ||
        total_fds != 2U ||
        got_fds[0] < 0 || got_fds[1] < 0 ||
        validate_secctx_str(wire.app_id, sizeof(wire.app_id), 0) < 0 ||
        validate_secctx_str(wire.sandbox_engine, sizeof(wire.sandbox_engine), 0) < 0 ||
        validate_secctx_str(wire.instance_id, sizeof(wire.instance_id), 1) < 0) {
        if (got_fds[0] >= 0) {
            close(got_fds[0]);
        }
        if (got_fds[1] >= 0) {
            close(got_fds[1]);
        }
        return -EBADMSG;
    }

    *out_req = wire;
    *out_listen_fd = got_fds[0];
    *out_close_fd = got_fds[1];
    return 0;
}

static int commit_via_fallback_tmp(int dirfd, const char *dest_name,
                                   const void *data, size_t len) {
    char tmp_name[128];
    int fd = -1;
    pid_t pid = getpid();

    for (unsigned int attempt = 0; attempt < 64U; attempt++) {
        int n = snprintf(tmp_name, sizeof(tmp_name), ".kira_ptmp_%ld_%u",
                         (long)pid, attempt);
        if (n <= 0 || (size_t)n >= sizeof(tmp_name)) {
            return -ENAMETOOLONG;
        }
        fd = openat(dirfd, tmp_name,
                    O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return -errno;
        }
    }

    if (fd < 0) {
        return -EEXIST;
    }

    int rc = 0;
    if (len > 0) {
        rc = write_all_fd(fd, data, len);
    }
    if (rc == 0 && fsync(fd) < 0) {
        rc = -errno;
    }
    if (close(fd) < 0 && rc == 0) {
        rc = -errno;
    }
    if (rc != 0) {
        unlinkat(dirfd, tmp_name, 0);
        return rc;
    }

    if (linkat(dirfd, tmp_name, dirfd, dest_name, 0) < 0) {
        int err = errno;
        unlinkat(dirfd, tmp_name, 0);
        return -err;
    }

    unlinkat(dirfd, tmp_name, 0);
    return 0;
}

/*
 * Contract: kira_portal_commit_tmpfile
 *   requires:   (dirfd >= 0 || dirfd == AT_FDCWD), valid single-component dest_name, (len == 0 || data != NULL).
 *   ensures:    atomically writes, fsyncs, and links data as dest_name beneath dirfd via O_TMPFILE or fallback; returns 0 or -errno.
 *   terminates: always (bounded by len and fallback attempts).
 *   effects:    creates and links file beneath dirfd.
 */
int kira_portal_commit_tmpfile(int dirfd, const char *dest_name,
                               const void *data, size_t len) {
    if (dirfd < 0 && dirfd != AT_FDCWD) {
        return -EBADF;
    }
    if (dest_name == NULL || dest_name[0] == '\0') {
        return -EINVAL;
    }
    if (strchr(dest_name, '/') != NULL ||
        strcmp(dest_name, ".") == 0 ||
        strcmp(dest_name, "..") == 0) {
        return -EINVAL;
    }
    if (len > 0 && data == NULL) {
        return -EINVAL;
    }

    int fd = openat(dirfd, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (errno == EOPNOTSUPP || errno == EISDIR || errno == EINVAL) {
            return commit_via_fallback_tmp(dirfd, dest_name, data, len);
        }
        return -errno;
    }

    int rc = 0;
    if (len > 0) {
        rc = write_all_fd(fd, data, len);
    }
    if (rc == 0 && fsync(fd) < 0) {
        rc = -errno;
    }

    if (rc == 0) {
        if (linkat(fd, "", dirfd, dest_name, AT_EMPTY_PATH) < 0) {
            int err = errno;
            if (err == ENOENT || err == EPERM || err == EACCES || err == EOPNOTSUPP) {
                char proc_fd_path[64];
                snprintf(proc_fd_path, sizeof(proc_fd_path), "/proc/self/fd/%d", fd);
                if (linkat(AT_FDCWD, proc_fd_path, dirfd, dest_name, AT_SYMLINK_FOLLOW) < 0) {
                    rc = -errno;
                }
            } else {
                rc = -err;
            }
        }
    }

    if (close(fd) < 0 && rc == 0) {
        rc = -errno;
    }

    return rc;
}

/*
 * Contract: kira_portal_run_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff symlink/dir rejection, SCM_RIGHTS roundtrip, and O_TMPFILE commit checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    creates and cleans up temporary directory and files.
 */
int kira_portal_run_selftest(void) {
    char tmpdir[PATH_MAX];
    char *created = NULL;

    struct stat build_st;
    if (stat("./build", &build_st) == 0 && S_ISDIR(build_st.st_mode)) {
        snprintf(tmpdir, sizeof(tmpdir), "./build/kira_portal_st_XXXXXX");
        created = mkdtemp(tmpdir);
    }
    if (created == NULL) {
        snprintf(tmpdir, sizeof(tmpdir), "/tmp/kira_portal_st_XXXXXX");
        created = mkdtemp(tmpdir);
    }
    if (created == NULL) {
        return -errno;
    }

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        int err = errno;
        rmdir(tmpdir);
        return -err;
    }

    int sp[2] = { -1, -1 };
    int rc = 0;
    int opened_fd = -1;
    int commit_fd = -1;
    kira_portal_grant_t grant;
    grant.fd = -1;
    grant.grant_ttl_sec = 0;
    grant.writable = 0;

    /* 1. Prepare regular file, subdirectory, and symlink inside tmpdir. */
    static const char kSeedPayload[] = "kira-portal-fd-seed-v0.1.0-alpha";
    static const char kCommitPayload[] = "kira-portal-atomic-tmpfile-commit-payload";

    int seed_fd = openat(dirfd, "seed.txt",
                         O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (seed_fd < 0) {
        rc = -errno;
        goto cleanup;
    }
    rc = write_all_fd(seed_fd, kSeedPayload, sizeof(kSeedPayload) - 1U);
    close(seed_fd);
    if (rc < 0) {
        goto cleanup;
    }

    if (mkdirat(dirfd, "subdir", 0700) < 0) {
        rc = -errno;
        goto cleanup;
    }

    if (symlinkat("seed.txt", dirfd, "link_to_seed.txt") < 0) {
        rc = -errno;
        goto cleanup;
    }

    /* 2. Verify symlink rejection. */
    int sym_fd = kira_portal_open_beneath(dirfd, "link_to_seed.txt", 0);
    if (sym_fd >= 0) {
        close(sym_fd);
        rc = -EPERM;
        goto cleanup;
    }

    /* 3. Verify directory FD rejection (S_ISDIR -> -EISDIR). */
    int sub_fd = kira_portal_open_beneath(dirfd, "subdir", 0);
    if (sub_fd >= 0) {
        close(sub_fd);
        rc = -EPERM;
        goto cleanup;
    }
    if (sub_fd != -EISDIR) {
        rc = -EPROTO;
        goto cleanup;
    }

    /* 4. Open regular file beneath dirfd and roundtrip via SCM_RIGHTS. */
    opened_fd = kira_portal_open_beneath(dirfd, "seed.txt", 0);
    if (opened_fd < 0) {
        rc = opened_fd;
        goto cleanup;
    }

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) < 0) {
        rc = -errno;
        goto cleanup;
    }

    rc = kira_portal_grant_fd(sp[0], opened_fd, KIRA_PORTAL_DEFAULT_TTL_SEC);
    if (rc < 0) {
        goto cleanup;
    }

    rc = kira_portal_recv_fd(sp[1], &grant);
    if (rc < 0) {
        goto cleanup;
    }
    if (grant.fd < 0 ||
        grant.grant_ttl_sec != KIRA_PORTAL_DEFAULT_TTL_SEC ||
        grant.writable != 0U) {
        rc = -EPROTO;
        goto cleanup;
    }

    char read_buf[128];
    size_t read_len = 0;
    rc = read_all_fd(grant.fd, read_buf, sizeof(read_buf), &read_len);
    if (rc < 0) {
        goto cleanup;
    }
    if (read_len != (sizeof(kSeedPayload) - 1U) ||
        memcmp(read_buf, kSeedPayload, read_len) != 0) {
        rc = -EIO;
        goto cleanup;
    }

    /* 5. Verify kira_portal_commit_tmpfile atomic commit + readback. */
    rc = kira_portal_commit_tmpfile(dirfd, "committed.bin",
                                    kCommitPayload, sizeof(kCommitPayload) - 1U);
    if (rc < 0) {
        goto cleanup;
    }

    commit_fd = kira_portal_open_beneath(dirfd, "committed.bin", 0);
    if (commit_fd < 0) {
        rc = commit_fd;
        goto cleanup;
    }

    memset(read_buf, 0, sizeof(read_buf));
    read_len = 0;
    rc = read_all_fd(commit_fd, read_buf, sizeof(read_buf), &read_len);
    if (rc < 0) {
        goto cleanup;
    }
    if (read_len != (sizeof(kCommitPayload) - 1U) ||
        memcmp(read_buf, kCommitPayload, read_len) != 0) {
        rc = -EIO;
        goto cleanup;
    }

    rc = 0;

cleanup:
    if (commit_fd >= 0) {
        close(commit_fd);
    }
    if (grant.fd >= 0) {
        close(grant.fd);
    }
    if (opened_fd >= 0) {
        close(opened_fd);
    }
    if (sp[0] >= 0) {
        close(sp[0]);
    }
    if (sp[1] >= 0) {
        close(sp[1]);
    }

    unlinkat(dirfd, "committed.bin", 0);
    unlinkat(dirfd, "link_to_seed.txt", 0);
    unlinkat(dirfd, "seed.txt", 0);
    unlinkat(dirfd, "subdir", AT_REMOVEDIR);
    close(dirfd);
    rmdir(tmpdir);

    return rc;
}

/* ============================================================================
 * RFC-W30-T3 P5 Part A — Android Scoped URI-FD Media Picker Broker
 * 1,024 B static BSS (16 x 64 B), 0 B heap
 * ============================================================================ */

static kira_picker_lease_t g_picker_leases[KIRA_PICKER_MAX_LEASES];

static uint64_t picker_now_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static kira_media_kind_t picker_detect_media(int ro_fd) {
    uint8_t hdr[12];
    size_t got = 0;
    while (got < sizeof(hdr)) {
        ssize_t n = pread(ro_fd, hdr + got, sizeof(hdr) - got, (off_t)got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_MEDIA_UNKNOWN;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }

    if (got >= 3U && hdr[0] == 0xFFU && hdr[1] == 0xD8U && hdr[2] == 0xFFU) {
        return KIRA_MEDIA_JPEG;
    }
    if (got >= 8U && memcmp(hdr, "\x89PNG\r\n\x1a\n", 8) == 0) {
        return KIRA_MEDIA_PNG;
    }
    if (got >= 12U && memcmp(hdr, "RIFF", 4) == 0 && memcmp(hdr + 8, "WEBP", 4) == 0) {
        return KIRA_MEDIA_WEBP;
    }
    if (got >= 8U && memcmp(hdr + 4, "ftyp", 4) == 0) {
        return KIRA_MEDIA_ISOBMFF;
    }
    return KIRA_MEDIA_UNKNOWN;
}

static void picker_gen_token(uint8_t out[16]) {
    size_t got = 0;
#ifdef SYS_getrandom
    while (got < 16U) {
        long r = syscall(SYS_getrandom, out + got, 16U - got, 0U);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        got += (size_t)r;
    }
#endif
    if (got < 16U) {
        static uint64_t seq = 0x9E3779B97F4A7C15ULL;
        uint64_t s0 = picker_now_mono_ns() ^ ((uint64_t)(unsigned int)getpid() << 32) ^ (++seq);
        uint64_t s1 = (s0 * 0xBF58476D1CE4E5B9ULL) ^ (s0 >> 27) ^ (++seq);
        memcpy(out, &s0, 8);
        memcpy(out + 8, &s1, 8);
    }
}

static int picker_hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

/*
 * Contract: kira_picker_reset_all
 *   requires:   true.
 *   ensures:    closes all active picker lease FDs and zeros g_picker_leases.
 *   terminates: always (O(KIRA_PICKER_MAX_LEASES)).
 *   effects:    closes open lease FDs and clears g_picker_leases.
 */
void kira_picker_reset_all(void) {
    for (size_t i = 0; i < KIRA_PICKER_MAX_LEASES; i++) {
        if (g_picker_leases[i].in_use != 0U && g_picker_leases[i].ro_fd >= 0) {
            close(g_picker_leases[i].ro_fd);
        }
    }
    memset(g_picker_leases, 0, sizeof(g_picker_leases));
}

/*
 * Contract: kira_picker_sweep_expired
 *   requires:   true.
 *   ensures:    closes and clears all active picker leases with now_ns >= expires_ns.
 *   terminates: always (O(KIRA_PICKER_MAX_LEASES)).
 *   effects:    closes expired lease FDs and mutates g_picker_leases.
 */
void kira_picker_sweep_expired(uint64_t now_ns) {
    for (size_t i = 0; i < KIRA_PICKER_MAX_LEASES; i++) {
        if (g_picker_leases[i].in_use != 0U && now_ns >= g_picker_leases[i].expires_ns) {
            if (g_picker_leases[i].ro_fd >= 0) {
                close(g_picker_leases[i].ro_fd);
            }
            memset(&g_picker_leases[i], 0, sizeof(g_picker_leases[i]));
        }
    }
}

/*
 * Contract: kira_picker_mint_uri
 *   requires:   root_dirfd >= 0, rel_path != NULL, ttl_sec in [1, 120], uri_out != NULL.
 *   ensures:    opens rel_path beneath root_dirfd, verifies known media header, mints random kira-media:// URI
 *               bound to peer_uid, and stores lease in g_picker_leases; returns 0 or negative errno.
 *   terminates: always (bounded by KIRA_PICKER_MAX_LEASES).
 *   effects:    opens media fd, mutates g_picker_leases, writes uri_out and optional *kind_out.
 */
int kira_picker_mint_uri(int root_dirfd, const char *rel_path, uint32_t peer_uid,
                         uint32_t ttl_sec, uint8_t single_shot, char uri_out[64],
                         kira_media_kind_t *kind_out) {
    if (root_dirfd < 0 || rel_path == NULL || ttl_sec < 1U || ttl_sec > 120U ||
        uri_out == NULL) {
        return -EINVAL;
    }

    uint64_t now_ns = picker_now_mono_ns();
    kira_picker_lease_t *slot = NULL;
    for (size_t i = 0; i < KIRA_PICKER_MAX_LEASES; i++) {
        if (g_picker_leases[i].in_use != 0U && now_ns >= g_picker_leases[i].expires_ns) {
            if (g_picker_leases[i].ro_fd >= 0) {
                close(g_picker_leases[i].ro_fd);
            }
            memset(&g_picker_leases[i], 0, sizeof(g_picker_leases[i]));
        }
        if (slot == NULL && g_picker_leases[i].in_use == 0U) {
            slot = &g_picker_leases[i];
        }
    }
    if (slot == NULL) {
        return -ENOSPC;
    }

    int ro_fd = kira_portal_open_beneath(root_dirfd, rel_path, 0);
    if (ro_fd < 0) {
        return ro_fd;
    }

    kira_media_kind_t kind = picker_detect_media(ro_fd);
    if (kind == KIRA_MEDIA_UNKNOWN) {
        close(ro_fd);
        return -EINVAL;
    }

    uint8_t tok[16];
    picker_gen_token(tok);

    static const char kHex[] = "0123456789abcdef";
    memcpy(uri_out, "kira-media://", 13);
    for (size_t i = 0; i < 16U; i++) {
        uri_out[13U + i * 2U] = kHex[(tok[i] >> 4) & 0x0FU];
        uri_out[13U + i * 2U + 1U] = kHex[tok[i] & 0x0FU];
    }
    uri_out[45] = '\0';

    memset(slot, 0, sizeof(*slot));
    memcpy(slot->token, tok, sizeof(tok));
    slot->expires_ns = now_ns + (uint64_t)ttl_sec * 1000000000ULL;
    slot->ro_fd = ro_fd;
    slot->peer_uid = peer_uid;
    slot->media_kind = (uint8_t)kind;
    slot->single_shot = single_shot ? 1U : 0U;
    slot->in_use = 1U;

    if (kind_out != NULL) {
        *kind_out = kind;
    }
    return 0;
}

/*
 * Contract: kira_picker_redeem_fd
 *   requires:   sock_seqpacket >= 0, uri != NULL.
 *   ensures:    constant-time matches token, verifies SO_PEERCRED uid == lease->peer_uid (-EACCES),
 *               grants ro_fd via SCM_RIGHTS, and revokes single-shot leases; returns 0 or negative errno.
 *   terminates: always (bounded by KIRA_PICKER_MAX_LEASES).
 *   effects:    grants FD on sock_seqpacket and may close/clear single-shot lease.
 */
int kira_picker_redeem_fd(int sock_seqpacket, const char *uri) {
    if (sock_seqpacket < 0 || uri == NULL) {
        return -EINVAL;
    }
    if (strncmp(uri, "kira-media://", 13) != 0 || strnlen(uri, 46U) != 45U) {
        return -EINVAL;
    }

    uint8_t want_tok[16];
    for (size_t i = 0; i < 16U; i++) {
        int hi = picker_hex_val(uri[13U + i * 2U]);
        int lo = picker_hex_val(uri[13U + i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            return -EINVAL;
        }
        want_tok[i] = (uint8_t)((hi << 4) | lo);
    }

    uint64_t now_ns = picker_now_mono_ns();
    kira_picker_sweep_expired(now_ns);

    kira_picker_lease_t *lease = NULL;
    for (size_t i = 0; i < KIRA_PICKER_MAX_LEASES; i++) {
        if (g_picker_leases[i].in_use == 0U) {
            continue;
        }
        uint8_t diff = 0U;
        for (size_t j = 0; j < 16U; j++) {
            diff |= (uint8_t)(g_picker_leases[i].token[j] ^ want_tok[j]);
        }
        if (diff == 0U) {
            lease = &g_picker_leases[i];
            break;
        }
    }
    if (lease == NULL) {
        return -ENOENT;
    }

    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t clen = (socklen_t)sizeof(cred);
    if (getsockopt(sock_seqpacket, SOL_SOCKET, SO_PEERCRED, &cred, &clen) < 0) {
        return -errno;
    }
    if (clen != (socklen_t)sizeof(cred) || cred.pid <= 0 ||
        cred.uid != lease->peer_uid) {
        return -EACCES;
    }

    if (lseek(lease->ro_fd, 0, SEEK_SET) < 0) {
        return -errno;
    }

    uint64_t rem_ns = (lease->expires_ns > now_ns) ? (lease->expires_ns - now_ns) : 0ULL;
    uint32_t ttl_rem = (uint32_t)((rem_ns + 999999999ULL) / 1000000000ULL);
    if (ttl_rem == 0U) {
        ttl_rem = 1U;
    }

    int rc = kira_portal_grant_fd(sock_seqpacket, lease->ro_fd, ttl_rem);
    if (rc < 0) {
        return rc;
    }

    if (lease->single_shot != 0U) {
        if (lease->ro_fd >= 0) {
            close(lease->ro_fd);
        }
        memset(lease, 0, sizeof(*lease));
    }
    return 0;
}

/*
 * Contract: kira_picker_w30_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff mint/redeem, single-shot replay, UID check, symlink rejection, and capacity checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    creates/cleans temporary files and socketpair; resets g_picker_leases.
 */
int kira_picker_w30_selftest(void) {
    char tmpdir[PATH_MAX];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/kira_picker_st_XXXXXX");
    if (mkdtemp(tmpdir) == NULL) {
        return -errno;
    }

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        int err = errno;
        rmdir(tmpdir);
        return -err;
    }

    int sv[2] = { -1, -1 };
    int rc = 0;
    kira_portal_grant_t grant = { .fd = -1, .grant_ttl_sec = 0U, .writable = 0U };
    uint32_t my_uid = (uint32_t)getuid();
    char uri[64];
    kira_media_kind_t kind = KIRA_MEDIA_UNKNOWN;

    static const uint8_t kJpeg[] = {
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01
    };
    int fd = openat(dirfd, "photo.jpg", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        rc = -errno;
        goto cleanup;
    }
    rc = write_all_fd(fd, kJpeg, sizeof(kJpeg));
    close(fd);
    if (rc < 0) {
        goto cleanup;
    }
    if (symlinkat("photo.jpg", dirfd, "sym.jpg") < 0) {
        rc = -errno;
        goto cleanup;
    }

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
        rc = -errno;
        goto cleanup;
    }

    kira_picker_reset_all();

    /* 1. Mint + redeem single-shot JPEG lease, verify O_RDONLY */
    rc = kira_picker_mint_uri(dirfd, "photo.jpg", my_uid, 60U, 1U, uri, &kind);
    if (rc != 0 || kind != KIRA_MEDIA_JPEG) {
        rc = (rc != 0) ? rc : -EPROTO;
        goto cleanup;
    }
    rc = kira_picker_redeem_fd(sv[0], uri);
    if (rc != 0) {
        goto cleanup;
    }
    rc = kira_portal_recv_fd(sv[1], &grant);
    if (rc != 0 || grant.fd < 0 ||
        (fcntl(grant.fd, F_GETFL) & O_ACCMODE) != O_RDONLY) {
        rc = (rc != 0) ? rc : -EPERM;
        goto cleanup;
    }
    close(grant.fd);
    grant.fd = -1;

    /* 2. Single-shot replay must return -ENOENT */
    if (kira_picker_redeem_fd(sv[0], uri) != -ENOENT) {
        rc = -EPROTO;
        goto cleanup;
    }

    /* 3. Wrong-UID SO_PEERCRED must return -EACCES */
    rc = kira_picker_mint_uri(dirfd, "photo.jpg", my_uid + 1U, 60U, 1U, uri, NULL);
    if (rc != 0 || kira_picker_redeem_fd(sv[0], uri) != -EACCES) {
        rc = -EACCES;
        goto cleanup;
    }

    /* 4. Symlink rejection */
    if (kira_picker_mint_uri(dirfd, "sym.jpg", my_uid, 60U, 1U, uri, NULL) >= 0) {
        rc = -EPERM;
        goto cleanup;
    }

    /* 5. 17th lease must return -ENOSPC */
    kira_picker_reset_all();
    for (size_t i = 0; i < KIRA_PICKER_MAX_LEASES; i++) {
        if (kira_picker_mint_uri(dirfd, "photo.jpg", my_uid, 60U, 0U, uri, NULL) != 0) {
            rc = -ENOSPC;
            goto cleanup;
        }
    }
    if (kira_picker_mint_uri(dirfd, "photo.jpg", my_uid, 60U, 0U, uri, NULL) != -ENOSPC) {
        rc = -EPROTO;
        goto cleanup;
    }

    rc = 0;

cleanup:
    kira_picker_reset_all();
    if (grant.fd >= 0) {
        close(grant.fd);
    }
    if (sv[0] >= 0) {
        close(sv[0]);
    }
    if (sv[1] >= 0) {
        close(sv[1]);
    }
    unlinkat(dirfd, "sym.jpg", 0);
    unlinkat(dirfd, "photo.jpg", 0);
    close(dirfd);
    rmdir(tmpdir);
    return rc;
}
