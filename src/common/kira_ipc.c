/*
 * kira_ipc.c — KiraOS Native AF_UNIX Stream IPC Bus
 * Connects kira-compositor <-> kira-ai <-> kira-run <-> kira-pkg with zero D-Bus bloat.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "kira_ipc.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define KIRA_IPC_DEFAULT_TIMEOUT_MS 2000
#define KIRA_IPC_MAX_MEMFD_BYTES (256u * 1024u * 1024u)

static int64_t monotonic_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int poll_fd_until(int fd, short events, int64_t deadline_ns, int timeout_ms) {
    for (;;) {
        int rem_ms;
        if (timeout_ms == 0) {
            rem_ms = 0;
        } else {
            int64_t now = monotonic_now_ns();
            int64_t diff_ns = deadline_ns - now;
            if (diff_ns <= 0) {
                errno = ETIMEDOUT;
                return -1;
            }
            int64_t ms = (diff_ns + 999999LL) / 1000000LL;
            rem_ms = (ms > (int64_t)INT_MAX) ? INT_MAX : (int)ms;
        }

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;

        int prc = poll(&pfd, 1, rem_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (prc == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if ((pfd.revents & POLLNVAL) != 0) {
            errno = EBADF;
            return -1;
        }
        return 0;
    }
}

static int init_unix_addr(struct sockaddr_un *addr, const char *sock_path) {
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    int n = snprintf(addr->sun_path, sizeof(addr->sun_path), "%s", sock_path);
    if (n < 0 || (size_t)n >= sizeof(addr->sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int connect_ipc_socket_deadline(const char *sock_path, int *out_fd,
                                       int64_t deadline_ns, int timeout_ms) {
    struct sockaddr_un addr;
    if (init_unix_addr(&addr, sock_path) != 0) {
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;

    int rc;
    do {
        rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    } while (rc != 0 && errno == EINTR);

    if (rc != 0) {
        if (errno == EINPROGRESS || errno == EAGAIN) {
            if (poll_fd_until(fd, POLLOUT, deadline_ns, timeout_ms) != 0) {
                int saved_errno = errno;
                close(fd);
                errno = saved_errno;
                return -2;
            }
            int so_err = 0;
            socklen_t so_len = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
                int saved_errno = errno;
                close(fd);
                errno = saved_errno;
                return -2;
            }
            if (so_err != 0) {
                close(fd);
                errno = so_err;
                return -2;
            }
        } else {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -2;
        }
    }

    *out_fd = fd;
    return 0;
}

static int recv_ipc_response(int fd, char *resp, size_t resp_cap,
                             int64_t deadline_ns, int timeout_ms) {
    size_t total = 0;
    int eof_reached = 0;

    while (total + 1 < resp_cap) {
        if (poll_fd_until(fd, POLLIN, deadline_ns, timeout_ms) != 0) {
            int saved_errno = errno;
            resp[total] = '\0';
            errno = saved_errno;
            return -4;
        }
        ssize_t n = recv(fd, resp + total, resp_cap - 1 - total, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            int saved_errno = errno;
            resp[total] = '\0';
            errno = saved_errno;
            return -4;
        }
        if (n == 0) {
            eof_reached = 1;
            break;
        }
        total += (size_t)n;
    }

    /*
     * When the buffer is full (including resp_cap == 1 where total == 0) and
     * EOF has not been observed yet, wait up to the monotonic deadline to
     * distinguish an exact-fit EOF from a truncated response (EMSGSIZE).
     */
    if (!eof_reached && total == resp_cap - 1) {
        for (;;) {
            if (poll_fd_until(fd, POLLIN, deadline_ns, timeout_ms) != 0) {
                int saved_errno = errno;
                resp[total] = '\0';
                errno = saved_errno;
                return -4;
            }
            char extra;
            ssize_t probe = recv(fd, &extra, 1, MSG_DONTWAIT);
            if (probe > 0) {
                resp[total] = '\0';
                errno = EMSGSIZE;
                return -5;
            }
            if (probe == 0) {
                break;
            }
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            int saved_errno = errno;
            resp[total] = '\0';
            errno = saved_errno;
            return -4;
        }
    }

    resp[total] = '\0';
    if (total == 0) {
        errno = ENODATA;
        return -4;
    }
    return 0;
}

int kira_ipc_listen(const char *sock_path) {
    if (!sock_path || !*sock_path) {
        errno = EINVAL;
        return -1;
    }

    struct sockaddr_un addr;
    if (init_unix_addr(&addr, sock_path) != 0) {
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct stat st;
    if (lstat(addr.sun_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            close(fd);
            errno = EEXIST;
            return -1;
        }
        if (unlink(addr.sun_path) != 0) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    } else if (errno != ENOENT) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    /*
     * Avoid process-wide umask() mutation (thread-unsafe) AND avoid any
     * bind()->chmod() TOCTOU window by binding a sibling temporary path,
     * setting mode 0600 + listen(), then atomically publishing via rename().
     */
    struct sockaddr_un tmp_addr;
    memset(&tmp_addr, 0, sizeof(tmp_addr));
    tmp_addr.sun_family = AF_UNIX;
    int tn = snprintf(tmp_addr.sun_path, sizeof(tmp_addr.sun_path), "%s.%lu.tmp",
                      addr.sun_path, (unsigned long)getpid());
    int use_atomic_pub = (tn > 0 && (size_t)tn < sizeof(tmp_addr.sun_path));

    (void)fchmod(fd, 0600);
    if (use_atomic_pub) {
        (void)unlink(tmp_addr.sun_path);
        if (bind(fd, (struct sockaddr *)&tmp_addr, sizeof(tmp_addr)) != 0) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
        if (chmod(tmp_addr.sun_path, 0600) != 0 || listen(fd, 16) != 0 ||
            rename(tmp_addr.sun_path, addr.sun_path) != 0) {
            int saved_errno = errno;
            close(fd);
            (void)unlink(tmp_addr.sun_path);
            errno = saved_errno;
            return -1;
        }
    } else {
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
        if (chmod(addr.sun_path, 0600) != 0 || listen(fd, 16) != 0) {
            int saved_errno = errno;
            close(fd);
            (void)unlink(addr.sun_path);
            errno = saved_errno;
            return -1;
        }
    }
    return fd;
}

int kira_ipc_request_timeout(const char *sock_path, const char *req,
                             char *resp, size_t resp_cap, int timeout_ms) {
    if (resp && resp_cap > 0) {
        resp[0] = '\0';
    }
    if (!sock_path || !*sock_path || !req || !resp || resp_cap == 0 || timeout_ms < 0) {
        errno = EINVAL;
        return -1;
    }

    int64_t deadline_ns = monotonic_now_ns() + (int64_t)timeout_ms * 1000000LL;

    int fd = -1;
    int conn_rc = connect_ipc_socket_deadline(sock_path, &fd, deadline_ns, timeout_ms);
    if (conn_rc != 0) {
        return conn_rc;
    }

    size_t rlen = strlen(req);
    size_t sent = 0;
    while (sent < rlen) {
        if (poll_fd_until(fd, POLLOUT, deadline_ns, timeout_ms) != 0) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -3;
        }
        ssize_t n = send(fd, req + sent, rlen - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -3;
        }
        if (n == 0) {
            close(fd);
            errno = EPIPE;
            return -3;
        }
        sent += (size_t)n;
    }
    (void)shutdown(fd, SHUT_WR);

    int rrc = recv_ipc_response(fd, resp, resp_cap, deadline_ns, timeout_ms);
    int saved_errno = errno;
    close(fd);
    if (rrc != 0) {
        errno = saved_errno;
    }
    return rrc;
}

int kira_ipc_request(const char *sock_path, const char *req, char *resp, size_t resp_cap) {
    return kira_ipc_request_timeout(sock_path, req, resp, resp_cap, KIRA_IPC_DEFAULT_TIMEOUT_MS);
}

static void close_all_cmsg_fds(struct msghdr *msg) {
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            if (cmsg->cmsg_len < CMSG_LEN(0)) {
                continue;
            }
            size_t data_len = (size_t)cmsg->cmsg_len - (size_t)CMSG_LEN(0);
            size_t n_fds = data_len / sizeof(int);
            const unsigned char *data = CMSG_DATA(cmsg);
            for (size_t i = 0; i < n_fds; i++) {
                int fd = -1;
                memcpy(&fd, data + i * sizeof(int), sizeof(int));
                if (fd >= 0) {
                    close(fd);
                }
            }
        }
    }
}

static int send_fd_internal(int sock_fd, int fd_to_send, const void *payload,
                            size_t payload_len, int has_deadline,
                            int64_t deadline_ns, int timeout_ms) {
    /* Linux AF_UNIX requires at least 1 byte of payload data to transmit ancillary data */
    if (sock_fd < 0 || fd_to_send < 0 || !payload || payload_len == 0) {
        errno = EINVAL;
        return -EINVAL;
    }

    struct iovec iov;
    iov.iov_base = (void *)(uintptr_t)payload;
    iov.iov_len = payload_len;

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf;
    memset(&cmsg_buf, 0, sizeof(cmsg_buf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) {
        errno = EINVAL;
        return -EINVAL;
    }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    int send_flags = has_deadline ? (MSG_NOSIGNAL | MSG_DONTWAIT) : MSG_NOSIGNAL;
    ssize_t n;
    for (;;) {
        if (has_deadline && poll_fd_until(sock_fd, POLLOUT, deadline_ns, timeout_ms) != 0) {
            return -errno;
        }
        n = sendmsg(sock_fd, &msg, send_flags);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (has_deadline && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return -errno;
        }
        break;
    }
    if (n == 0) {
        errno = EPIPE;
        return -EPIPE;
    }

    /* Send any remaining payload bytes without re-attaching SCM_RIGHTS */
    size_t sent = (size_t)n;
    const unsigned char *p = (const unsigned char *)payload;
    while (sent < payload_len) {
        if (has_deadline && poll_fd_until(sock_fd, POLLOUT, deadline_ns, timeout_ms) != 0) {
            return -errno;
        }
        ssize_t w = send(sock_fd, p + sent, payload_len - sent, send_flags);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (has_deadline && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return -errno;
        }
        if (w == 0) {
            errno = EPIPE;
            return -EPIPE;
        }
        sent += (size_t)w;
    }
    return 0;
}

int kira_ipc_send_fd(int sock_fd, int fd_to_send, const void *payload, size_t payload_len) {
    return send_fd_internal(sock_fd, fd_to_send, payload, payload_len, 0, 0, 0);
}

int kira_ipc_recv_fd(int sock_fd, int *out_fd, void *payload, size_t payload_cap, size_t *out_len) {
    if (out_fd) {
        *out_fd = -1;
    }
    if (out_len) {
        *out_len = 0;
    }
    if (sock_fd < 0 || !out_fd || !payload || payload_cap == 0) {
        errno = EINVAL;
        return -EINVAL;
    }

    struct iovec iov;
    iov.iov_base = payload;
    iov.iov_len = payload_cap;

    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cmsg_buf;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;

    ssize_t n;
    do {
        memset(&cmsg_buf, 0, sizeof(cmsg_buf));
        msg.msg_controllen = sizeof(cmsg_buf.buf);
        msg.msg_flags = 0;
        n = recvmsg(sock_fd, &msg, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return -errno;
    }
    if (n == 0) {
        close_all_cmsg_fds(&msg);
        errno = ECONNRESET;
        return -ECONNRESET;
    }

    if ((msg.msg_flags & MSG_CTRUNC) != 0 || (msg.msg_flags & MSG_TRUNC) != 0) {
        close_all_cmsg_fds(&msg);
        errno = EMSGSIZE;
        return -EMSGSIZE;
    }

    int received_fd = -1;
    size_t fd_count = 0;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            if (cmsg->cmsg_len < CMSG_LEN(0)) {
                continue;
            }
            size_t data_len = (size_t)cmsg->cmsg_len - (size_t)CMSG_LEN(0);
            size_t n_fds = data_len / sizeof(int);
            const unsigned char *data = CMSG_DATA(cmsg);
            for (size_t i = 0; i < n_fds; i++) {
                int fd = -1;
                memcpy(&fd, data + i * sizeof(int), sizeof(int));
                if (fd_count == 0) {
                    received_fd = fd;
                } else if (fd >= 0) {
                    close(fd);
                }
                fd_count++;
            }
        }
    }

    if (fd_count != 1 || received_fd < 0) {
        if (received_fd >= 0) {
            close(received_fd);
        }
        int err = (fd_count > 1) ? EMSGSIZE : ENOMSG;
        errno = err;
        return -err;
    }

    *out_fd = received_fd;
    if (out_len) {
        *out_len = (size_t)n;
    }
    return 0;
}

int kira_ipc_recv_fd_exact(int sock_fd, void *buf, size_t len, int *out_fd, int timeout_ms) {
    if (out_fd) {
        *out_fd = -1;
    }
    if (sock_fd < 0 || !buf || len == 0 || !out_fd || timeout_ms < 0) {
        errno = EINVAL;
        return -EINVAL;
    }

    int64_t deadline_ns = monotonic_now_ns() + (int64_t)timeout_ms * 1000000LL;
    unsigned char *dst = (unsigned char *)buf;
    size_t total = 0;
    int received_fd = -1;
    size_t fd_count = 0;

    while (total < len) {
        if (poll_fd_until(sock_fd, POLLIN, deadline_ns, timeout_ms) != 0) {
            int saved_errno = errno;
            if (received_fd >= 0) {
                close(received_fd);
            }
            errno = saved_errno;
            return -saved_errno;
        }

        struct iovec iov;
        iov.iov_base = dst + total;
        iov.iov_len = len - total;

        union {
            char buf[CMSG_SPACE(sizeof(int) * 4)];
            struct cmsghdr align;
        } cmsg_buf;

        struct msghdr msg;
        ssize_t n;
        do {
            memset(&cmsg_buf, 0, sizeof(cmsg_buf));
            memset(&msg, 0, sizeof(msg));
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.buf;
            msg.msg_controllen = sizeof(cmsg_buf.buf);
            msg.msg_flags = 0;
            n = recvmsg(sock_fd, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);

        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            int saved_errno = errno;
            if (received_fd >= 0) {
                close(received_fd);
            }
            errno = saved_errno;
            return -saved_errno;
        }
        if (n == 0) {
            close_all_cmsg_fds(&msg);
            if (received_fd >= 0) {
                close(received_fd);
            }
            errno = ECONNRESET;
            return -ECONNRESET;
        }
        if ((msg.msg_flags & MSG_CTRUNC) != 0 || (msg.msg_flags & MSG_TRUNC) != 0) {
            close_all_cmsg_fds(&msg);
            if (received_fd >= 0) {
                close(received_fd);
            }
            errno = EMSGSIZE;
            return -EMSGSIZE;
        }

        for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
             cmsg != NULL;
             cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
                if (cmsg->cmsg_len < CMSG_LEN(0)) {
                    continue;
                }
                size_t data_len = (size_t)cmsg->cmsg_len - (size_t)CMSG_LEN(0);
                size_t n_fds = data_len / sizeof(int);
                const unsigned char *data = CMSG_DATA(cmsg);
                for (size_t i = 0; i < n_fds; i++) {
                    int fd = -1;
                    memcpy(&fd, data + i * sizeof(int), sizeof(int));
                    if (fd_count == 0) {
                        received_fd = fd;
                    } else if (fd >= 0) {
                        close(fd);
                    }
                    fd_count++;
                }
            }
        }

        if (fd_count > 1) {
            if (received_fd >= 0) {
                close(received_fd);
            }
            errno = EMSGSIZE;
            return -EMSGSIZE;
        }

        total += (size_t)n;
    }

    if (fd_count != 1 || received_fd < 0) {
        if (received_fd >= 0) {
            close(received_fd);
        }
        int err = (fd_count > 1) ? EMSGSIZE : ENOMSG;
        errno = err;
        return -err;
    }

    *out_fd = received_fd;
    return 0;
}

int kira_ipc_request_fd(const char *sock_path, int fd_to_send, const char *req,
                        char *resp, size_t resp_cap) {
    if (resp && resp_cap > 0) {
        resp[0] = '\0';
    }
    if (!sock_path || !*sock_path || fd_to_send < 0 || !req || !*req || !resp || resp_cap == 0) {
        errno = EINVAL;
        return -1;
    }

    int64_t deadline_ns = monotonic_now_ns() + (int64_t)KIRA_IPC_DEFAULT_TIMEOUT_MS * 1000000LL;

    int fd = -1;
    int conn_rc = connect_ipc_socket_deadline(sock_path, &fd, deadline_ns, KIRA_IPC_DEFAULT_TIMEOUT_MS);
    if (conn_rc != 0) {
        return conn_rc;
    }

    size_t rlen = strlen(req);
    int send_rc = send_fd_internal(fd, fd_to_send, req, rlen, 1, deadline_ns, KIRA_IPC_DEFAULT_TIMEOUT_MS);
    if (send_rc != 0) {
        int saved_errno = (send_rc < 0) ? -send_rc : errno;
        close(fd);
        errno = saved_errno;
        return -3;
    }
    (void)shutdown(fd, SHUT_WR);

    int rrc = recv_ipc_response(fd, resp, resp_cap, deadline_ns, KIRA_IPC_DEFAULT_TIMEOUT_MS);
    int saved_errno = errno;
    close(fd);
    if (rrc != 0) {
        errno = saved_errno;
    }
    return rrc;
}
#define KIRA_IPC_REQUIRED_SEALS (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)

void kira_ipc_peer_quota_init(kira_ipc_peer_quota_t *q, uint32_t uid, uint32_t pid,
                              uint16_t max_fds, size_t max_bytes) {
    if (!q) {
        return;
    }
    q->uid = uid;
    q->pid = pid;
    q->max_fds = max_fds;
    q->cur_fds = 0;
    q->max_bytes = max_bytes;
    q->cur_bytes = 0;
}

static int quota_check_available(const kira_ipc_peer_quota_t *q, size_t len) {
    if (!q) {
        return 0;
    }
    if (q->cur_fds >= q->max_fds) {
        errno = EDQUOT;
        return -EDQUOT;
    }
    if (len > q->max_bytes || q->cur_bytes > q->max_bytes - len) {
        errno = EDQUOT;
        return -EDQUOT;
    }
    return 0;
}

int kira_ipc_send_sealed_memfd(int sock_fd, const void *buf, size_t len,
                               kira_ipc_peer_quota_t *q) {
    if (sock_fd < 0 || !buf || len == 0) {
        errno = EINVAL;
        return -EINVAL;
    }
    if (len > KIRA_IPC_MAX_MEMFD_BYTES) {
        errno = EFBIG;
        return -EFBIG;
    }

    int qrc = quota_check_available(q, len);
    if (qrc != 0) {
        return qrc;
    }

    int mfd = memfd_create("kira_ipc", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd < 0) {
        return -errno;
    }

    const unsigned char *p = (const unsigned char *)buf;
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(mfd, p + written, len - written);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            int saved = errno;
            close(mfd);
            errno = saved;
            return -saved;
        }
        if (w == 0) {
            close(mfd);
            errno = EIO;
            return -EIO;
        }
        written += (size_t)w;
    }

    if (fcntl(mfd, F_ADD_SEALS, KIRA_IPC_REQUIRED_SEALS) != 0) {
        int saved = errno;
        close(mfd);
        errno = saved;
        return -saved;
    }

    uint64_t hdr_len = (uint64_t)len;
    int src = kira_ipc_send_fd(sock_fd, mfd, &hdr_len, sizeof(hdr_len));
    int saved = (src < 0) ? -src : 0;
    close(mfd);
    if (src != 0) {
        errno = saved;
        return src;
    }

    if (q) {
        q->cur_fds++;
        q->cur_bytes += len;
    }
    return 0;
}

int kira_ipc_recv_sealed_memfd(int sock_fd, void **out_ro_map, size_t *out_len,
                               kira_ipc_peer_quota_t *q) {
    if (out_ro_map) {
        *out_ro_map = NULL;
    }
    if (out_len) {
        *out_len = 0;
    }
    if (sock_fd < 0 || !out_ro_map || !out_len) {
        errno = EINVAL;
        return -EINVAL;
    }

    if (q) {
        struct ucred cred;
        socklen_t cred_len = sizeof(cred);
        if (getsockopt(sock_fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
            return -errno;
        }
        if (cred_len != sizeof(cred) ||
            q->uid != (uint32_t)cred.uid ||
            (q->pid != 0 && q->pid != (uint32_t)cred.pid)) {
            errno = EPERM;
            return -EPERM;
        }
    }

    int fd = -1;
    unsigned char hdr[64];
    size_t hdr_len = 0;
    int rrc = kira_ipc_recv_fd(sock_fd, &fd, hdr, sizeof(hdr), &hdr_len);
    if (rrc != 0) {
        return rrc;
    }

    int seals = fcntl(fd, F_GET_SEALS);
    if (seals < 0) {
        int saved = errno;
        close(fd);
        int err = (saved == EINVAL) ? EPERM : saved;
        errno = err;
        return -err;
    }
    if ((seals & KIRA_IPC_REQUIRED_SEALS) != KIRA_IPC_REQUIRED_SEALS) {
        close(fd);
        errno = EPERM;
        return -EPERM;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -saved;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        errno = EINVAL;
        return -EINVAL;
    }
    if ((uint64_t)st.st_size > (uint64_t)KIRA_IPC_MAX_MEMFD_BYTES) {
        close(fd);
        errno = EFBIG;
        return -EFBIG;
    }

    size_t file_len = (size_t)st.st_size;
    int qrc = quota_check_available(q, file_len);
    if (qrc != 0) {
        close(fd);
        errno = EDQUOT;
        return -EDQUOT;
    }

    void *map = mmap(NULL, file_len, PROT_READ, MAP_SHARED, fd, 0);
    int saved = errno;
    close(fd);
    if (map == MAP_FAILED) {
        errno = saved;
        return -saved;
    }

    if (q) {
        q->cur_fds++;
        q->cur_bytes += file_len;
    }
    *out_ro_map = map;
    *out_len = file_len;
    return 0;
}

void kira_ipc_unmap_sealed_memfd(void *map, size_t len, kira_ipc_peer_quota_t *q) {
    if (!map || map == MAP_FAILED || len == 0) {
        return;
    }
    (void)munmap(map, len);
    if (q) {
        if (q->cur_fds > 0) {
            q->cur_fds--;
        }
        if (q->cur_bytes >= len) {
            q->cur_bytes -= len;
        } else {
            q->cur_bytes = 0;
        }
    }
}

/* ============================================================================
 * N31 KiraFastLPC — sealed memfd + eventfd shared ring IPC (RFC-W26-T1)
 * ============================================================================ */
#include <sys/eventfd.h>

#define KIRA_FASTLPC_RING_SEALS (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)

typedef struct {
    uint32_t magic;
    uint32_t len;
    uint32_t crc32c;
} kira_fastlpc_hdr_t;

static uint32_t fastlpc_crc32c(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            if ((crc & 1u) != 0u) {
                crc = (crc >> 1) ^ 0x82F63B78u;
            } else {
                crc >>= 1;
            }
        }
    }
    return ~crc;
}

static uint32_t fastlpc_ring_used_snapshot(uint32_t head, uint32_t tail, size_t cap) {
    if (head >= tail) {
        return head - tail;
    }
    return (uint32_t)cap - tail + head;
}

static void fastlpc_ring_write_bytes(uint8_t *buf, size_t cap, uint32_t pos,
                                     const void *src, size_t len) {
    if (len == 0) {
        return;
    }
    const uint8_t *s = (const uint8_t *)src;
    size_t first = cap - (size_t)pos;
    if (first > len) {
        first = len;
    }
    memcpy(buf + pos, s, first);
    if (len > first) {
        memcpy(buf, s + first, len - first);
    }
}

static void fastlpc_ring_read_bytes(const uint8_t *buf, size_t cap, uint32_t pos,
                                    void *dst, size_t len) {
    if (len == 0) {
        return;
    }
    uint8_t *d = (uint8_t *)dst;
    size_t first = cap - (size_t)pos;
    if (first > len) {
        first = len;
    }
    memcpy(d, buf + pos, first);
    if (len > first) {
        memcpy(d + first, buf, len - first);
    }
}

int kira_fastlpc_init(kira_fastlpc_ring_t *ring, size_t cap) {
    if (!ring || cap <= sizeof(kira_fastlpc_hdr_t) || cap > (size_t)INT32_MAX) {
        errno = EINVAL;
        return -EINVAL;
    }

    ring->memfd = -1;
    ring->evtfd = -1;
    ring->map = NULL;
    ring->cap = 0;
    ring->head = 0;
    ring->tail = 0;

    int mfd = memfd_create("kira-fastlpc", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd < 0) {
        return -errno;
    }

    if (ftruncate(mfd, (off_t)cap) != 0) {
        int saved = errno;
        close(mfd);
        errno = saved;
        return -saved;
    }

    void *map = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (map == MAP_FAILED) {
        int saved = errno;
        close(mfd);
        errno = saved;
        return -saved;
    }

    if (fcntl(mfd, F_ADD_SEALS, KIRA_FASTLPC_RING_SEALS) != 0) {
        int saved = errno;
        (void)munmap(map, cap);
        close(mfd);
        errno = saved;
        return -saved;
    }

    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) {
        int saved = errno;
        (void)munmap(map, cap);
        close(mfd);
        errno = saved;
        return -saved;
    }

    ring->memfd = mfd;
    ring->evtfd = efd;
    ring->map = map;
    ring->cap = cap;
    ring->head = 0;
    ring->tail = 0;
    return 0;
}

int kira_fastlpc_send(kira_fastlpc_ring_t *ring, const void *payload, size_t len) {
    if (!ring || !ring->map || ring->cap <= sizeof(kira_fastlpc_hdr_t) ||
        ring->memfd < 0 || ring->evtfd < 0) {
        errno = EINVAL;
        return -EINVAL;
    }
    if (len > KIRA_FASTLPC_MAX_MSG) {
        errno = EMSGSIZE;
        return -EMSGSIZE;
    }
    if (len > 0 && !payload) {
        errno = EINVAL;
        return -EINVAL;
    }
    uint32_t head = __atomic_load_n(&ring->head, __ATOMIC_ACQUIRE);
    uint32_t tail = __atomic_load_n(&ring->tail, __ATOMIC_ACQUIRE);
    if ((size_t)head >= ring->cap || (size_t)tail >= ring->cap) {
        errno = EINVAL;
        return -EINVAL;
    }

    uint32_t used = fastlpc_ring_used_snapshot(head, tail, ring->cap);
    size_t free_bytes = (ring->cap - 1u) - (size_t)used;
    size_t frame_len = sizeof(kira_fastlpc_hdr_t) + len;
    if (frame_len > free_bytes) {
        errno = EAGAIN;
        return -EAGAIN;
    }

    kira_fastlpc_hdr_t hdr;
    hdr.magic = KIRA_FASTLPC_MAGIC;
    hdr.len = (uint32_t)len;
    hdr.crc32c = fastlpc_crc32c(payload, len);

    uint8_t *buf = (uint8_t *)ring->map;
    uint32_t pos = head;
    fastlpc_ring_write_bytes(buf, ring->cap, pos, &hdr, sizeof(hdr));
    pos = (uint32_t)(((size_t)pos + sizeof(hdr)) % ring->cap);
    if (len > 0) {
        fastlpc_ring_write_bytes(buf, ring->cap, pos, payload, len);
        pos = (uint32_t)(((size_t)pos + len) % ring->cap);
    }

    __atomic_store_n(&ring->head, pos, __ATOMIC_RELEASE);

    uint64_t inc = 1u;
    ssize_t w;
    do {
        w = write(ring->evtfd, &inc, sizeof(inc));
    } while (w < 0 && errno == EINTR);
    if (w < 0 && errno != EAGAIN) {
        return -errno;
    }
    return 0;
}

int kira_fastlpc_recv(kira_fastlpc_ring_t *ring, void *out_buf, size_t out_cap, size_t *out_len) {
    if (out_len) {
        *out_len = 0;
    }
    if (!ring || !ring->map || ring->cap <= sizeof(kira_fastlpc_hdr_t) ||
        ring->memfd < 0 || ring->evtfd < 0 || !out_len) {
        errno = EINVAL;
        return -EINVAL;
    }
    if (out_cap > 0 && !out_buf) {
        errno = EINVAL;
        return -EINVAL;
    }
    uint32_t head = __atomic_load_n(&ring->head, __ATOMIC_ACQUIRE);
    uint32_t tail = __atomic_load_n(&ring->tail, __ATOMIC_ACQUIRE);
    if ((size_t)head >= ring->cap || (size_t)tail >= ring->cap) {
        errno = EINVAL;
        return -EINVAL;
    }

    uint32_t used = fastlpc_ring_used_snapshot(head, tail, ring->cap);
    if (used == 0) {
        errno = EAGAIN;
        return -EAGAIN;
    }
    if (used < sizeof(kira_fastlpc_hdr_t)) {
        errno = EBADMSG;
        return -EBADMSG;
    }

    const uint8_t *buf = (const uint8_t *)ring->map;
    uint32_t pos = tail;

    /* Copy header into private stack storage before validating */
    kira_fastlpc_hdr_t hdr;
    fastlpc_ring_read_bytes(buf, ring->cap, pos, &hdr, sizeof(hdr));

    if (hdr.magic != KIRA_FASTLPC_MAGIC) {
        errno = EBADMSG;
        return -EBADMSG;
    }
    if (hdr.len > KIRA_FASTLPC_MAX_MSG ||
        (size_t)hdr.len > (size_t)used - sizeof(hdr)) {
        errno = EBADMSG;
        return -EBADMSG;
    }
    if ((size_t)hdr.len > out_cap) {
        errno = EMSGSIZE;
        return -EMSGSIZE;
    }

    /* Copy payload into caller's private buffer before CRC32C verification */
    uint32_t payload_pos = (uint32_t)(((size_t)pos + sizeof(hdr)) % ring->cap);
    if (hdr.len > 0) {
        fastlpc_ring_read_bytes(buf, ring->cap, payload_pos, out_buf, (size_t)hdr.len);
    }

    uint32_t calc_crc = fastlpc_crc32c(out_buf, (size_t)hdr.len);
    if (calc_crc != hdr.crc32c) {
        if (hdr.len > 0) {
            memset(out_buf, 0, (size_t)hdr.len);
        }
        errno = EBADMSG;
        return -EBADMSG;
    }

    uint32_t new_tail = (uint32_t)(((size_t)payload_pos + (size_t)hdr.len) % ring->cap);
    __atomic_store_n(&ring->tail, new_tail, __ATOMIC_RELEASE);
    if (new_tail == __atomic_load_n(&ring->head, __ATOMIC_ACQUIRE)) {
        uint64_t cnt = 0;
        ssize_t r;
        do {
            r = read(ring->evtfd, &cnt, sizeof(cnt));
        } while (r < 0 && errno == EINTR);
        (void)r;
    }

    *out_len = (size_t)hdr.len;
    return 0;
}

void kira_fastlpc_close(kira_fastlpc_ring_t *ring) {
    if (!ring) {
        return;
    }
    if (ring->map && ring->map != MAP_FAILED && ring->cap > 0) {
        (void)munmap(ring->map, ring->cap);
    }
    if (ring->memfd >= 0) {
        close(ring->memfd);
    }
    if (ring->evtfd >= 0) {
        close(ring->evtfd);
    }
    ring->memfd = -1;
    ring->evtfd = -1;
    ring->map = NULL;
    ring->cap = 0;
    ring->head = 0;
    ring->tail = 0;
}

/* N213 AF_UNIX SOCK_SEQPACKET listener + N223 thin 8-slot send-once reply port */
int kira_ipc_listen_seqpacket(const char *sock_path, int backlog) {
    if (!sock_path || !*sock_path) { errno = EINVAL; return -EINVAL; }
    struct sockaddr_un addr;
    if (init_unix_addr(&addr, sock_path) != 0) return -errno;
    struct stat st;
    if (lstat(addr.sun_path, &st) == 0) {
        if (S_ISLNK(st.st_mode)) { errno = ELOOP; return -ELOOP; }
        if (!S_ISSOCK(st.st_mode)) { errno = EEXIST; return -EEXIST; }
        if (unlink(addr.sun_path) != 0) return -errno;
    } else if (errno != ENOENT) return -errno;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un tmp_addr;
    memset(&tmp_addr, 0, sizeof(tmp_addr));
    tmp_addr.sun_family = AF_UNIX;
    int tn = snprintf(tmp_addr.sun_path, sizeof(tmp_addr.sun_path), "%s.%lu.tmp",
                      addr.sun_path, (unsigned long)getpid());
    int use_atomic_pub = (tn > 0 && (size_t)tn < sizeof(tmp_addr.sun_path));
    int eff_backlog = backlog > 0 ? backlog : 16;
    (void)fchmod(fd, 0600);
    if (use_atomic_pub) {
        struct stat tmp_st;
        if (lstat(tmp_addr.sun_path, &tmp_st) == 0) {
            if (S_ISLNK(tmp_st.st_mode) || !S_ISSOCK(tmp_st.st_mode)) {
                close(fd); errno = EEXIST; return -EEXIST;
            }
            (void)unlink(tmp_addr.sun_path);
        }
        if (bind(fd, (struct sockaddr *)&tmp_addr, sizeof(tmp_addr)) != 0) {
            int e = errno; close(fd); errno = e; return -e;
        }
        if (chmod(tmp_addr.sun_path, 0600) != 0 || listen(fd, eff_backlog) != 0 ||
            rename(tmp_addr.sun_path, addr.sun_path) != 0) {
            int e = errno; close(fd); (void)unlink(tmp_addr.sun_path); errno = e; return -e;
        }
    } else {
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            int e = errno; close(fd); errno = e; return -e;
        }
        if (chmod(addr.sun_path, 0600) != 0 || listen(fd, eff_backlog) != 0) {
            int e = errno; close(fd); (void)unlink(addr.sun_path); errno = e; return -e;
        }
    }
    return fd;
}

int kira_ipc_sendonce_mint(kira_ipc_sendonce_table_t *tbl, int reply_fd, kira_ipc_sendonce_cap_t *out_cap) {
    if (!tbl || !out_cap || reply_fd < 0) { errno = EINVAL; return -EINVAL; }
    for (uint8_t i = 0; i < KIRA_IPC_SENDONCE_SLOTS; i++) {
        if (!tbl->slots[i].active) {
            uint32_t gen = ++tbl->next_gen;
            if (gen == 0u) gen = ++tbl->next_gen;
            uint32_t nonce = 0u;
#if defined(__linux__) && defined(SYS_getrandom)
            long gr = syscall(SYS_getrandom, &nonce, sizeof(nonce), 1U /* GRND_NONBLOCK */);
            if (gr != (long)sizeof(nonce))
#endif
            {
                nonce = (gen * 2654435761u) ^ (uint32_t)(monotonic_now_ns() & 0xFFFFFFFFu) ^ (uint32_t)reply_fd;
            }
            if (nonce == 0u) nonce = 1u;
            tbl->slots[i] = (kira_ipc_sendonce_slot_t){ .reply_fd = reply_fd, .gen = gen, .nonce = nonce, .active = 1u };
            *out_cap = (kira_ipc_sendonce_cap_t){ .slot = i, .gen = gen, .nonce = nonce };
            return 0;
        }
    }
    errno = ENOSPC; return -ENOSPC;
}

int kira_ipc_sendonce_consume(kira_ipc_sendonce_table_t *tbl, const kira_ipc_sendonce_cap_t *cap, int *out_reply_fd) {
    if (out_reply_fd) *out_reply_fd = -1;
    if (!tbl || !cap || !out_reply_fd || cap->slot >= KIRA_IPC_SENDONCE_SLOTS) { errno = EINVAL; return -EINVAL; }
    kira_ipc_sendonce_slot_t *s = &tbl->slots[cap->slot];
    if (!s->active) { int e = (s->gen != 0u && cap->gen <= s->gen) ? ESTALE : ENOENT; errno = e; return -e; }
    if (s->gen != cap->gen || s->nonce != cap->nonce) { errno = ESTALE; return -ESTALE; }
    *out_reply_fd = s->reply_fd;
    s->reply_fd = -1; s->active = 0u; s->nonce = 0u;
    return 0;
}

int kira_ipc_sendonce_dead_name(kira_ipc_sendonce_table_t *tbl, const kira_ipc_sendonce_cap_t *cap) {
    if (!tbl) { errno = EINVAL; return -EINVAL; }
    if (!cap) {
        int cleaned = 0;
        for (uint8_t i = 0; i < KIRA_IPC_SENDONCE_SLOTS; i++) {
            kira_ipc_sendonce_slot_t *s = &tbl->slots[i];
            if (s->active) {
                if (s->reply_fd >= 0) close(s->reply_fd);
                s->reply_fd = -1; s->active = 0u; s->nonce = 0u; cleaned++;
            }
        }
        return cleaned;
    }
    if (cap->slot >= KIRA_IPC_SENDONCE_SLOTS) { errno = EINVAL; return -EINVAL; }
    kira_ipc_sendonce_slot_t *s = &tbl->slots[cap->slot];
    if (!s->active) { errno = ENOENT; return -ENOENT; }
    if (s->gen != cap->gen || s->nonce != cap->nonce) { errno = ESTALE; return -ESTALE; }
    if (s->reply_fd >= 0) close(s->reply_fd);
    s->reply_fd = -1; s->active = 0u; s->nonce = 0u;
    return 0;
}

int kira_ipc_w48_selftest(void) {
    char sp[64], sym[64], buf[16];
    snprintf(sp, sizeof(sp), "/tmp/kira_w48_%lu.sock", (unsigned long)getpid());
    snprintf(sym, sizeof(sym), "/tmp/kira_w48_%lu.sym", (unsigned long)getpid());
    (void)unlink(sp); (void)unlink(sym);
    int rc = -1, lfd = -1, cfd = -1, sfd = -1, out_fd = -1;
    if (symlink(sp, sym) == 0 && kira_ipc_listen_seqpacket(sym, 4) != -ELOOP) goto out;
    (void)unlink(sym);
    if ((lfd = kira_ipc_listen_seqpacket(sp, 4)) < 0) goto out;
    struct sockaddr_un addr;
    if (init_unix_addr(&addr, sp) != 0) goto out;
    cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (cfd < 0 || connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) goto out;
    sfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
    if (sfd < 0 || send(cfd, "PING", 4, MSG_NOSIGNAL) != 4 || recv(sfd, buf, sizeof(buf), 0) != 4 || memcmp(buf, "PING", 4) != 0) goto out;
    if (send(sfd, "PONG", 4, MSG_NOSIGNAL) != 4 || recv(cfd, buf, sizeof(buf), 0) != 4 || memcmp(buf, "PONG", 4) != 0) goto out;
    kira_ipc_sendonce_table_t tbl = {0};
    kira_ipc_sendonce_cap_t c1, c2, bad;
    if (kira_ipc_sendonce_mint(&tbl, sfd, &c1) != 0 || kira_ipc_sendonce_consume(&tbl, &c1, &out_fd) != 0 || out_fd != sfd) goto out;
    if (kira_ipc_sendonce_consume(&tbl, &c1, &out_fd) != -ESTALE || kira_ipc_sendonce_mint(&tbl, cfd, &c2) != 0) goto out;
    bad = c2; bad.nonce ^= 1u;
    if (kira_ipc_sendonce_consume(&tbl, &bad, &out_fd) != -ESTALE || kira_ipc_sendonce_dead_name(&tbl, &c2) != 0) goto out;
    cfd = -1;
    if (kira_ipc_sendonce_consume(&tbl, &c2, &out_fd) != -ESTALE) goto out;
    rc = 0;
out:
    if (sfd >= 0) close(sfd);
    if (cfd >= 0) close(cfd);
    if (lfd >= 0) close(lfd);
    (void)unlink(sp); (void)unlink(sym);
    return rc;
}
