/*
 * test_team1_wave4_audit_closure.c — KiraOS v0.1.0-alpha Team 1 Wave 4
 * Security Audit Closure End-to-End Integration Test
 *
 * Verifies Wave 4 security closures end-to-end across kira-init, kira-pkg,
 * kira-ctl, and kira-run using relative ./build/ binaries and an isolated
 * workspace under build/kira_t1w4_XXXXXX (cleaned up on exit):
 *   Suite 1 (kira-init):
 *     - --supervise <sock> --spawn-http notaport exits non-zero.
 *     - Live --supervise <sock> creates AF_UNIX socket with mode 0600
 *       ((st.st_mode & 0777) == 0600), rejects embedded NUL IPC payload,
 *       and cleanly stops via "stop" command (exit 0 + socket unlinked).
 *   Suite 2 (kira-pkg):
 *     - keygen <tmp>/keys creates 0700 directory and 0600 kira.key.
 *     - Re-running keygen <tmp>/keys exits non-zero (O_EXCL protection).
 *     - info <bundle> --json contains "pubkey_pinned" and "pubkey".
 *     - gc <store> acquires/uses store lock cleanly without failing.
 *   Suite 3 (kira-ctl):
 *     - serve-http on an ephemeral loopback port rejects foreign
 *       Host: evil.example with HTTP 400, rejects embedded NUL request
 *       with HTTP 400, accepts valid Host: 127.0.0.1:<port> with HTTP 200
 *       on /api/health, and exits cleanly on SIGTERM.
 *     - pkg-status <store> --json contains "truncated".
 *   Suite 4 (kira-run):
 *     - --mem-mb 256 --cpu-sec 5 --exec ./build/kira-ai --query version
 *       exits 0 cleanly.
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_INIT_BIN        "./build/kira-init"
#define KIRA_PKG_BIN         "./build/kira-pkg"
#define KIRA_CTL_BIN         "./build/kira-ctl"
#define KIRA_RUN_BIN         "./build/kira-run"
#define KIRA_AI_BIN          "./build/kira-ai"

#define STARTUP_WAIT_MS      4000LL
#define SHUTDOWN_WAIT_MS     4000LL
#define CMD_TIMEOUT_MS       5000LL
#define POLL_INTERVAL_MS     20L
#define SOCK_IO_TIMEOUT_SEC  3
#define CMD_OUT_CAP          65536U
#define HTTP_RESP_CAP        65536U

static int g_checks_run = 0;
static int g_checks_failed = 0;

static void record_check(bool ok, const char *func, int line, const char *detail) {
    g_checks_run++;
    if (!ok) {
        g_checks_failed++;
        fprintf(stderr, "FAIL [%s:%d]: %s\n", func, line, detail);
    }
}

#define CHECK(cond, msg) record_check((cond), __func__, __LINE__, (msg))

static long long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* continue remaining sleep */
    }
}

static bool join_path(char *dst, size_t cap, const char *dir, const char *name) {
    if (!dst || cap == 0U || !dir || !name) {
        return false;
    }
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap;
}

static bool write_bytes_file(const char *path, const void *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return false;
    }
    bool ok = (len == 0U || fwrite(data, 1U, len, fp) == len);
    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok;
}

static int rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }

    DIR *dir = opendir(path);
    if (!dir) {
        return -1;
    }

    int rc = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[PATH_MAX];
        if (!join_path(child, sizeof(child), path, ent->d_name)) {
            rc = -1;
            continue;
        }
        if (rm_rf(child) != 0) {
            rc = -1;
        }
    }
    closedir(dir);

    if (rmdir(path) != 0) {
        rc = -1;
    }
    return rc;
}

static bool is_unix_socket_present(const char *path) {
    struct stat st;
    return (path != NULL && lstat(path, &st) == 0 && S_ISSOCK(st.st_mode));
}

static bool send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0U;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static int run_command_capture(const char *const argv[],
                               char *out_buf,
                               size_t out_cap,
                               int *exit_code_out) {
    if (!argv || !argv[0] || !out_buf || out_cap == 0U || !exit_code_out) {
        return -1;
    }
    out_buf[0] = '\0';
    *exit_code_out = -1;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }

    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        if (dup2(pipefd[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        close(pipefd[1]);

        char *exec_argv[24];
        size_t i = 0U;
        while (argv[i] != NULL && i + 1U < (sizeof(exec_argv) / sizeof(exec_argv[0]))) {
            exec_argv[i] = (char *)(uintptr_t)argv[i];
            i++;
        }
        exec_argv[i] = NULL;

        execv(exec_argv[0], exec_argv);
        _exit(127);
    }

    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    size_t total = 0U;
    bool eof_reached = false;
    bool reaped = false;
    int status = 0;
    long long deadline = monotonic_ms() + CMD_TIMEOUT_MS;

    while (!eof_reached || !reaped) {
        if (!eof_reached) {
            for (;;) {
                char tmp[1024];
                ssize_t n = read(pipefd[0], tmp, sizeof(tmp));
                if (n > 0) {
                    if (total + 1U < out_cap) {
                        size_t avail = out_cap - 1U - total;
                        size_t copy = ((size_t)n < avail) ? (size_t)n : avail;
                        memcpy(out_buf + total, tmp, copy);
                        total += copy;
                    }
                } else if (n == 0) {
                    eof_reached = true;
                    break;
                } else {
                    if (errno == EINTR) {
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    eof_reached = true;
                    break;
                }
            }
        }

        if (!reaped) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                reaped = true;
            } else if (w < 0 && errno != EINTR) {
                reaped = true;
            }
        }

        if (eof_reached && reaped) {
            break;
        }

        if (monotonic_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            while (!reaped) {
                pid_t w = waitpid(pid, &status, 0);
                if (w == pid || (w < 0 && errno != EINTR)) {
                    reaped = true;
                }
            }
            close(pipefd[0]);
            out_buf[total] = '\0';
            return -1;
        }

        sleep_ms(10);
    }

    close(pipefd[0]);
    out_buf[total] = '\0';

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
        return 0;
    }
    if (WIFSIGNALED(status)) {
        *exit_code_out = 128 + WTERMSIG(status);
        return 0;
    }
    return -1;
}

static bool reap_child_with_timeout(pid_t pid, long long timeout_ms, int *status_out) {
    if (pid <= 0) {
        return false;
    }
    int status = 0;
    long long deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() <= deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (status_out) {
                *status_out = status;
            }
            return true;
        }
        if (w < 0 && errno != EINTR) {
            return false;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    return false;
}

static void force_kill_and_reap(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    (void)kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        /* wait for forced termination */
    }
}

static int connect_unix_with_retry(const char *sock_path, long long timeout_ms) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (!sock_path || strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    long long deadline = monotonic_ms() + timeout_ms;
    for (;;) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            return -1;
        }

        struct timeval tv;
        tv.tv_sec = SOCK_IO_TIMEOUT_SEC;
        tv.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        int rc;
        do {
            rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        } while (rc < 0 && errno == EINTR);

        if (rc == 0) {
            return fd;
        }

        close(fd);
        if (monotonic_ms() >= deadline) {
            return -1;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
}

static bool unix_ipc_roundtrip(const char *sock_path,
                               const char *payload,
                               size_t payload_len,
                               char *resp_buf,
                               size_t resp_cap,
                               size_t *resp_len_out) {
    if (!sock_path || !payload || !resp_buf || resp_cap < 2U) {
        return false;
    }
    resp_buf[0] = '\0';
    if (resp_len_out) {
        *resp_len_out = 0U;
    }

    int fd = connect_unix_with_retry(sock_path, 1500LL);
    if (fd < 0) {
        return false;
    }

    bool sent = send_all(fd, payload, payload_len);
    if (!sent) {
        close(fd);
        return false;
    }
    (void)shutdown(fd, SHUT_WR);

    size_t total = 0U;
    while (total + 1U < resp_cap) {
        ssize_t n = recv(fd, resp_buf + total, resp_cap - 1U - total, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    close(fd);
    resp_buf[total] = '\0';
    if (resp_len_out) {
        *resp_len_out = total;
    }
    return true;
}

static int connect_loopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = SOCK_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        close(fd);
        return -1;
    }

    while (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        if (errno == EINTR) {
            continue;
        }
        close(fd);
        return -1;
    }

    return fd;
}

static bool parse_content_length(const char *headers, size_t headers_len, size_t *out_len) {
    const char *p = headers;
    const char *end = headers + headers_len;

    while (p < end) {
        const char *line_end = memchr(p, '\n', (size_t)(end - p));
        size_t line_len = line_end ? (size_t)(line_end - p) : (size_t)(end - p);

        if (line_len >= 15U) {
            static const char key[] = "content-length:";
            bool match = true;
            for (size_t i = 0U; i < 15U; i++) {
                if (tolower((unsigned char)p[i]) != (unsigned char)key[i]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                const char *val = p + 15U;
                const char *val_end = p + line_len;
                while (val < val_end && (*val == ' ' || *val == '\t')) {
                    val++;
                }
                if (val < val_end && isdigit((unsigned char)*val)) {
                    size_t parsed = 0U;
                    while (val < val_end && isdigit((unsigned char)*val)) {
                        unsigned digit = (unsigned)(*val - '0');
                        if (parsed > (SIZE_MAX - digit) / 10U) {
                            return false;
                        }
                        parsed = parsed * 10U + digit;
                        val++;
                    }
                    *out_len = parsed;
                    return true;
                }
            }
        }

        if (!line_end) {
            break;
        }
        p = line_end + 1;
    }

    return false;
}

static bool http_send_raw(uint16_t port,
                          const char *req,
                          size_t req_len,
                          char *out_buf,
                          size_t out_cap,
                          size_t *out_len) {
    if (!req || req_len == 0U || !out_buf || out_cap < 2U) {
        return false;
    }
    out_buf[0] = '\0';
    if (out_len) {
        *out_len = 0U;
    }

    int fd = connect_loopback(port);
    if (fd < 0) {
        return false;
    }

    if (!send_all(fd, req, req_len)) {
        close(fd);
        return false;
    }

    size_t total = 0U;
    bool headers_done = false;
    bool has_content_len = false;
    size_t body_offset = 0U;
    size_t expected_body_len = 0U;

    while (total + 1U < out_cap) {
        ssize_t n = recv(fd, out_buf + total, out_cap - 1U - total, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
        out_buf[total] = '\0';

        if (!headers_done) {
            const char *sep = strstr(out_buf, "\r\n\r\n");
            size_t sep_len = 4U;
            if (!sep) {
                sep = strstr(out_buf, "\n\n");
                sep_len = 2U;
            }
            if (sep) {
                headers_done = true;
                size_t hdr_len = (size_t)(sep - out_buf);
                body_offset = hdr_len + sep_len;
                has_content_len = parse_content_length(out_buf, hdr_len, &expected_body_len);
            }
        }

        if (headers_done && has_content_len && total >= body_offset + expected_body_len) {
            break;
        }
    }

    close(fd);
    out_buf[total] = '\0';
    if (out_len) {
        *out_len = total;
    }
    return total > 0U;
}

static bool extract_status_line(const char *resp, char *status_line, size_t status_cap) {
    if (!resp || !status_line || status_cap == 0U) {
        return false;
    }
    const char *eol = strstr(resp, "\r\n");
    if (!eol) {
        eol = strchr(resp, '\n');
    }
    if (!eol) {
        return false;
    }
    size_t slen = (size_t)(eol - resp);
    if (slen >= status_cap) {
        slen = status_cap - 1U;
    }
    memcpy(status_line, resp, slen);
    status_line[slen] = '\0';
    return true;
}

static bool wait_for_http_ready(pid_t child_pid, uint16_t port, bool *died_early) {
    if (died_early) {
        *died_early = false;
    }
    long long deadline = monotonic_ms() + STARTUP_WAIT_MS;
    while (monotonic_ms() <= deadline) {
        int st = 0;
        pid_t w = waitpid(child_pid, &st, WNOHANG);
        if (w == child_pid) {
            if (died_early) {
                *died_early = true;
            }
            return false;
        }
        int fd = connect_loopback(port);
        if (fd >= 0) {
            close(fd);
            return true;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    return false;
}

/* ----------------------------------------------------------------------
 * Suite 1: kira-init Wave 4 security closures
 * ---------------------------------------------------------------------- */
static void test_kira_init_closures(const char *tmpdir, char *out, size_t out_cap) {
    char bad_sock[104];
    char init_sock[104];
    bool paths_ok = join_path(bad_sock, sizeof(bad_sock), tmpdir, "bad_init.sock") &&
                    join_path(init_sock, sizeof(init_sock), tmpdir, "init.sock");
    CHECK(paths_ok, "Suite 1 (kira-init): formatted AF_UNIX socket paths");
    if (!paths_ok) {
        return;
    }
    (void)unlink(bad_sock);
    (void)unlink(init_sock);

    /* 1a. --supervise <sock> --spawn-http notaport must exit non-zero */
    int rc = -1;
    const char *bad_argv[] = {
        KIRA_INIT_BIN, "--supervise", bad_sock, "--spawn-http", "notaport", NULL
    };
    CHECK(run_command_capture(bad_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 1 (kira-init): --supervise <sock> --spawn-http notaport exits non-zero");
    (void)unlink(bad_sock);

    /* 1b. Live --supervise <sock>: mode 0600, reject embedded NUL, clean "stop" */
    pid_t sup_pid = fork();
    CHECK(sup_pid >= 0, "Suite 1 (kira-init): fork() for live supervisor succeeded");
    if (sup_pid < 0) {
        return;
    }

    if (sup_pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        char *const argv[] = {
            (char *)KIRA_INIT_BIN,
            (char *)"--supervise",
            init_sock,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    bool sock_ready = false;
    bool sup_exited_early = false;
    int early_status = 0;
    long long deadline = monotonic_ms() + STARTUP_WAIT_MS;
    while (monotonic_ms() <= deadline) {
        pid_t w = waitpid(sup_pid, &early_status, WNOHANG);
        if (w == sup_pid) {
            sup_exited_early = true;
            break;
        }
        if (is_unix_socket_present(init_sock)) {
            sock_ready = true;
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    CHECK(!sup_exited_early && sock_ready,
          "Suite 1 (kira-init): live --supervise created AF_UNIX socket within 4s");

    if (sock_ready && !sup_exited_early) {
        struct stat st;
        bool stat_ok = (lstat(init_sock, &st) == 0 && S_ISSOCK(st.st_mode));
        CHECK(stat_ok && (st.st_mode & 0777) == 0600,
              "Suite 1 (kira-init): supervisor AF_UNIX socket has mode 0600");

        /* Reject embedded NUL payload */
        static const char nul_payload[] = "status\0evil\n";
        char ipc_resp[4096];
        size_t ipc_len = 0U;
        bool nul_io_ok = unix_ipc_roundtrip(init_sock,
                                            nul_payload,
                                            sizeof(nul_payload) - 1U,
                                            ipc_resp,
                                            sizeof(ipc_resp),
                                            &ipc_len);
        bool nul_rejected = nul_io_ok &&
                            strstr(ipc_resp, "\"services\"") == NULL &&
                            strstr(ipc_resp, "\"ok\":true") == NULL &&
                            (ipc_len == 0U ||
                             strstr(ipc_resp, "\"ok\":false") != NULL ||
                             strstr(ipc_resp, "\"error\"") != NULL);
        CHECK(nul_rejected,
              "Suite 1 (kira-init): supervisor IPC rejected embedded NUL payload");

        /* Cleanly stop via "stop" */
        static const char stop_payload[] = "stop\n";
        ipc_resp[0] = '\0';
        ipc_len = 0U;
        bool stop_io_ok = unix_ipc_roundtrip(init_sock,
                                             stop_payload,
                                             sizeof(stop_payload) - 1U,
                                             ipc_resp,
                                             sizeof(ipc_resp),
                                             &ipc_len);
        CHECK(stop_io_ok &&
              (strstr(ipc_resp, "stopping") != NULL || strstr(ipc_resp, "\"ok\":true") != NULL),
              "Suite 1 (kira-init): supervisor IPC acknowledged \"stop\" command");

        int stop_status = 0;
        bool reaped = reap_child_with_timeout(sup_pid, SHUTDOWN_WAIT_MS, &stop_status);
        if (!reaped) {
            (void)kill(sup_pid, SIGTERM);
            reaped = reap_child_with_timeout(sup_pid, 1000LL, &stop_status);
            if (!reaped) {
                force_kill_and_reap(sup_pid);
            }
            CHECK(false, "Suite 1 (kira-init): supervisor exited cleanly (exit 0) on \"stop\"");
        } else {
            CHECK(WIFEXITED(stop_status) && WEXITSTATUS(stop_status) == 0,
                  "Suite 1 (kira-init): supervisor exited cleanly (exit 0) on \"stop\"");
        }

        struct stat st_after;
        errno = 0;
        bool unlinked = (lstat(init_sock, &st_after) != 0 && errno == ENOENT);
        CHECK(unlinked, "Suite 1 (kira-init): supervisor unlinked socket on clean \"stop\"");
    } else if (!sup_exited_early) {
        (void)kill(sup_pid, SIGTERM);
        if (!reap_child_with_timeout(sup_pid, 1000LL, NULL)) {
            force_kill_and_reap(sup_pid);
        }
    }

    (void)unlink(init_sock);
}

/* ----------------------------------------------------------------------
 * Suite 2: kira-pkg Wave 4 security closures
 * ---------------------------------------------------------------------- */
static void test_kira_pkg_closures(const char *tmpdir,
                                   const char *store_dir,
                                   char *out,
                                   size_t out_cap) {
    char keys_dir[PATH_MAX];
    char priv_key[PATH_MAX];
    char payload_path[PATH_MAX];
    char bundle_path[PATH_MAX];

    bool paths_ok = join_path(keys_dir, sizeof(keys_dir), tmpdir, "keys") &&
                    join_path(priv_key, sizeof(priv_key), keys_dir, "kira.key") &&
                    join_path(payload_path, sizeof(payload_path), tmpdir, "w4_payload.bin") &&
                    join_path(bundle_path, sizeof(bundle_path), tmpdir, "w4_app.kira");
    CHECK(paths_ok, "Suite 2 (kira-pkg): constructed keygen, bundle, and store paths");
    if (!paths_ok) {
        return;
    }

    /* 2a. keygen <tmp>/keys creates 0700 dir and 0600 kira.key */
    int rc = -1;
    const char *keygen_argv[] = { KIRA_PKG_BIN, "keygen", keys_dir, NULL };
    CHECK(run_command_capture(keygen_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): keygen <tmp>/keys exited 0");

    struct stat st_dir;
    bool dir_ok = (lstat(keys_dir, &st_dir) == 0 && S_ISDIR(st_dir.st_mode));
    CHECK(dir_ok && (st_dir.st_mode & 0777) == 0700,
          "Suite 2 (kira-pkg): keygen created <tmp>/keys directory with mode 0700");

    struct stat st_key;
    bool key_ok = (lstat(priv_key, &st_key) == 0 && S_ISREG(st_key.st_mode));
    CHECK(key_ok && (st_key.st_mode & 0777) == 0600,
          "Suite 2 (kira-pkg): keygen created kira.key with mode 0600");

    /* 2b. Re-running keygen <tmp>/keys exits non-zero (O_EXCL) */
    rc = -1;
    CHECK(run_command_capture(keygen_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 2 (kira-pkg): re-running keygen <tmp>/keys exited non-zero (O_EXCL)");

    /* 2c. info <bundle> --json contains "pubkey_pinned" and "pubkey" */
    const char *payload = "kira-wave4-audit-closure-payload\n";
    CHECK(write_bytes_file(payload_path, payload, strlen(payload)),
          "Suite 2 (kira-pkg): wrote payload fixture");

    rc = -1;
    const char *pack_argv[] = {
        KIRA_PKG_BIN, "pack", "w4.app", payload_path, bundle_path, NULL
    };
    CHECK(run_command_capture(pack_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): pack w4.app bundle exited 0");

    rc = -1;
    const char *info_argv[] = {
        KIRA_PKG_BIN, "info", bundle_path, "--json", NULL
    };
    CHECK(run_command_capture(info_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): info <bundle> --json exited 0");
    CHECK(strstr(out, "\"pubkey_pinned\"") != NULL,
          "Suite 2 (kira-pkg): info --json contains \"pubkey_pinned\"");
    CHECK(strstr(out, "\"pubkey\"") != NULL,
          "Suite 2 (kira-pkg): info --json contains \"pubkey\"");

    /* 2d. install + gc <store> creates/uses lock cleanly without failing */
    rc = -1;
    const char *install_argv[] = {
        KIRA_PKG_BIN, "install", bundle_path, store_dir, NULL
    };
    CHECK(run_command_capture(install_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): install bundle into <tmp>/store exited 0");

    rc = -1;
    const char *gc_argv[] = { KIRA_PKG_BIN, "gc", store_dir, NULL };
    CHECK(run_command_capture(gc_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): gc <store> created/used lock and exited 0");

    rc = -1;
    CHECK(run_command_capture(gc_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): repeated gc <store> reused lock cleanly and exited 0");
}

/* ----------------------------------------------------------------------
 * Suite 3: kira-ctl serve-http & pkg-status Wave 4 security closures
 * ---------------------------------------------------------------------- */
static void test_kira_ctl_closures(const char *store_dir, char *out, size_t out_cap) {
    uint16_t port = (uint16_t)(19194 + (getpid() % 500));
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    pid_t http_pid = fork();
    CHECK(http_pid >= 0, "Suite 3 (kira-ctl): fork() for serve-http succeeded");
    if (http_pid < 0) {
        return;
    }

    if (http_pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        char *const argv[] = {
            (char *)KIRA_CTL_BIN,
            (char *)"serve-http",
            port_str,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    bool died_early = false;
    bool ready = wait_for_http_ready(http_pid, port, &died_early);
    CHECK(!died_early && ready,
          "Suite 3 (kira-ctl): serve-http accepted TCP connections on loopback port");

    char *resp = (char *)calloc(1U, HTTP_RESP_CAP);
    CHECK(resp != NULL, "Suite 3 (kira-ctl): allocated HTTP response buffer");

    if (ready && resp != NULL) {
        char status_line[256];
        size_t resp_len = 0U;

        /* 3a. Foreign Host: evil.example returns 400 */
        const char *evil_req =
            "GET /api/health HTTP/1.1\r\n"
            "Host: evil.example\r\n"
            "Connection: close\r\n"
            "\r\n";
        bool ok = http_send_raw(port, evil_req, strlen(evil_req),
                                resp, HTTP_RESP_CAP, &resp_len);
        bool parsed = ok && extract_status_line(resp, status_line, sizeof(status_line));
        CHECK(parsed &&
              strncmp(status_line, "HTTP/1.", 7U) == 0 &&
              strstr(status_line, " 400") != NULL,
              "Suite 3 (kira-ctl): foreign Host: evil.example rejected with HTTP 400");

        /* 3b. Embedded NUL in HTTP request returns 400 */
        char nul_req[256];
        size_t nul_len = 0U;
        const char *nul_prefix = "GET /api/health";
        size_t p_len = strlen(nul_prefix);
        memcpy(nul_req + nul_len, nul_prefix, p_len);
        nul_len += p_len;
        nul_req[nul_len++] = '\0';
        int tail_len = snprintf(nul_req + nul_len, sizeof(nul_req) - nul_len,
                                "evil HTTP/1.1\r\n"
                                "Host: 127.0.0.1:%u\r\n"
                                "Connection: close\r\n"
                                "\r\n",
                                (unsigned)port);
        if (tail_len > 0 && nul_len + (size_t)tail_len < sizeof(nul_req)) {
            nul_len += (size_t)tail_len;
            ok = http_send_raw(port, nul_req, nul_len, resp, HTTP_RESP_CAP, &resp_len);
            parsed = ok && extract_status_line(resp, status_line, sizeof(status_line));
            CHECK(parsed &&
                  strncmp(status_line, "HTTP/1.", 7U) == 0 &&
                  strstr(status_line, " 400") != NULL,
                  "Suite 3 (kira-ctl): embedded NUL HTTP request rejected with HTTP 400");
        } else {
            CHECK(false, "Suite 3 (kira-ctl): formatted embedded NUL HTTP request");
        }

        /* 3c. Valid Host: 127.0.0.1:<port> returns 200 on /api/health */
        char good_req[256];
        int good_len = snprintf(good_req, sizeof(good_req),
                                "GET /api/health HTTP/1.1\r\n"
                                "Host: 127.0.0.1:%u\r\n"
                                "Connection: close\r\n"
                                "\r\n",
                                (unsigned)port);
        if (good_len > 0 && (size_t)good_len < sizeof(good_req)) {
            ok = http_send_raw(port, good_req, (size_t)good_len,
                               resp, HTTP_RESP_CAP, &resp_len);
            parsed = ok && extract_status_line(resp, status_line, sizeof(status_line));
            CHECK(parsed &&
                  strncmp(status_line, "HTTP/1.", 7U) == 0 &&
                  strstr(status_line, " 200") != NULL,
                  "Suite 3 (kira-ctl): valid Host: 127.0.0.1:<port> returned HTTP 200 on /api/health");
        } else {
            CHECK(false, "Suite 3 (kira-ctl): formatted valid HTTP request");
        }
    }

    free(resp);

    /* Cleanly stop kira-ctl serve-http */
    if (!died_early) {
        (void)kill(http_pid, SIGTERM);
        int status = 0;
        bool reaped = reap_child_with_timeout(http_pid, SHUTDOWN_WAIT_MS, &status);
        if (!reaped) {
            force_kill_and_reap(http_pid);
            CHECK(false, "Suite 3 (kira-ctl): serve-http exited cleanly (exit 0) on SIGTERM");
        } else {
            CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
                  "Suite 3 (kira-ctl): serve-http exited cleanly (exit 0) on SIGTERM");
        }
    }

    /* 3d. pkg-status <store> --json contains "truncated" */
    int rc = -1;
    const char *status_argv[] = {
        KIRA_CTL_BIN, "pkg-status", store_dir, "--json", NULL
    };
    CHECK(run_command_capture(status_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 3 (kira-ctl): pkg-status <store> --json exited 0");
    CHECK(strstr(out, "\"truncated\"") != NULL,
          "Suite 3 (kira-ctl): pkg-status --json contains \"truncated\"");
}

/* ----------------------------------------------------------------------
 * Suite 4: kira-run resource limit execution
 * ---------------------------------------------------------------------- */
static void test_kira_run_closures(char *out, size_t out_cap) {
    int rc = -1;
    const char *run_argv[] = {
        KIRA_RUN_BIN, "--mem-mb", "256", "--cpu-sec", "5",
        "--exec", KIRA_AI_BIN, "--query", "version", NULL
    };
    CHECK(run_command_capture(run_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 4 (kira-run): --mem-mb 256 --cpu-sec 5 --exec ./build/kira-ai --query version exited 0");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    CHECK(access(KIRA_INIT_BIN, X_OK) == 0, "binary ./build/kira-init is executable");
    CHECK(access(KIRA_PKG_BIN,  X_OK) == 0, "binary ./build/kira-pkg is executable");
    CHECK(access(KIRA_CTL_BIN,  X_OK) == 0, "binary ./build/kira-ctl is executable");
    CHECK(access(KIRA_RUN_BIN,  X_OK) == 0, "binary ./build/kira-run is executable");
    CHECK(access(KIRA_AI_BIN,   X_OK) == 0, "binary ./build/kira-ai is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave4_audit_closure (required ./build/* binaries missing)\n");
        return 1;
    }

    /* Use build/kira_t1w4_XXXXXX so workspace is executable (avoiding /tmp noexec) */
    char tmpdir[] = "build/kira_t1w4_XXXXXX";
    if (mkdtemp(tmpdir) == NULL) {
        fprintf(stderr, "FAIL: mkdtemp(%s) failed: %s\n", tmpdir, strerror(errno));
        return 1;
    }

    char store_dir[PATH_MAX];
    if (!join_path(store_dir, sizeof(store_dir), tmpdir, "store")) {
        (void)rm_rf(tmpdir);
        fprintf(stderr, "FAIL: failed to construct store_dir path\n");
        return 1;
    }

    char *out = (char *)malloc(CMD_OUT_CAP);
    if (!out) {
        (void)rm_rf(tmpdir);
        fprintf(stderr, "FAIL: out of memory allocating command buffer\n");
        return 1;
    }

    test_kira_init_closures(tmpdir, out, CMD_OUT_CAP);
    test_kira_pkg_closures(tmpdir, store_dir, out, CMD_OUT_CAP);
    test_kira_ctl_closures(store_dir, out, CMD_OUT_CAP);
    test_kira_run_closures(out, CMD_OUT_CAP);

    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory build/kira_t1w4_XXXXXX");

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave4_audit_closure (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave4_audit_closure (4/4 suites, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
