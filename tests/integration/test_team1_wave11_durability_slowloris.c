/*
 * test_team1_wave11_durability_slowloris.c — KiraOS v0.1.0-alpha Team 1 Wave 11
 * (RFC-W12) Slowloris 408 Defense, CAS Deduplication, and prev/ Deep Audit
 * End-to-End Integration Test
 *
 * Validates all 3 Team 1 Wave 11 (RFC-W12) end-to-end & security suites using
 * live ./build/ binaries and an isolated temporary directory under
 * getcwd()/build/kira_t1w11_XXXXXX (cleanly removed on exit with zero stray
 * daemons or temporary files):
 *   Suite 1: Slowloris 408 defense on live ./build/kira-ctl serve-http <port>:
 *            trickles "GET /api/health HTTP/1.1\r\nX-Slow: " 1 byte every
 *            350 ms without "\r\n\r\n" and verifies the server responds with
 *            HTTP 408 or closes the connection in <= 3.0 s wall-clock, then
 *            shuts down cleanly (exit 0) on SIGTERM.
 *   Suite 2: CAS deduplication & prev/ deep audit via ./build/kira-pkg:
 *            keygen + pack + double install of the same bundle into a temp
 *            store; verifies <store>/objects/<sha256> exists, active/ and prev/
 *            payload.bin share the same st_ino (or identical content),
 *            audit-store --json returns "ok":true, and tampering ONLY the prev/
 *            slot payload causes audit-store --json to fail ("ok":false and
 *            non-zero exit).
 *   Suite 3: ./build/kira-init --selftest and ./build/kira-ctl --selftest
 *            both exit 0 with PASS and zero FAIL entries.
 */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_INIT_BIN             "./build/kira-init"
#define KIRA_CTL_BIN              "./build/kira-ctl"
#define KIRA_PKG_BIN              "./build/kira-pkg"
#define KIRA_EXPECTED_VERSION     "0.1.0-alpha"

#define CMD_TIMEOUT_MS            10000LL
#define CMD_OUT_CAP               65536U
#define JSON_MAX_DEPTH            64
#define READY_TIMEOUT_MS          3000LL
#define SHUTDOWN_TIMEOUT_MS       3000LL
#define POLL_INTERVAL_MS          20L
#define SLOWLORIS_BYTE_DELAY_MS   350
#define SLOWLORIS_MAX_WALL_MS     3000LL
#define SLOWLORIS_HARD_CAP_MS     3500LL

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

/* ----------------------------------------------------------------------
 * Time, filesystem, and subprocess helpers
 * ---------------------------------------------------------------------- */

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
        /* resume sleep */
    }
}

static bool join_path(char *dst, size_t cap, const char *dir, const char *name) {
    if (!dst || cap == 0U || !dir || !name) {
        return false;
    }
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap;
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

static bool write_file_bytes(const char *path, const uint8_t *buf, size_t len, mode_t mode) {
    if (!path || (!buf && len > 0U)) {
        return false;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        return false;
    }
    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            close(fd);
            return false;
        }
        written += (size_t)n;
    }
    if (fchmod(fd, mode) != 0) {
        close(fd);
        return false;
    }
    return close(fd) == 0;
}

static bool read_file_bytes(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || cap == 0U || !out_len) {
        return false;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return false;
    }
    size_t n = fread(buf, 1U, cap, fp);
    bool ok = (ferror(fp) == 0);
    if (fclose(fp) != 0) {
        ok = false;
    }
    if (ok) {
        *out_len = n;
    }
    return ok;
}

static bool files_have_identical_content(const char *path_a, const char *path_b) {
    uint8_t buf_a[8192];
    uint8_t buf_b[8192];
    size_t len_a = 0U;
    size_t len_b = 0U;
    if (!read_file_bytes(path_a, buf_a, sizeof(buf_a), &len_a) ||
        !read_file_bytes(path_b, buf_b, sizeof(buf_b), &len_b)) {
        return false;
    }
    return len_a == len_b && (len_a == 0U || memcmp(buf_a, buf_b, len_a) == 0);
}

static bool is_hex_string_len(const char *s, size_t expected_len) {
    if (!s || strlen(s) != expected_len) {
        return false;
    }
    for (size_t i = 0U; i < expected_len; i++) {
        if (!isxdigit((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Runs argv[] and captures stdout into out_buf (stderr goes to /dev/null so
 * diagnostic messages never corrupt JSON output on stdout).
 */
static int run_command_capture_stdout(const char *const argv[],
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
        close(pipefd[1]);

        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }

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

/* ----------------------------------------------------------------------
 * Strict RFC 8259 JSON validator and boolean field extractor
 * ---------------------------------------------------------------------- */

static void json_skip_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') {
        (*p)++;
    }
}

static bool json_parse_value(const char **p, int depth);

static bool json_parse_string(const char **p) {
    if (**p != '"') {
        return false;
    }
    (*p)++;
    while (**p != '\0') {
        unsigned char c = (unsigned char)**p;
        if (c == '"') {
            (*p)++;
            return true;
        }
        if (c < 0x20U) {
            return false;
        }
        if (c == '\\') {
            (*p)++;
            char esc = **p;
            if (esc == '"' || esc == '\\' || esc == '/' ||
                esc == 'b' || esc == 'f' || esc == 'n' ||
                esc == 'r' || esc == 't') {
                (*p)++;
            } else if (esc == 'u') {
                (*p)++;
                for (int i = 0; i < 4; i++) {
                    if (!isxdigit((unsigned char)**p)) {
                        return false;
                    }
                    (*p)++;
                }
            } else {
                return false;
            }
        } else {
            (*p)++;
        }
    }
    return false;
}

static bool json_parse_number(const char **p) {
    if (**p == '-') {
        (*p)++;
    }
    if (**p == '0') {
        (*p)++;
    } else if (**p >= '1' && **p <= '9') {
        while (isdigit((unsigned char)**p)) {
            (*p)++;
        }
    } else {
        return false;
    }
    if (**p == '.') {
        (*p)++;
        if (!isdigit((unsigned char)**p)) {
            return false;
        }
        while (isdigit((unsigned char)**p)) {
            (*p)++;
        }
    }
    if (**p == 'e' || **p == 'E') {
        (*p)++;
        if (**p == '+' || **p == '-') {
            (*p)++;
        }
        if (!isdigit((unsigned char)**p)) {
            return false;
        }
        while (isdigit((unsigned char)**p)) {
            (*p)++;
        }
    }
    return true;
}

static bool json_parse_array(const char **p, int depth) {
    if (depth > JSON_MAX_DEPTH || **p != '[') {
        return false;
    }
    (*p)++;
    json_skip_ws(p);
    if (**p == ']') {
        (*p)++;
        return true;
    }
    for (;;) {
        json_skip_ws(p);
        if (!json_parse_value(p, depth + 1)) {
            return false;
        }
        json_skip_ws(p);
        if (**p == ',') {
            (*p)++;
            continue;
        }
        if (**p == ']') {
            (*p)++;
            return true;
        }
        return false;
    }
}

static bool json_parse_object(const char **p, int depth) {
    if (depth > JSON_MAX_DEPTH || **p != '{') {
        return false;
    }
    (*p)++;
    json_skip_ws(p);
    if (**p == '}') {
        (*p)++;
        return true;
    }
    for (;;) {
        json_skip_ws(p);
        if (!json_parse_string(p)) {
            return false;
        }
        json_skip_ws(p);
        if (**p != ':') {
            return false;
        }
        (*p)++;
        json_skip_ws(p);
        if (!json_parse_value(p, depth + 1)) {
            return false;
        }
        json_skip_ws(p);
        if (**p == ',') {
            (*p)++;
            continue;
        }
        if (**p == '}') {
            (*p)++;
            return true;
        }
        return false;
    }
}

static bool json_parse_value(const char **p, int depth) {
    if (depth > JSON_MAX_DEPTH) {
        return false;
    }
    json_skip_ws(p);
    switch (**p) {
    case '{':
        return json_parse_object(p, depth);
    case '[':
        return json_parse_array(p, depth);
    case '"':
        return json_parse_string(p);
    case 't':
        if (strncmp(*p, "true", 4U) == 0) {
            *p += 4;
            return true;
        }
        return false;
    case 'f':
        if (strncmp(*p, "false", 5U) == 0) {
            *p += 5;
            return true;
        }
        return false;
    case 'n':
        if (strncmp(*p, "null", 4U) == 0) {
            *p += 4;
            return true;
        }
        return false;
    default:
        return json_parse_number(p);
    }
}

static bool is_valid_json_object(const char *text) {
    if (!text) {
        return false;
    }
    const char *p = text;
    json_skip_ws(&p);
    if (*p != '{') {
        return false;
    }
    if (!json_parse_object(&p, 0)) {
        return false;
    }
    json_skip_ws(&p);
    return (*p == '\0');
}

static const char *json_find_field_value(const char *json, const char *key) {
    if (!json || !key) {
        return NULL;
    }
    char pattern[128];
    int n = snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) {
        return NULL;
    }

    const char *cur = json;
    while ((cur = strstr(cur, pattern)) != NULL) {
        const char *p = cur + (size_t)n;
        json_skip_ws(&p);
        if (*p == ':') {
            p++;
            json_skip_ws(&p);
            return p;
        }
        cur += (size_t)n;
    }
    return NULL;
}

static bool json_has_bool_field(const char *json, const char *key, bool expected) {
    const char *val = json_find_field_value(json, key);
    if (!val) {
        return false;
    }
    if (expected) {
        return strncmp(val, "true", 4U) == 0 &&
               !isalnum((unsigned char)val[4]) && val[4] != '_';
    }
    return strncmp(val, "false", 5U) == 0 &&
           !isalnum((unsigned char)val[5]) && val[5] != '_';
}

/* ----------------------------------------------------------------------
 * Loopback TCP & HTTP server lifecycle helpers
 * ---------------------------------------------------------------------- */

static uint16_t pick_ephemeral_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1 &&
            bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            socklen_t len = (socklen_t)sizeof(addr);
            if (getsockname(fd, (struct sockaddr *)&addr, &len) == 0 &&
                ntohs(addr.sin_port) != 0U) {
                uint16_t port = ntohs(addr.sin_port);
                close(fd);
                return port;
            }
        }
        close(fd);
    }
    return (uint16_t)(19200U + ((unsigned)getpid() % 1000U));
}

static int connect_loopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = 2;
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

static bool wait_for_http_ready(pid_t child_pid, uint16_t port, bool *died_early) {
    if (died_early) {
        *died_early = false;
    }
    long long deadline = monotonic_ms() + READY_TIMEOUT_MS;
    while (monotonic_ms() < deadline) {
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

static bool stop_server_cleanly(pid_t child_pid) {
    if (child_pid <= 0) {
        return false;
    }
    if (kill(child_pid, SIGTERM) != 0) {
        return false;
    }

    int status = 0;
    bool reaped = false;
    long long deadline = monotonic_ms() + SHUTDOWN_TIMEOUT_MS;
    while (monotonic_ms() < deadline) {
        pid_t w = waitpid(child_pid, &status, WNOHANG);
        if (w == child_pid) {
            reaped = true;
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    if (!reaped) {
        (void)kill(child_pid, SIGKILL);
        while (waitpid(child_pid, &status, 0) < 0 && errno == EINTR) {
            /* wait for SIGKILL reap */
        }
        return false;
    }

    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* ----------------------------------------------------------------------
 * Suite 1: Slowloris 408 defense on live kira-ctl serve-http
 * ---------------------------------------------------------------------- */

static void drain_nonblocking_response(int fd,
                                       char *resp_buf,
                                       size_t resp_cap,
                                       size_t *resp_len,
                                       bool *peer_closed) {
    for (;;) {
        if (*resp_len + 1U >= resp_cap) {
            break;
        }
        ssize_t n = recv(fd, resp_buf + *resp_len, resp_cap - 1U - *resp_len, MSG_DONTWAIT);
        if (n > 0) {
            *resp_len += (size_t)n;
            resp_buf[*resp_len] = '\0';
            continue;
        }
        if (n == 0) {
            *peer_closed = true;
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        *peer_closed = true;
        break;
    }
}

static void test_suite1_slowloris_408_defense(void) {
    uint16_t port = pick_ephemeral_port();
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    pid_t pid = fork();
    CHECK(pid >= 0, "Suite 1 (Slowloris): forked kira-ctl serve-http");
    if (pid < 0) {
        return;
    }

    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        char *argv[] = {
            (char *)KIRA_CTL_BIN,
            (char *)"serve-http",
            port_str,
            NULL
        };
        execv(KIRA_CTL_BIN, argv);
        _exit(127);
    }

    bool died_early = false;
    bool ready = wait_for_http_ready(pid, port, &died_early);
    CHECK(!died_early && ready,
          "Suite 1 (Slowloris): kira-ctl serve-http accepted TCP connections on 127.0.0.1:<port>");

    if (ready) {
        int cli_fd = connect_loopback(port);
        CHECK(cli_fd >= 0, "Suite 1 (Slowloris): connected TCP client to 127.0.0.1:<port>");

        if (cli_fd >= 0) {
            static const char trickle[] = "GET /api/health HTTP/1.1\r\nX-Slow: ";
            const size_t trickle_len = sizeof(trickle) - 1U;
            char resp_buf[4096];
            size_t resp_len = 0U;
            resp_buf[0] = '\0';

            bool got_408 = false;
            bool peer_closed = false;
            long long t0 = monotonic_ms();
            long long t_done = t0;

            for (size_t i = 0U; i < trickle_len; i++) {
                ssize_t s = send(cli_fd, &trickle[i], 1U, MSG_NOSIGNAL);
                if (s <= 0) {
                    drain_nonblocking_response(cli_fd, resp_buf, sizeof(resp_buf),
                                               &resp_len, &peer_closed);
                    peer_closed = true;
                    if (strstr(resp_buf, "408") != NULL) {
                        got_408 = true;
                    }
                    t_done = monotonic_ms();
                    break;
                }

                struct pollfd pfd;
                pfd.fd = cli_fd;
                pfd.events = POLLIN;
                pfd.revents = 0;

                int prc = poll(&pfd, 1, SLOWLORIS_BYTE_DELAY_MS);
                if (prc > 0) {
                    drain_nonblocking_response(cli_fd, resp_buf, sizeof(resp_buf),
                                               &resp_len, &peer_closed);
                    if ((pfd.revents & (POLLHUP | POLLERR)) != 0) {
                        peer_closed = true;
                    }
                    if (strstr(resp_buf, "408") != NULL) {
                        got_408 = true;
                    }
                    if (got_408 || peer_closed) {
                        t_done = monotonic_ms();
                        break;
                    }
                }

                t_done = monotonic_ms();
                if (t_done - t0 > SLOWLORIS_HARD_CAP_MS) {
                    break;
                }
            }

            if (!got_408 && !peer_closed) {
                drain_nonblocking_response(cli_fd, resp_buf, sizeof(resp_buf),
                                           &resp_len, &peer_closed);
                if (strstr(resp_buf, "408") != NULL) {
                    got_408 = true;
                }
                t_done = monotonic_ms();
            }

            long long elapsed_ms = t_done - t0;
            close(cli_fd);

            CHECK(got_408 || peer_closed,
                  "Suite 1 (Slowloris): server responded with 408 or closed slow-trickle connection");
            CHECK(elapsed_ms <= SLOWLORIS_MAX_WALL_MS,
                  "Suite 1 (Slowloris): Slowloris defense triggered within <= 3.0 s wall-clock");
        }
    }

    if (!died_early) {
        bool clean_exit = stop_server_cleanly(pid);
        CHECK(clean_exit,
              "Suite 1 (Slowloris): kira-ctl serve-http exited cleanly (exit 0) on SIGTERM");
    } else {
        CHECK(false,
              "Suite 1 (Slowloris): kira-ctl serve-http exited cleanly (exit 0) on SIGTERM");
    }
}

/* ----------------------------------------------------------------------
 * Suite 2: CAS deduplication & prev/ deep audit via kira-pkg
 * ---------------------------------------------------------------------- */

static void test_suite2_cas_dedup_and_prev_audit(const char *tmpdir,
                                                 char *out,
                                                 size_t out_cap) {
    static const char app_id[] = "org.kiraos.w11.cas";

    char store_dir[PATH_MAX];
    char keys_dir[PATH_MAX];
    char priv_key[PATH_MAX];
    char pub_key[PATH_MAX];
    char payload_src[PATH_MAX];
    char bundle_path[PATH_MAX];
    char active_slot[PATH_MAX];
    char prev_slot[PATH_MAX];
    char active_payload[PATH_MAX];
    char prev_payload[PATH_MAX];
    char active_sha_path[PATH_MAX];
    char obj_path[PATH_MAX];

    bool paths_ok = join_path(store_dir, sizeof(store_dir), tmpdir, "cas_store") &&
                    join_path(keys_dir, sizeof(keys_dir), tmpdir, "keys") &&
                    join_path(priv_key, sizeof(priv_key), keys_dir, "kira.key") &&
                    join_path(pub_key, sizeof(pub_key), keys_dir, "kira.pub") &&
                    join_path(payload_src, sizeof(payload_src), tmpdir, "payload_v1.bin") &&
                    join_path(bundle_path, sizeof(bundle_path), tmpdir, "cas_bundle.kira") &&
                    (snprintf(active_slot, sizeof(active_slot), "%s/active/%s",
                              store_dir, app_id) < (int)sizeof(active_slot)) &&
                    (snprintf(prev_slot, sizeof(prev_slot), "%s/prev/%s",
                              store_dir, app_id) < (int)sizeof(prev_slot)) &&
                    join_path(active_payload, sizeof(active_payload), active_slot, "payload.bin") &&
                    join_path(prev_payload, sizeof(prev_payload), prev_slot, "payload.bin") &&
                    join_path(active_sha_path, sizeof(active_sha_path),
                              active_slot, "payload.sha256");
    CHECK(paths_ok, "Suite 2 (CAS/prev): constructed isolated CAS store fixture paths");
    if (!paths_ok) {
        return;
    }

    CHECK(mkdir(store_dir, 0755) == 0 && chmod(store_dir, 0755) == 0,
          "Suite 2 (CAS/prev): created isolated store directory with 0755 permissions");

    /* Deterministic 4096-byte test payload */
    uint8_t payload_data[4096];
    for (size_t i = 0U; i < sizeof(payload_data); i++) {
        payload_data[i] = (uint8_t)((i * 37U + 0x5AU) & 0xFFU);
    }
    CHECK(write_file_bytes(payload_src, payload_data, sizeof(payload_data), 0644),
          "Suite 2 (CAS/prev): wrote deterministic 4096-byte test payload");

    int rc = -1;
    const char *keygen_argv[] = { KIRA_PKG_BIN, "keygen", keys_dir, NULL };
    CHECK(run_command_capture_stdout(keygen_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (CAS/prev): kira-pkg keygen exited 0");
    CHECK(access(priv_key, R_OK) == 0 && access(pub_key, R_OK) == 0,
          "Suite 2 (CAS/prev): generated kira.key and kira.pub");

    rc = -1;
    const char *pack_argv[] = {
        KIRA_PKG_BIN, "pack", app_id, payload_src, bundle_path, "--key", priv_key, NULL
    };
    CHECK(run_command_capture_stdout(pack_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (CAS/prev): kira-pkg pack exited 0");

    /* Install the exact same bundle twice so both active/ and prev/ slots are populated */
    rc = -1;
    const char *install_argv[] = {
        KIRA_PKG_BIN, "install", bundle_path, store_dir, "--pubkey", pub_key, NULL
    };
    CHECK(run_command_capture_stdout(install_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (CAS/prev): first kira-pkg install exited 0");

    rc = -1;
    CHECK(run_command_capture_stdout(install_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (CAS/prev): second kira-pkg install of same bundle exited 0");

    /* Read recorded payload SHA-256 and verify <store>/objects/<sha256> */
    uint8_t sha_raw[128];
    size_t sha_raw_len = 0U;
    bool read_sha_ok = read_file_bytes(active_sha_path, sha_raw, sizeof(sha_raw) - 1U, &sha_raw_len);
    char sha_hex[65];
    sha_hex[0] = '\0';
    if (read_sha_ok && sha_raw_len >= 64U) {
        memcpy(sha_hex, sha_raw, 64U);
        sha_hex[64] = '\0';
    }
    CHECK(read_sha_ok && is_hex_string_len(sha_hex, 64U),
          "Suite 2 (CAS/prev): read 64-hex payload.sha256 from active slot");

    if (is_hex_string_len(sha_hex, 64U)) {
        int on = snprintf(obj_path, sizeof(obj_path), "%s/objects/%s", store_dir, sha_hex);
        struct stat st_obj;
        bool obj_exists = (on > 0 && (size_t)on < sizeof(obj_path) &&
                           stat(obj_path, &st_obj) == 0 && S_ISREG(st_obj.st_mode) &&
                           st_obj.st_size == (off_t)sizeof(payload_data));
        CHECK(obj_exists,
              "Suite 2 (CAS/prev): CAS object <store>/objects/<sha256> exists with matching size");
    } else {
        CHECK(false,
              "Suite 2 (CAS/prev): CAS object <store>/objects/<sha256> exists with matching size");
    }

    struct stat st_active;
    struct stat st_prev;
    bool both_slots_exist = (stat(active_payload, &st_active) == 0 && S_ISREG(st_active.st_mode) &&
                             stat(prev_payload, &st_prev) == 0 && S_ISREG(st_prev.st_mode));
    CHECK(both_slots_exist,
          "Suite 2 (CAS/prev): both active/ and prev/ slots contain regular payload.bin");

    if (both_slots_exist) {
        bool same_inode = (st_active.st_dev == st_prev.st_dev &&
                           st_active.st_ino == st_prev.st_ino);
        bool same_content = files_have_identical_content(active_payload, prev_payload);
        CHECK(same_inode || same_content,
              "Suite 2 (CAS/prev): active/ and prev/ payload.bin share st_ino or identical content");
    } else {
        CHECK(false,
              "Suite 2 (CAS/prev): active/ and prev/ payload.bin share st_ino or identical content");
    }

    /* Clean store must pass audit-store --json */
    rc = -1;
    const char *audit_argv[] = {
        KIRA_PKG_BIN, "audit-store", "--store", store_dir, "--json", NULL
    };
    CHECK(run_command_capture_stdout(audit_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (CAS/prev): clean audit-store --json exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 2 (CAS/prev): clean audit-store --json emitted valid RFC 8259 JSON");
    CHECK(json_has_bool_field(out, "ok", true),
          "Suite 2 (CAS/prev): clean audit-store --json returned \"ok\":true");
    CHECK(strstr(out, KIRA_EXPECTED_VERSION) != NULL,
          "Suite 2 (CAS/prev): audit-store --json reports version 0.1.0-alpha");

    /*
     * Tamper ONLY the prev/ slot payload without modifying active/ or objects/
     * (unlink the hardlinked prev/payload.bin first, then write a corrupted
     * regular file in its place so active/ remains intact).
     */
    char prev_slot_real[PATH_MAX];
    char prev_payload_real[PATH_MAX];
    bool prev_resolved = (realpath(prev_slot, prev_slot_real) != NULL &&
                          join_path(prev_payload_real, sizeof(prev_payload_real),
                                    prev_slot_real, "payload.bin"));
    CHECK(prev_resolved, "Suite 2 (CAS/prev): resolved canonical prev/ slot directory");

    if (prev_resolved) {
        payload_data[0] ^= 0xFFU;
        bool tampered = (unlink(prev_payload_real) == 0 &&
                         write_file_bytes(prev_payload_real, payload_data,
                                          sizeof(payload_data), 0644));
        CHECK(tampered,
              "Suite 2 (CAS/prev): replaced prev/ slot payload.bin with tampered bytes (active/ untouched)");

        if (tampered) {
            rc = -1;
            int run_rc = run_command_capture_stdout(audit_argv, out, out_cap, &rc);
            CHECK(run_rc == 0 && rc != 0,
                  "Suite 2 (CAS/prev): audit-store --json exited non-zero after prev/ payload tamper");
            CHECK(is_valid_json_object(out),
                  "Suite 2 (CAS/prev): tampered audit-store --json emitted valid RFC 8259 JSON");
            CHECK(json_has_bool_field(out, "ok", false),
                  "Suite 2 (CAS/prev): tampered audit-store --json returned \"ok\":false");
        }
    }
}

/* ----------------------------------------------------------------------
 * Suite 3: kira-init --selftest and kira-ctl --selftest
 * ---------------------------------------------------------------------- */

static void test_suite3_selftests(char *out, size_t out_cap) {
    int rc = -1;
    const char *init_argv[] = { KIRA_INIT_BIN, "--selftest", NULL };
    CHECK(run_command_capture_stdout(init_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 3 (selftests): kira-init --selftest exited 0");
    CHECK(strstr(out, "PASS") != NULL && strstr(out, "FAIL") == NULL,
          "Suite 3 (selftests): kira-init --selftest reported PASS with zero FAIL entries");

    rc = -1;
    const char *ctl_argv[] = { KIRA_CTL_BIN, "--selftest", NULL };
    CHECK(run_command_capture_stdout(ctl_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 3 (selftests): kira-ctl --selftest exited 0");
    CHECK(strstr(out, "PASS") != NULL && strstr(out, "FAIL") == NULL,
          "Suite 3 (selftests): kira-ctl --selftest reported PASS with zero FAIL entries");
}

int main(void) {
    (void)unsetenv("BASH_ENV");
    signal(SIGPIPE, SIG_IGN);

    CHECK(access(KIRA_INIT_BIN, X_OK) == 0, "binary ./build/kira-init is executable");
    CHECK(access(KIRA_CTL_BIN,  X_OK) == 0, "binary ./build/kira-ctl is executable");
    CHECK(access(KIRA_PKG_BIN,  X_OK) == 0, "binary ./build/kira-pkg is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team1_wave11_durability_slowloris (required ./build/* binaries missing)\n");
        return 1;
    }

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        fprintf(stderr, "FAIL: getcwd() failed: %s\n", strerror(errno));
        return 1;
    }

    char tmpdir[PATH_MAX];
    int n = snprintf(tmpdir, sizeof(tmpdir), "%s/build/kira_t1w11_XXXXXX", cwd);
    if (n <= 0 || (size_t)n >= sizeof(tmpdir)) {
        fprintf(stderr, "FAIL: temporary directory path overflow\n");
        return 1;
    }
    if (mkdtemp(tmpdir) == NULL) {
        fprintf(stderr, "FAIL: mkdtemp(%s) failed: %s\n", tmpdir, strerror(errno));
        return 1;
    }

    char *out = (char *)malloc(CMD_OUT_CAP);
    if (!out) {
        (void)rm_rf(tmpdir);
        fprintf(stderr, "FAIL: out of memory allocating command buffer\n");
        return 1;
    }

    test_suite1_slowloris_408_defense();
    test_suite2_cas_dedup_and_prev_audit(tmpdir, out, CMD_OUT_CAP);
    test_suite3_selftests(out, CMD_OUT_CAP);

    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory getcwd()/build/kira_t1w11_XXXXXX");

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team1_wave11_durability_slowloris (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave11_durability_slowloris (3/3 suites, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
