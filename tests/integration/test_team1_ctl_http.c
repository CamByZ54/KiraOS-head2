/*
 * test_team1_ctl_http.c — KiraOS v0.1.0-alpha Team 1 HTTP Control Plane
 *                         End-to-End Integration & Security Test
 *
 * Verifies ./build/kira-ctl serve-http <port> end-to-end using raw POSIX TCP
 * sockets (AF_INET, SOCK_STREAM) relative to CWD:
 *   1. Spawns ./build/kira-ctl serve-http <dynamic_port> and waits up to 3s
 *      for 127.0.0.1:<port> to accept TCP connections.
 *   2. GET /api/health HTTP/1.1       -> 200 OK, body contains "0.1.0-alpha"
 *   3. GET /api/status HTTP/1.1       -> 200 OK, body contains "wx_clean"
 *   4. GET /api/security HTTP/1.1     -> 200 OK, body contains "kptr_restrict"
 *   5. GET /../../etc/passwd HTTP/1.1 -> 404 (path traversal strictly rejected)
 *   6. Sends SIGTERM to kira-ctl and waits for clean exit (exit code 0).
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define KIRA_CTL_BIN            "./build/kira-ctl"
#define KIRA_EXPECTED_VERSION   "0.1.0-alpha"
#define HTTP_RESP_CAP           65536U
#define READY_TIMEOUT_MS        3000L
#define SHUTDOWN_TIMEOUT_MS     3000L
#define POLL_INTERVAL_MS        20L
#define SOCK_IO_TIMEOUT_SEC     3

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

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* retry remaining sleep */
    }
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

static bool send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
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

/*
 * Case-insensitive header lookup for Content-Length within the header block.
 * Returns true and stores length in *out_len if a valid Content-Length header
 * is found.
 */
static bool parse_content_length(const char *headers, size_t headers_len, size_t *out_len) {
    const char *p = headers;
    const char *end = headers + headers_len;

    while (p < end) {
        const char *line_end = memchr(p, '\n', (size_t)(end - p));
        size_t line_len = line_end ? (size_t)(line_end - p) : (size_t)(end - p);

        if (line_len >= 15U) {
            static const char key[] = "content-length:";
            bool match = true;
            for (size_t i = 0; i < 15U; i++) {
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
                    size_t parsed = 0;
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

/*
 * Performs a raw HTTP/1.1 GET request over AF_INET/SOCK_STREAM to
 * 127.0.0.1:<port> and stores the NUL-terminated response in out_buf.
 */
static bool http_get_raw(uint16_t port,
                         const char *path,
                         char *out_buf,
                         size_t out_cap,
                         size_t *out_len) {
    if (!path || !out_buf || out_cap < 2U) {
        return false;
    }
    out_buf[0] = '\0';
    if (out_len) {
        *out_len = 0;
    }

    int fd = connect_loopback(port);
    if (fd < 0) {
        return false;
    }

    char req[1024];
    int req_len = snprintf(req, sizeof(req),
                           "GET %s HTTP/1.1\r\n"
                           "Host: 127.0.0.1:%u\r\n"
                           "Connection: close\r\n"
                           "\r\n",
                           path,
                           (unsigned)port);
    if (req_len <= 0 || (size_t)req_len >= sizeof(req)) {
        close(fd);
        return false;
    }

    if (!send_all(fd, req, (size_t)req_len)) {
        close(fd);
        return false;
    }

    size_t total = 0;
    bool headers_done = false;
    bool has_content_len = false;
    size_t body_offset = 0;
    size_t expected_body_len = 0;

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

static bool extract_status_and_body(const char *resp,
                                    char *status_line,
                                    size_t status_cap,
                                    const char **body_out) {
    if (!resp || !status_line || status_cap == 0U || !body_out) {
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

    const char *sep = strstr(resp, "\r\n\r\n");
    if (sep) {
        *body_out = sep + 4;
        return true;
    }
    sep = strstr(resp, "\n\n");
    if (sep) {
        *body_out = sep + 2;
        return true;
    }

    return false;
}

static bool wait_for_http_ready(pid_t child_pid, uint16_t port, bool *died_early) {
    if (died_early) {
        *died_early = false;
    }

    long max_attempts = READY_TIMEOUT_MS / POLL_INTERVAL_MS;
    for (long attempt = 0; attempt < max_attempts; attempt++) {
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
    long max_attempts = SHUTDOWN_TIMEOUT_MS / POLL_INTERVAL_MS;
    for (long attempt = 0; attempt < max_attempts; attempt++) {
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

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    uint16_t port = (uint16_t)(18800 + (getpid() % 1000));
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    pid_t pid = fork();
    CHECK(pid >= 0, "fork() succeeded for kira-ctl serve-http");
    if (pid < 0) {
        fprintf(stderr, "FAIL: test_team1_ctl_http (fork failed: %s)\n", strerror(errno));
        return 1;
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
          "kira-ctl serve-http accepted TCP connections on 127.0.0.1:<port> within 3s");

    char *resp = calloc(1U, HTTP_RESP_CAP);
    CHECK(resp != NULL, "allocated HTTP response buffer");

    if (ready && resp != NULL) {
        char status_line[256];
        const char *body = NULL;
        size_t resp_len = 0;

        /* 1. GET /api/health */
        bool ok = http_get_raw(port, "/api/health", resp, HTTP_RESP_CAP, &resp_len);
        CHECK(ok, "GET /api/health returned HTTP response");
        if (ok) {
            bool parsed = extract_status_and_body(resp, status_line, sizeof(status_line), &body);
            CHECK(parsed, "GET /api/health parsed status line and body");
            if (parsed) {
                CHECK(strncmp(status_line, "HTTP/1.", 7) == 0 &&
                      strstr(status_line, "200 OK") != NULL,
                      "GET /api/health returned 200 OK");
                CHECK(strstr(body, KIRA_EXPECTED_VERSION) != NULL,
                      "GET /api/health body contains \"0.1.0-alpha\"");
            }
        }

        /* 2. GET /api/status */
        ok = http_get_raw(port, "/api/status", resp, HTTP_RESP_CAP, &resp_len);
        CHECK(ok, "GET /api/status returned HTTP response");
        if (ok) {
            bool parsed = extract_status_and_body(resp, status_line, sizeof(status_line), &body);
            CHECK(parsed, "GET /api/status parsed status line and body");
            if (parsed) {
                CHECK(strncmp(status_line, "HTTP/1.", 7) == 0 &&
                      strstr(status_line, "200 OK") != NULL,
                      "GET /api/status returned 200 OK");
                CHECK(strstr(body, "wx_clean") != NULL,
                      "GET /api/status body contains \"wx_clean\"");
            }
        }

        /* 3. GET /api/security */
        ok = http_get_raw(port, "/api/security", resp, HTTP_RESP_CAP, &resp_len);
        CHECK(ok, "GET /api/security returned HTTP response");
        if (ok) {
            bool parsed = extract_status_and_body(resp, status_line, sizeof(status_line), &body);
            CHECK(parsed, "GET /api/security parsed status line and body");
            if (parsed) {
                CHECK(strncmp(status_line, "HTTP/1.", 7) == 0 &&
                      strstr(status_line, "200 OK") != NULL,
                      "GET /api/security returned 200 OK");
                CHECK(strstr(body, "kptr_restrict") != NULL,
                      "GET /api/security body contains \"kptr_restrict\"");
            }
        }

        /* 4. GET /../../etc/passwd (path traversal security rejection) */
        ok = http_get_raw(port, "/../../etc/passwd", resp, HTTP_RESP_CAP, &resp_len);
        CHECK(ok, "GET /../../etc/passwd returned HTTP response");
        if (ok) {
            bool parsed = extract_status_and_body(resp, status_line, sizeof(status_line), &body);
            CHECK(parsed, "GET /../../etc/passwd parsed status line and body");
            if (parsed) {
                CHECK(strncmp(status_line, "HTTP/1.", 7) == 0 &&
                      strstr(status_line, " 404") != NULL,
                      "GET /../../etc/passwd strictly rejected with 404");
                CHECK(strstr(body, "root:") == NULL,
                      "GET /../../etc/passwd response body does not leak /etc/passwd");
            }
        }
    }

    free(resp);

    /* 5. SIGTERM clean shutdown */
    if (!died_early) {
        bool clean_exit = stop_server_cleanly(pid);
        CHECK(clean_exit, "kira-ctl serve-http exited cleanly (exit code 0) on SIGTERM");
    } else {
        CHECK(false, "kira-ctl serve-http exited cleanly (exit code 0) on SIGTERM");
    }

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_ctl_http (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_ctl_http (%d/%d checks passed, port=%u)\n",
           g_checks_run, g_checks_run, (unsigned)port);
    return 0;
}
