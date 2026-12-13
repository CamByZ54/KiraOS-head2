/*
 * test_team1_wave12_ctl_auth_nft_core.c — KiraOS v0.1.0-alpha Team 1 Wave 12
 * Control-Plane Token Auth & Non-Blocking Concurrency Integration Test
 *
 * Spawns ./build/kira-ctl serve-http on an ephemeral loopback port with a
 * 0600 token file under ./build/ and --max-requests 6, then verifies:
 *   1. POST /api/service/reset-restarts without X-Kira-Token -> 401 Unauthorized.
 *   2. POST /api/service/reset-restarts with wrong X-Kira-Token -> 401 Unauthorized.
 *   3. Concurrent non-blocking check: a stalled client socket sends 1 byte 'G'
 *      and stays open while a second socket sends GET /api/health -> 200 OK
 *      in < 500 ms (zero head-of-line blocking).
 *
 * Cleans up the child process (kill + waitpid) and temporary token file on exit.
 */
#define _GNU_SOURCE

#include <arpa/inet.h>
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

#define KIRA_CTL_BIN            "./build/kira-ctl"
#define READY_TIMEOUT_MS        2000LL
#define SHUTDOWN_TIMEOUT_MS     1500LL
#define POLL_INTERVAL_MS        15L
#define HTTP_RECV_TIMEOUT_MS    2000LL
#define HEALTH_MAX_LATENCY_MS   500LL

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
 * Time & loopback TCP helpers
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
    return (uint16_t)(18942U + ((unsigned)getpid() % 1000U));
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

static bool send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0U;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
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

static size_t recv_http_response(int fd, char *buf, size_t cap, long long timeout_ms) {
    if (!buf || cap == 0U) {
        return 0U;
    }
    buf[0] = '\0';
    size_t total = 0U;
    long long deadline = monotonic_ms() + timeout_ms;

    while (total + 1U < cap) {
        long long remaining = deadline - monotonic_ms();
        if (remaining <= 0) {
            break;
        }

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int prc = poll(&pfd, 1, (int)remaining);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            break;
        }

        ssize_t n = recv(fd, buf + total, cap - 1U - total, 0);
        if (n > 0) {
            total += (size_t)n;
            buf[total] = '\0';
        } else if (n == 0) {
            break;
        } else {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
    }

    buf[total] = '\0';
    return total;
}

static int parse_http_status(const char *resp) {
    if (!resp || strncmp(resp, "HTTP/", 5U) != 0) {
        return -1;
    }
    const char *sp = strchr(resp, ' ');
    if (!sp) {
        return -1;
    }
    while (*sp == ' ') {
        sp++;
    }
    if (sp[0] < '1' || sp[0] > '5' ||
        sp[1] < '0' || sp[1] > '9' ||
        sp[2] < '0' || sp[2] > '9') {
        return -1;
    }
    return (sp[0] - '0') * 100 + (sp[1] - '0') * 10 + (sp[2] - '0');
}

static int http_exchange(uint16_t port,
                         const char *request,
                         char *resp_buf,
                         size_t resp_cap,
                         long long *elapsed_ms_out) {
    long long t0 = monotonic_ms();
    int fd = connect_loopback(port);
    if (fd < 0) {
        if (elapsed_ms_out) {
            *elapsed_ms_out = monotonic_ms() - t0;
        }
        return -1;
    }

    size_t req_len = strlen(request);
    if (!send_all(fd, request, req_len)) {
        close(fd);
        if (elapsed_ms_out) {
            *elapsed_ms_out = monotonic_ms() - t0;
        }
        return -1;
    }

    (void)recv_http_response(fd, resp_buf, resp_cap, HTTP_RECV_TIMEOUT_MS);
    close(fd);

    if (elapsed_ms_out) {
        *elapsed_ms_out = monotonic_ms() - t0;
    }
    return parse_http_status(resp_buf);
}

/* ----------------------------------------------------------------------
 * Token file & server lifecycle helpers
 * ---------------------------------------------------------------------- */

static bool create_temp_token_file(char *path_buf, size_t path_cap, const char *token_hex) {
    if (!path_buf || path_cap == 0U || !token_hex) {
        return false;
    }
    int n = snprintf(path_buf, path_cap, "./build/kira_t1w12_tok_XXXXXX");
    if (n <= 0 || (size_t)n >= path_cap) {
        return false;
    }

    int fd = mkstemp(path_buf);
    if (fd < 0) {
        return false;
    }

    if (fchmod(fd, 0600) != 0) {
        close(fd);
        (void)unlink(path_buf);
        return false;
    }

    size_t len = strlen(token_hex);
    size_t written = 0U;
    while (written < len) {
        ssize_t w = write(fd, token_hex + written, len - written);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            (void)unlink(path_buf);
            return false;
        }
        if (w == 0) {
            close(fd);
            (void)unlink(path_buf);
            return false;
        }
        written += (size_t)w;
    }

    if (close(fd) != 0) {
        (void)unlink(path_buf);
        return false;
    }

    struct stat st;
    if (stat(path_buf, &st) != 0 || (st.st_mode & 0777) != 0600) {
        (void)unlink(path_buf);
        return false;
    }
    return true;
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

static void cleanup_child(pid_t child_pid) {
    if (child_pid <= 0) {
        return;
    }

    int status = 0;
    pid_t w = waitpid(child_pid, &status, WNOHANG);
    if (w == child_pid) {
        return;
    }

    (void)kill(child_pid, SIGTERM);
    long long deadline = monotonic_ms() + SHUTDOWN_TIMEOUT_MS;
    while (monotonic_ms() < deadline) {
        w = waitpid(child_pid, &status, WNOHANG);
        if (w == child_pid || (w < 0 && errno != EINTR)) {
            return;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    (void)kill(child_pid, SIGKILL);
    while (waitpid(child_pid, &status, 0) < 0 && errno == EINTR) {
        /* wait for SIGKILL reap */
    }
}

/* ----------------------------------------------------------------------
 * Main integration test entry point
 * ---------------------------------------------------------------------- */

int main(void) {
    (void)unsetenv("BASH_ENV");
    signal(SIGPIPE, SIG_IGN);

    CHECK(access(KIRA_CTL_BIN, X_OK) == 0, "binary ./build/kira-ctl is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team1_wave12_ctl_auth_nft_core (./build/kira-ctl missing)\n");
        return 1;
    }

    static const char valid_token[] = "a9f0c31e8b472d65e1094c7a3f82b5d6";
    static const char wrong_token[] = "00000000000000000000000000000000";

    char token_path[PATH_MAX];
    token_path[0] = '\0';
    bool token_ok = create_temp_token_file(token_path, sizeof(token_path), valid_token);
    CHECK(token_ok, "created 0600 temp token file under ./build/");
    if (!token_ok) {
        return 1;
    }

    uint16_t port = pick_ephemeral_port();
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    pid_t child_pid = fork();
    CHECK(child_pid >= 0, "forked ./build/kira-ctl serve-http child process");
    if (child_pid < 0) {
        (void)unlink(token_path);
        return 1;
    }

    if (child_pid == 0) {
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
            (char *)"--auth-token-file",
            token_path,
            (char *)"--max-requests",
            (char *)"6",
            NULL
        };
        execv(KIRA_CTL_BIN, argv);
        _exit(127);
    }

    bool died_early = false;
    bool ready = wait_for_http_ready(child_pid, port, &died_early);
    CHECK(!died_early && ready,
          "kira-ctl serve-http listening on ephemeral loopback port");

    if (ready) {
        char resp[4096];

        /* (a) POST /api/service/reset-restarts WITHOUT X-Kira-Token -> 401 */
        char req_no_token[512];
        snprintf(req_no_token, sizeof(req_no_token),
                 "POST /api/service/reset-restarts HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: 2\r\n"
                 "Connection: close\r\n"
                 "\r\n"
                 "{}",
                 (unsigned)port);
        int status_no_token = http_exchange(port, req_no_token, resp, sizeof(resp), NULL);
        CHECK(status_no_token == 401,
              "(a) POST /api/service/reset-restarts without X-Kira-Token returned 401 Unauthorized");

        /* (b) POST /api/service/reset-restarts WITH wrong X-Kira-Token -> 401 */
        char req_wrong_token[512];
        snprintf(req_wrong_token, sizeof(req_wrong_token),
                 "POST /api/service/reset-restarts HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "X-Kira-Token: %s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: 2\r\n"
                 "Connection: close\r\n"
                 "\r\n"
                 "{}",
                 (unsigned)port, wrong_token);
        int status_wrong_token = http_exchange(port, req_wrong_token, resp, sizeof(resp), NULL);
        CHECK(status_wrong_token == 401,
              "(b) POST /api/service/reset-restarts with wrong X-Kira-Token returned 401 Unauthorized");

        /*
         * (c) Concurrent non-blocking check: open a stalled client socket,
         * send 1 byte 'G', keep it stalled while sending GET /api/health on
         * a second socket, and assert 200 OK in < 500 ms.
         */
        int stalled_fd = connect_loopback(port);
        CHECK(stalled_fd >= 0,
              "(c) connected stalled client socket to kira-ctl serve-http");

        if (stalled_fd >= 0) {
            ssize_t sent_one = send(stalled_fd, "G", 1U, MSG_NOSIGNAL);
            CHECK(sent_one == 1,
                  "(c) stalled client socket transmitted partial byte 'G'");

            /* Let the server accept() and read the partial byte before probing health */
            sleep_ms(30);

            char req_health[256];
            snprintf(req_health, sizeof(req_health),
                     "GET /api/health HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%u\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     (unsigned)port);
            long long health_ms = 0;
            int status_health = http_exchange(port, req_health, resp, sizeof(resp), &health_ms);
            CHECK(status_health == 200,
                  "(c) concurrent GET /api/health returned 200 OK while stalled client held open");
            CHECK(health_ms < HEALTH_MAX_LATENCY_MS,
                  "(c) concurrent GET /api/health completed in < 500 ms (zero head-of-line blocking)");

            close(stalled_fd);
        }
    }

    cleanup_child(child_pid);
    CHECK(unlink(token_path) == 0, "removed temporary token file under ./build/");

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team1_wave12_ctl_auth_nft_core (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave12_ctl_auth_nft_core (%d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
