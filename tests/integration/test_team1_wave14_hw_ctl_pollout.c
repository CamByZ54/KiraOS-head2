/*
 * test_team1_wave14_hw_ctl_pollout.c — KiraOS v0.1.0-alpha Team 1 Wave 14
 * Hardware Telemetry CLI/HTTP, Auth-Token Whitespace Rejection & 0-Byte EOF Test
 *
 * Verifies RFC-W14 T1-W14-A/B behaviors against ./build/kira-ctl:
 *   1. ./build/kira-ctl hardware-telemetry --json exits 0 and emits JSON
 *      containing "s0ix" and "tpm2_present".
 *   2. A 0600 temp token file under ./build/ containing leading/trailing spaces
 *      ("  abcdef1234567890  \n") is rejected non-zero by:
 *      ./build/kira-ctl serve-http <port> --auth-token-file <bad_tok> --max-requests 1
 *   3. Spawns ./build/kira-ctl serve-http <port> --max-requests 1, connects and
 *      immediately closes a 0-byte TCP socket (empty EOF probe), then sends
 *      GET /api/hardware on a second socket asserting 200 OK (proving 0-byte EOF
 *      did not burn --max-requests 1 and GET /api/hardware works live).
 *
 * Cleans up child PIDs (kill + waitpid) and temporary files on exit.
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
#define REJECT_TIMEOUT_MS       2000LL
#define POLL_INTERVAL_MS        15L
#define HTTP_RECV_TIMEOUT_MS    2000LL
#define CMD_READ_TIMEOUT_MS     3000LL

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
    return (uint16_t)(19414U + ((unsigned)getpid() % 1000U));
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
                         size_t resp_cap) {
    int fd = connect_loopback(port);
    if (fd < 0) {
        return -1;
    }

    size_t req_len = strlen(request);
    if (!send_all(fd, request, req_len)) {
        close(fd);
        return -1;
    }

    (void)recv_http_response(fd, resp_buf, resp_cap, HTTP_RECV_TIMEOUT_MS);
    close(fd);

    return parse_http_status(resp_buf);
}

/* ----------------------------------------------------------------------
 * Process, pipe & token file helpers
 * ---------------------------------------------------------------------- */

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

static bool create_temp_token_file(char *path_buf, size_t path_cap, const char *content) {
    if (!path_buf || path_cap == 0U || !content) {
        return false;
    }
    int n = snprintf(path_buf, path_cap, "./build/kira_t1w14_tok_XXXXXX");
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

    size_t len = strlen(content);
    size_t written = 0U;
    while (written < len) {
        ssize_t w = write(fd, content + written, len - written);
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

static int run_cmd_capture_stdout(char *const argv[], char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0U) {
        return -1;
    }
    out_buf[0] = '\0';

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
        (void)dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);

        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }

        execv(argv[0], argv);
        _exit(127);
    }

    close(pipefd[1]);

    size_t total = 0U;
    long long deadline = monotonic_ms() + CMD_READ_TIMEOUT_MS;
    while (total + 1U < out_cap) {
        long long remaining = deadline - monotonic_ms();
        if (remaining <= 0) {
            break;
        }

        struct pollfd pfd;
        pfd.fd = pipefd[0];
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

        ssize_t n = read(pipefd[0], out_buf + total, out_cap - 1U - total);
        if (n > 0) {
            total += (size_t)n;
            out_buf[total] = '\0';
        } else if (n == 0) {
            break;
        } else {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
    }
    close(pipefd[0]);
    out_buf[total] = '\0';

    int status = 0;
    long long wait_deadline = monotonic_ms() + SHUTDOWN_TIMEOUT_MS;
    while (monotonic_ms() < wait_deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                return WEXITSTATUS(status);
            }
            return -1;
        }
        if (w < 0 && errno != EINTR) {
            return -1;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    cleanup_child(pid);
    return -1;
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

/* ----------------------------------------------------------------------
 * Test cases
 * ---------------------------------------------------------------------- */

static void test_hardware_telemetry_cli(void) {
    char *argv[] = {
        (char *)KIRA_CTL_BIN,
        (char *)"hardware-telemetry",
        (char *)"--json",
        NULL
    };
    char out[16384];
    int rc = run_cmd_capture_stdout(argv, out, sizeof(out));
    CHECK(rc == 0,
          "(1) kira-ctl hardware-telemetry --json exited 0");
    CHECK(strstr(out, "\"s0ix\"") != NULL,
          "(1) hardware-telemetry JSON output contains \"s0ix\"");
    CHECK(strstr(out, "\"tpm2_present\"") != NULL,
          "(1) hardware-telemetry JSON output contains \"tpm2_present\"");
}

static void test_whitespace_auth_token_rejected(void) {
    static const char bad_token_content[] = "  abcdef1234567890  \n";
    char bad_tok_path[PATH_MAX];
    bad_tok_path[0] = '\0';

    bool tok_ok = create_temp_token_file(bad_tok_path, sizeof(bad_tok_path), bad_token_content);
    CHECK(tok_ok,
          "(2) created 0600 temp token file with leading/trailing spaces under ./build/");
    if (!tok_ok) {
        return;
    }

    uint16_t port = pick_ephemeral_port();
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    pid_t pid = fork();
    CHECK(pid >= 0, "(2) forked kira-ctl serve-http with whitespace-padded token file");
    if (pid < 0) {
        (void)unlink(bad_tok_path);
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
            (char *)"--auth-token-file",
            bad_tok_path,
            (char *)"--max-requests",
            (char *)"1",
            NULL
        };
        execv(KIRA_CTL_BIN, argv);
        _exit(127);
    }

    bool exited = false;
    int status = 0;
    long long deadline = monotonic_ms() + REJECT_TIMEOUT_MS;
    while (monotonic_ms() < deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            exited = true;
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    if (!exited) {
        cleanup_child(pid);
    }

    CHECK(exited && WIFEXITED(status) && WEXITSTATUS(status) != 0,
          "(2) kira-ctl serve-http rejected whitespace-padded token file non-zero");
    CHECK(unlink(bad_tok_path) == 0,
          "(2) removed temporary whitespace token file under ./build/");
}

static void test_eof_probe_and_api_hardware(void) {
    uint16_t port = pick_ephemeral_port();
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    pid_t child_pid = fork();
    CHECK(child_pid >= 0, "(3) forked kira-ctl serve-http --max-requests 1");
    if (child_pid < 0) {
        return;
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
            (char *)"--max-requests",
            (char *)"1",
            NULL
        };
        execv(KIRA_CTL_BIN, argv);
        _exit(127);
    }

    bool died_early = false;
    bool ready = wait_for_http_ready(child_pid, port, &died_early);
    CHECK(!died_early && ready,
          "(3) kira-ctl serve-http listening on ephemeral loopback port");

    if (ready) {
        /* Connect and immediately close a 0-byte TCP socket (empty EOF probe) */
        int eof_fd = connect_loopback(port);
        CHECK(eof_fd >= 0, "(3) connected 0-byte TCP EOF probe socket");
        if (eof_fd >= 0) {
            close(eof_fd);
            /* Allow the server event loop to accept and reap the 0-byte EOF */
            sleep_ms(40);
        }

        int st = 0;
        pid_t alive = waitpid(child_pid, &st, WNOHANG);
        CHECK(alive == 0,
              "(3) 0-byte TCP EOF probe did not terminate serve-http (--max-requests 1 preserved)");

        /* Send GET /api/hardware on a second socket and assert 200 OK */
        char req_hw[256];
        snprintf(req_hw, sizeof(req_hw),
                 "GET /api/hardware HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Connection: close\r\n"
                 "\r\n",
                 (unsigned)port);

        char resp[8192];
        int status_hw = http_exchange(port, req_hw, resp, sizeof(resp));
        CHECK(status_hw == 200,
              "(3) GET /api/hardware after 0-byte EOF probe returned 200 OK");
    }

    cleanup_child(child_pid);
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
                "FAIL: test_team1_wave14_hw_ctl_pollout (./build/kira-ctl missing)\n");
        return 1;
    }

    test_hardware_telemetry_cli();
    test_whitespace_auth_token_rejected();
    test_eof_probe_and_api_hardware();

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team1_wave14_hw_ctl_pollout (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave14_hw_ctl_pollout (%d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
