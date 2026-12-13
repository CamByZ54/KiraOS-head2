/*
 * test_team4_wave13_ai_evloop_audit.c — KiraOS v0.1.0-alpha Team 4 Wave 13
 *                                       Non-Blocking poll() kira-ai Daemon
 *                                       (Zero HoL DoS), Selftest, & JSON:mem
 *                                       Telemetry Audit
 *
 * Standalone C11 integration audit test validating:
 *   Suite 1: Non-blocking multi-client kira-ai daemon (zero head-of-line DoS)
 *            - Spawns ./build/kira-ai --daemon <tmp_sock> under ./build/.
 *            - Opens stalled Client A connected to <tmp_sock> (sends 0 bytes,
 *              holds socket open).
 *            - While Client A is stalled, opens Client B and sends
 *              "JSON:status\n", asserting Client B receives a valid JSON-RPC 2.0
 *              response in < 400 ms.
 *            - Cleans up daemon child PID (SIGTERM + waitpid) and temp socket.
 *   Suite 2: ./build/kira-ai --selftest
 *            - Exits 0 and emits SELFTEST PASS.
 *   Suite 3: ./build/kira-ai --query "JSON:mem"
 *            - Exits 0, returns valid JSON containing "pgmajfault=" and ending
 *              cleanly with '}'.
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_AI_BIN           "./build/kira-ai"
#define CMD_OUT_CAP           32768U
#define CMD_TIMEOUT_MS        5000L
#define DAEMON_READY_MS       2000L
#define CLIENT_B_DEADLINE_MS  400L
#define CLIENT_B_READ_CAP     16384U
#define JSON_MAX_DEPTH        64

static int   g_checks_run    = 0;
static int   g_checks_failed = 0;
static pid_t g_daemon_pid    = -1;
static char  g_tmp_sock_path[PATH_MAX];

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
        /* continue sleeping remaining interval */
    }
}

static long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

static void stop_daemon_and_cleanup(void) {
    if (g_daemon_pid > 0) {
        pid_t pid = g_daemon_pid;
        g_daemon_pid = -1;

        (void)kill(pid, SIGTERM);
        int status = 0;
        bool reaped = false;
        long deadline = monotonic_ms() + 1500L;
        while (monotonic_ms() < deadline) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                reaped = true;
                break;
            }
            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                reaped = true;
                break;
            }
            sleep_ms(10L);
        }
        if (!reaped) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
        }
    }

    if (g_tmp_sock_path[0] != '\0') {
        (void)unlink(g_tmp_sock_path);
        g_tmp_sock_path[0] = '\0';
    }
}

/* -------------------------------------------------------------------------
 * Minimal strict JSON syntax validator (RFC 8259)
 * ------------------------------------------------------------------------- */
typedef struct {
    const char *p;
    int         depth;
} json_parser_t;

static void json_skip_ws(json_parser_t *jp) {
    while (*jp->p == ' ' || *jp->p == '\t' || *jp->p == '\r' || *jp->p == '\n') {
        jp->p++;
    }
}

static bool json_parse_value(json_parser_t *jp);

static bool json_parse_string(json_parser_t *jp) {
    if (*jp->p != '"') {
        return false;
    }
    jp->p++;
    while (*jp->p != '\0') {
        unsigned char c = (unsigned char)*jp->p++;
        if (c == '"') {
            return true;
        }
        if (c < 0x20U) {
            return false;
        }
        if (c == '\\') {
            char esc = *jp->p++;
            switch (esc) {
            case '"': case '\\': case '/': case 'b':
            case 'f': case 'n': case 'r': case 't':
                break;
            case 'u':
                for (int i = 0; i < 4; i++) {
                    if (!isxdigit((unsigned char)jp->p[i])) {
                        return false;
                    }
                }
                jp->p += 4;
                break;
            default:
                return false;
            }
        }
    }
    return false;
}

static bool json_parse_number(json_parser_t *jp) {
    if (*jp->p == '-') {
        jp->p++;
    }
    if (*jp->p == '0') {
        jp->p++;
    } else if (isdigit((unsigned char)*jp->p)) {
        while (isdigit((unsigned char)*jp->p)) {
            jp->p++;
        }
    } else {
        return false;
    }
    if (*jp->p == '.') {
        jp->p++;
        if (!isdigit((unsigned char)*jp->p)) {
            return false;
        }
        while (isdigit((unsigned char)*jp->p)) {
            jp->p++;
        }
    }
    if (*jp->p == 'e' || *jp->p == 'E') {
        jp->p++;
        if (*jp->p == '+' || *jp->p == '-') {
            jp->p++;
        }
        if (!isdigit((unsigned char)*jp->p)) {
            return false;
        }
        while (isdigit((unsigned char)*jp->p)) {
            jp->p++;
        }
    }
    return true;
}

static bool json_parse_array(json_parser_t *jp) {
    if (*jp->p != '[') {
        return false;
    }
    jp->p++;
    json_skip_ws(jp);
    if (*jp->p == ']') {
        jp->p++;
        return true;
    }
    for (;;) {
        if (!json_parse_value(jp)) {
            return false;
        }
        json_skip_ws(jp);
        if (*jp->p == ',') {
            jp->p++;
            json_skip_ws(jp);
            continue;
        }
        if (*jp->p == ']') {
            jp->p++;
            return true;
        }
        return false;
    }
}

static bool json_parse_object(json_parser_t *jp) {
    if (*jp->p != '{') {
        return false;
    }
    jp->p++;
    json_skip_ws(jp);
    if (*jp->p == '}') {
        jp->p++;
        return true;
    }
    for (;;) {
        json_skip_ws(jp);
        if (!json_parse_string(jp)) {
            return false;
        }
        json_skip_ws(jp);
        if (*jp->p != ':') {
            return false;
        }
        jp->p++;
        if (!json_parse_value(jp)) {
            return false;
        }
        json_skip_ws(jp);
        if (*jp->p == ',') {
            jp->p++;
            continue;
        }
        if (*jp->p == '}') {
            jp->p++;
            return true;
        }
        return false;
    }
}

static bool json_parse_value(json_parser_t *jp) {
    if (jp->depth >= JSON_MAX_DEPTH) {
        return false;
    }
    jp->depth++;
    json_skip_ws(jp);
    bool ok = false;
    char c = *jp->p;
    if (c == '{') {
        ok = json_parse_object(jp);
    } else if (c == '[') {
        ok = json_parse_array(jp);
    } else if (c == '"') {
        ok = json_parse_string(jp);
    } else if (c == '-' || isdigit((unsigned char)c)) {
        ok = json_parse_number(jp);
    } else if (strncmp(jp->p, "true", 4) == 0) {
        jp->p += 4;
        ok = true;
    } else if (strncmp(jp->p, "false", 5) == 0) {
        jp->p += 5;
        ok = true;
    } else if (strncmp(jp->p, "null", 4) == 0) {
        jp->p += 4;
        ok = true;
    }
    jp->depth--;
    return ok;
}

static bool is_valid_json(const char *s) {
    if (!s || s[0] == '\0') {
        return false;
    }
    json_parser_t jp;
    jp.p = s;
    jp.depth = 0;
    if (!json_parse_value(&jp)) {
        return false;
    }
    json_skip_ws(&jp);
    return *jp.p == '\0';
}

static bool json_has_bool_field(const char *s, const char *key, bool expected) {
    if (!s || !key) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
    const char *lit = expected ? "true" : "false";
    size_t lit_len = strlen(lit);
    const char *p = s;
    while ((p = strstr(p, needle)) != NULL) {
        p += (size_t)n;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p != ':') {
            continue;
        }
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (strncmp(p, lit, lit_len) == 0 &&
            !isalnum((unsigned char)p[lit_len]) && p[lit_len] != '_') {
            return true;
        }
    }
    return false;
}

static bool json_has_string_field(const char *s, const char *key, const char *expected) {
    if (!s || !key || !expected) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
    size_t elen = strlen(expected);
    const char *p = s;
    while ((p = strstr(p, needle)) != NULL) {
        p += (size_t)n;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p != ':') {
            continue;
        }
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p != '"') {
            continue;
        }
        p++;
        if (strncmp(p, expected, elen) == 0 && p[elen] == '"') {
            return true;
        }
    }
    return false;
}

static bool ends_with_closing_brace(const char *s) {
    if (!s) {
        return false;
    }
    size_t len = strlen(s);
    while (len > 0U &&
           (s[len - 1U] == ' ' || s[len - 1U] == '\t' ||
            s[len - 1U] == '\r' || s[len - 1U] == '\n')) {
        len--;
    }
    return (len > 0U && s[len - 1U] == '}');
}

/* -------------------------------------------------------------------------
 * AF_UNIX client connection helper
 * ------------------------------------------------------------------------- */
static int connect_unix_socket(const char *sock_path) {
    if (!sock_path) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -1;
    }
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool write_all_fd(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

static ssize_t read_response_with_timeout(int fd, char *out, size_t cap, long timeout_ms) {
    if (!out || cap < 2U) {
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }

    size_t total = 0;
    long deadline = monotonic_ms() + timeout_ms;
    out[0] = '\0';

    for (;;) {
        long rem = deadline - monotonic_ms();
        if (rem <= 0) {
            break;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, (int)rem);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (pr == 0) {
            break;
        }
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            bool got_eof = false;
            for (;;) {
                if (total + 1U >= cap) {
                    got_eof = true;
                    break;
                }
                ssize_t n = read(fd, out + total, (cap - 1U) - total);
                if (n > 0) {
                    total += (size_t)n;
                    out[total] = '\0';
                } else if (n == 0) {
                    got_eof = true;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    if (errno == EINTR) {
                        continue;
                    }
                    return -1;
                }
            }
            if (got_eof || (total > 0U && memchr(out, '\n', total) != NULL)) {
                break;
            }
        }
    }
    out[total] = '\0';
    return (ssize_t)total;
}

/* -------------------------------------------------------------------------
 * Subprocess execution helper (invokes relative ./build/kira-ai)
 * ------------------------------------------------------------------------- */
typedef struct {
    int  exit_code;
    bool exited_normally;
    bool timed_out;
    char out[CMD_OUT_CAP];
} cmd_result_t;

static bool run_kira_ai(char *const argv[], cmd_result_t *res) {
    if (!argv || !res) {
        return false;
    }
    memset(res, 0, sizeof(*res));
    res->exit_code = -1;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }

    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(pipefd[1]);

        execv(KIRA_AI_BIN, argv);
        _exit(127);
    }

    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    size_t total = 0;
    bool eof = false;
    long deadline = monotonic_ms() + CMD_TIMEOUT_MS;

    while (!eof) {
        long rem = deadline - monotonic_ms();
        if (rem <= 0) {
            res->timed_out = true;
            break;
        }
        struct pollfd pfd;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, (int)(rem > 200L ? 200L : rem));
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            continue;
        }
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            for (;;) {
                char buf[1024];
                ssize_t n = read(pipefd[0], buf, sizeof(buf));
                if (n > 0) {
                    size_t copy_len = (size_t)n;
                    if (total + copy_len >= sizeof(res->out)) {
                        copy_len = (sizeof(res->out) - 1U) - total;
                    }
                    if (copy_len > 0U) {
                        memcpy(res->out + total, buf, copy_len);
                        total += copy_len;
                    }
                } else if (n == 0) {
                    eof = true;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    if (errno == EINTR) {
                        continue;
                    }
                    eof = true;
                    break;
                }
            }
        }
    }
    res->out[total] = '\0';
    close(pipefd[0]);

    int status = 0;
    if (res->timed_out) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        return false;
    }

    while (monotonic_ms() < deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                res->exited_normally = true;
                res->exit_code = WEXITSTATUS(status);
            }
            return true;
        }
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        sleep_ms(10L);
    }

    res->timed_out = true;
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Suite 1: Non-blocking poll() multi-client kira-ai daemon (zero HoL DoS)
 * ------------------------------------------------------------------------- */
static void test_suite1_daemon_zero_hol_dos(void) {
    int plen = snprintf(g_tmp_sock_path, sizeof(g_tmp_sock_path),
                        "./build/kira_t4w13_evloop_%ld.sock", (long)getpid());
    bool path_ok = (plen > 0 && (size_t)plen < sizeof(g_tmp_sock_path));
    CHECK(path_ok, "Suite 1: constructed temporary daemon socket path under ./build/");
    if (!path_ok) {
        g_tmp_sock_path[0] = '\0';
        return;
    }
    (void)unlink(g_tmp_sock_path);

    char saved_sock_path[PATH_MAX];
    snprintf(saved_sock_path, sizeof(saved_sock_path), "%s", g_tmp_sock_path);

    pid_t pid = fork();
    CHECK(pid >= 0, "Suite 1: fork() for ./build/kira-ai --daemon succeeded");
    if (pid < 0) {
        g_tmp_sock_path[0] = '\0';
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
            (char *)KIRA_AI_BIN,
            (char *)"--daemon",
            g_tmp_sock_path,
            NULL
        };
        execv(KIRA_AI_BIN, argv);
        _exit(127);
    }
    g_daemon_pid = pid;

    /* Wait for daemon socket to appear and accept Client A */
    int client_a = -1;
    long ready_deadline = monotonic_ms() + DAEMON_READY_MS;
    while (monotonic_ms() < ready_deadline) {
        struct stat st;
        if (lstat(g_tmp_sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            client_a = connect_unix_socket(g_tmp_sock_path);
            if (client_a >= 0) {
                break;
            }
        }
        sleep_ms(15L);
    }

    CHECK(client_a >= 0,
          "Suite 1: stalled Client A connected to ./build/kira-ai --daemon socket");
    if (client_a < 0) {
        stop_daemon_and_cleanup();
        return;
    }

    /* Hold Client A open with 0 bytes sent so a blocking daemon would stall */
    sleep_ms(25L);

    long t0 = monotonic_ms();
    int client_b = connect_unix_socket(g_tmp_sock_path);
    CHECK(client_b >= 0,
          "Suite 1: Client B connected while Client A is stalled");

    char resp[CLIENT_B_READ_CAP];
    memset(resp, 0, sizeof(resp));
    bool sent_ok = false;
    ssize_t rlen = -1;
    long elapsed_ms = -1;

    if (client_b >= 0) {
        static const char req[] = "JSON:status\n";
        sent_ok = write_all_fd(client_b, req, sizeof(req) - 1U);
        if (sent_ok) {
            rlen = read_response_with_timeout(client_b, resp, sizeof(resp), 1500L);
        }
        elapsed_ms = monotonic_ms() - t0;
        close(client_b);
    }

    bool client_a_still_open = (fcntl(client_a, F_GETFD) >= 0);
    close(client_a);

    CHECK(client_a_still_open,
          "Suite 1: Client A remained open for entire Client B request");
    CHECK(sent_ok,
          "Suite 1: Client B wrote \"JSON:status\\n\" successfully");
    CHECK(rlen > 0,
          "Suite 1: Client B received non-empty response while Client A stalled");
    CHECK(elapsed_ms >= 0 && elapsed_ms < CLIENT_B_DEADLINE_MS,
          "Suite 1: Client B received response in < 400 ms (zero HoL DoS)");
    CHECK(is_valid_json(resp),
          "Suite 1: Client B JSON:status response is valid JSON");
    CHECK(json_has_string_field(resp, "jsonrpc", "2.0"),
          "Suite 1: Client B JSON:status response has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(resp, "ok", true),
          "Suite 1: Client B JSON:status response has \"ok\":true");

    stop_daemon_and_cleanup();

    struct stat st;
    errno = 0;
    CHECK(lstat(saved_sock_path, &st) != 0 && errno == ENOENT,
          "Suite 1: temporary daemon socket cleaned up from ./build/");
}

/* -------------------------------------------------------------------------
 * Suite 2: ./build/kira-ai --selftest
 * ------------------------------------------------------------------------- */
static void test_suite2_selftest(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--selftest",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 2: --selftest completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 2: --selftest exits 0");
    CHECK(strstr(res.out, "SELFTEST PASS") != NULL,
          "Suite 2: --selftest output contains SELFTEST PASS");
}

/* -------------------------------------------------------------------------
 * Suite 3: ./build/kira-ai --query "JSON:mem"
 * ------------------------------------------------------------------------- */
static void test_suite3_query_mem(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:mem",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 3: --query JSON:mem completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 3: --query JSON:mem exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 3: --query JSON:mem output is valid JSON");
    CHECK(ends_with_closing_brace(res.out),
          "Suite 3: --query JSON:mem output ends cleanly with '}'");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 3: --query JSON:mem has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 3: --query JSON:mem has \"ok\":true");
    CHECK(strstr(res.out, "pgmajfault=") != NULL,
          "Suite 3: --query JSON:mem contains \"pgmajfault=\"");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    atexit(stop_daemon_and_cleanup);

    struct stat bin_st;
    CHECK(stat(KIRA_AI_BIN, &bin_st) == 0 && S_ISREG(bin_st.st_mode),
          "Precondition: ./build/kira-ai exists");
    if (g_checks_failed > 0) {
        fprintf(stderr, "test_team4_wave13_ai_evloop_audit: missing %s\n", KIRA_AI_BIN);
        return 1;
    }

    test_suite1_daemon_zero_hol_dos();
    test_suite2_selftest();
    test_suite3_query_mem();

    stop_daemon_and_cleanup();

    printf("[test_team4_wave13_ai_evloop_audit] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
