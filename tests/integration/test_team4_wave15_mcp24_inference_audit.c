/*
 * test_team4_wave15_mcp24_inference_audit.c — KiraOS v0.1.0-alpha Team 4 Wave 15
 *                                             24-Tool KiraMCP-v2 (kira_io, kira_zram)
 *                                             & Live AF_UNIX Daemon IPC Audit
 *
 * Self-contained C11 integration test (auto-discovered by scripts/kira-qa-suite.sh,
 * compiles with -std=c11 -O2 -Wall -Wextra -Werror -Iinclude and zero extra .c files):
 *   Test 1: Run ./build/kira-ai --list-tools --json and assert exit 0, valid JSON,
 *           and both "kira_io" and "kira_zram" present.
 *   Test 2: Run ./build/kira-ai --query "JSON:io" and assert exit 0, valid JSON,
 *           "ok":true, and "tool":"kira_io".
 *   Test 3: Run ./build/kira-ai --query "JSON:zram" and assert exit 0, valid JSON,
 *           "ok":true, "tool":"kira_zram", and "zram_pressure=".
 *   Test 4: Spawn ./build/kira-ai --daemon <tmp_sock>, wait for socket readiness,
 *           query "JSON:io" and "JSON:zram" via ./build/kira-ctl ai <tmp_sock> ...,
 *           verify both return exit 0, valid JSON, and "ok":true, then cleanly
 *           terminate daemon via SIGTERM + waitpid() and unlink socket.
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

#define KIRA_AI_BIN       "./build/kira-ai"
#define KIRA_CTL_BIN      "./build/kira-ctl"
#define CMD_OUT_CAP       32768U
#define CMD_TIMEOUT_MS    5000L
#define DAEMON_READY_MS   2500L
#define JSON_MAX_DEPTH    64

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
        /* continue remaining sleep interval */
    }
}

static long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

static void unlink_if_set(char *path) {
    if (path && path[0] != '\0') {
        (void)unlink(path);
        path[0] = '\0';
    }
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

    unlink_if_set(g_tmp_sock_path);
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
 * AF_UNIX socket readiness helper
 * ------------------------------------------------------------------------- */
static bool probe_unix_socket_ready(const char *sock_path) {
    if (!sock_path) {
        return false;
    }
    struct stat st;
    if (lstat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        return false;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return false;
    }
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return (rc == 0);
}

/* -------------------------------------------------------------------------
 * Subprocess execution helper
 * ------------------------------------------------------------------------- */
typedef struct {
    int  exit_code;
    bool exited_normally;
    bool timed_out;
    char out[CMD_OUT_CAP];
} cmd_result_t;

static bool run_cmd(const char *bin, char *const argv[], cmd_result_t *res) {
    if (!bin || !argv || !res) {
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

        execv(bin, argv);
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
 * Test 1: ./build/kira-ai --list-tools --json advertises kira_io & kira_zram
 * ------------------------------------------------------------------------- */
static void test1_list_tools_includes_io_and_zram(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--list-tools",
        (char *)"--json",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 1: kira-ai --list-tools --json completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Test 1: kira-ai --list-tools --json exits 0");
    CHECK(is_valid_json(res.out),
          "Test 1: kira-ai --list-tools --json emitted valid JSON");
    CHECK(ends_with_closing_brace(res.out),
          "Test 1: kira-ai --list-tools --json ends cleanly with '}'");
    CHECK(strstr(res.out, "\"kira_io\"") != NULL,
          "Test 1: --list-tools --json contains \"kira_io\"");
    CHECK(strstr(res.out, "\"kira_zram\"") != NULL,
          "Test 1: --list-tools --json contains \"kira_zram\"");
}

/* -------------------------------------------------------------------------
 * Test 2: ./build/kira-ai --query "JSON:io"
 * ------------------------------------------------------------------------- */
static void test2_query_json_io(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:io",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 2: kira-ai --query JSON:io completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Test 2: kira-ai --query JSON:io exits 0");
    CHECK(is_valid_json(res.out),
          "Test 2: kira-ai --query JSON:io emitted valid JSON");
    CHECK(ends_with_closing_brace(res.out),
          "Test 2: kira-ai --query JSON:io ends cleanly with '}'");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Test 2: kira-ai --query JSON:io contains \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_io"),
          "Test 2: kira-ai --query JSON:io contains \"tool\":\"kira_io\"");
}

/* -------------------------------------------------------------------------
 * Test 3: ./build/kira-ai --query "JSON:zram"
 * ------------------------------------------------------------------------- */
static void test3_query_json_zram(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:zram",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 3: kira-ai --query JSON:zram completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Test 3: kira-ai --query JSON:zram exits 0");
    CHECK(is_valid_json(res.out),
          "Test 3: kira-ai --query JSON:zram emitted valid JSON");
    CHECK(ends_with_closing_brace(res.out),
          "Test 3: kira-ai --query JSON:zram ends cleanly with '}'");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Test 3: kira-ai --query JSON:zram contains \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_zram"),
          "Test 3: kira-ai --query JSON:zram contains \"tool\":\"kira_zram\"");
    CHECK(strstr(res.out, "zram_pressure=") != NULL,
          "Test 3: kira-ai --query JSON:zram includes \"zram_pressure=\" telemetry");
}

/* -------------------------------------------------------------------------
 * Test 4: Live daemon + kira-ctl ai <tmp_sock> JSON:io & JSON:zram round-trip
 * ------------------------------------------------------------------------- */
static bool start_kira_ai_daemon(void) {
    long pid_val = (long)getpid();
    int slen = snprintf(g_tmp_sock_path, sizeof(g_tmp_sock_path),
                        "./build/kira_t4w15_mcp24_%ld.sock", pid_val);
    bool path_ok = (slen > 0 && (size_t)slen < sizeof(g_tmp_sock_path));
    CHECK(path_ok, "Test 4: constructed temporary daemon socket path under ./build/");
    if (!path_ok) {
        g_tmp_sock_path[0] = '\0';
        return false;
    }
    (void)unlink(g_tmp_sock_path);

    pid_t pid = fork();
    CHECK(pid >= 0, "Test 4: fork() for ./build/kira-ai --daemon succeeded");
    if (pid < 0) {
        g_tmp_sock_path[0] = '\0';
        return false;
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

    bool ready = false;
    long deadline = monotonic_ms() + DAEMON_READY_MS;
    while (monotonic_ms() < deadline) {
        if (probe_unix_socket_ready(g_tmp_sock_path)) {
            ready = true;
            break;
        }
        sleep_ms(15L);
    }
    CHECK(ready, "Test 4: ./build/kira-ai --daemon socket became ready");
    return ready;
}

static void test4_daemon_ctl_io_and_zram(char *saved_sock, size_t saved_sock_sz) {
    if (!start_kira_ai_daemon()) {
        return;
    }
    if (saved_sock && saved_sock_sz > 0U) {
        snprintf(saved_sock, saved_sock_sz, "%s", g_tmp_sock_path);
    }

    /* 4a: JSON:io over AF_UNIX via kira-ctl ai */
    {
        char *argv[] = {
            (char *)KIRA_CTL_BIN,
            (char *)"ai",
            g_tmp_sock_path,
            (char *)"JSON:io",
            NULL
        };
        cmd_result_t res;
        bool ran = run_cmd(KIRA_CTL_BIN, argv, &res);

        CHECK(ran && !res.timed_out,
              "Test 4a: kira-ctl ai <sock> JSON:io completed without timeout");
        CHECK(res.exited_normally && res.exit_code == 0,
              "Test 4a: kira-ctl ai <sock> JSON:io exits 0");
        CHECK(is_valid_json(res.out),
              "Test 4a: kira-ctl ai <sock> JSON:io emitted valid JSON");
        CHECK(json_has_bool_field(res.out, "ok", true),
              "Test 4a: kira-ctl ai <sock> JSON:io contains \"ok\":true");
        CHECK(json_has_string_field(res.out, "tool", "kira_io"),
              "Test 4a: kira-ctl ai <sock> JSON:io contains \"tool\":\"kira_io\"");
    }

    /* 4b: JSON:zram over AF_UNIX via kira-ctl ai */
    {
        char *argv[] = {
            (char *)KIRA_CTL_BIN,
            (char *)"ai",
            g_tmp_sock_path,
            (char *)"JSON:zram",
            NULL
        };
        cmd_result_t res;
        bool ran = run_cmd(KIRA_CTL_BIN, argv, &res);

        CHECK(ran && !res.timed_out,
              "Test 4b: kira-ctl ai <sock> JSON:zram completed without timeout");
        CHECK(res.exited_normally && res.exit_code == 0,
              "Test 4b: kira-ctl ai <sock> JSON:zram exits 0");
        CHECK(is_valid_json(res.out),
              "Test 4b: kira-ctl ai <sock> JSON:zram emitted valid JSON");
        CHECK(json_has_bool_field(res.out, "ok", true),
              "Test 4b: kira-ctl ai <sock> JSON:zram contains \"ok\":true");
        CHECK(json_has_string_field(res.out, "tool", "kira_zram"),
              "Test 4b: kira-ctl ai <sock> JSON:zram contains \"tool\":\"kira_zram\"");
        CHECK(strstr(res.out, "zram_pressure=") != NULL,
              "Test 4b: kira-ctl ai <sock> JSON:zram includes \"zram_pressure=\"");
    }
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    atexit(stop_daemon_and_cleanup);

    struct stat ai_st;
    struct stat ctl_st;
    CHECK(stat(KIRA_AI_BIN, &ai_st) == 0 && S_ISREG(ai_st.st_mode),
          "Precondition: ./build/kira-ai exists");
    CHECK(stat(KIRA_CTL_BIN, &ctl_st) == 0 && S_ISREG(ctl_st.st_mode),
          "Precondition: ./build/kira-ctl exists");
    if (g_checks_failed > 0) {
        fprintf(stderr, "test_team4_wave15_mcp24_inference_audit: missing required binaries\n");
        return 1;
    }

    test1_list_tools_includes_io_and_zram();
    test2_query_json_io();
    test3_query_json_zram();

    char saved_sock[PATH_MAX];
    saved_sock[0] = '\0';
    test4_daemon_ctl_io_and_zram(saved_sock, sizeof(saved_sock));

    stop_daemon_and_cleanup();

    if (saved_sock[0] != '\0') {
        struct stat st;
        errno = 0;
        CHECK(lstat(saved_sock, &st) != 0 && errno == ENOENT,
              "Cleanup: temporary daemon socket removed");
    }

    printf("[test_team4_wave15_mcp24_inference_audit] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
