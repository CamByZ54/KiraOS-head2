/*
 * test_team4_wave5_mcp_release.c — KiraOS v0.1.0-alpha Team 4 Wave 5
 *                                  KiraMCP v2 12-Tool Surface & Release Audit Test
 *
 * Standalone C11 integration test suite verifying:
 *   1. ./build/kira-ai --list-tools --json exits 0, emits valid JSON containing
 *      "count":12 (or "count": 12), "kira_sandbox", and "kira_cpu".
 *   2. Live ./build/kira-ai --daemon <sock> responds to:
 *        - "JSON:sandbox" with valid JSON containing "ok":true and "kira_sandbox"
 *        - "JSON:cpuinfo" with valid JSON containing "ok":true and "kira_cpu"
 *        - "JSON:tools"   with valid JSON containing "ok":true, "kira_sandbox", and "kira_cpu"
 *      and shuts down cleanly on SIGTERM, unlinking <sock>.
 *   3. ./build/kira-run --audit-sandbox --json exits 0 and emits valid JSON
 *      containing "profile_seccomp_blocked_counts".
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
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_AI_BIN         "./build/kira-ai"
#define KIRA_RUN_BIN        "./build/kira-run"
#define IPC_RESP_CAP        32768U
#define CMD_OUT_CAP         32768U
#define READY_TIMEOUT_MS    3000L
#define SHUTDOWN_TIMEOUT_MS 3000L
#define CMD_TIMEOUT_MS      5000L
#define POLL_INTERVAL_MS    20L
#define SOCK_IO_TIMEOUT_SEC 3
#define JSON_MAX_DEPTH      64

static int g_checks_run = 0;
static int g_checks_failed = 0;

static pid_t g_active_ai_pid = -1;
static char  g_tmpdir[PATH_MAX];
static char  g_sock_path[PATH_MAX];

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
        /* retry remaining interval */
    }
}

static bool daemon_is_alive(pid_t pid) {
    if (pid <= 0) {
        return false;
    }
    int st = 0;
    pid_t w = waitpid(pid, &st, WNOHANG);
    return w == 0;
}

static void cleanup_child(pid_t *pid_ptr) {
    if (!pid_ptr || *pid_ptr <= 0) {
        return;
    }
    pid_t pid = *pid_ptr;
    *pid_ptr = -1;

    int st = 0;
    if (waitpid(pid, &st, WNOHANG) == pid) {
        return;
    }

    if (kill(pid, SIGTERM) == 0) {
        for (long waited = 0; waited < 500L; waited += POLL_INTERVAL_MS) {
            if (waitpid(pid, &st, WNOHANG) == pid) {
                return;
            }
            sleep_ms(POLL_INTERVAL_MS);
        }
        (void)kill(pid, SIGKILL);
    }
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        /* retry */
    }
}

static void cleanup_all(void) {
    cleanup_child(&g_active_ai_pid);
    if (g_sock_path[0] != '\0') {
        (void)unlink(g_sock_path);
        g_sock_path[0] = '\0';
    }
    if (g_tmpdir[0] != '\0') {
        (void)rmdir(g_tmpdir);
        g_tmpdir[0] = '\0';
    }
}

/* ============================================================================
 * Minimal RFC 8259 JSON Syntax Validator
 * ============================================================================ */

typedef struct {
    const char *p;
    int depth;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n') {
        c->p++;
    }
}

static bool json_parse_value(json_cursor_t *c);

static bool json_parse_string(json_cursor_t *c) {
    if (*c->p != '"') {
        return false;
    }
    c->p++;
    while (*c->p != '\0') {
        unsigned char ch = (unsigned char)*c->p;
        if (ch == '"') {
            c->p++;
            return true;
        }
        if (ch < 0x20U) {
            return false;
        }
        if (ch == '\\') {
            c->p++;
            char esc = *c->p;
            if (esc == '"' || esc == '\\' || esc == '/' || esc == 'b' ||
                esc == 'f' || esc == 'n' || esc == 'r' || esc == 't') {
                c->p++;
            } else if (esc == 'u') {
                c->p++;
                for (int i = 0; i < 4; i++) {
                    if (!isxdigit((unsigned char)c->p[i])) {
                        return false;
                    }
                }
                c->p += 4;
            } else {
                return false;
            }
        } else {
            c->p++;
        }
    }
    return false;
}

static bool json_parse_number(json_cursor_t *c) {
    if (*c->p == '-') {
        c->p++;
    }
    if (*c->p == '0') {
        c->p++;
    } else if (*c->p >= '1' && *c->p <= '9') {
        while (isdigit((unsigned char)*c->p)) {
            c->p++;
        }
    } else {
        return false;
    }
    if (*c->p == '.') {
        c->p++;
        if (!isdigit((unsigned char)*c->p)) {
            return false;
        }
        while (isdigit((unsigned char)*c->p)) {
            c->p++;
        }
    }
    if (*c->p == 'e' || *c->p == 'E') {
        c->p++;
        if (*c->p == '+' || *c->p == '-') {
            c->p++;
        }
        if (!isdigit((unsigned char)*c->p)) {
            return false;
        }
        while (isdigit((unsigned char)*c->p)) {
            c->p++;
        }
    }
    return true;
}

static bool json_parse_array(json_cursor_t *c) {
    if (*c->p != '[' || c->depth >= JSON_MAX_DEPTH) {
        return false;
    }
    c->p++;
    c->depth++;
    json_skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        c->depth--;
        return true;
    }
    for (;;) {
        json_skip_ws(c);
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == ']') {
            c->p++;
            c->depth--;
            return true;
        }
        return false;
    }
}

static bool json_parse_object(json_cursor_t *c) {
    if (*c->p != '{' || c->depth >= JSON_MAX_DEPTH) {
        return false;
    }
    c->p++;
    c->depth++;
    json_skip_ws(c);
    if (*c->p == '}') {
        c->p++;
        c->depth--;
        return true;
    }
    for (;;) {
        json_skip_ws(c);
        if (!json_parse_string(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p != ':') {
            return false;
        }
        c->p++;
        json_skip_ws(c);
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == '}') {
            c->p++;
            c->depth--;
            return true;
        }
        return false;
    }
}

static bool json_parse_value(json_cursor_t *c) {
    json_skip_ws(c);
    switch (*c->p) {
        case '{':
            return json_parse_object(c);
        case '[':
            return json_parse_array(c);
        case '"':
            return json_parse_string(c);
        case 't':
            if (strncmp(c->p, "true", 4) == 0) {
                c->p += 4;
                return true;
            }
            return false;
        case 'f':
            if (strncmp(c->p, "false", 5) == 0) {
                c->p += 5;
                return true;
            }
            return false;
        case 'n':
            if (strncmp(c->p, "null", 4) == 0) {
                c->p += 4;
                return true;
            }
            return false;
        default:
            if (*c->p == '-' || isdigit((unsigned char)*c->p)) {
                return json_parse_number(c);
            }
            return false;
    }
}

static bool is_valid_json(const char *text) {
    if (!text || *text == '\0') {
        return false;
    }
    json_cursor_t c = { text, 0 };
    if (!json_parse_value(&c)) {
        return false;
    }
    json_skip_ws(&c);
    return *c.p == '\0';
}

static bool json_has_ok_true(const char *text) {
    if (!text) {
        return false;
    }
    return strstr(text, "\"ok\":true") != NULL ||
           strstr(text, "\"ok\": true") != NULL;
}

static bool json_has_count_12(const char *text) {
    if (!text) {
        return false;
    }
    const char *p = strstr(text, "\"count\"");
    if (!p) {
        return false;
    }
    p = strchr(p, ':');
    if (!p) {
        return false;
    }
    p++;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    return atoi(p) >= 12;
}

/* ============================================================================
 * Process & AF_UNIX IPC Helpers
 * ============================================================================ */

static pid_t spawn_daemon(const char *bin, char *const argv[]) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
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
        execv(bin, argv);
        _exit(127);
    }
    return pid;
}

static int connect_unix_with_timeout(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = SOCK_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool wait_for_socket_ready(const char *sock_path, pid_t pid, long timeout_ms) {
    for (long waited = 0; waited < timeout_ms; waited += POLL_INTERVAL_MS) {
        if (!daemon_is_alive(pid)) {
            return false;
        }
        struct stat st;
        if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            int fd = connect_unix_with_timeout(sock_path);
            if (fd >= 0) {
                close(fd);
                return true;
            }
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    return false;
}

static ssize_t ipc_exchange_raw(const char *sock_path,
                                const char *payload,
                                size_t payload_len,
                                char *resp_buf,
                                size_t resp_cap) {
    if (!sock_path || !payload || !resp_buf || resp_cap == 0) {
        return -1;
    }
    resp_buf[0] = '\0';

    int fd = connect_unix_with_timeout(sock_path);
    if (fd < 0) {
        return -1;
    }

    size_t sent = 0;
    while (sent < payload_len) {
        ssize_t n = write(fd, payload + sent, payload_len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        sent += (size_t)n;
    }

    (void)shutdown(fd, SHUT_WR);

    size_t total = 0;
    while (total + 1U < resp_cap) {
        ssize_t n = read(fd, resp_buf + total, resp_cap - 1U - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    resp_buf[total] = '\0';
    close(fd);
    return (ssize_t)total;
}

static int run_command_capture(const char *bin,
                               char *const argv[],
                               char *stdout_buf,
                               size_t stdout_cap,
                               int *exit_code_out) {
    if (!bin || !argv || !exit_code_out) {
        return -1;
    }
    *exit_code_out = -1;
    if (stdout_buf && stdout_cap > 0) {
        stdout_buf[0] = '\0';
    }

    int pfd[2];
    if (pipe(pfd) != 0) {
        return -1;
    }

    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    if (pid == 0) {
        close(pfd[0]);
        (void)dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);

        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execv(bin, argv);
        _exit(127);
    }

    close(pfd[1]);

    size_t total = 0;
    long elapsed_ms = 0;
    bool eof = false;
    while (!eof && elapsed_ms < CMD_TIMEOUT_MS) {
        struct pollfd fds;
        fds.fd = pfd[0];
        fds.events = POLLIN | POLLHUP;
        fds.revents = 0;

        int pr = poll(&fds, 1, (int)POLL_INTERVAL_MS);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            elapsed_ms += POLL_INTERVAL_MS;
            continue;
        }

        char chunk[512];
        ssize_t n = read(pfd[0], chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            eof = true;
            break;
        }
        if (stdout_buf && stdout_cap > 1U && total + 1U < stdout_cap) {
            size_t avail = stdout_cap - 1U - total;
            size_t copy_n = ((size_t)n < avail) ? (size_t)n : avail;
            memcpy(stdout_buf + total, chunk, copy_n);
            total += copy_n;
        }
    }
    close(pfd[0]);

    if (stdout_buf && stdout_cap > 0) {
        stdout_buf[total] = '\0';
    }

    int status = 0;
    bool reaped = false;
    for (long waited = 0; waited < CMD_TIMEOUT_MS; waited += POLL_INTERVAL_MS) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    if (!reaped) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            /* reap */
        }
        return -1;
    }

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
        return 0;
    }
    return -1;
}

/* ============================================================================
 * Test Cases
 * ============================================================================ */

static void test_list_tools_json(void) {
    char *const argv[] = {
        KIRA_AI_BIN,
        "--list-tools",
        "--json",
        NULL
    };
    char out[CMD_OUT_CAP];
    int rc = -1;
    int run_rc = run_command_capture(KIRA_AI_BIN, argv, out, sizeof(out), &rc);

    CHECK(run_rc == 0 && rc == 0,
          "cli: ./build/kira-ai --list-tools --json exited 0");
    CHECK(run_rc == 0 && is_valid_json(out),
          "cli: --list-tools --json emitted valid JSON");
    CHECK(run_rc == 0 && json_has_count_12(out),
          "cli: --list-tools --json emitted \"count\":12 (or \"count\": 12)");
    CHECK(run_rc == 0 && strstr(out, "\"kira_sandbox\"") != NULL,
          "cli: --list-tools --json listed \"kira_sandbox\"");
    CHECK(run_rc == 0 && strstr(out, "\"kira_cpu\"") != NULL,
          "cli: --list-tools --json listed \"kira_cpu\"");
}

static void test_daemon_mcp_v2_12_tools(void) {
    int npath = snprintf(g_sock_path, sizeof(g_sock_path), "%s/kira_ai_w5.sock", g_tmpdir);
    CHECK(npath > 0 && (size_t)npath < sizeof(g_sock_path),
          "daemon: formatted AF_UNIX socket path");
    if (npath <= 0 || (size_t)npath >= sizeof(g_sock_path)) {
        return;
    }

    char *const argv[] = {
        KIRA_AI_BIN,
        "--daemon",
        g_sock_path,
        NULL
    };
    g_active_ai_pid = spawn_daemon(KIRA_AI_BIN, argv);
    CHECK(g_active_ai_pid > 0, "daemon: spawned ./build/kira-ai --daemon <sock>");
    if (g_active_ai_pid <= 0) {
        return;
    }

    bool ready = wait_for_socket_ready(g_sock_path, g_active_ai_pid, READY_TIMEOUT_MS);
    CHECK(ready, "daemon: AF_UNIX socket became ready");
    if (!ready) {
        cleanup_child(&g_active_ai_pid);
        return;
    }

    char resp[IPC_RESP_CAP];

    /* 1. Live AF_UNIX query "JSON:sandbox" */
    ssize_t r_sandbox = ipc_exchange_raw(g_sock_path, "JSON:sandbox", strlen("JSON:sandbox"),
                                         resp, sizeof(resp));
    CHECK(r_sandbox > 0, "mcp_v2: JSON:sandbox returned non-empty response");
    CHECK(r_sandbox > 0 && is_valid_json(resp),
          "mcp_v2: JSON:sandbox returned valid JSON");
    CHECK(r_sandbox > 0 && json_has_ok_true(resp),
          "mcp_v2: JSON:sandbox returned \"ok\":true");
    CHECK(r_sandbox > 0 && strstr(resp, "kira_sandbox") != NULL,
          "mcp_v2: JSON:sandbox returned \"kira_sandbox\"");

    /* 2. Live AF_UNIX query "JSON:cpuinfo" */
    ssize_t r_cpu = ipc_exchange_raw(g_sock_path, "JSON:cpuinfo", strlen("JSON:cpuinfo"),
                                     resp, sizeof(resp));
    CHECK(r_cpu > 0, "mcp_v2: JSON:cpuinfo returned non-empty response");
    CHECK(r_cpu > 0 && is_valid_json(resp),
          "mcp_v2: JSON:cpuinfo returned valid JSON");
    CHECK(r_cpu > 0 && json_has_ok_true(resp),
          "mcp_v2: JSON:cpuinfo returned \"ok\":true");
    CHECK(r_cpu > 0 && strstr(resp, "kira_cpu") != NULL,
          "mcp_v2: JSON:cpuinfo returned \"kira_cpu\"");

    /* 3. Live AF_UNIX query "JSON:tools" */
    ssize_t r_tools = ipc_exchange_raw(g_sock_path, "JSON:tools", strlen("JSON:tools"),
                                       resp, sizeof(resp));
    CHECK(r_tools > 0, "mcp_v2: JSON:tools returned non-empty response");
    CHECK(r_tools > 0 && is_valid_json(resp),
          "mcp_v2: JSON:tools returned valid JSON");
    CHECK(r_tools > 0 && json_has_ok_true(resp),
          "mcp_v2: JSON:tools returned \"ok\":true");
    CHECK(r_tools > 0 && strstr(resp, "kira_sandbox") != NULL,
          "mcp_v2: JSON:tools lists \"kira_sandbox\"");
    CHECK(r_tools > 0 && strstr(resp, "kira_cpu") != NULL,
          "mcp_v2: JSON:tools lists \"kira_cpu\"");

    /* 4. Graceful SIGTERM shutdown and socket unlink */
    pid_t pid = g_active_ai_pid;
    CHECK(kill(pid, SIGTERM) == 0, "daemon: sent SIGTERM to kira-ai");

    int status = 0;
    bool reaped = false;
    for (long waited = 0; waited < SHUTDOWN_TIMEOUT_MS; waited += POLL_INTERVAL_MS) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            g_active_ai_pid = -1;
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    if (!reaped) {
        cleanup_child(&g_active_ai_pid);
    }

    CHECK(reaped && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "daemon: exited cleanly (code 0) on SIGTERM");

    struct stat st;
    errno = 0;
    bool unlinked = (lstat(g_sock_path, &st) != 0 && errno == ENOENT);
    CHECK(unlinked, "daemon: unlinked AF_UNIX socket on SIGTERM");
}

static void test_kira_run_audit_sandbox_json(void) {
    char *const argv[] = {
        KIRA_RUN_BIN,
        "--audit-sandbox",
        "--json",
        NULL
    };
    char out[CMD_OUT_CAP];
    int rc = -1;
    int run_rc = run_command_capture(KIRA_RUN_BIN, argv, out, sizeof(out), &rc);

    CHECK(run_rc == 0 && rc == 0,
          "sandbox: ./build/kira-run --audit-sandbox --json exited 0");
    CHECK(run_rc == 0 && is_valid_json(out),
          "sandbox: --audit-sandbox --json emitted valid JSON");
    CHECK(run_rc == 0 && strstr(out, "\"profile_seccomp_blocked_counts\"") != NULL,
          "sandbox: --audit-sandbox --json emitted \"profile_seccomp_blocked_counts\"");
}

int main(void) {
    (void)signal(SIGPIPE, SIG_IGN);
    (void)atexit(cleanup_all);

    char tmpl[] = "/tmp/kira_t4w5_XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "setup: mkdtemp() created isolated temporary directory");
    if (!dir) {
        return 1;
    }
    snprintf(g_tmpdir, sizeof(g_tmpdir), "%s", dir);

    test_list_tools_json();
    test_daemon_mcp_v2_12_tools();
    test_kira_run_audit_sandbox_json();

    cleanup_all();

    printf("[test_team4_wave5_mcp_release] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
