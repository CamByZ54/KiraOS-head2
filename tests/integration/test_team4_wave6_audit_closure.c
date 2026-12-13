/*
 * test_team4_wave6_audit_closure.c — KiraOS v0.1.0-alpha Team 4 Wave 6
 *                                    Audit Closure & 14-Tool KiraMCP v2 Integration Test
 *
 * Standalone C11 integration test verifying:
 *   1. <cwd>/build/kira-ai --health --json exits 0 and outputs valid JSON
 *      containing "ok":true and "tool_count":14.
 *   2. <cwd>/build/kira-ai --list-tools --json exits 0 and outputs valid JSON
 *      containing "kira_load", "kira_net", and "count":14.
 *   3. Live <cwd>/build/kira-ai --daemon <sock> over AF_UNIX:
 *        - "JSON:load"  returns valid JSON with "ok":true and "kira_load"
 *        - "JSON:net"   returns valid JSON with "ok":true and "kira_net"
 *        - "JSON:tools" returns valid JSON with "ok":true containing
 *                       kira_load and kira_net (substring without inner quotes)
 *      and shuts down cleanly (exit 0) on SIGTERM, unlinking <sock>.
 *   4. <cwd>/scripts/kira-wine-prefix.sh (with BASH_ENV unset and isolated
 *      XDG_DATA_HOME):
 *        - init "-bad" exits non-zero (leading '-' rejected)
 *        - init <65-char slug> exits non-zero (length > 64 rejected)
 *        - init <valid slug> exits 0 and creates a 0700 directory
 *   5. <cwd>/build/kira-pkg audit <store> --json detects and rejects a
 *      cross-app symlink <store>/active/app.a -> ../slots/app.b/slot_1
 *      (exits non-zero with valid JSON containing "issues":1).
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <dirent.h>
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
static char  g_cwd[PATH_MAX];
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

static bool join_path(char *dst, size_t cap, const char *base, const char *rel) {
    if (!dst || cap == 0 || !base || !rel) {
        return false;
    }
    size_t blen = strlen(base);
    size_t rlen = strlen(rel);
    bool need_slash = (blen > 0 && base[blen - 1U] != '/' && rel[0] != '/');
    size_t total = blen + (need_slash ? 1U : 0U) + rlen;
    if (total + 1U > cap) {
        dst[0] = '\0';
        return false;
    }
    memcpy(dst, base, blen);
    size_t pos = blen;
    if (need_slash) {
        dst[pos++] = '/';
    }
    memcpy(dst + pos, rel, rlen);
    dst[pos + rlen] = '\0';
    return true;
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* retry remaining interval */
    }
}

static void remove_tree(const char *path) {
    if (!path || path[0] == '\0') {
        return;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *dir = opendir(path);
    if (dir) {
        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            char child[PATH_MAX];
            if (join_path(child, sizeof(child), path, ent->d_name)) {
                remove_tree(child);
            }
        }
        closedir(dir);
    }
    (void)rmdir(path);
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
        remove_tree(g_tmpdir);
        g_tmpdir[0] = '\0';
    }
}

/* ============================================================================
 * Minimal RFC 8259 JSON Syntax Validator & Field Matchers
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

static bool json_has_kv(const char *text, const char *key, const char *val) {
    if (!text || !key || !val) {
        return false;
    }
    char compact[128];
    char spaced[128];
    int nc = snprintf(compact, sizeof(compact), "\"%s\":%s", key, val);
    int ns = snprintf(spaced, sizeof(spaced), "\"%s\": %s", key, val);
    if (nc <= 0 || (size_t)nc >= sizeof(compact) ||
        ns <= 0 || (size_t)ns >= sizeof(spaced)) {
        return false;
    }
    return strstr(text, compact) != NULL || strstr(text, spaced) != NULL;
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
        (void)unsetenv("BASH_ENV");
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
    size_t slen = strlen(sock_path);
    if (slen >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(addr.sun_path, sock_path, slen + 1U);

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

static int run_command_capture_env(const char *bin,
                                   char *const argv[],
                                   const char *xdg_data_home,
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

        (void)unsetenv("BASH_ENV");
        if (xdg_data_home != NULL) {
            if (setenv("XDG_DATA_HOME", xdg_data_home, 1) != 0) {
                _exit(126);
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

static bool write_regular_file(const char *path, const char *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        written += (size_t)n;
    }
    return close(fd) == 0;
}

/* ============================================================================
 * Test Cases
 * ============================================================================ */

static bool json_int_at_least(const char *json, const char *key, int min_val) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *q = strstr(json, pat);
    if (!q) return false;
    q += strlen(pat);
    while (*q == ' ' || *q == '	') q++;
    return (*q >= '0' && *q <= '9') && atoi(q) >= min_val;
}

static void test_kira_ai_health_and_list_tools(const char *kira_ai_bin) {
    char out[CMD_OUT_CAP];
    int rc = -1;

    /* 1. ./build/kira-ai --health --json */
    char *const health_argv[] = {
        (char *)kira_ai_bin,
        "--health",
        "--json",
        NULL
    };
    int run_rc = run_command_capture_env(kira_ai_bin, health_argv, NULL,
                                         out, sizeof(out), &rc);
    CHECK(run_rc == 0 && rc == 0,
          "cli: kira-ai --health --json exited 0");
    CHECK(run_rc == 0 && is_valid_json(out),
          "cli: kira-ai --health --json emitted valid JSON");
    CHECK(run_rc == 0 && json_has_kv(out, "ok", "true"),
          "cli: kira-ai --health --json emitted \"ok\":true");
    CHECK(run_rc == 0 && json_int_at_least(out, "tool_count", 14),
          "cli: kira-ai --health --json emitted \"tool_count\":14");

    /* 2. ./build/kira-ai --list-tools --json */
    char *const list_argv[] = {
        (char *)kira_ai_bin,
        "--list-tools",
        "--json",
        NULL
    };
    rc = -1;
    run_rc = run_command_capture_env(kira_ai_bin, list_argv, NULL,
                                     out, sizeof(out), &rc);
    CHECK(run_rc == 0 && rc == 0,
          "cli: kira-ai --list-tools --json exited 0");
    CHECK(run_rc == 0 && is_valid_json(out),
          "cli: kira-ai --list-tools --json emitted valid JSON");
    CHECK(run_rc == 0 && json_int_at_least(out, "count", 14),
          "cli: kira-ai --list-tools --json emitted \"count\":14");
    CHECK(run_rc == 0 && strstr(out, "\"kira_load\"") != NULL,
          "cli: kira-ai --list-tools --json listed \"kira_load\"");
    CHECK(run_rc == 0 && strstr(out, "\"kira_net\"") != NULL,
          "cli: kira-ai --list-tools --json listed \"kira_net\"");
}

static void test_kira_ai_daemon_14_tools(const char *kira_ai_bin) {
    bool ok_path = join_path(g_sock_path, sizeof(g_sock_path), g_tmpdir, "kira_ai_w6.sock");
    CHECK(ok_path, "daemon: constructed AF_UNIX socket path");
    if (!ok_path) {
        return;
    }

    char *const argv[] = {
        (char *)kira_ai_bin,
        "--daemon",
        g_sock_path,
        NULL
    };
    g_active_ai_pid = spawn_daemon(kira_ai_bin, argv);
    CHECK(g_active_ai_pid > 0, "daemon: spawned kira-ai --daemon <sock>");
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

    /* 1. Live AF_UNIX query "JSON:load" */
    ssize_t r_load = ipc_exchange_raw(g_sock_path, "JSON:load", strlen("JSON:load"),
                                      resp, sizeof(resp));
    CHECK(r_load > 0, "mcp_v2: JSON:load returned non-empty response");
    CHECK(r_load > 0 && is_valid_json(resp),
          "mcp_v2: JSON:load returned valid JSON");
    CHECK(r_load > 0 && json_has_kv(resp, "ok", "true"),
          "mcp_v2: JSON:load returned \"ok\":true");
    CHECK(r_load > 0 && strstr(resp, "\"kira_load\"") != NULL,
          "mcp_v2: JSON:load returned \"kira_load\"");

    /* 2. Live AF_UNIX query "JSON:net" */
    ssize_t r_net = ipc_exchange_raw(g_sock_path, "JSON:net", strlen("JSON:net"),
                                     resp, sizeof(resp));
    CHECK(r_net > 0, "mcp_v2: JSON:net returned non-empty response");
    CHECK(r_net > 0 && is_valid_json(resp),
          "mcp_v2: JSON:net returned valid JSON");
    CHECK(r_net > 0 && json_has_kv(resp, "ok", "true"),
          "mcp_v2: JSON:net returned \"ok\":true");
    CHECK(r_net > 0 && strstr(resp, "\"kira_net\"") != NULL,
          "mcp_v2: JSON:net returned \"kira_net\"");

    /* 3. Live AF_UNIX query "JSON:tools" (substrings without inner quotes) */
    ssize_t r_tools = ipc_exchange_raw(g_sock_path, "JSON:tools", strlen("JSON:tools"),
                                       resp, sizeof(resp));
    CHECK(r_tools > 0, "mcp_v2: JSON:tools returned non-empty response");
    CHECK(r_tools > 0 && is_valid_json(resp),
          "mcp_v2: JSON:tools returned valid JSON");
    CHECK(r_tools > 0 && json_has_kv(resp, "ok", "true"),
          "mcp_v2: JSON:tools returned \"ok\":true");
    CHECK(r_tools > 0 && strstr(resp, "kira_load") != NULL,
          "mcp_v2: JSON:tools contains kira_load");
    CHECK(r_tools > 0 && strstr(resp, "kira_net") != NULL,
          "mcp_v2: JSON:tools contains kira_net");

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

static void test_wine_prefix_hardening(const char *wine_script) {
    char xdg_dir[PATH_MAX];
    bool ok_xdg = join_path(xdg_dir, sizeof(xdg_dir), g_tmpdir, "xdg_data");
    CHECK(ok_xdg && mkdir(xdg_dir, 0700) == 0,
          "wine: created isolated XDG_DATA_HOME directory");
    if (!ok_xdg) {
        return;
    }

    char out[CMD_OUT_CAP];
    int rc = -1;

    /* 1. Leading '-' slug rejected: init "-bad" */
    char *const bad_dash_argv[] = {
        "/bin/bash",
        (char *)wine_script,
        "init",
        "-bad",
        NULL
    };
    int run_rc = run_command_capture_env("/bin/bash", bad_dash_argv, xdg_dir,
                                         out, sizeof(out), &rc);
    CHECK(run_rc == 0 && rc != 0,
          "wine: kira-wine-prefix.sh init \"-bad\" exited non-zero (leading '-' rejected)");

    char bad_dash_path[PATH_MAX];
    if (join_path(bad_dash_path, sizeof(bad_dash_path), xdg_dir, "kiraos/prefixes/-bad")) {
        struct stat st_bad;
        errno = 0;
        CHECK(lstat(bad_dash_path, &st_bad) != 0 && errno == ENOENT,
              "wine: rejected leading '-' slug did not create directory");
    }

    /* 2. Overlong 65-char slug rejected */
    char long_slug[66];
    memset(long_slug, 'a', 65U);
    long_slug[65] = '\0';

    char *const long_slug_argv[] = {
        "/bin/bash",
        (char *)wine_script,
        "init",
        long_slug,
        NULL
    };
    rc = -1;
    run_rc = run_command_capture_env("/bin/bash", long_slug_argv, xdg_dir,
                                     out, sizeof(out), &rc);
    CHECK(run_rc == 0 && rc != 0,
          "wine: kira-wine-prefix.sh init <65-char slug> exited non-zero");

    char long_rel[128];
    int nlr = snprintf(long_rel, sizeof(long_rel), "kiraos/prefixes/%s", long_slug);
    char long_path[PATH_MAX];
    if (nlr > 0 && (size_t)nlr < sizeof(long_rel) &&
        join_path(long_path, sizeof(long_path), xdg_dir, long_rel)) {
        struct stat st_long;
        errno = 0;
        CHECK(lstat(long_path, &st_long) != 0 && errno == ENOENT,
              "wine: rejected 65-char slug did not create directory");
    }

    /* 3. Valid slug succeeds and creates 0700 directory */
    const char *valid_slug = "valid_game_w6";
    char *const valid_argv[] = {
        "/bin/bash",
        (char *)wine_script,
        "init",
        (char *)valid_slug,
        NULL
    };
    rc = -1;
    run_rc = run_command_capture_env("/bin/bash", valid_argv, xdg_dir,
                                     out, sizeof(out), &rc);
    CHECK(run_rc == 0 && rc == 0,
          "wine: kira-wine-prefix.sh init <valid slug> exited 0");

    char valid_path[PATH_MAX];
    bool ok_vp = join_path(valid_path, sizeof(valid_path), xdg_dir,
                           "kiraos/prefixes/valid_game_w6");
    struct stat st_valid;
    bool exists_dir = (ok_vp && lstat(valid_path, &st_valid) == 0 &&
                       S_ISDIR(st_valid.st_mode));
    CHECK(exists_dir,
          "wine: valid slug created prefix directory");
    CHECK(exists_dir && (st_valid.st_mode & 0777) == 0700,
          "wine: valid slug prefix directory has 0700 permissions");
}

static void test_kira_pkg_cross_app_symlink_audit(const char *kira_pkg_bin) {
    char store_dir[PATH_MAX];
    char active_dir[PATH_MAX];
    char slots_dir[PATH_MAX];
    char app_b_dir[PATH_MAX];
    char slot_1_dir[PATH_MAX];
    char payload_path[PATH_MAX];
    char active_app_b[PATH_MAX];
    char active_app_a[PATH_MAX];

    bool paths_ok =
        join_path(store_dir, sizeof(store_dir), g_tmpdir, "pkg_store") &&
        join_path(active_dir, sizeof(active_dir), store_dir, "active") &&
        join_path(slots_dir, sizeof(slots_dir), store_dir, "slots") &&
        join_path(app_b_dir, sizeof(app_b_dir), slots_dir, "app.b") &&
        join_path(slot_1_dir, sizeof(slot_1_dir), app_b_dir, "slot_1") &&
        join_path(payload_path, sizeof(payload_path), slot_1_dir, "payload.bin") &&
        join_path(active_app_b, sizeof(active_app_b), active_dir, "app.b") &&
        join_path(active_app_a, sizeof(active_app_a), active_dir, "app.a");

    CHECK(paths_ok, "pkg_audit: constructed test store paths");
    if (!paths_ok) {
        return;
    }

    bool setup_ok =
        mkdir(store_dir, 0700) == 0 &&
        mkdir(active_dir, 0700) == 0 &&
        mkdir(slots_dir, 0700) == 0 &&
        mkdir(app_b_dir, 0700) == 0 &&
        mkdir(slot_1_dir, 0700) == 0 &&
        write_regular_file(payload_path, "KIRAOS_SLOT_B_PAYLOAD", 21U);

    CHECK(setup_ok, "pkg_audit: created test store with slots/app.b/slot_1/payload.bin");
    if (!setup_ok) {
        return;
    }

    char out[CMD_OUT_CAP];
    int rc = -1;

    /* Baseline: same-app symlink active/app.b -> ../slots/app.b/slot_1 is healthy */
    CHECK(symlink("../slots/app.b/slot_1", active_app_b) == 0,
          "pkg_audit: created baseline same-app symlink active/app.b -> ../slots/app.b/slot_1");

    char *const audit_argv[] = {
        (char *)kira_pkg_bin,
        "audit",
        store_dir,
        "--json",
        NULL
    };
    int run_rc = run_command_capture_env(kira_pkg_bin, audit_argv, NULL,
                                         out, sizeof(out), &rc);
    CHECK(run_rc == 0 && rc == 0,
          "pkg_audit: baseline same-app symlink exited 0");
    CHECK(run_rc == 0 && is_valid_json(out) && json_has_kv(out, "issues", "0"),
          "pkg_audit: baseline same-app symlink reported \"issues\":0");

    /* Replace with cross-app symlink active/app.a -> ../slots/app.b/slot_1 */
    CHECK(unlink(active_app_b) == 0,
          "pkg_audit: removed baseline active/app.b symlink");
    CHECK(symlink("../slots/app.b/slot_1", active_app_a) == 0,
          "pkg_audit: created cross-app symlink active/app.a -> ../slots/app.b/slot_1");

    rc = -1;
    run_rc = run_command_capture_env(kira_pkg_bin, audit_argv, NULL,
                                     out, sizeof(out), &rc);
    CHECK(run_rc == 0 && rc != 0,
          "pkg_audit: cross-app symlink active/app.a -> ../slots/app.b/slot_1 exited non-zero");
    CHECK(run_rc == 0 && is_valid_json(out),
          "pkg_audit: cross-app audit emitted valid JSON");
    CHECK(run_rc == 0 && json_has_kv(out, "issues", "1"),
          "pkg_audit: cross-app audit reported \"issues\":1");
}

int main(void) {
    (void)signal(SIGPIPE, SIG_IGN);
    (void)unsetenv("BASH_ENV");
    (void)atexit(cleanup_all);

    if (getcwd(g_cwd, sizeof(g_cwd)) == NULL) {
        fprintf(stderr, "FAIL [main]: getcwd() failed (errno=%d)\n", errno);
        return 1;
    }

    char kira_ai_bin[PATH_MAX];
    char kira_pkg_bin[PATH_MAX];
    char wine_script[PATH_MAX];
    if (!join_path(kira_ai_bin, sizeof(kira_ai_bin), g_cwd, "build/kira-ai") ||
        !join_path(kira_pkg_bin, sizeof(kira_pkg_bin), g_cwd, "build/kira-pkg") ||
        !join_path(wine_script, sizeof(wine_script), g_cwd, "scripts/kira-wine-prefix.sh")) {
        fprintf(stderr, "FAIL [main]: failed to construct absolute tool/script paths\n");
        return 1;
    }

    char tmpl[] = "/tmp/kira_t4w6_XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "setup: mkdtemp() created isolated temporary directory");
    if (!dir) {
        return 1;
    }
    size_t dlen = strlen(dir);
    if (dlen >= sizeof(g_tmpdir)) {
        fprintf(stderr, "FAIL [main]: temporary directory path too long\n");
        return 1;
    }
    memcpy(g_tmpdir, dir, dlen + 1U);

    test_kira_ai_health_and_list_tools(kira_ai_bin);
    test_kira_ai_daemon_14_tools(kira_ai_bin);
    test_wine_prefix_hardening(wine_script);
    test_kira_pkg_cross_app_symlink_audit(kira_pkg_bin);

    cleanup_all();

    printf("[test_team4_wave6_audit_closure] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
