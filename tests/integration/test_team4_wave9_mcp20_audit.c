/*
 * test_team4_wave9_mcp20_audit.c — KiraOS v0.1.0-alpha Team 4 Wave 9
 *                                  20-Tool KiraMCP v2 (kira_limits, kira_cgroup),
 *                                  --selftest, --health --json, & Live 0600 AF_UNIX IPC Test
 *
 * Standalone C11 integration test validating:
 *   Suite 1: ./build/kira-ai --selftest
 *            - exits 0 without timeout, emits "SELFTEST PASS".
 *   Suite 2: ./build/kira-ai --list-tools --json
 *            - exits 0, valid JSON, count >= 20, includes "kira_limits" and "kira_cgroup".
 *            ./build/kira-ai --health --json
 *            - exits 0, valid JSON, "ok":true, tool_count >= 20.
 *   Suite 3: ./build/kira-ai --query "JSON:limits" & --query "JSON:cgroup"
 *            - "JSON:limits" exits 0, valid JSON, "ok":true, contains "kira_limits".
 *            - "JSON:cgroup" exits 0, valid JSON, "ok":true, contains "kira_cgroup".
 *   Suite 4: Live ./build/kira-ai --serve <sock>
 *            - creates 0600 AF_UNIX socket, answers "JSON:limits" and "JSON:cgroup"
 *              over AF_UNIX, cleanly shuts down on SIGTERM, and removes <sock>.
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

#define KIRA_AI_BIN         "./build/kira-ai"
#define CMD_OUT_CAP         32768U
#define IPC_RESP_CAP        32768U
#define CMD_TIMEOUT_MS      5000L
#define READY_TIMEOUT_MS    3000L
#define SHUTDOWN_TIMEOUT_MS 3000L
#define POLL_INTERVAL_MS    20L
#define SOCK_IO_TIMEOUT_SEC 3
#define JSON_MAX_DEPTH      64

static int   g_checks_run    = 0;
static int   g_checks_failed = 0;
static pid_t g_active_pid    = -1;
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

static bool join_path(char *dst, size_t cap, const char *base, const char *rel) {
    if (!dst || cap == 0U || !base || !rel) {
        return false;
    }
    size_t blen = strlen(base);
    size_t rlen = strlen(rel);
    bool need_slash = (blen > 0U && base[blen - 1U] != '/' && rel[0] != '/');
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

static void cleanup_child(pid_t *pid_ptr) {
    if (!pid_ptr || *pid_ptr <= 0) {
        return;
    }
    pid_t pid = *pid_ptr;
    *pid_ptr = -1;

    int status = 0;
    if (waitpid(pid, &status, WNOHANG) == pid) {
        return;
    }
    (void)kill(pid, SIGTERM);
    long deadline = monotonic_ms() + 1000L;
    while (monotonic_ms() < deadline) {
        if (waitpid(pid, &status, WNOHANG) == pid) {
            return;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        /* wait for reaped child */
    }
}

static void cleanup_all(void) {
    cleanup_child(&g_active_pid);
    if (g_sock_path[0] != '\0') {
        (void)unlink(g_sock_path);
        g_sock_path[0] = '\0';
    }
    if (g_tmpdir[0] != '\0') {
        remove_tree(g_tmpdir);
        g_tmpdir[0] = '\0';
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

static bool json_has_ok_true(const char *s) {
    if (!s) {
        return false;
    }
    const char *p = s;
    while ((p = strstr(p, "\"ok\"")) != NULL) {
        p += 4;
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
        if (strncmp(p, "true", 4) == 0 &&
            !isalnum((unsigned char)p[4]) && p[4] != '_') {
            return true;
        }
    }
    return false;
}

static bool json_extract_int_field(const char *s, const char *key, long *out_val) {
    if (!s || !key || !out_val) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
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
        if (*p == '-' || isdigit((unsigned char)*p)) {
            char *endp = NULL;
            errno = 0;
            long v = strtol(p, &endp, 10);
            if (errno == 0 && endp != p) {
                *out_val = v;
                return true;
            }
        }
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Subprocess execution helper (never runs from /tmp; invokes ./build/kira-ai)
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
 * AF_UNIX client & daemon helpers
 * ------------------------------------------------------------------------- */
static bool send_unix_request(const char *sock_path, const char *payload,
                              char *resp, size_t resp_cap) {
    if (!sock_path || !payload || !resp || resp_cap == 0U) {
        return false;
    }
    resp[0] = '\0';

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int pn = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (pn < 0 || (size_t)pn >= sizeof(addr.sun_path)) {
        return false;
    }

    int fd = -1;
    for (int attempt = 0; attempt < 5; attempt++) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            return false;
        }

        struct timeval tv;
        tv.tv_sec = SOCK_IO_TIMEOUT_SEC;
        tv.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            break;
        }
        int err = errno;
        close(fd);
        fd = -1;
        if (err == ECONNREFUSED || err == ENOENT || err == EAGAIN) {
            sleep_ms(POLL_INTERVAL_MS);
            continue;
        }
        return false;
    }
    if (fd < 0) {
        return false;
    }

    size_t len = strlen(payload);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, payload + sent, len - sent, MSG_NOSIGNAL);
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
        sent += (size_t)n;
    }
    (void)shutdown(fd, SHUT_WR);

    size_t total = 0;
    while (total + 1U < resp_cap) {
        ssize_t n = recv(fd, resp + total, resp_cap - 1U - total, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    resp[total] = '\0';
    close(fd);
    return total > 0U;
}

static pid_t spawn_ai_daemon(const char *mode_flag, const char *sock_path) {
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
            close(devnull);
        }
        char *argv[] = {
            (char *)KIRA_AI_BIN,
            (char *)mode_flag,
            (char *)sock_path,
            NULL
        };
        execv(KIRA_AI_BIN, argv);
        _exit(127);
    }
    return pid;
}

static bool wait_for_socket_ready(pid_t pid, const char *sock_path, bool *exited_early) {
    if (exited_early) {
        *exited_early = false;
    }
    long deadline = monotonic_ms() + READY_TIMEOUT_MS;
    while (monotonic_ms() < deadline) {
        struct stat st;
        if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            return true;
        }
        int status = 0;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (exited_early) {
                *exited_early = true;
            }
            return false;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Suite 1: ./build/kira-ai --selftest PASS
 * ------------------------------------------------------------------------- */
static void test_suite1_selftest(void) {
    char *argv_self[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--selftest",
        NULL
    };
    cmd_result_t res_self;
    bool ran_self = run_kira_ai(argv_self, &res_self);

    CHECK(ran_self && !res_self.timed_out,
          "Suite 1: --selftest completed without timeout");
    CHECK(res_self.exited_normally && res_self.exit_code == 0,
          "Suite 1: --selftest exits 0");
    CHECK(strstr(res_self.out, "SELFTEST PASS") != NULL,
          "Suite 1: --selftest emits SELFTEST PASS");
}

/* -------------------------------------------------------------------------
 * Suite 2: --list-tools --json (count >= 20, kira_limits, kira_cgroup) &
 *          --health --json (tool_count >= 20, "ok":true)
 * ------------------------------------------------------------------------- */
static void test_suite2_list_tools_and_health(void) {
    /* 2a. --list-tools --json */
    char *argv_list[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--list-tools",
        (char *)"--json",
        NULL
    };
    cmd_result_t res_list;
    bool ran_list = run_kira_ai(argv_list, &res_list);

    CHECK(ran_list && !res_list.timed_out,
          "Suite 2: --list-tools --json completed without timeout");
    CHECK(res_list.exited_normally && res_list.exit_code == 0,
          "Suite 2: --list-tools --json exits 0");
    CHECK(is_valid_json(res_list.out),
          "Suite 2: --list-tools --json output is valid JSON");

    long list_count = -1;
    bool has_count = json_extract_int_field(res_list.out, "count", &list_count);
    CHECK(has_count && list_count >= 20L,
          "Suite 2: --list-tools --json has count >= 20");
    CHECK(strstr(res_list.out, "\"kira_limits\"") != NULL,
          "Suite 2: --list-tools --json includes \"kira_limits\"");
    CHECK(strstr(res_list.out, "\"kira_cgroup\"") != NULL,
          "Suite 2: --list-tools --json includes \"kira_cgroup\"");

    /* 2b. --health --json */
    char *argv_health[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--health",
        (char *)"--json",
        NULL
    };
    cmd_result_t res_health;
    bool ran_health = run_kira_ai(argv_health, &res_health);

    CHECK(ran_health && !res_health.timed_out,
          "Suite 2: --health --json completed without timeout");
    CHECK(res_health.exited_normally && res_health.exit_code == 0,
          "Suite 2: --health --json exits 0");
    CHECK(is_valid_json(res_health.out),
          "Suite 2: --health --json output is valid JSON");
    CHECK(json_has_ok_true(res_health.out),
          "Suite 2: --health --json has \"ok\":true");

    long health_tool_count = -1;
    bool has_tool_count = json_extract_int_field(res_health.out, "tool_count",
                                                 &health_tool_count);
    CHECK(has_tool_count && health_tool_count >= 20L,
          "Suite 2: --health --json has tool_count >= 20");
}

/* -------------------------------------------------------------------------
 * Suite 3: --query "JSON:limits" & --query "JSON:cgroup"
 * ------------------------------------------------------------------------- */
static void test_suite3_query_limits_and_cgroup(void) {
    /* 3a. JSON:limits */
    char *argv_limits[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:limits",
        NULL
    };
    cmd_result_t res_limits;
    bool ran_limits = run_kira_ai(argv_limits, &res_limits);

    CHECK(ran_limits && !res_limits.timed_out,
          "Suite 3: --query JSON:limits completed without timeout");
    CHECK(res_limits.exited_normally && res_limits.exit_code == 0,
          "Suite 3: --query JSON:limits exits 0");
    CHECK(is_valid_json(res_limits.out),
          "Suite 3: --query JSON:limits output is valid JSON");
    CHECK(json_has_ok_true(res_limits.out),
          "Suite 3: --query JSON:limits has \"ok\":true");
    CHECK(strstr(res_limits.out, "\"kira_limits\"") != NULL,
          "Suite 3: --query JSON:limits contains \"kira_limits\"");

    /* 3b. JSON:cgroup */
    char *argv_cgroup[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:cgroup",
        NULL
    };
    cmd_result_t res_cgroup;
    bool ran_cgroup = run_kira_ai(argv_cgroup, &res_cgroup);

    CHECK(ran_cgroup && !res_cgroup.timed_out,
          "Suite 3: --query JSON:cgroup completed without timeout");
    CHECK(res_cgroup.exited_normally && res_cgroup.exit_code == 0,
          "Suite 3: --query JSON:cgroup exits 0");
    CHECK(is_valid_json(res_cgroup.out),
          "Suite 3: --query JSON:cgroup output is valid JSON");
    CHECK(json_has_ok_true(res_cgroup.out),
          "Suite 3: --query JSON:cgroup has \"ok\":true");
    CHECK(strstr(res_cgroup.out, "\"kira_cgroup\"") != NULL,
          "Suite 3: --query JSON:cgroup contains \"kira_cgroup\"");
}

/* -------------------------------------------------------------------------
 * Suite 4: Live ./build/kira-ai --serve <sock> (0600 AF_UNIX IPC + SIGTERM)
 * ------------------------------------------------------------------------- */
static void test_suite4_live_daemon_ipc(void) {
    char tmpl[] = "/tmp/kira_t4w9_XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "Suite 4: created isolated temporary directory for socket");
    if (!dir) {
        return;
    }
    (void)snprintf(g_tmpdir, sizeof(g_tmpdir), "%s", dir);
    CHECK(join_path(g_sock_path, sizeof(g_sock_path), g_tmpdir, "kira_ai.sock"),
          "Suite 4: constructed AF_UNIX socket path");
    if (g_sock_path[0] == '\0') {
        return;
    }

    bool exited_early = false;
    g_active_pid = spawn_ai_daemon("--serve", g_sock_path);
    CHECK(g_active_pid > 0, "Suite 4: spawned ./build/kira-ai --serve daemon");
    if (g_active_pid <= 0) {
        return;
    }

    bool ready = wait_for_socket_ready(g_active_pid, g_sock_path, &exited_early);
    if (!ready && exited_early) {
        g_active_pid = -1;
        g_active_pid = spawn_ai_daemon("--daemon", g_sock_path);
        if (g_active_pid > 0) {
            ready = wait_for_socket_ready(g_active_pid, g_sock_path, &exited_early);
        }
    }
    CHECK(ready, "Suite 4: daemon created AF_UNIX socket within timeout");
    if (!ready) {
        cleanup_child(&g_active_pid);
        return;
    }

    /* Verify 0600 permissions on socket */
    struct stat st;
    bool st_ok = (lstat(g_sock_path, &st) == 0);
    CHECK(st_ok && S_ISSOCK(st.st_mode), "Suite 4: <sock> is a UNIX domain socket");
    CHECK(st_ok && ((st.st_mode & 0777) == 0600),
          "Suite 4: <sock> has hardened 0600 permissions");

    /* Query JSON:limits over AF_UNIX */
    char resp_limits[IPC_RESP_CAP];
    bool ok_limits = send_unix_request(g_sock_path, "JSON:limits",
                                       resp_limits, sizeof(resp_limits));
    CHECK(ok_limits, "Suite 4: AF_UNIX JSON:limits request succeeded");
    CHECK(is_valid_json(resp_limits),
          "Suite 4: AF_UNIX JSON:limits response is valid JSON");
    CHECK(json_has_ok_true(resp_limits),
          "Suite 4: AF_UNIX JSON:limits response has \"ok\":true");
    CHECK(strstr(resp_limits, "\"kira_limits\"") != NULL,
          "Suite 4: AF_UNIX JSON:limits response contains \"kira_limits\"");

    /* Query JSON:cgroup over AF_UNIX */
    char resp_cgroup[IPC_RESP_CAP];
    bool ok_cgroup = send_unix_request(g_sock_path, "JSON:cgroup",
                                       resp_cgroup, sizeof(resp_cgroup));
    CHECK(ok_cgroup, "Suite 4: AF_UNIX JSON:cgroup request succeeded");
    CHECK(is_valid_json(resp_cgroup),
          "Suite 4: AF_UNIX JSON:cgroup response is valid JSON");
    CHECK(json_has_ok_true(resp_cgroup),
          "Suite 4: AF_UNIX JSON:cgroup response has \"ok\":true");
    CHECK(strstr(resp_cgroup, "\"kira_cgroup\"") != NULL,
          "Suite 4: AF_UNIX JSON:cgroup response contains \"kira_cgroup\"");

    /* Clean shutdown on SIGTERM */
    pid_t pid = g_active_pid;
    CHECK(kill(pid, SIGTERM) == 0, "Suite 4: sent SIGTERM to live daemon");

    int status = 0;
    bool reaped = false;
    long deadline = monotonic_ms() + SHUTDOWN_TIMEOUT_MS;
    while (monotonic_ms() < deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            g_active_pid = -1;
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    CHECK(reaped, "Suite 4: daemon exited within shutdown timeout after SIGTERM");
    CHECK(reaped && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "Suite 4: daemon exited cleanly with status 0 on SIGTERM");

    struct stat after_st;
    bool sock_removed = (lstat(g_sock_path, &after_st) != 0 && errno == ENOENT);
    CHECK(sock_removed, "Suite 4: daemon unlinked <sock> on clean shutdown");

    if (!reaped) {
        cleanup_child(&g_active_pid);
    }
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    atexit(cleanup_all);

    struct stat bin_st;
    CHECK(stat(KIRA_AI_BIN, &bin_st) == 0 && S_ISREG(bin_st.st_mode),
          "Precondition: ./build/kira-ai exists");
    if (g_checks_failed > 0) {
        fprintf(stderr, "test_team4_wave9_mcp20_audit: missing %s\n", KIRA_AI_BIN);
        return 1;
    }

    test_suite1_selftest();
    test_suite2_list_tools_and_health();
    test_suite3_query_limits_and_cgroup();
    test_suite4_live_daemon_ipc();

    cleanup_all();

    printf("[test_team4_wave9_mcp20_audit] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
