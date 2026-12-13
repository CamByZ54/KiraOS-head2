/*
 * test_team4_wave11_ai_audit.c — KiraOS v0.1.0-alpha Team 4 Wave 11
 *                                Deep Telemetry (mem, caps, sched, limits),
 *                                GGUF v2 Inspection, & AF_UNIX Payload Guard Audit
 *
 * Standalone C11 integration & security audit test validating:
 *   Suite 1: ./build/kira-ai --query "JSON:mem"
 *            - exits 0, valid JSON-RPC 2.0, "tool":"kira_mem",
 *              contains Committed_AS=, CommitLimit=, psi_some10=, pgmajfault=.
 *   Suite 2: ./build/kira-ai --query "JSON:caps"
 *            - exits 0, valid JSON-RPC 2.0, "tool":"kira_caps",
 *              contains CapInh= and CapAmb=.
 *   Suite 3: ./build/kira-ai --query "JSON:sched"
 *            - exits 0, valid JSON-RPC 2.0, "tool":"kira_sched",
 *              contains policy=, nice=, timerslack_ns=.
 *   Suite 4: ./build/kira-ai --query "JSON:limits"
 *            - exits 0, valid JSON-RPC 2.0, "tool":"kira_limits",
 *              contains vm_max_map_count=.
 *   Suite 5: ./build/kira-ai --inspect-gguf <tmp_valid_gguf_v2>
 *            - exits 0 and accepts a 24-byte GGUF v2 header
 *              ("GGUF", version=2 LE, tensors=1, kv=0).
 *   Suite 6: Live ./build/kira-ai --daemon <tmp_sock>
 *            - sending 1040 bytes over AF_UNIX returns valid JSON containing
 *              "payload_too_large"; daemon remains alive and clean SIGTERM
 *              shutdown unlinks the AF_UNIX socket.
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

#define KIRA_AI_BIN          "./build/kira-ai"
#define KIRA_VERSION_STR     "0.1.0-alpha"
#define CMD_OUT_CAP          32768U
#define CMD_TIMEOUT_MS       5000L
#define DAEMON_READY_MS      3000L
#define DAEMON_STOP_MS       3000L
#define POLL_INTERVAL_MS     25L
#define SOCK_IO_TIMEOUT_SEC  3
#define OVERSIZED_PAYLOAD_SZ 1040U
#define JSON_MAX_DEPTH       64

static int   g_checks_run    = 0;
static int   g_checks_failed = 0;
static char  g_tmpdir[PATH_MAX];
static pid_t g_daemon_pid    = -1;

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

static void cleanup_all(void) {
    if (g_daemon_pid > 0) {
        (void)kill(g_daemon_pid, SIGKILL);
        int status = 0;
        while (waitpid(g_daemon_pid, &status, 0) < 0 && errno == EINTR) {
        }
        g_daemon_pid = -1;
    }
    if (g_tmpdir[0] != '\0') {
        remove_tree(g_tmpdir);
        g_tmpdir[0] = '\0';
    }
}

static bool ensure_tmpdir(void) {
    if (g_tmpdir[0] != '\0') {
        return true;
    }
    char tmpl[] = "/tmp/kira_t4w11_XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) {
        return false;
    }
    int n = snprintf(g_tmpdir, sizeof(g_tmpdir), "%s", dir);
    return (n > 0 && (size_t)n < sizeof(g_tmpdir));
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
 * AF_UNIX daemon IPC & lifecycle helpers
 * ------------------------------------------------------------------------- */
static bool daemon_is_alive(pid_t pid) {
    if (pid <= 0) {
        return false;
    }
    int status = 0;
    pid_t w = waitpid(pid, &status, WNOHANG);
    return (w == 0);
}

static bool stop_daemon_cleanly(pid_t pid) {
    if (pid <= 0) {
        return false;
    }
    if (kill(pid, SIGTERM) != 0) {
        return false;
    }
    long deadline = monotonic_ms() + DAEMON_STOP_MS;
    int status = 0;
    while (monotonic_ms() < deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            return (WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return false;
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

static ssize_t unix_ipc_exchange_fd(int fd,
                                    const char *payload,
                                    size_t payload_len,
                                    char *resp_buf,
                                    size_t resp_cap) {
    if (fd < 0 || !payload || !resp_buf || resp_cap == 0U) {
        if (fd >= 0) {
            close(fd);
        }
        return -1;
    }
    resp_buf[0] = '\0';

    size_t sent = 0;
    while (sent < payload_len) {
        ssize_t n = write(fd, payload + sent, payload_len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            /* Server may have rejected oversized payload early; attempt read */
            break;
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

/* -------------------------------------------------------------------------
 * Suite 1: ./build/kira-ai --query "JSON:mem"
 *          - valid JSON containing Committed_AS=, CommitLimit=,
 *            psi_some10=, pgmajfault=
 * ------------------------------------------------------------------------- */
static void test_suite1_query_mem_wave11(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:mem",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 1: --query JSON:mem completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 1: --query JSON:mem exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 1: --query JSON:mem output is valid JSON");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 1: --query JSON:mem has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 1: --query JSON:mem has \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_mem"),
          "Suite 1: --query JSON:mem has \"tool\":\"kira_mem\"");
    CHECK(strstr(res.out, "\"result\"") != NULL,
          "Suite 1: --query JSON:mem includes \"result\" field");
    CHECK(strstr(res.out, "Committed_AS=") != NULL,
          "Suite 1: --query JSON:mem contains Committed_AS=");
    CHECK(strstr(res.out, "CommitLimit=") != NULL,
          "Suite 1: --query JSON:mem contains CommitLimit=");
    CHECK(strstr(res.out, "psi_some10=") != NULL,
          "Suite 1: --query JSON:mem contains psi_some10=");
    CHECK(strstr(res.out, "pgmajfault=") != NULL,
          "Suite 1: --query JSON:mem contains pgmajfault=");
}

/* -------------------------------------------------------------------------
 * Suite 2: ./build/kira-ai --query "JSON:caps"
 *          - valid JSON containing CapInh= and CapAmb=
 * ------------------------------------------------------------------------- */
static void test_suite2_query_caps_wave11(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:caps",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 2: --query JSON:caps completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 2: --query JSON:caps exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 2: --query JSON:caps output is valid JSON");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 2: --query JSON:caps has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 2: --query JSON:caps has \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_caps"),
          "Suite 2: --query JSON:caps has \"tool\":\"kira_caps\"");
    CHECK(strstr(res.out, "\"result\"") != NULL,
          "Suite 2: --query JSON:caps includes \"result\" field");
    CHECK(strstr(res.out, "CapInh=") != NULL,
          "Suite 2: --query JSON:caps contains CapInh=");
    CHECK(strstr(res.out, "CapAmb=") != NULL,
          "Suite 2: --query JSON:caps contains CapAmb=");
}

/* -------------------------------------------------------------------------
 * Suite 3: ./build/kira-ai --query "JSON:sched"
 *          - valid JSON containing policy=, nice=, timerslack_ns=
 * ------------------------------------------------------------------------- */
static void test_suite3_query_sched_wave11(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:sched",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 3: --query JSON:sched completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 3: --query JSON:sched exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 3: --query JSON:sched output is valid JSON");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 3: --query JSON:sched has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 3: --query JSON:sched has \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_sched"),
          "Suite 3: --query JSON:sched has \"tool\":\"kira_sched\"");
    CHECK(strstr(res.out, "\"result\"") != NULL,
          "Suite 3: --query JSON:sched includes \"result\" field");
    CHECK(strstr(res.out, "policy=") != NULL,
          "Suite 3: --query JSON:sched contains policy=");
    CHECK(strstr(res.out, "nice=") != NULL,
          "Suite 3: --query JSON:sched contains nice=");
    CHECK(strstr(res.out, "timerslack_ns=") != NULL,
          "Suite 3: --query JSON:sched contains timerslack_ns=");
}

/* -------------------------------------------------------------------------
 * Suite 4: ./build/kira-ai --query "JSON:limits"
 *          - valid JSON containing vm_max_map_count=
 * ------------------------------------------------------------------------- */
static void test_suite4_query_limits_wave11(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:limits",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 4: --query JSON:limits completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 4: --query JSON:limits exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 4: --query JSON:limits output is valid JSON");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 4: --query JSON:limits has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 4: --query JSON:limits has \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_limits"),
          "Suite 4: --query JSON:limits has \"tool\":\"kira_limits\"");
    CHECK(strstr(res.out, "\"result\"") != NULL,
          "Suite 4: --query JSON:limits includes \"result\" field");
    CHECK(strstr(res.out, "vm_max_map_count=") != NULL,
          "Suite 4: --query JSON:limits contains vm_max_map_count=");
}

/* -------------------------------------------------------------------------
 * Suite 5: ./build/kira-ai --inspect-gguf <tmp_valid_gguf_v2>
 *          - exits 0 and accepts GGUF v2 (24-byte header: "GGUF",
 *            version=2 LE, tensors=1, kv=0)
 * ------------------------------------------------------------------------- */
static void test_suite5_inspect_gguf_v2(void) {
    bool dir_ok = ensure_tmpdir();
    CHECK(dir_ok, "Suite 5: created isolated temp directory for GGUF v2");
    if (!dir_ok) {
        return;
    }

    char gguf_path[PATH_MAX];
    bool path_ok = join_path(gguf_path, sizeof(gguf_path), g_tmpdir, "valid_v2.gguf");
    CHECK(path_ok, "Suite 5: constructed GGUF v2 file path");
    if (!path_ok) {
        return;
    }

    /* 24-byte GGUF v2 header: "GGUF" + version=2 (LE u32) + tensors=1 (LE u64) + kv=0 (LE u64) */
    static const unsigned char gguf_v2_hdr[24] = {
        'G',  'G',  'U',  'F',
        0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    int fd = open(gguf_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0, "Suite 5: created temporary GGUF v2 test file");
    if (fd < 0) {
        return;
    }
    ssize_t wr = write(fd, gguf_v2_hdr, sizeof(gguf_v2_hdr));
    close(fd);
    CHECK(wr == (ssize_t)sizeof(gguf_v2_hdr),
          "Suite 5: wrote 24-byte GGUF v2 header");
    if (wr != (ssize_t)sizeof(gguf_v2_hdr)) {
        return;
    }

    /* 5a. Plain --inspect-gguf <tmp_valid_gguf_v2> */
    char *argv_plain[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--inspect-gguf",
        gguf_path,
        NULL
    };
    cmd_result_t res_plain;
    bool ran_plain = run_kira_ai(argv_plain, &res_plain);

    CHECK(ran_plain && !res_plain.timed_out,
          "Suite 5a: --inspect-gguf v2 completed without timeout");
    CHECK(res_plain.exited_normally && res_plain.exit_code == 0,
          "Suite 5a: --inspect-gguf v2 exits 0");
    CHECK(strstr(res_plain.out, "GGUF") != NULL,
          "Suite 5a: --inspect-gguf v2 output references GGUF");
    CHECK(strstr(res_plain.out, "version=2") != NULL ||
          strstr(res_plain.out, "v2") != NULL,
          "Suite 5a: --inspect-gguf v2 reports GGUF version 2");

    /* 5b. JSON --inspect-gguf <tmp_valid_gguf_v2> --json */
    char *argv_json[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--inspect-gguf",
        gguf_path,
        (char *)"--json",
        NULL
    };
    cmd_result_t res_json;
    bool ran_json = run_kira_ai(argv_json, &res_json);

    CHECK(ran_json && !res_json.timed_out,
          "Suite 5b: --inspect-gguf v2 --json completed without timeout");
    CHECK(res_json.exited_normally && res_json.exit_code == 0,
          "Suite 5b: --inspect-gguf v2 --json exits 0");
    CHECK(is_valid_json(res_json.out),
          "Suite 5b: --inspect-gguf v2 --json output is valid JSON");
    CHECK(json_has_string_field(res_json.out, "version", KIRA_VERSION_STR),
          "Suite 5b: --inspect-gguf v2 --json reports version 0.1.0-alpha");
    CHECK(json_has_bool_field(res_json.out, "ok", true),
          "Suite 5b: --inspect-gguf v2 --json reports \"ok\":true");

    long gguf_ver = -1;
    long tensors = -1;
    long kv_count = -1;
    CHECK(json_extract_int_field(res_json.out, "gguf_version", &gguf_ver) && gguf_ver == 2L,
          "Suite 5b: --inspect-gguf v2 --json reports \"gguf_version\":2");
    CHECK(json_extract_int_field(res_json.out, "tensors", &tensors) && tensors == 1L,
          "Suite 5b: --inspect-gguf v2 --json reports \"tensors\":1");
    CHECK(json_extract_int_field(res_json.out, "kv_count", &kv_count) && kv_count == 0L,
          "Suite 5b: --inspect-gguf v2 --json reports \"kv_count\":0");
}

/* -------------------------------------------------------------------------
 * Suite 6: Live ./build/kira-ai --daemon <tmp_sock>
 *          - sending 1040 bytes over AF_UNIX returns valid JSON containing
 *            "payload_too_large"
 *          - clean SIGTERM shutdown exits 0 and unlinks socket
 * ------------------------------------------------------------------------- */
static void test_suite6_daemon_payload_too_large(void) {
    bool dir_ok = ensure_tmpdir();
    CHECK(dir_ok, "Suite 6: isolated temp directory ready for daemon socket");
    if (!dir_ok) {
        return;
    }

    char sock_path[PATH_MAX];
    bool path_ok = join_path(sock_path, sizeof(sock_path), g_tmpdir, "kira_ai_w11.sock");
    CHECK(path_ok, "Suite 6: constructed AF_UNIX socket path");
    if (!path_ok) {
        return;
    }

    pid_t pid = fork();
    CHECK(pid >= 0, "Suite 6: fork() succeeded for ./build/kira-ai --daemon");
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
        char *const argv[] = {
            (char *)KIRA_AI_BIN,
            (char *)"--daemon",
            sock_path,
            NULL
        };
        execv(KIRA_AI_BIN, argv);
        _exit(127);
    }

    g_daemon_pid = pid;

    int client_fd = -1;
    bool died_early = false;
    long deadline = monotonic_ms() + DAEMON_READY_MS;
    while (monotonic_ms() < deadline) {
        if (!daemon_is_alive(pid)) {
            died_early = true;
            break;
        }
        client_fd = connect_unix_with_timeout(sock_path);
        if (client_fd >= 0) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    CHECK(!died_early && client_fd >= 0,
          "Suite 6: connected to live ./build/kira-ai --daemon over AF_UNIX");

    if (!died_early && client_fd >= 0) {
        char payload[OVERSIZED_PAYLOAD_SZ];
        memset(payload, 'A', sizeof(payload));
        memcpy(payload, "JSON:", 5U);

        char resp[CMD_OUT_CAP];
        ssize_t rlen = unix_ipc_exchange_fd(client_fd, payload, sizeof(payload),
                                            resp, sizeof(resp));

        CHECK(rlen > 0,
              "Suite 6: 1040-byte AF_UNIX payload received non-empty response");
        CHECK(rlen > 0 && is_valid_json(resp),
              "Suite 6: 1040-byte AF_UNIX payload response is valid JSON");
        CHECK(rlen > 0 && strstr(resp, "payload_too_large") != NULL,
              "Suite 6: 1040-byte AF_UNIX payload returns \"payload_too_large\"");
        CHECK(daemon_is_alive(pid),
              "Suite 6: daemon remains alive after rejecting 1040-byte payload");
    } else if (client_fd >= 0) {
        close(client_fd);
    }

    bool clean_exit = false;
    if (!died_early) {
        clean_exit = stop_daemon_cleanly(pid);
    }
    g_daemon_pid = -1;

    CHECK(clean_exit,
          "Suite 6: daemon exited cleanly (0) on SIGTERM");

    struct stat st;
    errno = 0;
    bool sock_unlinked = (lstat(sock_path, &st) != 0 && errno == ENOENT);
    CHECK(sock_unlinked,
          "Suite 6: daemon unlinked AF_UNIX socket on SIGTERM");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    atexit(cleanup_all);

    struct stat bin_st;
    CHECK(stat(KIRA_AI_BIN, &bin_st) == 0 && S_ISREG(bin_st.st_mode),
          "Precondition: ./build/kira-ai exists");
    if (g_checks_failed > 0) {
        fprintf(stderr, "test_team4_wave11_ai_audit: missing %s\n", KIRA_AI_BIN);
        return 1;
    }

    test_suite1_query_mem_wave11();
    test_suite2_query_caps_wave11();
    test_suite3_query_sched_wave11();
    test_suite4_query_limits_wave11();
    test_suite5_inspect_gguf_v2();
    test_suite6_daemon_payload_too_large();

    cleanup_all();

    printf("[test_team4_wave11_ai_audit] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
