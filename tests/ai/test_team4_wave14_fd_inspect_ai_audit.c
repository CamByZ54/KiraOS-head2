/*
 * test_team4_wave14_fd_inspect_ai_audit.c — KiraOS v0.1.0-alpha Team 4 Wave 14
 *                                           Live SCM_RIGHTS FD_INSPECT, Symlink
 *                                           O_NOFOLLOW Rejection, Corrupt GGUF
 *                                           Handling & JSON:mem Telemetry Audit
 *
 * Self-contained C11 integration test (auto-discovered by scripts/kira-qa-suite.sh,
 * compiles with -std=c11 -O2 -Wall -Wextra -Werror -Iinclude and zero extra .c files):
 *   Test 1: Spawn ./build/kira-ai --daemon <tmp_sock>, wait for socket readiness,
 *           write a minimal valid GGUF v3 file (magic "GGUF", version 3,
 *           tensor_count 0, kv_count 0, 32-byte aligned), run
 *           ./build/kira-ctl ai-inspect <tmp_sock> <gguf> --json, and assert
 *           exit 0 + valid JSON containing "ok":true and "gguf_version":3.
 *   Test 2: Create a symlink pointing to that GGUF file, run
 *           ./build/kira-ctl ai-inspect <tmp_sock> <symlink> --json, and assert
 *           non-zero exit (symlink rejected via O_NOFOLLOW) + "ok":false.
 *   Test 3: Create a corrupt non-GGUF regular file, run
 *           ./build/kira-ctl ai-inspect <tmp_sock> <bad_file> --json, and assert
 *           non-zero exit + valid JSON containing "ok":false.
 *   Test 4: Run ./build/kira-ai --query "JSON:mem" and assert exit 0 + valid JSON
 *           containing "tool":"kira_mem" and "Committed_AS=".
 *   Cleanup: Stop daemon child via SIGTERM + waitpid() and unlink all temp files
 *            and socket.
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
static char  g_tmp_gguf_path[PATH_MAX];
static char  g_tmp_sym_path[PATH_MAX];
static char  g_tmp_bad_path[PATH_MAX];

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

    unlink_if_set(g_tmp_sym_path);
    unlink_if_set(g_tmp_gguf_path);
    unlink_if_set(g_tmp_bad_path);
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

static bool json_has_uint_field(const char *s, const char *key, unsigned long long expected) {
    if (!s || !key) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
    char num_str[32];
    int nn = snprintf(num_str, sizeof(num_str), "%llu", expected);
    if (nn <= 0 || (size_t)nn >= sizeof(num_str)) {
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
        if (strncmp(p, num_str, (size_t)nn) == 0 &&
            !isdigit((unsigned char)p[nn]) && p[nn] != '.') {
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
 * File & AF_UNIX socket helpers
 * ------------------------------------------------------------------------- */
static bool write_bytes_file(const char *path, const uint8_t *data, size_t len) {
    if (!path || !data || len == 0U) {
        return false;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            close(fd);
            return false;
        }
    }
    return (close(fd) == 0);
}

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
 * Daemon lifecycle for Tests 1..3
 * ------------------------------------------------------------------------- */
static bool start_kira_ai_daemon(void) {
    long pid_val = (long)getpid();
    int slen = snprintf(g_tmp_sock_path, sizeof(g_tmp_sock_path),
                        "./build/kira_t4w14_fdinspect_%ld.sock", pid_val);
    bool path_ok = (slen > 0 && (size_t)slen < sizeof(g_tmp_sock_path));
    CHECK(path_ok, "Setup: constructed temporary daemon socket path under ./build/");
    if (!path_ok) {
        g_tmp_sock_path[0] = '\0';
        return false;
    }
    (void)unlink(g_tmp_sock_path);

    pid_t pid = fork();
    CHECK(pid >= 0, "Setup: fork() for ./build/kira-ai --daemon succeeded");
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
    CHECK(ready, "Setup: ./build/kira-ai --daemon socket became ready");
    return ready;
}

/* -------------------------------------------------------------------------
 * Test 1: Valid minimal GGUF v3 file inspected over SCM_RIGHTS FD_INSPECT
 * ------------------------------------------------------------------------- */
static void test1_valid_gguf_v3_fd_inspect(void) {
    long pid_val = (long)getpid();
    int glen = snprintf(g_tmp_gguf_path, sizeof(g_tmp_gguf_path),
                        "./build/kira_t4w14_valid_%ld.gguf", pid_val);
    bool gok = (glen > 0 && (size_t)glen < sizeof(g_tmp_gguf_path));
    CHECK(gok, "Test 1: constructed temp valid GGUF v3 path");
    if (!gok) {
        g_tmp_gguf_path[0] = '\0';
        return;
    }

    /* Minimal valid GGUF v3 header (24 bytes + 8 bytes zero padding = 32B aligned):
     *   [0..3]   magic             = "GGUF"
     *   [4..7]   version           = 3 (uint32 LE)
     *   [8..15]  tensor_count      = 0 (uint64 LE)
     *   [16..23] metadata_kv_count = 0 (uint64 LE)
     *   [24..31] alignment padding = 0
     */
    static const uint8_t minimal_gguf_v3[32] = {
        'G', 'G', 'U', 'F',
        3U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U
    };
    CHECK(write_bytes_file(g_tmp_gguf_path, minimal_gguf_v3, sizeof(minimal_gguf_v3)),
          "Test 1: wrote minimal valid 32-byte GGUF v3 temp file");

    char *argv[] = {
        (char *)KIRA_CTL_BIN,
        (char *)"ai-inspect",
        g_tmp_sock_path,
        g_tmp_gguf_path,
        (char *)"--json",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_CTL_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 1: kira-ctl ai-inspect completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Test 1: kira-ctl ai-inspect exits 0 on valid GGUF v3 file");
    CHECK(is_valid_json(res.out),
          "Test 1: kira-ctl ai-inspect --json emitted valid JSON");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Test 1: JSON output contains \"ok\":true");
    CHECK(json_has_uint_field(res.out, "gguf_version", 3ULL),
          "Test 1: JSON output contains \"gguf_version\":3");
}

/* -------------------------------------------------------------------------
 * Test 2: Symlink to valid GGUF v3 rejected via O_NOFOLLOW
 * ------------------------------------------------------------------------- */
static void test2_symlink_rejected_onofollow(void) {
    long pid_val = (long)getpid();
    int slen = snprintf(g_tmp_sym_path, sizeof(g_tmp_sym_path),
                        "./build/kira_t4w14_sym_%ld.gguf", pid_val);
    bool sok = (slen > 0 && (size_t)slen < sizeof(g_tmp_sym_path));
    CHECK(sok, "Test 2: constructed temp symlink path");
    if (!sok) {
        g_tmp_sym_path[0] = '\0';
        return;
    }
    (void)unlink(g_tmp_sym_path);

    CHECK(g_tmp_gguf_path[0] != '\0' && symlink(g_tmp_gguf_path, g_tmp_sym_path) == 0,
          "Test 2: created symlink pointing to valid GGUF v3 file");

    char *argv[] = {
        (char *)KIRA_CTL_BIN,
        (char *)"ai-inspect",
        g_tmp_sock_path,
        g_tmp_sym_path,
        (char *)"--json",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_CTL_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 2: kira-ctl ai-inspect on symlink completed without timeout");
    CHECK(res.exited_normally && res.exit_code != 0,
          "Test 2: kira-ctl ai-inspect exits non-zero on symlink (O_NOFOLLOW)");
    CHECK(is_valid_json(res.out),
          "Test 2: symlink rejection emitted valid JSON");
    CHECK(json_has_bool_field(res.out, "ok", false),
          "Test 2: symlink rejection JSON contains \"ok\":false");
}

/* -------------------------------------------------------------------------
 * Test 3: Corrupt non-GGUF regular file rejected with ok:false
 * ------------------------------------------------------------------------- */
static void test3_corrupt_non_gguf_rejected(void) {
    long pid_val = (long)getpid();
    int blen = snprintf(g_tmp_bad_path, sizeof(g_tmp_bad_path),
                        "./build/kira_t4w14_corrupt_%ld.gguf", pid_val);
    bool bok = (blen > 0 && (size_t)blen < sizeof(g_tmp_bad_path));
    CHECK(bok, "Test 3: constructed temp corrupt file path");
    if (!bok) {
        g_tmp_bad_path[0] = '\0';
        return;
    }

    static const uint8_t corrupt_data[32] = {
        'N', 'O', 'T', '_', 'G', 'G', 'U', 'F',
        0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
        0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04
    };
    CHECK(write_bytes_file(g_tmp_bad_path, corrupt_data, sizeof(corrupt_data)),
          "Test 3: wrote 32-byte corrupt non-GGUF temp file");

    char *argv[] = {
        (char *)KIRA_CTL_BIN,
        (char *)"ai-inspect",
        g_tmp_sock_path,
        g_tmp_bad_path,
        (char *)"--json",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_CTL_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 3: kira-ctl ai-inspect on corrupt file completed without timeout");
    CHECK(res.exited_normally && res.exit_code != 0,
          "Test 3: kira-ctl ai-inspect exits non-zero on corrupt non-GGUF file");
    CHECK(is_valid_json(res.out),
          "Test 3: corrupt non-GGUF rejection emitted valid JSON");
    CHECK(json_has_bool_field(res.out, "ok", false),
          "Test 3: corrupt non-GGUF rejection JSON contains \"ok\":false");
}

/* -------------------------------------------------------------------------
 * Test 4: ./build/kira-ai --query "JSON:mem" telemetry check
 * ------------------------------------------------------------------------- */
static void test4_query_json_mem(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:mem",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 4: kira-ai --query JSON:mem completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Test 4: kira-ai --query JSON:mem exits 0");
    CHECK(is_valid_json(res.out),
          "Test 4: kira-ai --query JSON:mem emitted valid JSON");
    CHECK(ends_with_closing_brace(res.out),
          "Test 4: kira-ai --query JSON:mem ends cleanly with '}'");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Test 4: kira-ai --query JSON:mem contains \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_mem") ||
          strstr(res.out, "Committed_AS=") != NULL,
          "Test 4: kira-ai --query JSON:mem contains \"tool\":\"kira_mem\" or \"Committed_AS=\"");
    CHECK(json_has_string_field(res.out, "tool", "kira_mem"),
          "Test 4: kira-ai --query JSON:mem identifies tool \"kira_mem\"");
    CHECK(strstr(res.out, "Committed_AS=") != NULL,
          "Test 4: kira-ai --query JSON:mem includes \"Committed_AS=\" telemetry");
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
        fprintf(stderr, "test_team4_wave14_fd_inspect_ai_audit: missing required binaries\n");
        return 1;
    }

    char saved_sock[PATH_MAX];
    char saved_gguf[PATH_MAX];
    char saved_sym[PATH_MAX];
    char saved_bad[PATH_MAX];
    saved_sock[0] = '\0';
    saved_gguf[0] = '\0';
    saved_sym[0] = '\0';
    saved_bad[0] = '\0';

    if (start_kira_ai_daemon()) {
        snprintf(saved_sock, sizeof(saved_sock), "%s", g_tmp_sock_path);
        test1_valid_gguf_v3_fd_inspect();
        snprintf(saved_gguf, sizeof(saved_gguf), "%s", g_tmp_gguf_path);
        test2_symlink_rejected_onofollow();
        snprintf(saved_sym, sizeof(saved_sym), "%s", g_tmp_sym_path);
        test3_corrupt_non_gguf_rejected();
        snprintf(saved_bad, sizeof(saved_bad), "%s", g_tmp_bad_path);
    }

    test4_query_json_mem();

    stop_daemon_and_cleanup();

    struct stat st;
    if (saved_sock[0] != '\0') {
        errno = 0;
        CHECK(lstat(saved_sock, &st) != 0 && errno == ENOENT,
              "Cleanup: temporary daemon socket removed");
    }
    if (saved_gguf[0] != '\0') {
        errno = 0;
        CHECK(lstat(saved_gguf, &st) != 0 && errno == ENOENT,
              "Cleanup: temporary valid GGUF file removed");
    }
    if (saved_sym[0] != '\0') {
        errno = 0;
        CHECK(lstat(saved_sym, &st) != 0 && errno == ENOENT,
              "Cleanup: temporary symlink removed");
    }
    if (saved_bad[0] != '\0') {
        errno = 0;
        CHECK(lstat(saved_bad, &st) != 0 && errno == ENOENT,
              "Cleanup: temporary corrupt file removed");
    }

    printf("[test_team4_wave14_fd_inspect_ai_audit] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
