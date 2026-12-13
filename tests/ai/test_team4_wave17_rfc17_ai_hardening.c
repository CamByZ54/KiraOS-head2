/*
 * test_team4_wave17_rfc17_ai_hardening.c — KiraOS v0.1.0-alpha Team 4 Wave 17
 *                                          RFC-W17-T4-A/B
 *                                          KiraAI Hardening Integration Test
 *
 * Self-contained C11 integration test (auto-discovered by scripts/kira-qa-suite.sh,
 * compiles with -std=c11 -O2 -Wall -Wextra -Werror and zero external dependencies):
 *   Test 1: ./build/kira-ai --selftest exits 0 and emits SELFTEST PASS.
 *   Test 2: ./build/kira-ai --list-tools --json exits 0, emits valid RFC 8259 JSON,
 *           reports "count" >= 24, and includes "kira_io" and "kira_zram".
 *   Test 3: ./build/kira-ai --health --json exits 0 and emits valid RFC 8259 JSON
 *           containing "ok":true or "status".
 *   Test 4: ./build/kira-ai --query "JSON:mem" and --query "JSON:zram" exit 0 cleanly
 *           with valid RFC 8259 JSON, "ok":true, and matching tool identifiers.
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
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_AI_BIN     "./build/kira-ai"
#define CMD_OUT_CAP     65536U
#define CMD_TIMEOUT_MS  10000L
#define JSON_MAX_DEPTH  64

static int  g_checks_run    = 0;
static int  g_checks_failed = 0;
static char g_tmpdir[PATH_MAX];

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

static void cleanup_tmpdir(void) {
    if (g_tmpdir[0] != '\0') {
        (void)rmdir(g_tmpdir);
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

static bool json_has_key(const char *s, const char *key) {
    if (!s || !key) {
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
        if (*p == ':') {
            return true;
        }
    }
    return false;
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

static bool json_get_int_field(const char *s, const char *key, long *out_val) {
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
        if (*p != '-' && !isdigit((unsigned char)*p)) {
            continue;
        }
        errno = 0;
        char *endp = NULL;
        long v = strtol(p, &endp, 10);
        if (errno == 0 && endp != p &&
            (*endp == ',' || *endp == '}' || *endp == ']' ||
             *endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n' ||
             *endp == '\0')) {
            *out_val = v;
            return true;
        }
    }
    return false;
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

        if (g_tmpdir[0] != '\0') {
            (void)setenv("TMPDIR", g_tmpdir, 1);
        }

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
 * Test 1: ./build/kira-ai --selftest exits 0 and emits SELFTEST PASS
 * ------------------------------------------------------------------------- */
static void test1_kira_ai_selftest(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--selftest",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 1: kira-ai --selftest completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Test 1: kira-ai --selftest exits 0");
    CHECK(strstr(res.out, "SELFTEST PASS") != NULL,
          "Test 1: kira-ai --selftest emits SELFTEST PASS");
}

/* -------------------------------------------------------------------------
 * Test 2: ./build/kira-ai --list-tools --json
 * ------------------------------------------------------------------------- */
static void test2_list_tools_json(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--list-tools",
        (char *)"--json",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 2: kira-ai --list-tools --json completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Test 2: kira-ai --list-tools --json exits 0");
    CHECK(is_valid_json(res.out),
          "Test 2: kira-ai --list-tools --json emitted valid RFC 8259 JSON");

    long count = -1;
    bool has_count = json_get_int_field(res.out, "count", &count);
    CHECK(has_count && count >= 24L,
          "Test 2: kira-ai --list-tools --json reports \"count\" >= 24");
    CHECK(strstr(res.out, "\"kira_io\"") != NULL,
          "Test 2: kira-ai --list-tools --json includes \"kira_io\"");
    CHECK(strstr(res.out, "\"kira_zram\"") != NULL,
          "Test 2: kira-ai --list-tools --json includes \"kira_zram\"");
}

/* -------------------------------------------------------------------------
 * Test 3: ./build/kira-ai --health --json
 * ------------------------------------------------------------------------- */
static void test3_health_json(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--health",
        (char *)"--json",
        NULL
    };
    cmd_result_t res;
    bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

    CHECK(ran && !res.timed_out,
          "Test 3: kira-ai --health --json completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Test 3: kira-ai --health --json exits 0");
    CHECK(is_valid_json(res.out),
          "Test 3: kira-ai --health --json emitted valid RFC 8259 JSON");
    CHECK(json_has_bool_field(res.out, "ok", true) ||
              json_has_key(res.out, "status"),
          "Test 3: kira-ai --health --json contains \"ok\":true or \"status\"");
}

/* -------------------------------------------------------------------------
 * Test 4: ./build/kira-ai --query "JSON:mem" and --query "JSON:zram"
 * ------------------------------------------------------------------------- */
static void test4_queries_mem_and_zram(void) {
    /* 4a: JSON:mem */
    {
        char *argv[] = {
            (char *)KIRA_AI_BIN,
            (char *)"--query",
            (char *)"JSON:mem",
            NULL
        };
        cmd_result_t res;
        bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

        CHECK(ran && !res.timed_out,
              "Test 4a: kira-ai --query JSON:mem completed without timeout");
        CHECK(res.exited_normally && res.exit_code == 0,
              "Test 4a: kira-ai --query JSON:mem exits 0");
        CHECK(is_valid_json(res.out),
              "Test 4a: kira-ai --query JSON:mem emitted valid RFC 8259 JSON");
        CHECK(json_has_bool_field(res.out, "ok", true),
              "Test 4a: kira-ai --query JSON:mem contains \"ok\":true");
        CHECK(json_has_string_field(res.out, "tool", "kira_mem"),
              "Test 4a: kira-ai --query JSON:mem contains \"tool\":\"kira_mem\"");
    }

    /* 4b: JSON:zram */
    {
        char *argv[] = {
            (char *)KIRA_AI_BIN,
            (char *)"--query",
            (char *)"JSON:zram",
            NULL
        };
        cmd_result_t res;
        bool ran = run_cmd(KIRA_AI_BIN, argv, &res);

        CHECK(ran && !res.timed_out,
              "Test 4b: kira-ai --query JSON:zram completed without timeout");
        CHECK(res.exited_normally && res.exit_code == 0,
              "Test 4b: kira-ai --query JSON:zram exits 0");
        CHECK(is_valid_json(res.out),
              "Test 4b: kira-ai --query JSON:zram emitted valid RFC 8259 JSON");
        CHECK(json_has_bool_field(res.out, "ok", true),
              "Test 4b: kira-ai --query JSON:zram contains \"ok\":true");
        CHECK(json_has_string_field(res.out, "tool", "kira_zram"),
              "Test 4b: kira-ai --query JSON:zram contains \"tool\":\"kira_zram\"");
    }
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    atexit(cleanup_tmpdir);

    struct stat ai_st;
    CHECK(stat(KIRA_AI_BIN, &ai_st) == 0 && S_ISREG(ai_st.st_mode),
          "Precondition: ./build/kira-ai exists");
    if (g_checks_failed > 0) {
        fprintf(stderr, "test_team4_wave17_rfc17_ai_hardening: missing ./build/kira-ai\n");
        return 1;
    }

    char tmpl[PATH_MAX];
    snprintf(tmpl, sizeof(tmpl), "/tmp/kira_t4w17_XXXXXX");
    char *created = mkdtemp(tmpl);
    CHECK(created != NULL, "Setup: mkdtemp() isolated temp directory created");
    if (created != NULL) {
        snprintf(g_tmpdir, sizeof(g_tmpdir), "%s", created);
    }

    test1_kira_ai_selftest();
    test2_list_tools_json();
    test3_health_json();
    test4_queries_mem_and_zram();

    char saved_tmpdir[PATH_MAX];
    snprintf(saved_tmpdir, sizeof(saved_tmpdir), "%s", g_tmpdir);
    cleanup_tmpdir();

    if (saved_tmpdir[0] != '\0') {
        struct stat st;
        errno = 0;
        CHECK(lstat(saved_tmpdir, &st) != 0 && errno == ENOENT,
              "Cleanup: isolated mkdtemp() directory removed");
    }

    printf("[test_team4_wave17_rfc17_ai_hardening] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
