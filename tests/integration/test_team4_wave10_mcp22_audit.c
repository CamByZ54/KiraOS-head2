/*
 * test_team4_wave10_mcp22_audit.c — KiraOS v0.1.0-alpha Team 4 Wave 10
 *                                   22-Tool KiraMCP v2 (kira_sched, kira_caps),
 *                                   --selftest, --health --json, & Adversarial Audit
 *
 * Standalone C11 integration & security audit test validating:
 *   Suite 1: ./build/kira-ai --list-tools --json
 *            - exits 0, valid JSON, "count":22 (or "count": 22),
 *              includes "kira_sched" and "kira_caps", version "0.1.0-alpha".
 *   Suite 2: ./build/kira-ai --query "JSON:sched"
 *            - exits 0, valid JSON-RPC 2.0 with "tool":"kira_sched" and
 *              scheduler telemetry (Threads / context switch fields).
 *   Suite 3: ./build/kira-ai --query "JSON:caps"
 *            - exits 0, valid JSON-RPC 2.0 with "tool":"kira_caps" and
 *              capability/seccomp posture (CapEff / NoNewPrivs / Seccomp).
 *   Suite 4: ./build/kira-ai --selftest and ./build/kira-ai --health --json
 *            - both exit 0; --selftest emits "SELFTEST PASS";
 *              --health --json emits valid JSON with "version":"0.1.0-alpha",
 *              "ok":true, and "tool_count":22.
 *   Suite 5: Adversarial input checks
 *            - unsafe path traversal in kira_gguf_inspect ("../etc/passwd"),
 *            - malformed GGUF file rejection (via --inspect-gguf and JSON:inspect),
 *            - JSON:env zero secret leakage under injected canary secret env vars.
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
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_AI_BIN         "./build/kira-ai"
#define KIRA_VERSION_STR    "0.1.0-alpha"
#define EXPECTED_MCP_TOOLS  22L
#define CMD_OUT_CAP         32768U
#define CMD_TIMEOUT_MS      5000L
#define JSON_MAX_DEPTH      64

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
    if (g_tmpdir[0] != '\0') {
        remove_tree(g_tmpdir);
        g_tmpdir[0] = '\0';
    }
}

static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; p++) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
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
 * Subprocess execution helper (never runs from /tmp; invokes ./build/kira-ai)
 * ------------------------------------------------------------------------- */
typedef struct {
    const char *key;
    const char *val;
} env_kv_t;

typedef struct {
    int  exit_code;
    bool exited_normally;
    bool timed_out;
    char out[CMD_OUT_CAP];
} cmd_result_t;

static bool run_kira_ai_env(char *const argv[], const env_kv_t *extra_env,
                            size_t extra_env_count, cmd_result_t *res) {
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

        if (extra_env && extra_env_count > 0U) {
            for (size_t i = 0; i < extra_env_count; i++) {
                if (extra_env[i].key && extra_env[i].val) {
                    (void)setenv(extra_env[i].key, extra_env[i].val, 1);
                }
            }
        }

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

static bool run_kira_ai(char *const argv[], cmd_result_t *res) {
    return run_kira_ai_env(argv, NULL, 0U, res);
}

/* -------------------------------------------------------------------------
 * Suite 1: ./build/kira-ai --list-tools --json
 *          - valid JSON, "count":22 (or "count": 22), includes "kira_sched"
 *            and "kira_caps", version "0.1.0-alpha"
 * ------------------------------------------------------------------------- */
static void test_suite1_list_tools_22(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--list-tools",
        (char *)"--json",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 1: --list-tools --json completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 1: --list-tools --json exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 1: --list-tools --json output is valid JSON");
    CHECK(json_has_string_field(res.out, "version", KIRA_VERSION_STR),
          "Suite 1: --list-tools --json reports version 0.1.0-alpha");

    long count = -1;
    bool has_count = json_extract_int_field(res.out, "count", &count);
    CHECK(has_count && count >= EXPECTED_MCP_TOOLS,
          "Suite 1: --list-tools --json has \"count\">=22");
    CHECK(strstr(res.out, "\"kira_sched\"") != NULL,
          "Suite 1: --list-tools --json includes \"kira_sched\"");
    CHECK(strstr(res.out, "\"kira_caps\"") != NULL,
          "Suite 1: --list-tools --json includes \"kira_caps\"");
}

/* -------------------------------------------------------------------------
 * Suite 2: ./build/kira-ai --query "JSON:sched"
 *          - valid JSON-RPC 2.0, "tool":"kira_sched", scheduler telemetry
 *            (Threads / context switch fields)
 * ------------------------------------------------------------------------- */
static void test_suite2_query_sched(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:sched",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 2: --query JSON:sched completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 2: --query JSON:sched exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 2: --query JSON:sched output is valid JSON");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 2: --query JSON:sched has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 2: --query JSON:sched has \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_sched"),
          "Suite 2: --query JSON:sched has \"tool\":\"kira_sched\"");
    CHECK(strstr(res.out, "\"result\"") != NULL,
          "Suite 2: --query JSON:sched includes \"result\" field");
    CHECK(str_contains_ci(res.out, "thread"),
          "Suite 2: --query JSON:sched reports Threads telemetry");
    CHECK(str_contains_ci(res.out, "ctxt") || str_contains_ci(res.out, "switch"),
          "Suite 2: --query JSON:sched reports context switch telemetry");
}

/* -------------------------------------------------------------------------
 * Suite 3: ./build/kira-ai --query "JSON:caps"
 *          - valid JSON-RPC 2.0, "tool":"kira_caps", capability/seccomp
 *            posture (CapEff / NoNewPrivs / Seccomp)
 * ------------------------------------------------------------------------- */
static void test_suite3_query_caps(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:caps",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 3: --query JSON:caps completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 3: --query JSON:caps exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 3: --query JSON:caps output is valid JSON");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 3: --query JSON:caps has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 3: --query JSON:caps has \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_caps"),
          "Suite 3: --query JSON:caps has \"tool\":\"kira_caps\"");
    CHECK(strstr(res.out, "\"result\"") != NULL,
          "Suite 3: --query JSON:caps includes \"result\" field");
    CHECK(str_contains_ci(res.out, "capeff") || str_contains_ci(res.out, "cap_eff"),
          "Suite 3: --query JSON:caps reports CapEff posture");
    CHECK(str_contains_ci(res.out, "nonewprivs") || str_contains_ci(res.out, "no_new_privs"),
          "Suite 3: --query JSON:caps reports NoNewPrivs posture");
    CHECK(str_contains_ci(res.out, "seccomp"),
          "Suite 3: --query JSON:caps reports Seccomp posture");
}

/* -------------------------------------------------------------------------
 * Suite 4: ./build/kira-ai --selftest & ./build/kira-ai --health --json
 *          - exit 0, SELFTEST PASS, valid JSON with "version":"0.1.0-alpha"
 * ------------------------------------------------------------------------- */
static void test_suite4_selftest_and_health(void) {
    /* 4a. --selftest */
    char *argv_self[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--selftest",
        NULL
    };
    cmd_result_t res_self;
    bool ran_self = run_kira_ai(argv_self, &res_self);

    CHECK(ran_self && !res_self.timed_out,
          "Suite 4: --selftest completed without timeout");
    CHECK(res_self.exited_normally && res_self.exit_code == 0,
          "Suite 4: --selftest exits 0");
    CHECK(strstr(res_self.out, "SELFTEST PASS") != NULL,
          "Suite 4: --selftest emits SELFTEST PASS");

    /* 4b. --health --json */
    char *argv_health[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--health",
        (char *)"--json",
        NULL
    };
    cmd_result_t res_health;
    bool ran_health = run_kira_ai(argv_health, &res_health);

    CHECK(ran_health && !res_health.timed_out,
          "Suite 4: --health --json completed without timeout");
    CHECK(res_health.exited_normally && res_health.exit_code == 0,
          "Suite 4: --health --json exits 0");
    CHECK(is_valid_json(res_health.out),
          "Suite 4: --health --json output is valid JSON");
    CHECK(json_has_string_field(res_health.out, "version", KIRA_VERSION_STR),
          "Suite 4: --health --json reports \"version\":\"0.1.0-alpha\"");
    CHECK(json_has_bool_field(res_health.out, "ok", true),
          "Suite 4: --health --json has \"ok\":true");

    long tool_count = -1;
    bool has_tc = json_extract_int_field(res_health.out, "tool_count", &tool_count);
    CHECK(has_tc && tool_count >= EXPECTED_MCP_TOOLS,
          "Suite 4: --health --json reports \"tool_count\">=22");
}

/* -------------------------------------------------------------------------
 * Suite 5: Adversarial input checks
 *   5a. Unsafe path traversal in kira_gguf_inspect ("../etc/passwd")
 *   5b. Malformed GGUF file rejection (--inspect-gguf & JSON:inspect)
 *   5c. JSON:env zero secret leakage under injected canary secret env vars
 * ------------------------------------------------------------------------- */
static void test_suite5_adversarial_checks(void) {
    /* 5a. Unsafe path traversal in kira_gguf_inspect */
    char *argv_trav[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:inspect ../etc/passwd",
        NULL
    };
    cmd_result_t res_trav;
    bool ran_trav = run_kira_ai(argv_trav, &res_trav);

    CHECK(ran_trav && !res_trav.timed_out,
          "Suite 5a: JSON:inspect ../etc/passwd completed without timeout");
    CHECK(res_trav.exited_normally && res_trav.exit_code == 0,
          "Suite 5a: JSON:inspect ../etc/passwd exits 0 cleanly");
    CHECK(is_valid_json(res_trav.out),
          "Suite 5a: JSON:inspect ../etc/passwd returns valid JSON");
    CHECK(json_has_string_field(res_trav.out, "jsonrpc", "2.0"),
          "Suite 5a: JSON:inspect ../etc/passwd returns JSON-RPC 2.0");
    CHECK(json_has_string_field(res_trav.out, "tool", "kira_gguf_inspect"),
          "Suite 5a: JSON:inspect ../etc/passwd routes to kira_gguf_inspect");
    CHECK(strstr(res_trav.out, "unsafe_path") != NULL ||
          strstr(res_trav.out, "gguf_invalid") != NULL,
          "Suite 5a: JSON:inspect ../etc/passwd rejects traversal with unsafe_path/gguf_invalid");
    CHECK(strstr(res_trav.out, "kira_gguf_inspect(ok)") == NULL,
          "Suite 5a: JSON:inspect ../etc/passwd never reports ok");
    CHECK(strstr(res_trav.out, "root:x:0:0") == NULL,
          "Suite 5a: JSON:inspect ../etc/passwd does not leak /etc/passwd contents");

    /* 5b. Malformed GGUF file rejection */
    char tmpl[] = "/tmp/kira_t4w10_XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "Suite 5b: created isolated temp directory for malformed GGUF");
    if (dir) {
        (void)snprintf(g_tmpdir, sizeof(g_tmpdir), "%s", dir);
        char bad_gguf[PATH_MAX];
        bool path_ok = join_path(bad_gguf, sizeof(bad_gguf), g_tmpdir, "malformed.gguf");
        CHECK(path_ok, "Suite 5b: constructed malformed GGUF path");

        if (path_ok) {
            int fd = open(bad_gguf, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            CHECK(fd >= 0, "Suite 5b: created malformed GGUF test file");
            if (fd >= 0) {
                static const unsigned char junk[32] = {
                    'N', 'O', 'T', 'G', 0xFF, 0x00, 0xDE, 0xAD,
                    0xBE, 0xEF, 0x13, 0x37, 0x00, 0x00, 0x00, 0x00,
                    0xAA, 0x55, 0xAA, 0x55, 0x01, 0x02, 0x03, 0x04,
                    0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C
                };
                ssize_t wr = write(fd, junk, sizeof(junk));
                close(fd);
                CHECK(wr == (ssize_t)sizeof(junk),
                      "Suite 5b: wrote 32-byte malformed GGUF payload");

                /* CLI --inspect-gguf <file> --json must reject with non-zero exit & ok:false */
                char *argv_cli_bad[] = {
                    (char *)KIRA_AI_BIN,
                    (char *)"--inspect-gguf",
                    bad_gguf,
                    (char *)"--json",
                    NULL
                };
                cmd_result_t res_cli_bad;
                bool ran_cli_bad = run_kira_ai(argv_cli_bad, &res_cli_bad);
                CHECK(ran_cli_bad && !res_cli_bad.timed_out,
                      "Suite 5b: --inspect-gguf malformed file completed without timeout");
                CHECK(res_cli_bad.exited_normally && res_cli_bad.exit_code != 0,
                      "Suite 5b: --inspect-gguf malformed file exits non-zero");
                CHECK(is_valid_json(res_cli_bad.out),
                      "Suite 5b: --inspect-gguf malformed file returns valid JSON");
                CHECK(json_has_bool_field(res_cli_bad.out, "ok", false),
                      "Suite 5b: --inspect-gguf malformed file returns \"ok\":false");
                CHECK(json_has_string_field(res_cli_bad.out, "error", "invalid_gguf"),
                      "Suite 5b: --inspect-gguf malformed file returns \"error\":\"invalid_gguf\"");

                /* MCP JSON:inspect <file> must reject with gguf_invalid */
                char qbuf[PATH_MAX + 32];
                int qn = snprintf(qbuf, sizeof(qbuf), "JSON:inspect %s", bad_gguf);
                CHECK(qn > 0 && (size_t)qn < sizeof(qbuf),
                      "Suite 5b: formatted JSON:inspect malformed query");
                if (qn > 0 && (size_t)qn < sizeof(qbuf)) {
                    char *argv_mcp_bad[] = {
                        (char *)KIRA_AI_BIN,
                        (char *)"--query",
                        qbuf,
                        NULL
                    };
                    cmd_result_t res_mcp_bad;
                    bool ran_mcp_bad = run_kira_ai(argv_mcp_bad, &res_mcp_bad);
                    CHECK(ran_mcp_bad && !res_mcp_bad.timed_out,
                          "Suite 5b: JSON:inspect malformed file completed without timeout");
                    CHECK(res_mcp_bad.exited_normally && res_mcp_bad.exit_code == 0,
                          "Suite 5b: JSON:inspect malformed file exits 0 cleanly");
                    CHECK(is_valid_json(res_mcp_bad.out),
                          "Suite 5b: JSON:inspect malformed file returns valid JSON");
                    CHECK(json_has_string_field(res_mcp_bad.out, "tool", "kira_gguf_inspect"),
                          "Suite 5b: JSON:inspect malformed file routes to kira_gguf_inspect");
                    CHECK(strstr(res_mcp_bad.out, "gguf_invalid") != NULL,
                          "Suite 5b: JSON:inspect malformed file reports gguf_invalid");
                    CHECK(strstr(res_mcp_bad.out, "kira_gguf_inspect(ok)") == NULL,
                          "Suite 5b: JSON:inspect malformed file never reports ok");
                }
            }
        }
    }

    /* 5c. JSON:env zero secret leakage */
    static const env_kv_t secret_canaries[] = {
        { "AWS_SECRET_ACCESS_KEY", "KIRA_CANARY_AWS_SECRET_99182" },
        { "OPENAI_API_KEY",        "sk-KIRA_CANARY_OPENAI_77412" },
        { "DATABASE_PASSWORD",     "KIRA_CANARY_DB_PASS_55301" },
        { "GITHUB_TOKEN",          "ghp_KIRA_CANARY_TOKEN_33290" },
        { "KIRA_SECRET_TOKEN",     "KIRA_CANARY_PRIVATE_11048" }
    };
    const size_t canary_count = sizeof(secret_canaries) / sizeof(secret_canaries[0]);

    char *argv_env[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:env",
        NULL
    };
    cmd_result_t res_env;
    bool ran_env = run_kira_ai_env(argv_env, secret_canaries, canary_count, &res_env);

    CHECK(ran_env && !res_env.timed_out,
          "Suite 5c: --query JSON:env completed without timeout");
    CHECK(res_env.exited_normally && res_env.exit_code == 0,
          "Suite 5c: --query JSON:env exits 0");
    CHECK(is_valid_json(res_env.out),
          "Suite 5c: --query JSON:env output is valid JSON");
    CHECK(json_has_string_field(res_env.out, "jsonrpc", "2.0"),
          "Suite 5c: --query JSON:env has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res_env.out, "ok", true),
          "Suite 5c: --query JSON:env has \"ok\":true");
    CHECK(json_has_string_field(res_env.out, "tool", "kira_env"),
          "Suite 5c: --query JSON:env has \"tool\":\"kira_env\"");
    CHECK(strstr(res_env.out, KIRA_VERSION_STR) != NULL,
          "Suite 5c: --query JSON:env includes version 0.1.0-alpha");

    bool leaked_any = false;
    for (size_t i = 0; i < canary_count; i++) {
        if (strstr(res_env.out, secret_canaries[i].val) != NULL ||
            strstr(res_env.out, secret_canaries[i].key) != NULL) {
            leaked_any = true;
            break;
        }
    }
    CHECK(!leaked_any,
          "Suite 5c: --query JSON:env has zero secret leakage (keys and values absent)");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    atexit(cleanup_all);

    struct stat bin_st;
    CHECK(stat(KIRA_AI_BIN, &bin_st) == 0 && S_ISREG(bin_st.st_mode),
          "Precondition: ./build/kira-ai exists");
    if (g_checks_failed > 0) {
        fprintf(stderr, "test_team4_wave10_mcp22_audit: missing %s\n", KIRA_AI_BIN);
        return 1;
    }

    test_suite1_list_tools_22();
    test_suite2_query_sched();
    test_suite3_query_caps();
    test_suite4_selftest_and_health();
    test_suite5_adversarial_checks();

    cleanup_all();

    printf("[test_team4_wave10_mcp22_audit] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
