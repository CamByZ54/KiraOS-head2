/*
 * test_team3_wave9_seccomp_pwa_gamemode.c — KiraOS v0.1.0-alpha Team 3 Wave 9 / RFC-W12 Test
 *
 * Standalone C11 end-to-end integration test validating Team 3 Wave 9 / RFC-W12
 * seccomp/Landlock enforcement, PWA sandbox profile, and script JSON readiness:
 *   Suite 1: ./build/kira-run --list-profiles --json emits valid JSON containing
 *            "pwa" with "rlimit_nofile_cap": 8192 alongside "strict", "gaming",
 *            and "network".
 *   Suite 2: ./build/kira-run --check-sandbox --profile pwa --json exits 0 with
 *            valid JSON containing "landlock_enforced" and "degraded".
 *   Suite 3: ./build/kira-run --require-landlock --exec ./build/kira-ai --query "status":
 *            if --check-sandbox --profile strict --json reports "landlock_enforced": false,
 *            asserts --require-landlock exits non-zero; otherwise asserts exit 0.
 *   Suite 4: BASH_ENV="" bash ./scripts/kira-initramfs-stage.sh --check-stage --json,
 *            ./scripts/kira-apk-inspect.sh --check-tools --json,
 *            ./scripts/kira-wine-prefix.sh --check-wine --json, and
 *            ./scripts/kira-shader-cache.sh --status --json all exit 0 with valid JSON.
 */
#define _XOPEN_SOURCE 700

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define OUT_BUF_CAP         65536U
#define CMD_TIMEOUT_MS      60000L
#define JSON_MAX_DEPTH      64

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

static long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

/* --------------------------------------------------------------------------
 * Lightweight RFC 8259 JSON structural validator & field matchers
 * -------------------------------------------------------------------------- */
typedef struct {
    const char *p;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n') {
        c->p++;
    }
}

static bool json_parse_value(json_cursor_t *c, int depth);

static bool json_parse_string(json_cursor_t *c) {
    if (*c->p != '"') {
        return false;
    }
    c->p++;
    while (*c->p != '\0') {
        unsigned char ch = (unsigned char)*c->p++;
        if (ch == '"') {
            return true;
        }
        if (ch < 0x20U) {
            return false;
        }
        if (ch == '\\') {
            char esc = *c->p++;
            switch (esc) {
                case '"':
                case '\\':
                case '/':
                case 'b':
                case 'f':
                case 'n':
                case 'r':
                case 't':
                    break;
                case 'u':
                    for (int i = 0; i < 4; i++) {
                        if (!isxdigit((unsigned char)c->p[i])) {
                            return false;
                        }
                    }
                    c->p += 4;
                    break;
                default:
                    return false;
            }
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
        while (*c->p >= '0' && *c->p <= '9') {
            c->p++;
        }
    } else {
        return false;
    }

    if (*c->p == '.') {
        c->p++;
        if (!(*c->p >= '0' && *c->p <= '9')) {
            return false;
        }
        while (*c->p >= '0' && *c->p <= '9') {
            c->p++;
        }
    }

    if (*c->p == 'e' || *c->p == 'E') {
        c->p++;
        if (*c->p == '+' || *c->p == '-') {
            c->p++;
        }
        if (!(*c->p >= '0' && *c->p <= '9')) {
            return false;
        }
        while (*c->p >= '0' && *c->p <= '9') {
            c->p++;
        }
    }
    return true;
}

static bool json_parse_array(json_cursor_t *c, int depth) {
    if (*c->p != '[' || depth > JSON_MAX_DEPTH) {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        return true;
    }
    for (;;) {
        json_skip_ws(c);
        if (!json_parse_value(c, depth + 1)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == ']') {
            c->p++;
            return true;
        }
        return false;
    }
}

static bool json_parse_object(json_cursor_t *c, int depth) {
    if (*c->p != '{' || depth > JSON_MAX_DEPTH) {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == '}') {
        c->p++;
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
        if (!json_parse_value(c, depth + 1)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == '}') {
            c->p++;
            return true;
        }
        return false;
    }
}

static bool json_parse_value(json_cursor_t *c, int depth) {
    if (depth > JSON_MAX_DEPTH) {
        return false;
    }
    json_skip_ws(c);
    switch (*c->p) {
        case '{':
            return json_parse_object(c, depth);
        case '[':
            return json_parse_array(c, depth);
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
            if (*c->p == '-' || (*c->p >= '0' && *c->p <= '9')) {
                return json_parse_number(c);
            }
            return false;
    }
}

static bool is_valid_json_container(const char *text) {
    if (!text) {
        return false;
    }
    json_cursor_t c = { text };
    json_skip_ws(&c);
    if (*c.p != '{' && *c.p != '[') {
        return false;
    }
    if (!json_parse_value(&c, 0)) {
        return false;
    }
    json_skip_ws(&c);
    return *c.p == '\0';
}

static bool json_has_key(const char *json, const char *key) {
    if (!json || !key) {
        return false;
    }
    char quoted[128];
    int n = snprintf(quoted, sizeof(quoted), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(quoted)) {
        return false;
    }

    const char *scan = json;
    while ((scan = strstr(scan, quoted)) != NULL) {
        const char *p = scan + (size_t)n;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == ':') {
            return true;
        }
        scan += (size_t)n;
    }
    return false;
}

static bool json_get_bool_field(const char *json, const char *key, bool *out_val) {
    if (!json || !key || !out_val) {
        return false;
    }
    char quoted[128];
    int n = snprintf(quoted, sizeof(quoted), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(quoted)) {
        return false;
    }

    const char *scan = json;
    while ((scan = strstr(scan, quoted)) != NULL) {
        const char *p = scan + (size_t)n;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == ':') {
            p++;
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
                p++;
            }
            if (strncmp(p, "true", 4) == 0 && !isalnum((unsigned char)p[4])) {
                *out_val = true;
                return true;
            }
            if (strncmp(p, "false", 5) == 0 && !isalnum((unsigned char)p[5])) {
                *out_val = false;
                return true;
            }
        }
        scan += (size_t)n;
    }
    return false;
}

static bool json_token_equals_string(const char *tok_start,
                                     const char *tok_end,
                                     const char *expected) {
    if (!tok_start || !tok_end || !expected) {
        return false;
    }
    size_t tok_len = (size_t)(tok_end - tok_start);
    size_t exp_len = strlen(expected);
    if (tok_len != exp_len + 2U) {
        return false;
    }
    return tok_start[0] == '"' &&
           tok_end[-1] == '"' &&
           memcmp(tok_start + 1, expected, exp_len) == 0;
}

static bool json_token_equals_uint(const char *tok_start,
                                   const char *tok_end,
                                   unsigned long long expected) {
    if (!tok_start || !tok_end || tok_start >= tok_end) {
        return false;
    }
    char expected_buf[64];
    int n = snprintf(expected_buf, sizeof(expected_buf), "%llu", expected);
    if (n <= 0 || (size_t)n >= sizeof(expected_buf)) {
        return false;
    }
    size_t tok_len = (size_t)(tok_end - tok_start);
    return tok_len == (size_t)n && memcmp(tok_start, expected_buf, (size_t)n) == 0;
}

/*
 * Check whether the JSON object starting at `obj_open` ('{') directly contains
 * a member `key` whose value is the unsigned integer `expected`.
 */
static bool json_object_has_direct_uint_field(const char *obj_open,
                                              const char *key,
                                              unsigned long long expected) {
    if (!obj_open || *obj_open != '{' || !key) {
        return false;
    }
    json_cursor_t c = { obj_open + 1 };
    json_skip_ws(&c);
    if (*c.p == '}') {
        return false;
    }
    for (;;) {
        json_skip_ws(&c);
        const char *k_start = c.p;
        if (!json_parse_string(&c)) {
            return false;
        }
        const char *k_end = c.p;

        json_skip_ws(&c);
        if (*c.p != ':') {
            return false;
        }
        c.p++;
        json_skip_ws(&c);

        const char *v_start = c.p;
        if (!json_parse_value(&c, 0)) {
            return false;
        }
        const char *v_end = c.p;

        if (json_token_equals_string(k_start, k_end, key) &&
            json_token_equals_uint(v_start, v_end, expected)) {
            return true;
        }

        json_skip_ws(&c);
        if (*c.p == ',') {
            c.p++;
            continue;
        }
        break;
    }
    return false;
}

/*
 * Check whether the JSON object starting at `obj_open` ('{') directly contains
 * a member `key` whose string value equals `expected`.
 */
static bool json_object_has_direct_string_field(const char *obj_open,
                                                const char *key,
                                                const char *expected) {
    if (!obj_open || *obj_open != '{' || !key || !expected) {
        return false;
    }
    json_cursor_t c = { obj_open + 1 };
    json_skip_ws(&c);
    if (*c.p == '}') {
        return false;
    }
    for (;;) {
        json_skip_ws(&c);
        const char *k_start = c.p;
        if (!json_parse_string(&c)) {
            return false;
        }
        const char *k_end = c.p;

        json_skip_ws(&c);
        if (*c.p != ':') {
            return false;
        }
        c.p++;
        json_skip_ws(&c);

        const char *v_start = c.p;
        if (!json_parse_value(&c, 0)) {
            return false;
        }
        const char *v_end = c.p;

        if (json_token_equals_string(k_start, k_end, key) &&
            json_token_equals_string(v_start, v_end, expected)) {
            return true;
        }

        json_skip_ws(&c);
        if (*c.p == ',') {
            c.p++;
            continue;
        }
        break;
    }
    return false;
}

/*
 * Verify that a profile entry named `profile_name` exists in the JSON output.
 * Supports both array-of-objects (`{"name":"pwa",...}` / `{"profile":"pwa",...}`)
 * and keyed-object (`"pwa":{...}`) JSON layouts.
 */
static bool json_has_profile(const char *json, const char *profile_name) {
    if (!json || !profile_name) {
        return false;
    }

    const char *p = json;
    while (*p != '\0') {
        if (*p == '"') {
            json_cursor_t c = { p };
            const char *str_start = c.p;
            if (!json_parse_string(&c)) {
                return false;
            }
            const char *str_end = c.p;

            /* Keyed-object layout: "<profile_name>" : { ... } */
            if (json_token_equals_string(str_start, str_end, profile_name)) {
                json_cursor_t probe = { str_end };
                json_skip_ws(&probe);
                if (*probe.p == ':') {
                    probe.p++;
                    json_skip_ws(&probe);
                    if (*probe.p == '{') {
                        return true;
                    }
                }
            }
            p = str_end;
            continue;
        }

        if (*p == '{') {
            if (json_object_has_direct_string_field(p, "name", profile_name) ||
                json_object_has_direct_string_field(p, "profile", profile_name)) {
                return true;
            }
        }
        p++;
    }
    return false;
}

/*
 * Verify that a profile entry named `profile_name` has direct integer field
 * `key == expected`. Supports both array-of-objects (`{"name":"pwa",...}` /
 * `{"profile":"pwa",...}`) and keyed-object (`"pwa":{...}`) JSON layouts.
 */
static bool json_profile_has_uint_field(const char *json,
                                        const char *profile_name,
                                        const char *key,
                                        unsigned long long expected) {
    if (!json || !profile_name || !key) {
        return false;
    }

    const char *p = json;
    while (*p != '\0') {
        if (*p == '"') {
            json_cursor_t c = { p };
            const char *str_start = c.p;
            if (!json_parse_string(&c)) {
                return false;
            }
            const char *str_end = c.p;

            /* Keyed-object layout: "<profile_name>" : { ... } */
            if (json_token_equals_string(str_start, str_end, profile_name)) {
                json_cursor_t probe = { str_end };
                json_skip_ws(&probe);
                if (*probe.p == ':') {
                    probe.p++;
                    json_skip_ws(&probe);
                    if (*probe.p == '{' &&
                        json_object_has_direct_uint_field(probe.p, key, expected)) {
                        return true;
                    }
                }
            }
            p = str_end;
            continue;
        }

        if (*p == '{') {
            /* Object-with-name/profile-field layout */
            if ((json_object_has_direct_string_field(p, "name", profile_name) ||
                 json_object_has_direct_string_field(p, "profile", profile_name)) &&
                json_object_has_direct_uint_field(p, key, expected)) {
                return true;
            }
        }
        p++;
    }
    return false;
}

/* --------------------------------------------------------------------------
 * Subprocess execution helper (fork + unsetenv("BASH_ENV") + execvp)
 * -------------------------------------------------------------------------- */
static void drain_pipe_fd(int fd, char *out_buf, size_t out_cap, size_t *out_len) {
    char discard[1024];
    for (;;) {
        ssize_t n;
        if (out_buf && out_cap > 0U && *out_len + 1U < out_cap) {
            n = read(fd, out_buf + *out_len, out_cap - 1U - *out_len);
            if (n > 0) {
                *out_len += (size_t)n;
                continue;
            }
        } else {
            n = read(fd, discard, sizeof(discard));
            if (n > 0) {
                continue;
            }
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
}

static int run_cmd_capture(const char *const argv[],
                           char *out_buf,
                           size_t out_cap,
                           int *exit_code_out) {
    if (!argv || !argv[0] || !exit_code_out) {
        return -1;
    }
    *exit_code_out = -1;
    if (out_buf && out_cap > 0U) {
        out_buf[0] = '\0';
    }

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
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        close(pipefd[1]);

        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        /* Critical VM hygiene: strip BASH_ENV before execvp */
        (void)unsetenv("BASH_ENV");

        char *exec_argv[32];
        size_t i = 0U;
        while (argv[i] != NULL && i + 1U < (sizeof(exec_argv) / sizeof(exec_argv[0]))) {
            exec_argv[i] = (char *)(uintptr_t)argv[i];
            i++;
        }
        exec_argv[i] = NULL;

        execvp(exec_argv[0], exec_argv);
        _exit(127);
    }

    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    size_t out_len = 0U;
    int status = 0;
    bool child_exited = false;
    long deadline = monotonic_ms() + CMD_TIMEOUT_MS;

    for (;;) {
        struct pollfd pfd;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, 50);
        if (pr > 0) {
            drain_pipe_fd(pipefd[0], out_buf, out_cap, &out_len);
        }

        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            child_exited = true;
            drain_pipe_fd(pipefd[0], out_buf, out_cap, &out_len);
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }

        if (monotonic_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
            close(pipefd[0]);
            if (out_buf && out_cap > 0U) {
                out_buf[out_len] = '\0';
            }
            return -2;
        }
    }

    close(pipefd[0]);
    if (out_buf && out_cap > 0U) {
        out_buf[out_len] = '\0';
    }

    if (!child_exited) {
        return -1;
    }

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        *exit_code_out = 128 + WTERMSIG(status);
    } else {
        *exit_code_out = -1;
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * Suite 1: ./build/kira-run --list-profiles --json
 *          contains "pwa" with rlimit_nofile_cap == 8192 alongside
 *          "strict", "gaming", and "network"
 * -------------------------------------------------------------------------- */
static void suite1_list_profiles_pwa_profile(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--list-profiles", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 1: ./build/kira-run --list-profiles --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 1: --list-profiles --json emits valid JSON");
    CHECK(json_has_profile(out_buf, "strict"),
          "Suite 1: --list-profiles --json contains \"strict\" profile");
    CHECK(json_has_profile(out_buf, "gaming"),
          "Suite 1: --list-profiles --json contains \"gaming\" profile");
    CHECK(json_has_profile(out_buf, "network"),
          "Suite 1: --list-profiles --json contains \"network\" profile");
    CHECK(json_has_profile(out_buf, "pwa"),
          "Suite 1: --list-profiles --json contains \"pwa\" profile");
    CHECK(json_profile_has_uint_field(out_buf, "pwa", "rlimit_nofile_cap", 8192ULL),
          "Suite 1: pwa profile reports rlimit_nofile_cap == 8192");
}

/* --------------------------------------------------------------------------
 * Suite 2: ./build/kira-run --check-sandbox --profile pwa --json
 *          exits 0 with valid JSON containing "landlock_enforced" & "degraded"
 * -------------------------------------------------------------------------- */
static void suite2_check_sandbox_pwa_profile(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--check-sandbox", "--profile", "pwa", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: ./build/kira-run --check-sandbox --profile pwa --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: --check-sandbox --profile pwa --json emits valid JSON");
    CHECK(json_has_key(out_buf, "landlock_enforced"),
          "Suite 2: --check-sandbox --profile pwa --json contains \"landlock_enforced\"");
    CHECK(json_has_key(out_buf, "degraded"),
          "Suite 2: --check-sandbox --profile pwa --json contains \"degraded\"");
}

/* --------------------------------------------------------------------------
 * Suite 3: ./build/kira-run --require-landlock --exec ./build/kira-ai --query "status"
 *          honors kernel Landlock availability reported by --check-sandbox
 * -------------------------------------------------------------------------- */
static void suite3_require_landlock_enforcement(char *out_buf, size_t out_cap) {
    int probe_rc = -1;
    const char *const probe_argv[] = {
        "./build/kira-run", "--check-sandbox", "--profile", "strict", "--json", NULL
    };
    CHECK(run_cmd_capture(probe_argv, out_buf, out_cap, &probe_rc) == 0 && probe_rc == 0,
          "Suite 3: ./build/kira-run --check-sandbox --profile strict --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 3: --check-sandbox --profile strict --json emits valid JSON");

    bool landlock_enforced = false;
    bool parsed_bool = json_get_bool_field(out_buf, "landlock_enforced", &landlock_enforced);
    CHECK(parsed_bool,
          "Suite 3: --check-sandbox --profile strict --json reports boolean \"landlock_enforced\"");

    int exec_rc = -1;
    const char *const exec_argv[] = {
        "./build/kira-run", "--require-landlock",
        "--exec", "./build/kira-ai", "--query", "status", NULL
    };
    int run_ok = run_cmd_capture(exec_argv, out_buf, out_cap, &exec_rc);
    if (!parsed_bool || !landlock_enforced) {
        CHECK(run_ok == 0 && exec_rc != 0 && exec_rc < 128,
              "Suite 3: --require-landlock exits non-zero when landlock_enforced is false");
    } else {
        CHECK(run_ok == 0 && exec_rc == 0,
              "Suite 3: --require-landlock exits 0 when landlock_enforced is true");
    }
}

/* --------------------------------------------------------------------------
 * Suite 4: Wave 9 shell scripts JSON readiness/status endpoints
 * -------------------------------------------------------------------------- */
static void suite4_wave9_scripts_json_checks(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const initramfs_argv[] = {
        "bash", "./scripts/kira-initramfs-stage.sh", "--check-stage", "--json", NULL
    };
    CHECK(run_cmd_capture(initramfs_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 4: scripts/kira-initramfs-stage.sh --check-stage --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 4: kira-initramfs-stage.sh --check-stage --json emits valid JSON");

    rc = -1;
    const char *const apk_argv[] = {
        "bash", "./scripts/kira-apk-inspect.sh", "--check-tools", "--json", NULL
    };
    CHECK(run_cmd_capture(apk_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 4: scripts/kira-apk-inspect.sh --check-tools --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 4: kira-apk-inspect.sh --check-tools --json emits valid JSON");

    rc = -1;
    const char *const wine_argv[] = {
        "bash", "./scripts/kira-wine-prefix.sh", "--check-wine", "--json", NULL
    };
    CHECK(run_cmd_capture(wine_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 4: scripts/kira-wine-prefix.sh --check-wine --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 4: kira-wine-prefix.sh --check-wine --json emits valid JSON");

    rc = -1;
    const char *const shader_argv[] = {
        "bash", "./scripts/kira-shader-cache.sh", "--status", "--json", NULL
    };
    CHECK(run_cmd_capture(shader_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 4: scripts/kira-shader-cache.sh --status --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 4: kira-shader-cache.sh --status --json emits valid JSON");
}

int main(void) {
    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        return 1;
    }

    suite1_list_profiles_pwa_profile(out_buf, OUT_BUF_CAP);
    suite2_check_sandbox_pwa_profile(out_buf, OUT_BUF_CAP);
    suite3_require_landlock_enforcement(out_buf, OUT_BUF_CAP);
    suite4_wave9_scripts_json_checks(out_buf, OUT_BUF_CAP);

    free(out_buf);

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave9_seccomp_pwa_gamemode (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave9_seccomp_pwa_gamemode (%d checks)\n", g_checks_run);
    return 0;
}
