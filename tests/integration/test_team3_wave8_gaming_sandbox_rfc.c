/*
 * test_team3_wave8_gaming_sandbox_rfc.c — KiraOS v0.1.0-alpha Team 3 Wave 8 / RFC-W11 Test
 *
 * Standalone C11 end-to-end integration test validating Team 3 Wave 8 / RFC-W11
 * gaming, sandbox, security-audit, run-plan, and toolchain readiness features:
 *   Suite 1: ./build/kira-run --list-profiles --json emits valid JSON with
 *            "rlimit_nofile_cap" set to 524288 for "gaming" and 1024 for "strict".
 *   Suite 2: ./build/kira-run --gaming-env --json emits valid JSON containing
 *            "vm_max_map_count" and "gaming_map_count_ok".
 *   Suite 3: ./build/kira-run --check-sandbox --profile strict --json emits
 *            valid JSON containing "landlock_enforced" and "degraded".
 *   Suite 4: ./build/kira-run --exec <tmp_symlink_to_bin_true> fails with a
 *            non-zero exit code (symlink rejected on --exec).
 *   Suite 5: ./build/kira-ctl security-audit --json emits valid JSON containing
 *            "landlock_abi", "seccomp_mode", "no_new_privs", and "cap_eff_zero".
 *   Suite 6: ./build/kira-ctl run-plan Cyberpunk2077.exe --json emits valid JSON
 *            and does NOT claim "user/mount/pid namespaces".
 *   Suite 7: BASH_ENV="" bash ./scripts/kira-proton-launch.sh --check-gaming-readiness --json
 *            and BASH_ENV="" bash ./scripts/kira-build-iso.sh --check-toolchain --json
 *            exit 0 with valid JSON.
 */
#define _XOPEN_SOURCE 700

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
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

static bool join_path(char *dst, size_t cap, const char *a, const char *b) {
    if (!dst || cap == 0U || !a || !b) {
        return false;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    bool need_slash = (la > 0U && a[la - 1U] != '/' && b[0] != '/');
    size_t total = la + (need_slash ? 1U : 0U) + lb;
    if (total + 1U > cap) {
        return false;
    }
    memcpy(dst, a, la);
    size_t pos = la;
    if (need_slash) {
        dst[pos++] = '/';
    }
    memcpy(dst + pos, b, lb);
    dst[pos + lb] = '\0';
    return true;
}

static int remove_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }

    DIR *dir = opendir(path);
    if (!dir) {
        return -1;
    }

    int rc = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[PATH_MAX];
        if (!join_path(child, sizeof(child), path, ent->d_name)) {
            rc = -1;
            continue;
        }
        if (remove_tree(child) != 0) {
            rc = -1;
        }
    }
    closedir(dir);

    if (rmdir(path) != 0) {
        rc = -1;
    }
    return rc;
}

static bool contains_icase(const char *haystack, const char *needle) {
    if (!haystack || !needle || *needle == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; p++) {
        size_t i = 0U;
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
 * Verify that a profile entry named `profile_name` has direct integer field
 * `key == expected`. Supports both array-of-objects (`{"name":"gaming",...}` /
 * `{"profile":"gaming",...}`) and keyed-object (`"gaming":{...}`) JSON layouts.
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
 *          rlimit_nofile_cap == 524288 (gaming) and 1024 (strict)
 * -------------------------------------------------------------------------- */
static void suite1_list_profiles_nofile_caps(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--list-profiles", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 1: ./build/kira-run --list-profiles --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 1: --list-profiles --json emits valid JSON");
    CHECK(json_has_key(out_buf, "rlimit_nofile_cap"),
          "Suite 1: --list-profiles --json contains \"rlimit_nofile_cap\"");
    CHECK(json_profile_has_uint_field(out_buf, "gaming", "rlimit_nofile_cap", 524288ULL),
          "Suite 1: gaming profile reports rlimit_nofile_cap == 524288");
    CHECK(json_profile_has_uint_field(out_buf, "strict", "rlimit_nofile_cap", 1024ULL),
          "Suite 1: strict profile reports rlimit_nofile_cap == 1024");
}

/* --------------------------------------------------------------------------
 * Suite 2: ./build/kira-run --gaming-env --json
 *          contains "vm_max_map_count" and "gaming_map_count_ok"
 * -------------------------------------------------------------------------- */
static void suite2_gaming_env_map_count(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--gaming-env", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: ./build/kira-run --gaming-env --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: --gaming-env --json emits valid JSON");
    CHECK(json_has_key(out_buf, "vm_max_map_count"),
          "Suite 2: --gaming-env --json contains \"vm_max_map_count\"");
    CHECK(json_has_key(out_buf, "gaming_map_count_ok"),
          "Suite 2: --gaming-env --json contains \"gaming_map_count_ok\"");
}

/* --------------------------------------------------------------------------
 * Suite 3: ./build/kira-run --check-sandbox --profile strict --json
 *          contains "landlock_enforced" and "degraded"
 * -------------------------------------------------------------------------- */
static void suite3_check_sandbox_strict_honesty(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--check-sandbox", "--profile", "strict", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 3: ./build/kira-run --check-sandbox --profile strict --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 3: --check-sandbox --profile strict --json emits valid JSON");
    CHECK(json_has_key(out_buf, "landlock_enforced"),
          "Suite 3: --check-sandbox --profile strict --json contains \"landlock_enforced\"");
    CHECK(json_has_key(out_buf, "degraded"),
          "Suite 3: --check-sandbox --profile strict --json contains \"degraded\"");
}

/* --------------------------------------------------------------------------
 * Suite 4: ./build/kira-run --exec <tmp_symlink_to_bin_true>
 *          fails with non-zero exit (symlink rejected on --exec)
 * -------------------------------------------------------------------------- */
static void suite4_exec_rejects_symlink(const char *tmp_dir,
                                        char *out_buf,
                                        size_t out_cap) {
    const char *true_bin = (access("/bin/true", X_OK) == 0) ? "/bin/true" : "/usr/bin/true";
    CHECK(access(true_bin, X_OK) == 0,
          "Suite 4: locate executable true binary for symlink target");

    char link_path[PATH_MAX];
    CHECK(join_path(link_path, sizeof(link_path), tmp_dir, "true_symlink"),
          "Suite 4: construct temporary symlink path");
    CHECK(symlink(true_bin, link_path) == 0,
          "Suite 4: create temporary symlink pointing to true binary");

    int rc = 0;
    const char *const argv[] = {
        "./build/kira-run", "--exec", link_path, NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc != 0 && rc < 128,
          "Suite 4: ./build/kira-run --exec <symlink> fails with non-zero exit");
}

/* --------------------------------------------------------------------------
 * Suite 5: ./build/kira-ctl security-audit --json
 *          contains "landlock_abi", "seccomp_mode", "no_new_privs", "cap_eff_zero"
 * -------------------------------------------------------------------------- */
static void suite5_ctl_security_audit(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-ctl", "security-audit", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 5: ./build/kira-ctl security-audit --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 5: security-audit --json emits valid JSON");
    CHECK(json_has_key(out_buf, "landlock_abi"),
          "Suite 5: security-audit --json contains \"landlock_abi\"");
    CHECK(json_has_key(out_buf, "seccomp_mode"),
          "Suite 5: security-audit --json contains \"seccomp_mode\"");
    CHECK(json_has_key(out_buf, "no_new_privs"),
          "Suite 5: security-audit --json contains \"no_new_privs\"");
    CHECK(json_has_key(out_buf, "cap_eff_zero"),
          "Suite 5: security-audit --json contains \"cap_eff_zero\"");
}

/* --------------------------------------------------------------------------
 * Suite 6: ./build/kira-ctl run-plan Cyberpunk2077.exe --json
 *          does NOT claim "user/mount/pid namespaces"
 * -------------------------------------------------------------------------- */
static void suite6_ctl_run_plan_namespace_honesty(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-ctl", "run-plan", "Cyberpunk2077.exe", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 6: ./build/kira-ctl run-plan Cyberpunk2077.exe --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 6: run-plan Cyberpunk2077.exe --json emits valid JSON");
    CHECK(!contains_icase(out_buf, "user/mount/pid namespaces"),
          "Suite 6: run-plan Cyberpunk2077.exe --json does not claim \"user/mount/pid namespaces\"");
}

/* --------------------------------------------------------------------------
 * Suite 7: scripts/kira-proton-launch.sh --check-gaming-readiness --json
 *          and scripts/kira-build-iso.sh --check-toolchain --json
 * -------------------------------------------------------------------------- */
static void suite7_scripts_readiness_and_toolchain(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const proton_argv[] = {
        "bash", "./scripts/kira-proton-launch.sh", "--check-gaming-readiness", "--json", NULL
    };
    CHECK(run_cmd_capture(proton_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 7: scripts/kira-proton-launch.sh --check-gaming-readiness --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 7: kira-proton-launch.sh --check-gaming-readiness --json emits valid JSON");

    rc = -1;
    const char *const iso_argv[] = {
        "bash", "./scripts/kira-build-iso.sh", "--check-toolchain", "--json", NULL
    };
    CHECK(run_cmd_capture(iso_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 7: scripts/kira-build-iso.sh --check-toolchain --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 7: kira-build-iso.sh --check-toolchain --json emits valid JSON");
}

int main(void) {
    char tmp_tmpl[] = "/tmp/kira_t3w8_XXXXXX";
    char *tmp_dir = mkdtemp(tmp_tmpl);
    if (!tmp_dir) {
        fprintf(stderr, "FAIL: mkdtemp() failed: %s\n", strerror(errno));
        return 1;
    }

    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        (void)remove_tree(tmp_dir);
        return 1;
    }

    suite1_list_profiles_nofile_caps(out_buf, OUT_BUF_CAP);
    suite2_gaming_env_map_count(out_buf, OUT_BUF_CAP);
    suite3_check_sandbox_strict_honesty(out_buf, OUT_BUF_CAP);
    suite4_exec_rejects_symlink(tmp_dir, out_buf, OUT_BUF_CAP);
    suite5_ctl_security_audit(out_buf, OUT_BUF_CAP);
    suite6_ctl_run_plan_namespace_honesty(out_buf, OUT_BUF_CAP);
    suite7_scripts_readiness_and_toolchain(out_buf, OUT_BUF_CAP);

    free(out_buf);
    if (remove_tree(tmp_dir) != 0) {
        fprintf(stderr, "WARN: failed to clean up %s\n", tmp_dir);
    }

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave8_gaming_sandbox_rfc (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave8_gaming_sandbox_rfc (%d checks)\n", g_checks_run);
    return 0;
}
