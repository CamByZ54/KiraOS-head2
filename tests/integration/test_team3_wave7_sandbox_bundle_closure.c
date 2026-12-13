/*
 * test_team3_wave7_sandbox_bundle_closure.c — KiraOS v0.1.0-alpha Team 3 Wave 7 Closure Test
 *
 * Standalone C11 end-to-end integration test validating Team 3 Wave 7 sandbox,
 * runtime, prefix, and offline bundle closure requirements:
 *   Suite 1: ./build/kira-run --selftest exits 0 and reports SELFTEST PASS.
 *   Suite 2: ./build/kira-run --check-sandbox --profile gaming --json exits 0
 *            and emits valid JSON containing "profile":"gaming" and
 *            "landlock_abi"; unknown profile --profile bogus exits non-zero.
 *   Suite 3: scripts/kira-proton-launch.sh --list-runtimes --json exits 0 and
 *            emits valid JSON containing "vulkan_icd_count".
 *   Suite 4: scripts/kira-waydroid-bridge.sh --status --json exits 0 and emits
 *            valid JSON containing "can_launch_android".
 *   Suite 5: scripts/kira-wine-prefix.sh list --json exits 0 on an isolated
 *            temp prefix root, and verify rejects a prefix.json whose
 *            game_slug does not match the requested slug.
 *   Suite 6: scripts/kira-rootfs-bundle.sh --verify-bundle accepts a clean
 *            bundle and rejects a crafted tarball containing duplicate
 *            normalized member paths (BUNDLE-W8-2).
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

static bool make_abs_temp_dir(const char *cwd, char *out_dir, size_t cap) {
    if (!cwd || !out_dir || cap == 0U) {
        return false;
    }

    char build_rel[PATH_MAX];
    char build_abs[PATH_MAX];
    char tmpl[PATH_MAX];

    if (join_path(build_rel, sizeof(build_rel), cwd, "build") &&
        realpath(build_rel, build_abs) != NULL &&
        build_abs[0] == '/') {
        if (!join_path(tmpl, sizeof(tmpl), build_abs, "kira_t3w7_XXXXXX")) {
            return false;
        }
    } else {
        if (!join_path(tmpl, sizeof(tmpl), cwd, "kira_t3w7_XXXXXX")) {
            return false;
        }
    }

    char *created = mkdtemp(tmpl);
    if (!created || created[0] != '/') {
        return false;
    }

    size_t len = strlen(created);
    if (len + 1U > cap) {
        (void)remove_tree(created);
        return false;
    }
    memcpy(out_dir, created, len + 1U);
    return true;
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

static bool json_has_bool_field(const char *json, const char *key, bool expected) {
    if (!json || !key) {
        return false;
    }
    char quoted[128];
    int n = snprintf(quoted, sizeof(quoted), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(quoted)) {
        return false;
    }

    const char *literal = expected ? "true" : "false";
    size_t lit_len = strlen(literal);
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
            if (strncmp(p, literal, lit_len) == 0) {
                char next = p[lit_len];
                if (next == '\0' || next == ',' || next == '}' || next == ']' ||
                    next == ' ' || next == '\t' || next == '\r' || next == '\n') {
                    return true;
                }
            }
        }
        scan += (size_t)n;
    }
    return false;
}

static bool json_has_string_field(const char *json,
                                  const char *key,
                                  const char *expected) {
    if (!json || !key || !expected) {
        return false;
    }
    char quoted_key[128];
    char quoted_val[256];
    int nk = snprintf(quoted_key, sizeof(quoted_key), "\"%s\"", key);
    int nv = snprintf(quoted_val, sizeof(quoted_val), "\"%s\"", expected);
    if (nk <= 0 || (size_t)nk >= sizeof(quoted_key) ||
        nv <= 0 || (size_t)nv >= sizeof(quoted_val)) {
        return false;
    }

    const char *scan = json;
    while ((scan = strstr(scan, quoted_key)) != NULL) {
        const char *p = scan + (size_t)nk;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == ':') {
            p++;
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
                p++;
            }
            if (strncmp(p, quoted_val, (size_t)nv) == 0) {
                char next = p[nv];
                if (next == '\0' || next == ',' || next == '}' || next == ']' ||
                    next == ' ' || next == '\t' || next == '\r' || next == '\n') {
                    return true;
                }
            }
        }
        scan += (size_t)nk;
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

static int run_cmd_capture_env(const char *const argv[],
                               const char *env_key,
                               const char *env_val,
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
        if (env_key && env_val) {
            (void)setenv(env_key, env_val, 1);
        }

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

static int run_cmd_capture(const char *const argv[],
                           char *out_buf,
                           size_t out_cap,
                           int *exit_code_out) {
    return run_cmd_capture_env(argv, NULL, NULL, out_buf, out_cap, exit_code_out);
}

/* --------------------------------------------------------------------------
 * Suite 1: ./build/kira-run --selftest PASS
 * -------------------------------------------------------------------------- */
static void suite1_kira_run_selftest(const char *cwd,
                                     char *out_buf,
                                     size_t out_cap) {
    char bin_path[PATH_MAX];
    CHECK(join_path(bin_path, sizeof(bin_path), cwd, "build/kira-run"),
          "Suite 1: construct absolute build/kira-run path");

    int rc = -1;
    const char *const argv[] = {
        bin_path, "--selftest", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 1: kira-run --selftest exits 0");
    CHECK(strstr(out_buf, "SELFTEST PASS") != NULL,
          "Suite 1: kira-run --selftest output contains \"SELFTEST PASS\"");
}

/* --------------------------------------------------------------------------
 * Suite 2: ./build/kira-run --check-sandbox --profile gaming --json & bogus
 * -------------------------------------------------------------------------- */
static void suite2_kira_run_check_sandbox(const char *cwd,
                                          char *out_buf,
                                          size_t out_cap) {
    char bin_path[PATH_MAX];
    CHECK(join_path(bin_path, sizeof(bin_path), cwd, "build/kira-run"),
          "Suite 2: construct absolute build/kira-run path");

    int rc = -1;
    const char *const gaming_argv[] = {
        bin_path, "--check-sandbox", "--profile", "gaming", "--json", NULL
    };
    CHECK(run_cmd_capture(gaming_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: kira-run --check-sandbox --profile gaming --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: kira-run --check-sandbox --profile gaming --json emits valid JSON");
    CHECK(json_has_string_field(out_buf, "profile", "gaming"),
          "Suite 2: kira-run --check-sandbox --profile gaming --json contains \"profile\":\"gaming\"");
    CHECK(json_has_key(out_buf, "landlock_abi"),
          "Suite 2: kira-run --check-sandbox --profile gaming --json contains \"landlock_abi\"");

    rc = 0;
    const char *const bogus_argv[] = {
        bin_path, "--check-sandbox", "--profile", "bogus", "--json", NULL
    };
    CHECK(run_cmd_capture(bogus_argv, out_buf, out_cap, &rc) == 0 && rc != 0 && rc < 128,
          "Suite 2: kira-run --check-sandbox --profile bogus --json exits non-zero");
}

/* --------------------------------------------------------------------------
 * Suite 3: scripts/kira-proton-launch.sh --list-runtimes --json
 * -------------------------------------------------------------------------- */
static void suite3_proton_list_runtimes(const char *cwd,
                                        char *out_buf,
                                        size_t out_cap) {
    char proton_sh[PATH_MAX];
    CHECK(join_path(proton_sh, sizeof(proton_sh), cwd, "scripts/kira-proton-launch.sh"),
          "Suite 3: construct absolute scripts/kira-proton-launch.sh path");

    int rc = -1;
    const char *const argv[] = {
        "/bin/bash", proton_sh, "--list-runtimes", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 3: kira-proton-launch.sh --list-runtimes --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 3: kira-proton-launch.sh --list-runtimes --json emits valid JSON");
    CHECK(json_has_key(out_buf, "vulkan_icd_count"),
          "Suite 3: kira-proton-launch.sh --list-runtimes --json contains \"vulkan_icd_count\"");
}

/* --------------------------------------------------------------------------
 * Suite 4: scripts/kira-waydroid-bridge.sh --status --json
 * -------------------------------------------------------------------------- */
static void suite4_waydroid_status(const char *cwd,
                                   char *out_buf,
                                   size_t out_cap) {
    char waydroid_sh[PATH_MAX];
    CHECK(join_path(waydroid_sh, sizeof(waydroid_sh), cwd, "scripts/kira-waydroid-bridge.sh"),
          "Suite 4: construct absolute scripts/kira-waydroid-bridge.sh path");

    int rc = -1;
    const char *const argv[] = {
        "/bin/bash", waydroid_sh, "--status", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 4: kira-waydroid-bridge.sh --status --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 4: kira-waydroid-bridge.sh --status --json emits valid JSON");
    CHECK(json_has_key(out_buf, "can_launch_android"),
          "Suite 4: kira-waydroid-bridge.sh --status --json contains \"can_launch_android\"");
}

/* --------------------------------------------------------------------------
 * Suite 5: scripts/kira-wine-prefix.sh list --json & verify slug mismatch
 * -------------------------------------------------------------------------- */
static bool overwrite_file_mode_0600(const char *path, const char *content) {
    if (!path || !content) {
        return false;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return false;
    }
    size_t len = strlen(content);
    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, content + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        written += (size_t)n;
    }
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        return false;
    }
    return close(fd) == 0;
}

static void suite5_wine_prefix_list_and_slug_mismatch(const char *cwd,
                                                      const char *tmp_dir,
                                                      char *out_buf,
                                                      size_t out_cap) {
    char wine_sh[PATH_MAX];
    char xdg_data[PATH_MAX];
    char prefix_dir[PATH_MAX];
    char prefix_json[PATH_MAX];

    CHECK(join_path(wine_sh, sizeof(wine_sh), cwd, "scripts/kira-wine-prefix.sh"),
          "Suite 5: construct absolute scripts/kira-wine-prefix.sh path");
    CHECK(join_path(xdg_data, sizeof(xdg_data), tmp_dir, "wine_data"),
          "Suite 5: construct isolated temp XDG_DATA_HOME path");
    CHECK(join_path(prefix_dir, sizeof(prefix_dir), xdg_data, "kiraos/prefixes/slugtest"),
          "Suite 5: construct slugtest prefix directory path");
    CHECK(join_path(prefix_json, sizeof(prefix_json), prefix_dir, "prefix.json"),
          "Suite 5: construct slugtest prefix.json path");

    int rc = -1;
    const char *const list_argv[] = {
        "/bin/bash", wine_sh, "list", "--json", NULL
    };
    CHECK(run_cmd_capture_env(list_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 5: kira-wine-prefix.sh list --json exits 0 on empty temp prefix root");
    CHECK(is_valid_json_container(out_buf),
          "Suite 5: empty list --json output is valid JSON");
    CHECK(json_has_key(out_buf, "prefixes"),
          "Suite 5: empty list --json output contains \"prefixes\"");

    rc = -1;
    const char *const init_argv[] = {
        "/bin/bash", wine_sh, "init", "slugtest", NULL
    };
    CHECK(run_cmd_capture_env(init_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 5: kira-wine-prefix.sh init slugtest exits 0");

    rc = -1;
    CHECK(run_cmd_capture_env(list_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 5: kira-wine-prefix.sh list --json exits 0 after init");
    CHECK(is_valid_json_container(out_buf),
          "Suite 5: populated list --json output is valid JSON");
    CHECK(strstr(out_buf, "\"slugtest\"") != NULL,
          "Suite 5: populated list --json output includes \"slugtest\"");

    rc = -1;
    const char *const verify_argv[] = {
        "/bin/bash", wine_sh, "verify", "slugtest", "--json", NULL
    };
    CHECK(run_cmd_capture_env(verify_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 5: kira-wine-prefix.sh verify slugtest --json exits 0 when healthy");
    CHECK(is_valid_json_container(out_buf),
          "Suite 5: healthy verify output is valid JSON");
    CHECK(json_has_bool_field(out_buf, "healthy", true),
          "Suite 5: healthy verify output contains \"healthy\":true");

    /* Replace prefix.json with valid JSON (mode 0600) whose game_slug mismatches */
    char tampered_json[4096];
    int n = snprintf(
        tampered_json, sizeof(tampered_json),
        "{\n"
        "  \"version\": \"0.1.0-alpha\",\n"
        "  \"game_slug\": \"mismatched-other-game\",\n"
        "  \"created_at\": \"2026-12-08T00:00:00Z\",\n"
        "  \"prefix_dir\": \"%s\",\n"
        "  \"wineprefix\": \"%s/pfx\",\n"
        "  \"drive_c\": \"%s/pfx/drive_c\",\n"
        "  \"dxvk_conf\": \"%s/dxvk.conf\"\n"
        "}\n",
        prefix_dir, prefix_dir, prefix_dir, prefix_dir);
    CHECK(n > 0 && (size_t)n < sizeof(tampered_json),
          "Suite 5: format mismatched prefix.json payload");
    CHECK(overwrite_file_mode_0600(prefix_json, tampered_json),
          "Suite 5: write mismatched game_slug into prefix.json with mode 0600");

    rc = 0;
    CHECK(run_cmd_capture_env(verify_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc != 0 && rc < 128,
          "Suite 5: kira-wine-prefix.sh verify slugtest --json rejects mismatched game_slug");
    CHECK(is_valid_json_container(out_buf),
          "Suite 5: mismatched slug verify output is valid JSON");
    CHECK(json_has_bool_field(out_buf, "healthy", false),
          "Suite 5: mismatched slug verify output contains \"healthy\":false");

    rc = -1;
    const char *const clean_argv[] = {
        "/bin/bash", wine_sh, "clean", "slugtest", NULL
    };
    CHECK(run_cmd_capture_env(clean_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 5: kira-wine-prefix.sh clean slugtest exits 0");
}

/* --------------------------------------------------------------------------
 * Suite 6: scripts/kira-rootfs-bundle.sh --verify-bundle rejects duplicate
 *          normalized member paths (BUNDLE-W8-2)
 * -------------------------------------------------------------------------- */
static void suite6_rootfs_bundle_duplicate_path_rejection(const char *cwd,
                                                          const char *tmp_dir,
                                                          char *out_buf,
                                                          size_t out_cap) {
    char bundle_sh[PATH_MAX];
    char valid_tar[PATH_MAX];
    char dup_tar[PATH_MAX];

    CHECK(join_path(bundle_sh, sizeof(bundle_sh), cwd, "scripts/kira-rootfs-bundle.sh"),
          "Suite 6: construct absolute scripts/kira-rootfs-bundle.sh path");
    CHECK(join_path(valid_tar, sizeof(valid_tar), tmp_dir, "valid_bundle.tar.gz"),
          "Suite 6: construct clean control bundle tar.gz path");
    CHECK(join_path(dup_tar, sizeof(dup_tar), tmp_dir, "dup_bundle.tar.gz"),
          "Suite 6: construct crafted duplicate-path bundle tar.gz path");

    static const char *const py_craft =
        "import hashlib, io, json, sys, tarfile\n"
        "def add_file(tf, name, data):\n"
        "    ti = tarfile.TarInfo(name=name)\n"
        "    ti.size = len(data)\n"
        "    ti.mode = 0o644\n"
        "    tf.addfile(ti, io.BytesIO(data))\n"
        "initramfs_data = b'initramfs-stub'\n"
        "manifest = json.dumps({'version':'0.1.0-alpha','rootfs_verified':True,'initramfs_bytes':len(initramfs_data),'initramfs_sha256':hashlib.sha256(initramfs_data).hexdigest()}).encode('utf-8')\n"
        "entries = [\n"
        "    ('manifest.json', manifest),\n"
        "    ('initramfs.cpio.gz', b'initramfs-stub'),\n"
        "    ('rootfs/etc/os-release', b'NAME=KiraOS\\n'),\n"
        "    ('rootfs/etc/kira/SHA256SUMS', b'0'*64 + b'  kira-init\\n'),\n"
        "    ('rootfs/system/bin/kira-init', b'ELF-stub'),\n"
        "    ('rootfs/system/bin/kira-compositor', b'ELF-stub'),\n"
        "    ('rootfs/system/bin/kira-run', b'ELF-stub'),\n"
        "    ('rootfs/system/bin/kira-pkg', b'ELF-stub'),\n"
        "    ('rootfs/system/bin/kira-ai', b'ELF-stub'),\n"
        "    ('rootfs/system/bin/kira-ctl', b'ELF-stub'),\n"
        "]\n"
        "with tarfile.open(sys.argv[1], 'w:gz') as tf:\n"
        "    for n, d in entries:\n"
        "        add_file(tf, n, d)\n"
        "with tarfile.open(sys.argv[2], 'w:gz') as tf:\n"
        "    for n, d in entries:\n"
        "        add_file(tf, n, d)\n"
        "    add_file(tf, './rootfs/etc/os-release', b'NAME=SpoofedOS\\n')\n";

    int rc = -1;
    const char *const craft_argv[] = {
        "python3", "-c", py_craft, valid_tar, dup_tar, NULL
    };
    CHECK(run_cmd_capture(craft_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 6: craft clean control and duplicate-path tar.gz bundles");

    rc = -1;
    const char *const verify_valid_argv[] = {
        "/bin/bash", bundle_sh, "--verify-bundle", valid_tar, "--json", NULL
    };
    CHECK(run_cmd_capture(verify_valid_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 6: kira-rootfs-bundle.sh --verify-bundle accepts clean control bundle");
    CHECK(is_valid_json_container(out_buf),
          "Suite 6: clean control bundle verify output is valid JSON");
    CHECK(json_has_bool_field(out_buf, "valid", true),
          "Suite 6: clean control bundle verify output contains \"valid\":true");

    rc = 0;
    const char *const verify_dup_argv[] = {
        "/bin/bash", bundle_sh, "--verify-bundle", dup_tar, "--json", NULL
    };
    CHECK(run_cmd_capture(verify_dup_argv, out_buf, out_cap, &rc) == 0 && rc != 0 && rc < 128,
          "Suite 6: kira-rootfs-bundle.sh --verify-bundle rejects duplicate normalized member paths (BUNDLE-W8-2)");
    CHECK(is_valid_json_container(out_buf),
          "Suite 6: duplicate-path bundle verify output is valid JSON");
    CHECK(json_has_bool_field(out_buf, "valid", false),
          "Suite 6: duplicate-path bundle verify output contains \"valid\":false");
    CHECK(contains_icase(out_buf, "dup"),
          "Suite 6: duplicate-path bundle verify output reports duplicate member issue");
}

int main(void) {
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL || cwd[0] != '/') {
        fprintf(stderr, "FAIL: getcwd() failed: %s\n", strerror(errno));
        return 1;
    }

    char tmp_dir[PATH_MAX];
    if (!make_abs_temp_dir(cwd, tmp_dir, sizeof(tmp_dir))) {
        fprintf(stderr, "FAIL: failed to create absolute temp directory: %s\n",
                strerror(errno));
        return 1;
    }

    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        (void)remove_tree(tmp_dir);
        return 1;
    }

    suite1_kira_run_selftest(cwd, out_buf, OUT_BUF_CAP);
    suite2_kira_run_check_sandbox(cwd, out_buf, OUT_BUF_CAP);
    suite3_proton_list_runtimes(cwd, out_buf, OUT_BUF_CAP);
    suite4_waydroid_status(cwd, out_buf, OUT_BUF_CAP);
    suite5_wine_prefix_list_and_slug_mismatch(cwd, tmp_dir, out_buf, OUT_BUF_CAP);
    suite6_rootfs_bundle_duplicate_path_rejection(cwd, tmp_dir, out_buf, OUT_BUF_CAP);

    free(out_buf);
    if (remove_tree(tmp_dir) != 0) {
        fprintf(stderr, "WARN: failed to clean up %s\n", tmp_dir);
    }

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave7_sandbox_bundle_closure (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave7_sandbox_bundle_closure (%d checks)\n", g_checks_run);
    return 0;
}
