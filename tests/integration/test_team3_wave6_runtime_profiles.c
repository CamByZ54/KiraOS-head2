/*
 * test_team3_wave6_runtime_profiles.c — KiraOS v0.1.0-alpha Team 3 Wave 6 Integration Test
 *
 * Standalone C11 integration test validating Team 3 Wave 6 runtime, gaming,
 * Android/PWA, and boot probes and verifiers:
 *   Suite 1: ./build/kira-run --list-profiles --json exits 0, valid JSON
 *            containing "strict", "gaming", and "network".
 *   Suite 2: scripts/kira-proton-launch.sh --check-vulkan --json,
 *            scripts/kira-waydroid-bridge.sh --check-kernel --json, and
 *            scripts/kira-qemu-boot.sh --check-host --json all exit 0 and
 *            emit valid JSON containing "0.1.0-alpha".
 *   Suite 3: Isolated temp XDG_DATA_HOME -> kira-wine-prefix.sh init testgame
 *            -> verify testgame --json exits 0 ("healthy":true)
 *            -> remove dxvk.conf
 *            -> verify testgame --json exits non-zero ("healthy":false)
 *            -> clean testgame.
 *   Suite 4: Isolated temp XDG_DATA_HOME ->
 *            kira-pwa-launch.sh --verify-manifest nonexistent-slug --json
 *            exits non-zero ("valid":false).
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
        if (!join_path(tmpl, sizeof(tmpl), build_abs, "kira_t3w6_XXXXXX")) {
            return false;
        }
    } else {
        if (!join_path(tmpl, sizeof(tmpl), cwd, "kira_t3w6_XXXXXX")) {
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

/* --------------------------------------------------------------------------
 * Lightweight RFC 8259 JSON structural validator & field matcher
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
 * Suite 1: ./build/kira-run --list-profiles --json
 * -------------------------------------------------------------------------- */
static void suite1_kira_run_list_profiles(const char *cwd,
                                          char *out_buf,
                                          size_t out_cap) {
    char bin_path[PATH_MAX];
    CHECK(join_path(bin_path, sizeof(bin_path), cwd, "build/kira-run"),
          "Suite 1: construct absolute build/kira-run path");

    int rc = -1;
    const char *const argv[] = {
        bin_path, "--list-profiles", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 1: kira-run --list-profiles --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 1: kira-run --list-profiles --json emits valid JSON");
    CHECK(strstr(out_buf, "\"strict\"") != NULL,
          "Suite 1: kira-run --list-profiles --json contains \"strict\"");
    CHECK(strstr(out_buf, "\"gaming\"") != NULL,
          "Suite 1: kira-run --list-profiles --json contains \"gaming\"");
    CHECK(strstr(out_buf, "\"network\"") != NULL,
          "Suite 1: kira-run --list-profiles --json contains \"network\"");
}

/* --------------------------------------------------------------------------
 * Suite 2: Proton, Waydroid, and QEMU host/kernel/Vulkan JSON probes
 * -------------------------------------------------------------------------- */
static void suite2_runtime_gaming_boot_probes(const char *cwd,
                                              char *out_buf,
                                              size_t out_cap) {
    char proton_sh[PATH_MAX];
    char waydroid_sh[PATH_MAX];
    char qemu_sh[PATH_MAX];

    CHECK(join_path(proton_sh, sizeof(proton_sh), cwd, "scripts/kira-proton-launch.sh"),
          "Suite 2: construct absolute scripts/kira-proton-launch.sh path");
    CHECK(join_path(waydroid_sh, sizeof(waydroid_sh), cwd, "scripts/kira-waydroid-bridge.sh"),
          "Suite 2: construct absolute scripts/kira-waydroid-bridge.sh path");
    CHECK(join_path(qemu_sh, sizeof(qemu_sh), cwd, "scripts/kira-qemu-boot.sh"),
          "Suite 2: construct absolute scripts/kira-qemu-boot.sh path");

    int rc = -1;
    const char *const proton_argv[] = {
        "/bin/bash", proton_sh, "--check-vulkan", "--json", NULL
    };
    CHECK(run_cmd_capture(proton_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: kira-proton-launch.sh --check-vulkan --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: kira-proton-launch.sh --check-vulkan --json emits valid JSON");
    CHECK(strstr(out_buf, "\"0.1.0-alpha\"") != NULL,
          "Suite 2: kira-proton-launch.sh --check-vulkan --json contains \"0.1.0-alpha\"");

    rc = -1;
    const char *const waydroid_argv[] = {
        "/bin/bash", waydroid_sh, "--check-kernel", "--json", NULL
    };
    CHECK(run_cmd_capture(waydroid_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: kira-waydroid-bridge.sh --check-kernel --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: kira-waydroid-bridge.sh --check-kernel --json emits valid JSON");
    CHECK(strstr(out_buf, "\"0.1.0-alpha\"") != NULL,
          "Suite 2: kira-waydroid-bridge.sh --check-kernel --json contains \"0.1.0-alpha\"");

    rc = -1;
    const char *const qemu_argv[] = {
        "/bin/bash", qemu_sh, "--check-host", "--json", NULL
    };
    CHECK(run_cmd_capture(qemu_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: kira-qemu-boot.sh --check-host --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: kira-qemu-boot.sh --check-host --json emits valid JSON");
    CHECK(strstr(out_buf, "\"0.1.0-alpha\"") != NULL,
          "Suite 2: kira-qemu-boot.sh --check-host --json contains \"0.1.0-alpha\"");
}

/* --------------------------------------------------------------------------
 * Suite 3: Wine prefix init -> verify healthy -> corrupt dxvk.conf ->
 *          verify unhealthy -> clean
 * -------------------------------------------------------------------------- */
static void suite3_wine_prefix_verify_lifecycle(const char *cwd,
                                                const char *tmp_dir,
                                                char *out_buf,
                                                size_t out_cap) {
    char wine_sh[PATH_MAX];
    char xdg_data[PATH_MAX];
    char dxvk_conf[PATH_MAX];

    CHECK(join_path(wine_sh, sizeof(wine_sh), cwd, "scripts/kira-wine-prefix.sh"),
          "Suite 3: construct absolute scripts/kira-wine-prefix.sh path");
    CHECK(join_path(xdg_data, sizeof(xdg_data), tmp_dir, "wine_data"),
          "Suite 3: construct isolated temp XDG_DATA_HOME path");
    CHECK(join_path(dxvk_conf, sizeof(dxvk_conf), xdg_data, "kiraos/prefixes/testgame/dxvk.conf"),
          "Suite 3: construct dxvk.conf path under isolated XDG_DATA_HOME");

    int rc = -1;
    const char *const init_argv[] = {
        "/bin/bash", wine_sh, "init", "testgame", NULL
    };
    CHECK(run_cmd_capture_env(init_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 3: kira-wine-prefix.sh init testgame exits 0");

    rc = -1;
    const char *const verify_argv[] = {
        "/bin/bash", wine_sh, "verify", "testgame", "--json", NULL
    };
    CHECK(run_cmd_capture_env(verify_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 3: kira-wine-prefix.sh verify testgame --json exits 0 when healthy");
    CHECK(is_valid_json_container(out_buf),
          "Suite 3: healthy verify output is valid JSON");
    CHECK(json_has_bool_field(out_buf, "healthy", true),
          "Suite 3: healthy verify output contains \"healthy\":true");

    CHECK(unlink(dxvk_conf) == 0,
          "Suite 3: remove testgame dxvk.conf to simulate prefix corruption");

    rc = 0;
    CHECK(run_cmd_capture_env(verify_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc != 0 && rc < 128,
          "Suite 3: kira-wine-prefix.sh verify testgame --json exits non-zero after removing dxvk.conf");
    CHECK(is_valid_json_container(out_buf),
          "Suite 3: unhealthy verify output is valid JSON");
    CHECK(json_has_bool_field(out_buf, "healthy", false),
          "Suite 3: unhealthy verify output contains \"healthy\":false");

    rc = -1;
    const char *const clean_argv[] = {
        "/bin/bash", wine_sh, "clean", "testgame", NULL
    };
    CHECK(run_cmd_capture_env(clean_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 3: kira-wine-prefix.sh clean testgame exits 0");
}

/* --------------------------------------------------------------------------
 * Suite 4: PWA manifest verifier rejects nonexistent slug with JSON
 * -------------------------------------------------------------------------- */
static void suite4_pwa_verify_manifest_nonexistent(const char *cwd,
                                                   const char *tmp_dir,
                                                   char *out_buf,
                                                   size_t out_cap) {
    char pwa_sh[PATH_MAX];
    char xdg_data[PATH_MAX];

    CHECK(join_path(pwa_sh, sizeof(pwa_sh), cwd, "scripts/kira-pwa-launch.sh"),
          "Suite 4: construct absolute scripts/kira-pwa-launch.sh path");
    CHECK(join_path(xdg_data, sizeof(xdg_data), tmp_dir, "pwa_data"),
          "Suite 4: construct isolated temp XDG_DATA_HOME path");

    int rc = 0;
    const char *const argv[] = {
        "/bin/bash", pwa_sh, "--verify-manifest", "nonexistent-slug", "--json", NULL
    };
    CHECK(run_cmd_capture_env(argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc != 0 && rc < 128,
          "Suite 4: kira-pwa-launch.sh --verify-manifest nonexistent-slug --json exits non-zero");
    CHECK(is_valid_json_container(out_buf),
          "Suite 4: kira-pwa-launch.sh --verify-manifest nonexistent-slug --json emits valid JSON");
    CHECK(json_has_bool_field(out_buf, "valid", false),
          "Suite 4: kira-pwa-launch.sh --verify-manifest nonexistent-slug --json contains \"valid\":false");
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

    suite1_kira_run_list_profiles(cwd, out_buf, OUT_BUF_CAP);
    suite2_runtime_gaming_boot_probes(cwd, out_buf, OUT_BUF_CAP);
    suite3_wine_prefix_verify_lifecycle(cwd, tmp_dir, out_buf, OUT_BUF_CAP);
    suite4_pwa_verify_manifest_nonexistent(cwd, tmp_dir, out_buf, OUT_BUF_CAP);

    free(out_buf);
    if (remove_tree(tmp_dir) != 0) {
        fprintf(stderr, "WARN: failed to clean up %s\n", tmp_dir);
    }

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave6_runtime_profiles (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave6_runtime_profiles (%d checks)\n", g_checks_run);
    return 0;
}
