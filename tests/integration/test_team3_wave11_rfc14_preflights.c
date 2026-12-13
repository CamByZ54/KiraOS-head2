/*
 * test_team3_wave11_rfc14_preflights.c — KiraOS v0.1.0-alpha Team 3 Wave 11 / RFC-W14 Integration Test
 *
 * Standalone C11 end-to-end integration test validating Team 3 Wave 11 (RFC-W14 T3-W14-A/B):
 *   Suite 1: ./build/kira-run PWA URL userinfo rejection & --require-landlock CLI ordering:
 *            - `--pwa https://good.com@evil.com --dry-run` exits non-zero (userinfo spoofing rejected).
 *            - `--require-landlock --pwa https://example.com --dry-run` exits 0.
 *   Suite 2: ./build/kira-run --preflight-dxvk <symlink> --quarantine --json:
 *            - Creates a temporary regular target and symlink under ./build/.
 *            - Verifies `--preflight-dxvk <symlink> --quarantine --json` exits non-zero
 *              without renaming or removing the symlink, and cleans up afterwards.
 *   Suite 3: ./build/kira-init --audit-cmdline fail-closed kira.verity=1 enforcement:
 *            - Exits 0 on valid `root=/dev/vda2 ro kira.verity=1 roothash=<64hex>`
 *              (both plain and `--json` with valid JSON output).
 *            - Exits non-zero when `roothash=` is omitted (`root=/dev/vda2 ro kira.verity=1`).
 */
#define _XOPEN_SOURCE 700

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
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

#define OUT_BUF_CAP     65536U
#define CMD_TIMEOUT_MS  30000L
#define JSON_MAX_DEPTH  64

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
 * Recursive temporary directory cleanup (nftw with FTW_DEPTH | FTW_PHYS)
 * -------------------------------------------------------------------------- */
static int unlink_cb(const char *fpath,
                     const struct stat *sb,
                     int typeflag,
                     struct FTW *ftwbuf) {
    (void)sb;
    (void)typeflag;
    (void)ftwbuf;
    return remove(fpath);
}

static void remove_tree(const char *path) {
    if (!path || path[0] == '\0') {
        return;
    }
    (void)nftw(path, unlink_cb, 32, FTW_DEPTH | FTW_PHYS);
}

/* --------------------------------------------------------------------------
 * Lightweight RFC 8259 JSON structural validator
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

/* --------------------------------------------------------------------------
 * Subprocess execution helper (fork + unsetenv("BASH_ENV") + poll timeout)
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
 * Suite 1: kira-run PWA userinfo spoofing rejection & --require-landlock order
 * -------------------------------------------------------------------------- */
static void suite1_kira_run_pwa_preflights(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const spoof_argv[] = {
        "./build/kira-run", "--pwa", "https://good.com@evil.com", "--dry-run", NULL
    };
    CHECK(run_cmd_capture(spoof_argv, out_buf, out_cap, &rc) == 0 && rc != 0,
          "Suite 1: --pwa https://good.com@evil.com --dry-run exits non-zero (userinfo rejected)");

    rc = -1;
    const char *const landlock_pwa_argv[] = {
        "./build/kira-run", "--require-landlock", "--pwa", "https://example.com", "--dry-run", NULL
    };
    CHECK(run_cmd_capture(landlock_pwa_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 1: --require-landlock --pwa https://example.com --dry-run exits 0");
}

/* --------------------------------------------------------------------------
 * Suite 2: kira-run --preflight-dxvk <symlink> --quarantine --json
 * -------------------------------------------------------------------------- */
static void suite2_kira_run_dxvk_symlink_preflight(char *out_buf, size_t out_cap) {
    char tmp_root[256];
    char target_path[320];
    char link_path[320];

    snprintf(tmp_root, sizeof(tmp_root), "./build/tmp_team3_w11_rfc14_%ld", (long)getpid());
    snprintf(target_path, sizeof(target_path), "%s/target.dxvk-cache", tmp_root);
    snprintf(link_path, sizeof(link_path), "%s/link.dxvk-cache", tmp_root);

    remove_tree(tmp_root);
    CHECK(mkdir(tmp_root, 0755) == 0,
          "Suite 2: create temp directory under ./build/");

    int fd = open(target_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    bool target_created = false;
    if (fd >= 0) {
        static const char dummy_bytes[] = "CORRUPT_DXVK_CACHE_PAYLOAD";
        ssize_t written = write(fd, dummy_bytes, sizeof(dummy_bytes) - 1U);
        target_created = (written == (ssize_t)(sizeof(dummy_bytes) - 1U));
        close(fd);
    }
    CHECK(target_created,
          "Suite 2: create regular dummy cache target under ./build/");

    CHECK(symlink("target.dxvk-cache", link_path) == 0,
          "Suite 2: create temp symlink under ./build/");

    struct stat st_before;
    CHECK(lstat(link_path, &st_before) == 0 && S_ISLNK(st_before.st_mode),
          "Suite 2: symlink exists before --preflight-dxvk");

    int rc = -1;
    const char *const dxvk_argv[] = {
        "./build/kira-run", "--preflight-dxvk", link_path, "--quarantine", "--json", NULL
    };
    CHECK(run_cmd_capture(dxvk_argv, out_buf, out_cap, &rc) == 0 && rc != 0,
          "Suite 2: --preflight-dxvk <symlink> --quarantine --json exits non-zero");

    struct stat st_after;
    CHECK(lstat(link_path, &st_after) == 0 && S_ISLNK(st_after.st_mode),
          "Suite 2: symlink still exists untouched and was not renamed");

    struct stat st_target;
    CHECK(lstat(target_path, &st_target) == 0 && S_ISREG(st_target.st_mode),
          "Suite 2: symlink target remains untouched regular file");

    remove_tree(tmp_root);

    struct stat st_gone;
    CHECK(lstat(tmp_root, &st_gone) != 0,
          "Suite 2: temporary symlink directory cleaned up");
}

/* --------------------------------------------------------------------------
 * Suite 3: kira-init --audit-cmdline fail-closed kira.verity=1 enforcement
 * -------------------------------------------------------------------------- */
static void suite3_kira_init_audit_cmdline(char *out_buf, size_t out_cap) {
    static const char valid_cmdline[] =
        "root=/dev/vda2 ro kira.verity=1 "
        "roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static const char missing_roothash_cmdline[] =
        "root=/dev/vda2 ro kira.verity=1";

    int rc = -1;
    const char *const valid_argv[] = {
        "./build/kira-init", "--audit-cmdline", valid_cmdline, NULL
    };
    CHECK(run_cmd_capture(valid_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 3: ./build/kira-init --audit-cmdline exits 0 on valid kira.verity=1 roothash=<64hex>");

    rc = -1;
    const char *const valid_json_argv[] = {
        "./build/kira-init", "--audit-cmdline", valid_cmdline, "--json", NULL
    };
    CHECK(run_cmd_capture(valid_json_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 3: ./build/kira-init --audit-cmdline --json exits 0 on valid verity cmdline");
    CHECK(is_valid_json_container(out_buf),
          "Suite 3: ./build/kira-init --audit-cmdline --json emits valid JSON");

    rc = -1;
    const char *const invalid_argv[] = {
        "./build/kira-init", "--audit-cmdline", missing_roothash_cmdline, NULL
    };
    CHECK(run_cmd_capture(invalid_argv, out_buf, out_cap, &rc) == 0 && rc != 0,
          "Suite 3: ./build/kira-init --audit-cmdline exits non-zero when roothash= is omitted");
}

int main(void) {
    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        return 1;
    }

    suite1_kira_run_pwa_preflights(out_buf, OUT_BUF_CAP);
    suite2_kira_run_dxvk_symlink_preflight(out_buf, OUT_BUF_CAP);
    suite3_kira_init_audit_cmdline(out_buf, OUT_BUF_CAP);

    free(out_buf);

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave11_rfc14_preflights (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave11_rfc14_preflights (%d checks)\n", g_checks_run);
    return 0;
}
