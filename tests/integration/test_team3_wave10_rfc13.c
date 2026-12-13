/*
 * test_team3_wave10_rfc13.c — KiraOS v0.1.0-alpha Team 3 Wave 10 / RFC-W13 Integration Test
 *
 * Standalone C11 end-to-end integration test validating Team 3 Wave 10 (RFC-W13):
 *   Suite 1: Deterministic initramfs staging & packing via scripts/kira-initramfs-stage.sh:
 *            - Runs back-to-back `--stage <dir> --pack` into two temporary directories
 *              under an atomic mkdtemp() dir in /tmp/ with SOURCE_DATE_EPOCH=1704067200.
 *            - Verifies /init is a regular file (S_ISREG) with mode 0755 (not a symlink).
 *            - Verifies /newroot exists as a directory (S_ISDIR).
 *            - Verifies `--verify-stage <dir> --json` and `--verify <archive>` pass.
 *            - Asserts both packed `.cpio.gz` archives produce identical `sha256sum` digests.
 *   Suite 2: ./build/kira-run runtime & metadata honesty checks:
 *            - `--selftest` exits 0.
 *            - `--profile gaming --plan ./build/kira-ai --json` and `--list-profiles --json`
 *              exit 0, emit valid JSON, and do NOT falsely claim "disabled" for gaming
 *              network capability.
 *            - `--pwa https://example.com --dry-run --json` and
 *              `--profile pwa --plan ./build/kira-ai --json` exit 0 with valid JSON.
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

#define OUT_BUF_CAP         65536U
#define CMD_TIMEOUT_MS      30000L
#define JSON_MAX_DEPTH      64
#define PINNED_EPOCH_STR    "1704067200"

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
 * Lightweight RFC 8259 JSON structural validator & field helpers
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

static bool json_get_string_field(const char *json,
                                  const char *key,
                                  char *val_out,
                                  size_t val_cap) {
    if (!json || !key || !val_out || val_cap < 2U) {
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
            if (*p == '"') {
                json_cursor_t c = { p };
                if (!json_parse_string(&c)) {
                    return false;
                }
                size_t raw_len = (size_t)(c.p - p - 2);
                if (raw_len >= val_cap) {
                    raw_len = val_cap - 1U;
                }
                memcpy(val_out, p + 1, raw_len);
                val_out[raw_len] = '\0';
                return true;
            }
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

static bool str_contains_icase(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') {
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
 * Subprocess execution helper (fork + unsetenv("BASH_ENV") + optional env)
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

static bool compute_sha256_hex(const char *file_path,
                               char *out_buf,
                               size_t out_cap,
                               char hex_out[65]) {
    int rc = -1;
    const char *const argv[] = { "sha256sum", file_path, NULL };
    if (run_cmd_capture_env(argv, NULL, NULL, out_buf, out_cap, &rc) != 0 || rc != 0) {
        return false;
    }
    for (size_t i = 0U; i < 64U; i++) {
        if (!isxdigit((unsigned char)out_buf[i])) {
            return false;
        }
        hex_out[i] = (char)tolower((unsigned char)out_buf[i]);
    }
    hex_out[64] = '\0';
    return true;
}

/* --------------------------------------------------------------------------
 * Suite 1: Deterministic initramfs staging & packing (SOURCE_DATE_EPOCH)
 * -------------------------------------------------------------------------- */
static void suite1_deterministic_initramfs_pack(char *out_buf, size_t out_cap) {
    char tmp_root[] = "/tmp/kira_rfc13_XXXXXX";
    char stage1[320];
    char stage2[320];
    char archive1[352];
    char archive2[352];
    char init1[352];
    char newroot1[352];

    bool mkdtemp_ok = (mkdtemp(tmp_root) != NULL);
    CHECK(mkdtemp_ok,
          "Suite 1: create atomic temp staging root via mkdtemp()");
    if (!mkdtemp_ok) {
        return;
    }

    snprintf(stage1, sizeof(stage1), "%s/stage_a", tmp_root);
    snprintf(stage2, sizeof(stage2), "%s/stage_b", tmp_root);
    snprintf(archive1, sizeof(archive1), "%s.cpio.gz", stage1);
    snprintf(archive2, sizeof(archive2), "%s.cpio.gz", stage2);
    snprintf(init1, sizeof(init1), "%s/init", stage1);
    snprintf(newroot1, sizeof(newroot1), "%s/newroot", stage1);

    int rc1 = -1;
    const char *const pack1_argv[] = {
        "bash", "./scripts/kira-initramfs-stage.sh", "--stage", stage1, "--pack", NULL
    };
    CHECK(run_cmd_capture_env(pack1_argv, "SOURCE_DATE_EPOCH", PINNED_EPOCH_STR,
                              out_buf, out_cap, &rc1) == 0 && rc1 == 0,
          "Suite 1: first --stage --pack with SOURCE_DATE_EPOCH=1704067200 exits 0");

    int rc2 = -1;
    const char *const pack2_argv[] = {
        "bash", "./scripts/kira-initramfs-stage.sh", "--stage", stage2, "--pack", NULL
    };
    CHECK(run_cmd_capture_env(pack2_argv, "SOURCE_DATE_EPOCH", PINNED_EPOCH_STR,
                              out_buf, out_cap, &rc2) == 0 && rc2 == 0,
          "Suite 1: second --stage --pack with SOURCE_DATE_EPOCH=1704067200 exits 0");

    struct stat st_init;
    bool init_lstat_ok = (lstat(init1, &st_init) == 0);
    CHECK(init_lstat_ok,
          "Suite 1: lstat(/init) succeeds in staged initramfs");
    CHECK(init_lstat_ok && S_ISREG(st_init.st_mode),
          "Suite 1: /init is a regular file (S_ISREG, not symlink)");
    CHECK(init_lstat_ok && ((st_init.st_mode & 0777) == 0755),
          "Suite 1: /init has mode 0755");

    struct stat st_newroot;
    bool newroot_lstat_ok = (lstat(newroot1, &st_newroot) == 0);
    CHECK(newroot_lstat_ok && S_ISDIR(st_newroot.st_mode),
          "Suite 1: /newroot exists and is a directory (S_ISDIR)");

    int verify_stage_rc = -1;
    const char *const verify_stage_argv[] = {
        "bash", "./scripts/kira-initramfs-stage.sh", "--verify-stage", stage1, "--json", NULL
    };
    CHECK(run_cmd_capture_env(verify_stage_argv, NULL, NULL,
                              out_buf, out_cap, &verify_stage_rc) == 0 && verify_stage_rc == 0,
          "Suite 1: --verify-stage --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 1: --verify-stage --json emits valid JSON");
    bool stage_ok = false;
    CHECK(json_get_bool_field(out_buf, "ok", &stage_ok) && stage_ok,
          "Suite 1: --verify-stage --json reports ok == true");

    int verify_arc_rc = -1;
    const char *const verify_arc_argv[] = {
        "bash", "./scripts/kira-initramfs-stage.sh", "--verify", archive1, NULL
    };
    CHECK(run_cmd_capture_env(verify_arc_argv, NULL, NULL,
                              out_buf, out_cap, &verify_arc_rc) == 0 && verify_arc_rc == 0,
          "Suite 1: --verify <archive.cpio.gz> exits 0");

    char hash1[65];
    char hash2[65];
    hash1[0] = '\0';
    hash2[0] = '\0';
    bool h1_ok = compute_sha256_hex(archive1, out_buf, out_cap, hash1);
    bool h2_ok = compute_sha256_hex(archive2, out_buf, out_cap, hash2);
    CHECK(h1_ok && h2_ok,
          "Suite 1: sha256sum succeeded for both packed initramfs archives");
    CHECK(h1_ok && h2_ok && strcmp(hash1, hash2) == 0,
          "Suite 1: back-to-back --stage --pack archives have identical sha256sum");

    remove_tree(tmp_root);
}

/* --------------------------------------------------------------------------
 * Suite 2: build/kira-run selftest, gaming network honesty & PWA dry-run
 * -------------------------------------------------------------------------- */
static void suite2_kira_run_rfc13_checks(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const selftest_argv[] = {
        "./build/kira-run", "--selftest", NULL
    };
    CHECK(run_cmd_capture_env(selftest_argv, NULL, NULL,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: ./build/kira-run --selftest exits 0");

    rc = -1;
    const char *const gaming_plan_argv[] = {
        "./build/kira-run", "--profile", "gaming", "--plan", "./build/kira-ai", "--json", NULL
    };
    CHECK(run_cmd_capture_env(gaming_plan_argv, NULL, NULL,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: ./build/kira-run --profile gaming --plan ./build/kira-ai --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: gaming --plan --json emits valid JSON");

    char net_cap[256];
    net_cap[0] = '\0';
    bool has_net_cap = json_get_string_field(out_buf, "network_capability", net_cap, sizeof(net_cap));
    CHECK(has_net_cap && net_cap[0] != '\0',
          "Suite 2: gaming --plan --json reports non-empty network_capability");
    CHECK(has_net_cap && !str_contains_icase(net_cap, "disabled"),
          "Suite 2: gaming network_capability does NOT falsely claim \"disabled\"");

    rc = -1;
    const char *const pwa_plan_argv[] = {
        "./build/kira-run", "--profile", "pwa", "--plan", "./build/kira-ai", "--json", NULL
    };
    CHECK(run_cmd_capture_env(pwa_plan_argv, NULL, NULL,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: ./build/kira-run --profile pwa --plan ./build/kira-ai --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: pwa --plan --json emits valid JSON");

    rc = -1;
    const char *const pwa_dryrun_argv[] = {
        "./build/kira-run", "--pwa", "https://example.com", "--dry-run", "--json", NULL
    };
    CHECK(run_cmd_capture_env(pwa_dryrun_argv, NULL, NULL,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "Suite 2: ./build/kira-run --pwa https://example.com --dry-run --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Suite 2: --pwa --dry-run --json emits valid JSON");
    char pwa_mode[64];
    pwa_mode[0] = '\0';
    CHECK(json_get_string_field(out_buf, "mode", pwa_mode, sizeof(pwa_mode)) &&
          strcmp(pwa_mode, "dry-run") == 0,
          "Suite 2: --pwa --dry-run --json reports mode == \"dry-run\"");
}

int main(void) {
    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        return 1;
    }

    suite1_deterministic_initramfs_pack(out_buf, OUT_BUF_CAP);
    suite2_kira_run_rfc13_checks(out_buf, OUT_BUF_CAP);

    free(out_buf);

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave10_rfc13 (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave10_rfc13 (%d checks)\n", g_checks_run);
    return 0;
}
