/*
 * test_team3_runtime_gaming.c — KiraOS v0.1.0-alpha Team 3 Runtime & Gaming Integration Tests
 *
 * End-to-end integration tests against the compiled ./build/kira-run binary
 * and Team 3 runtime/ISO shell scripts (relative paths only):
 *   Test 1: ./build/kira-run --gaming-env --json exits 0 and outputs valid JSON
 *           containing "0.1.0-alpha" and "vulkan_icds".
 *   Test 2: ./build/kira-run --plan Cyberpunk2077.exe --json exits 0 and outputs
 *           valid JSON mentioning Proton/VKD3D/DXVK.
 *   Test 3: ./build/kira-run --plan WhatsApp.apk --json exits 0 and outputs
 *           valid JSON mentioning Android/Waydroid.
 *   Test 4: ./build/kira-run --pwa https://gemini.google.com --dry-run exits 0,
 *           while ./build/kira-run --pwa javascript:alert(1) --dry-run exits non-zero.
 *   Test 5: Team 3 scripts all exit 0:
 *           - bash scripts/kira-build-iso.sh --dry-run
 *           - bash scripts/kira-proton-launch.sh --dry-run Cyberpunk2077.exe
 *           - bash scripts/kira-waydroid-bridge.sh --check
 *           - bash scripts/kira-pwa-launch.sh --dry-run Gemini https://gemini.google.com
 *           - bash scripts/kira-initramfs-stage.sh --dry-run
 */
#define _POSIX_C_SOURCE 200809L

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

#define KIRA_RUN_BIN "./build/kira-run"
#define OUT_BUF_CAP  65536U
#define CMD_TIMEOUT_MS 15000L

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

/* Case-insensitive substring search (C11 portable, no GNU extensions needed). */
static bool contains_icase(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h != '\0'; h++) {
        size_t i = 0;
        while (i < nlen && h[i] != '\0' &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------
 * Minimal strict RFC 8259 JSON syntax validator
 * -------------------------------------------------------------------------- */
typedef struct {
    const char *p;
    int depth;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n') {
        c->p++;
    }
}

static bool json_is_hex(char ch) {
    return (ch >= '0' && ch <= '9') ||
           (ch >= 'a' && ch <= 'f') ||
           (ch >= 'A' && ch <= 'F');
}

static bool json_parse_value(json_cursor_t *c);

static bool json_parse_string(json_cursor_t *c) {
    if (*c->p != '"') {
        return false;
    }
    c->p++;
    while (*c->p != '\0') {
        unsigned char ch = (unsigned char)*c->p;
        if (ch == '"') {
            c->p++;
            return true;
        }
        if (ch < 0x20U) {
            return false;
        }
        if (ch == '\\') {
            c->p++;
            switch (*c->p) {
                case '"':
                case '\\':
                case '/':
                case 'b':
                case 'f':
                case 'n':
                case 'r':
                case 't':
                    c->p++;
                    break;
                case 'u':
                    c->p++;
                    for (int i = 0; i < 4; i++) {
                        if (!json_is_hex(*c->p)) {
                            return false;
                        }
                        c->p++;
                    }
                    break;
                default:
                    return false;
            }
        } else {
            c->p++;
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

static bool json_parse_array(json_cursor_t *c) {
    if (*c->p != '[') {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        return true;
    }
    for (;;) {
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ']') {
            c->p++;
            return true;
        }
        if (*c->p != ',') {
            return false;
        }
        c->p++;
        json_skip_ws(c);
    }
}

static bool json_parse_object(json_cursor_t *c) {
    if (*c->p != '{') {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == '}') {
        c->p++;
        return true;
    }
    for (;;) {
        if (!json_parse_string(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p != ':') {
            return false;
        }
        c->p++;
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == '}') {
            c->p++;
            return true;
        }
        if (*c->p != ',') {
            return false;
        }
        c->p++;
        json_skip_ws(c);
    }
}

static bool json_parse_value(json_cursor_t *c) {
    if (c->depth >= 64) {
        return false;
    }
    c->depth++;
    json_skip_ws(c);

    bool ok = false;
    switch (*c->p) {
        case '{':
            ok = json_parse_object(c);
            break;
        case '[':
            ok = json_parse_array(c);
            break;
        case '"':
            ok = json_parse_string(c);
            break;
        case 't':
            if (strncmp(c->p, "true", 4) == 0) {
                c->p += 4;
                ok = true;
            }
            break;
        case 'f':
            if (strncmp(c->p, "false", 5) == 0) {
                c->p += 5;
                ok = true;
            }
            break;
        case 'n':
            if (strncmp(c->p, "null", 4) == 0) {
                c->p += 4;
                ok = true;
            }
            break;
        default:
            if (*c->p == '-' || (*c->p >= '0' && *c->p <= '9')) {
                ok = json_parse_number(c);
            }
            break;
    }

    c->depth--;
    return ok;
}

static bool is_valid_json_object(const char *text) {
    if (!text) {
        return false;
    }
    json_cursor_t c = { .p = text, .depth = 0 };
    json_skip_ws(&c);
    if (*c.p != '{') {
        return false;
    }
    if (!json_parse_object(&c)) {
        return false;
    }
    json_skip_ws(&c);
    return *c.p == '\0';
}

/* --------------------------------------------------------------------------
 * Subprocess execution helper (fork/execvp + non-blocking stdout capture)
 * -------------------------------------------------------------------------- */
static void drain_pipe_fd(int fd, char *out_buf, size_t out_cap, size_t *out_len) {
    char discard[1024];
    for (;;) {
        ssize_t n;
        if (out_buf && out_cap > 0 && *out_len + 1U < out_cap) {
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

/*
 * Execute argv[0] via execvp(), capturing stdout into out_buf (optional).
 * Returns 0 if child exited normally (setting *exit_code_out), or -1 on error/timeout/signal.
 */
static int run_cmd_capture(char *const argv[],
                           char *out_buf,
                           size_t out_cap,
                           int *exit_code_out) {
    if (!argv || !argv[0] || !exit_code_out) {
        return -1;
    }
    *exit_code_out = -1;
    if (out_buf && out_cap > 0) {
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

        unsetenv("BASH_ENV");
        execvp(argv[0], argv);
        _exit(127);
    }

    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    size_t out_len = 0;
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
            break;
        }
    }

    if (!child_exited) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            /* reap killed child */
        }
        close(pipefd[0]);
        if (out_buf && out_cap > 0) {
            out_buf[out_len] = '\0';
        }
        return -1;
    }

    close(pipefd[0]);
    if (out_buf && out_cap > 0) {
        out_buf[out_len] = '\0';
    }

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
        return 0;
    }
    return -1;
}

/* --------------------------------------------------------------------------
 * Test 1: ./build/kira-run --gaming-env --json
 * -------------------------------------------------------------------------- */
static void test_gaming_env_json(void) {
    static char out[OUT_BUF_CAP];
    char *const argv[] = {
        KIRA_RUN_BIN,
        "--gaming-env",
        "--json",
        NULL
    };
    int rc = -1;
    int run_ok = run_cmd_capture(argv, out, sizeof(out), &rc);

    CHECK(run_ok == 0 && rc == 0,
          "Test 1: ./build/kira-run --gaming-env --json exited 0");
    CHECK(is_valid_json_object(out),
          "Test 1: --gaming-env --json output is a valid JSON object");
    CHECK(strstr(out, "\"0.1.0-alpha\"") != NULL,
          "Test 1: --gaming-env --json output contains \"0.1.0-alpha\"");
    CHECK(strstr(out, "\"vulkan_icds\"") != NULL,
          "Test 1: --gaming-env --json output contains \"vulkan_icds\"");
}

/* --------------------------------------------------------------------------
 * Test 2: ./build/kira-run --plan Cyberpunk2077.exe --json
 * -------------------------------------------------------------------------- */
static void test_plan_windows_exe(void) {
    static char out[OUT_BUF_CAP];
    char *const argv[] = {
        KIRA_RUN_BIN,
        "--plan",
        "Cyberpunk2077.exe",
        "--json",
        NULL
    };
    int rc = -1;
    int run_ok = run_cmd_capture(argv, out, sizeof(out), &rc);

    CHECK(run_ok == 0 && rc == 0,
          "Test 2: ./build/kira-run --plan Cyberpunk2077.exe --json exited 0");
    CHECK(is_valid_json_object(out),
          "Test 2: --plan Cyberpunk2077.exe --json output is a valid JSON object");

    bool mentions_compat = contains_icase(out, "proton") ||
                           contains_icase(out, "vkd3d") ||
                           contains_icase(out, "dxvk");
    CHECK(mentions_compat,
          "Test 2: --plan Cyberpunk2077.exe --json mentions Proton/VKD3D/DXVK");
}

/* --------------------------------------------------------------------------
 * Test 3: ./build/kira-run --plan WhatsApp.apk --json
 * -------------------------------------------------------------------------- */
static void test_plan_android_apk(void) {
    static char out[OUT_BUF_CAP];
    char *const argv[] = {
        KIRA_RUN_BIN,
        "--plan",
        "WhatsApp.apk",
        "--json",
        NULL
    };
    int rc = -1;
    int run_ok = run_cmd_capture(argv, out, sizeof(out), &rc);

    CHECK(run_ok == 0 && rc == 0,
          "Test 3: ./build/kira-run --plan WhatsApp.apk --json exited 0");
    CHECK(is_valid_json_object(out),
          "Test 3: --plan WhatsApp.apk --json output is a valid JSON object");

    bool mentions_android = contains_icase(out, "android") ||
                            contains_icase(out, "waydroid");
    CHECK(mentions_android,
          "Test 3: --plan WhatsApp.apk --json mentions Android/Waydroid");
}

/* --------------------------------------------------------------------------
 * Test 4: ./build/kira-run --pwa URL validation (valid HTTPS vs javascript:)
 * -------------------------------------------------------------------------- */
static void test_pwa_dry_run_security(void) {
    static char out[OUT_BUF_CAP];

    char *const argv_good[] = {
        KIRA_RUN_BIN,
        "--pwa",
        "https://gemini.google.com",
        "--dry-run",
        NULL
    };
    int rc_good = -1;
    int run_good = run_cmd_capture(argv_good, out, sizeof(out), &rc_good);
    CHECK(run_good == 0 && rc_good == 0,
          "Test 4: ./build/kira-run --pwa https://gemini.google.com --dry-run exited 0");

    char *const argv_xss[] = {
        KIRA_RUN_BIN,
        "--pwa",
        "javascript:alert(1)",
        "--dry-run",
        NULL
    };
    int rc_xss = 0;
    int run_xss = run_cmd_capture(argv_xss, out, sizeof(out), &rc_xss);
    CHECK(run_xss == 0 && rc_xss != 0,
          "Test 4: ./build/kira-run --pwa javascript:alert(1) --dry-run blocked (non-zero exit)");
}

/* --------------------------------------------------------------------------
 * Test 5: Team 3 runtime & ISO shell scripts dry-run/check verification
 * -------------------------------------------------------------------------- */
static void test_team3_scripts(void) {
    static char out[OUT_BUF_CAP];

    char *const argv_iso[] = {
        "/bin/bash", "--norc", "--noprofile", "scripts/kira-build-iso.sh", "--dry-run", NULL
    };
    int rc = -1;
    int ok = run_cmd_capture(argv_iso, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 5: bash scripts/kira-build-iso.sh --dry-run exited 0");

    char *const argv_proton[] = {
        "/bin/bash", "--norc", "--noprofile", "scripts/kira-proton-launch.sh", "--dry-run", "Cyberpunk2077.exe", NULL
    };
    rc = -1;
    ok = run_cmd_capture(argv_proton, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 5: bash scripts/kira-proton-launch.sh --dry-run Cyberpunk2077.exe exited 0");

    char *const argv_waydroid[] = {
        "/bin/bash", "--norc", "--noprofile", "scripts/kira-waydroid-bridge.sh", "--check", NULL
    };
    rc = -1;
    ok = run_cmd_capture(argv_waydroid, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 5: bash scripts/kira-waydroid-bridge.sh --check exited 0");

    char *const argv_pwa[] = {
        "/bin/bash", "--norc", "--noprofile", "scripts/kira-pwa-launch.sh", "--dry-run", "Gemini", "https://gemini.google.com", NULL
    };
    rc = -1;
    ok = run_cmd_capture(argv_pwa, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 5: bash scripts/kira-pwa-launch.sh --dry-run Gemini https://gemini.google.com exited 0");

    char *const argv_initramfs[] = {
        "/bin/bash", "--norc", "--noprofile", "scripts/kira-initramfs-stage.sh", "--dry-run", NULL
    };
    rc = -1;
    ok = run_cmd_capture(argv_initramfs, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 5: bash scripts/kira-initramfs-stage.sh --dry-run exited 0");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    test_gaming_env_json();
    test_plan_windows_exe();
    test_plan_android_apk();
    test_pwa_dry_run_security();
    test_team3_scripts();

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team3_runtime_gaming (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_runtime_gaming (5/5 tests, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
