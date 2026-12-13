/*
 * test_team1_wave13_metrics_pkg_hardening.c — KiraOS v0.1.0-alpha Team 1 Wave 13
 * Supervisor Metrics CLI, Bounded SIGTERM Shutdown, Help Surface & Package Selftest
 *
 * Validates Team 1 Wave 13 end-to-end runtime contracts against live ./build/
 * binaries using an isolated temporary directory under ./build/kira_t1w13_XXXXXX
 * (cleanly removed on exit with zero stray daemons or temporary sockets):
 *   Suite 1: Spawns ./build/kira-init --supervise <sock> on a temp socket under
 *            ./build/, queries ./build/kira-ctl supervisor-metrics --sock <sock>
 *            --json, verifies exit 0 and valid JSON containing "ok":true and
 *            "uptime_sec", then sends SIGTERM to kira-init and asserts clean
 *            exit within < 2s.
 *   Suite 2: Verifies ./build/kira-ctl --help exits 0 and advertises
 *            supervisor-metrics and --auth-token-file.
 *   Suite 3: Verifies ./build/kira-pkg --selftest exits 0.
 */
#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_INIT_BIN        "./build/kira-init"
#define KIRA_CTL_BIN         "./build/kira-ctl"
#define KIRA_PKG_BIN         "./build/kira-pkg"

#define CMD_TIMEOUT_MS       10000LL
#define SOCK_READY_TIMEOUT_MS 2000LL
#define SHUTDOWN_LIMIT_MS    2000LL
#define CMD_OUT_CAP          65536U
#define JSON_MAX_DEPTH       64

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

/* ----------------------------------------------------------------------
 * Time, filesystem, and subprocess helpers
 * ---------------------------------------------------------------------- */

static long long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* resume sleep */
    }
}

static bool join_path(char *dst, size_t cap, const char *dir, const char *name) {
    if (!dst || cap == 0U || !dir || !name) {
        return false;
    }
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap;
}

static int rm_rf(const char *path) {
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
        if (rm_rf(child) != 0) {
            rc = -1;
        }
    }
    closedir(dir);

    if (rmdir(path) != 0) {
        rc = -1;
    }
    return rc;
}

/*
 * Runs argv[] and captures stdout into out_buf (stderr goes to /dev/null so
 * diagnostic messages never corrupt JSON output on stdout).
 */
static int run_command_capture_stdout(const char *const argv[],
                                      char *out_buf,
                                      size_t out_cap,
                                      int *exit_code_out) {
    if (!argv || !argv[0] || !out_buf || out_cap == 0U || !exit_code_out) {
        return -1;
    }
    out_buf[0] = '\0';
    *exit_code_out = -1;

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

        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }

        char *exec_argv[24];
        size_t i = 0U;
        while (argv[i] != NULL && i + 1U < (sizeof(exec_argv) / sizeof(exec_argv[0]))) {
            exec_argv[i] = (char *)(uintptr_t)argv[i];
            i++;
        }
        exec_argv[i] = NULL;

        execv(exec_argv[0], exec_argv);
        _exit(127);
    }

    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    size_t total = 0U;
    bool eof_reached = false;
    bool reaped = false;
    int status = 0;
    long long deadline = monotonic_ms() + CMD_TIMEOUT_MS;

    while (!eof_reached || !reaped) {
        if (!eof_reached) {
            for (;;) {
                char tmp[1024];
                ssize_t n = read(pipefd[0], tmp, sizeof(tmp));
                if (n > 0) {
                    if (total + 1U < out_cap) {
                        size_t avail = out_cap - 1U - total;
                        size_t copy = ((size_t)n < avail) ? (size_t)n : avail;
                        memcpy(out_buf + total, tmp, copy);
                        total += copy;
                    }
                } else if (n == 0) {
                    eof_reached = true;
                    break;
                } else {
                    if (errno == EINTR) {
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    eof_reached = true;
                    break;
                }
            }
        }

        if (!reaped) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                reaped = true;
            } else if (w < 0 && errno != EINTR) {
                reaped = true;
            }
        }

        if (eof_reached && reaped) {
            break;
        }

        if (monotonic_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            while (!reaped) {
                pid_t w = waitpid(pid, &status, 0);
                if (w == pid || (w < 0 && errno != EINTR)) {
                    reaped = true;
                }
            }
            close(pipefd[0]);
            out_buf[total] = '\0';
            return -1;
        }

        sleep_ms(10);
    }

    close(pipefd[0]);
    out_buf[total] = '\0';

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
        return 0;
    }
    if (WIFSIGNALED(status)) {
        *exit_code_out = 128 + WTERMSIG(status);
        return 0;
    }
    return -1;
}

/*
 * Spawns ./build/kira-init --supervise <sock_path> in the background with
 * stdio redirected to /dev/null.
 */
static pid_t spawn_kira_init_supervisor(const char *sock_path) {
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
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
        char *exec_argv[4];
        exec_argv[0] = (char *)(uintptr_t)KIRA_INIT_BIN;
        exec_argv[1] = (char *)(uintptr_t)"--supervise";
        exec_argv[2] = (char *)(uintptr_t)sock_path;
        exec_argv[3] = NULL;
        execv(exec_argv[0], exec_argv);
        _exit(127);
    }
    return pid;
}

/* ----------------------------------------------------------------------
 * Strict RFC 8259 JSON validator and typed field extractors
 * ---------------------------------------------------------------------- */

static void json_skip_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') {
        (*p)++;
    }
}

static bool json_parse_value(const char **p, int depth);

static bool json_parse_string(const char **p) {
    if (**p != '"') {
        return false;
    }
    (*p)++;
    while (**p != '\0') {
        unsigned char c = (unsigned char)**p;
        if (c == '"') {
            (*p)++;
            return true;
        }
        if (c < 0x20U) {
            return false;
        }
        if (c == '\\') {
            (*p)++;
            char esc = **p;
            if (esc == '"' || esc == '\\' || esc == '/' ||
                esc == 'b' || esc == 'f' || esc == 'n' ||
                esc == 'r' || esc == 't') {
                (*p)++;
            } else if (esc == 'u') {
                (*p)++;
                for (int i = 0; i < 4; i++) {
                    if (!isxdigit((unsigned char)**p)) {
                        return false;
                    }
                    (*p)++;
                }
            } else {
                return false;
            }
        } else {
            (*p)++;
        }
    }
    return false;
}

static bool json_parse_number(const char **p) {
    if (**p == '-') {
        (*p)++;
    }
    if (**p == '0') {
        (*p)++;
    } else if (**p >= '1' && **p <= '9') {
        while (isdigit((unsigned char)**p)) {
            (*p)++;
        }
    } else {
        return false;
    }
    if (**p == '.') {
        (*p)++;
        if (!isdigit((unsigned char)**p)) {
            return false;
        }
        while (isdigit((unsigned char)**p)) {
            (*p)++;
        }
    }
    if (**p == 'e' || **p == 'E') {
        (*p)++;
        if (**p == '+' || **p == '-') {
            (*p)++;
        }
        if (!isdigit((unsigned char)**p)) {
            return false;
        }
        while (isdigit((unsigned char)**p)) {
            (*p)++;
        }
    }
    return true;
}

static bool json_parse_array(const char **p, int depth) {
    if (depth > JSON_MAX_DEPTH || **p != '[') {
        return false;
    }
    (*p)++;
    json_skip_ws(p);
    if (**p == ']') {
        (*p)++;
        return true;
    }
    for (;;) {
        json_skip_ws(p);
        if (!json_parse_value(p, depth + 1)) {
            return false;
        }
        json_skip_ws(p);
        if (**p == ',') {
            (*p)++;
            continue;
        }
        if (**p == ']') {
            (*p)++;
            return true;
        }
        return false;
    }
}

static bool json_parse_object(const char **p, int depth) {
    if (depth > JSON_MAX_DEPTH || **p != '{') {
        return false;
    }
    (*p)++;
    json_skip_ws(p);
    if (**p == '}') {
        (*p)++;
        return true;
    }
    for (;;) {
        json_skip_ws(p);
        if (!json_parse_string(p)) {
            return false;
        }
        json_skip_ws(p);
        if (**p != ':') {
            return false;
        }
        (*p)++;
        json_skip_ws(p);
        if (!json_parse_value(p, depth + 1)) {
            return false;
        }
        json_skip_ws(p);
        if (**p == ',') {
            (*p)++;
            continue;
        }
        if (**p == '}') {
            (*p)++;
            return true;
        }
        return false;
    }
}

static bool json_parse_value(const char **p, int depth) {
    if (depth > JSON_MAX_DEPTH) {
        return false;
    }
    json_skip_ws(p);
    switch (**p) {
    case '{':
        return json_parse_object(p, depth);
    case '[':
        return json_parse_array(p, depth);
    case '"':
        return json_parse_string(p);
    case 't':
        if (strncmp(*p, "true", 4U) == 0) {
            *p += 4;
            return true;
        }
        return false;
    case 'f':
        if (strncmp(*p, "false", 5U) == 0) {
            *p += 5;
            return true;
        }
        return false;
    case 'n':
        if (strncmp(*p, "null", 4U) == 0) {
            *p += 4;
            return true;
        }
        return false;
    default:
        return json_parse_number(p);
    }
}

static bool is_valid_json_object(const char *text) {
    if (!text) {
        return false;
    }
    const char *p = text;
    json_skip_ws(&p);
    if (*p != '{') {
        return false;
    }
    if (!json_parse_object(&p, 0)) {
        return false;
    }
    json_skip_ws(&p);
    return (*p == '\0');
}

static const char *json_find_field_value(const char *json, const char *key) {
    if (!json || !key) {
        return NULL;
    }
    char pattern[128];
    int n = snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) {
        return NULL;
    }

    const char *cur = json;
    while ((cur = strstr(cur, pattern)) != NULL) {
        const char *p = cur + (size_t)n;
        json_skip_ws(&p);
        if (*p == ':') {
            p++;
            json_skip_ws(&p);
            return p;
        }
        cur += (size_t)n;
    }
    return NULL;
}

static bool json_has_bool_field(const char *json, const char *key, bool expected) {
    const char *val = json_find_field_value(json, key);
    if (!val) {
        return false;
    }
    if (expected) {
        return strncmp(val, "true", 4U) == 0 &&
               !isalnum((unsigned char)val[4]) && val[4] != '_';
    }
    return strncmp(val, "false", 5U) == 0 &&
           !isalnum((unsigned char)val[5]) && val[5] != '_';
}

static bool json_get_int_field(const char *json, const char *key, long long *out_val) {
    const char *val = json_find_field_value(json, key);
    if (!val || !out_val) {
        return false;
    }
    if (!isdigit((unsigned char)*val) && !(*val == '-' && isdigit((unsigned char)val[1]))) {
        return false;
    }
    char *endptr = NULL;
    errno = 0;
    long long parsed = strtoll(val, &endptr, 10);
    if (errno != 0 || endptr == val) {
        return false;
    }
    *out_val = parsed;
    return true;
}

/* ----------------------------------------------------------------------
 * Suite 1: kira-init temp socket + kira-ctl supervisor-metrics + SIGTERM < 2s
 * ---------------------------------------------------------------------- */
static void test_suite1_supervisor_metrics_and_sigterm(const char *tmpdir,
                                                       char *out,
                                                       size_t out_cap) {
    char sock_path[PATH_MAX];
    struct sockaddr_un probe_addr;
    size_t max_sun_path = sizeof(probe_addr.sun_path) - 1U;

    bool path_ok = join_path(sock_path, sizeof(sock_path), tmpdir, "sup.sock") &&
                   strlen(sock_path) < max_sun_path;
    CHECK(path_ok, "Suite 1 (supervisor-metrics): constructed temp socket path under ./build/");
    if (!path_ok) {
        return;
    }

    pid_t init_pid = spawn_kira_init_supervisor(sock_path);
    CHECK(init_pid > 0, "Suite 1 (supervisor-metrics): spawned ./build/kira-init --supervise");
    if (init_pid <= 0) {
        return;
    }

    bool sock_ready = false;
    bool premature_exit = false;
    int init_status = 0;
    long long ready_deadline = monotonic_ms() + SOCK_READY_TIMEOUT_MS;
    while (monotonic_ms() < ready_deadline) {
        pid_t w = waitpid(init_pid, &init_status, WNOHANG);
        if (w == init_pid) {
            premature_exit = true;
            break;
        }
        struct stat st;
        if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            sock_ready = true;
            break;
        }
        sleep_ms(10);
    }

    CHECK(!premature_exit, "Suite 1 (supervisor-metrics): kira-init stayed alive during startup");
    CHECK(sock_ready, "Suite 1 (supervisor-metrics): kira-init created temp AF_UNIX socket");

    if (sock_ready && !premature_exit) {
        /* Allow listen() to complete after bind() creates the socket node */
        sleep_ms(25);

        int ctl_rc = -1;
        const char *metrics_argv[] = {
            KIRA_CTL_BIN, "supervisor-metrics", "--sock", sock_path, "--json", NULL
        };
        CHECK(run_command_capture_stdout(metrics_argv, out, out_cap, &ctl_rc) == 0 && ctl_rc == 0,
              "Suite 1 (supervisor-metrics): kira-ctl supervisor-metrics --sock <sock> --json exited 0");
        CHECK(is_valid_json_object(out),
              "Suite 1 (supervisor-metrics): output is a valid RFC 8259 JSON object");
        CHECK(json_has_bool_field(out, "ok", true),
              "Suite 1 (supervisor-metrics): JSON contains \"ok\":true");

        long long uptime_sec = -1;
        CHECK(strstr(out, "\"uptime_sec\"") != NULL &&
                  json_get_int_field(out, "uptime_sec", &uptime_sec) &&
                  uptime_sec >= 0,
              "Suite 1 (supervisor-metrics): JSON contains non-negative \"uptime_sec\"");
    }

    /* Send SIGTERM and assert clean exit within < 2s */
    if (!premature_exit) {
        long long term_start = monotonic_ms();
        int kill_rc = kill(init_pid, SIGTERM);
        CHECK(kill_rc == 0, "Suite 1 (supervisor-metrics): sent SIGTERM to kira-init");

        bool reaped = false;
        long long term_deadline = term_start + SHUTDOWN_LIMIT_MS;
        long long elapsed_ms = SHUTDOWN_LIMIT_MS;
        while (monotonic_ms() < term_deadline) {
            pid_t w = waitpid(init_pid, &init_status, WNOHANG);
            if (w == init_pid) {
                reaped = true;
                elapsed_ms = monotonic_ms() - term_start;
                break;
            }
            if (w < 0 && errno != EINTR) {
                reaped = true;
                elapsed_ms = monotonic_ms() - term_start;
                break;
            }
            sleep_ms(10);
        }

        if (!reaped) {
            (void)kill(init_pid, SIGKILL);
            while (waitpid(init_pid, &init_status, 0) < 0 && errno == EINTR) {
                /* wait for forced reap */
            }
        }

        CHECK(reaped && elapsed_ms < SHUTDOWN_LIMIT_MS,
              "Suite 1 (supervisor-metrics): kira-init exited within < 2s after SIGTERM");
        CHECK(reaped && WIFEXITED(init_status) && WEXITSTATUS(init_status) == 0,
              "Suite 1 (supervisor-metrics): kira-init exited cleanly with status 0 on SIGTERM");
    }

    (void)unlink(sock_path);
}

/* ----------------------------------------------------------------------
 * Suite 2: kira-ctl --help advertises supervisor-metrics & --auth-token-file
 * ---------------------------------------------------------------------- */
static void test_suite2_ctl_help(char *out, size_t out_cap) {
    int rc = -1;
    const char *help_argv[] = { KIRA_CTL_BIN, "--help", NULL };
    CHECK(run_command_capture_stdout(help_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-ctl --help): exited 0");
    CHECK(strstr(out, "supervisor-metrics") != NULL,
          "Suite 2 (kira-ctl --help): advertises supervisor-metrics");
    CHECK(strstr(out, "--auth-token-file") != NULL,
          "Suite 2 (kira-ctl --help): advertises --auth-token-file");
}

/* ----------------------------------------------------------------------
 * Suite 3: kira-pkg --selftest exits 0
 * ---------------------------------------------------------------------- */
static void test_suite3_pkg_selftest(char *out, size_t out_cap) {
    int rc = -1;
    const char *pkg_argv[] = { KIRA_PKG_BIN, "--selftest", NULL };
    CHECK(run_command_capture_stdout(pkg_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 3 (kira-pkg --selftest): exited 0");
    CHECK(strstr(out, "PASS") != NULL,
          "Suite 3 (kira-pkg --selftest): reported PASS");
    CHECK(strstr(out, "FAIL") == NULL,
          "Suite 3 (kira-pkg --selftest): reported zero FAIL entries");
}

int main(void) {
    (void)unsetenv("BASH_ENV");
    signal(SIGPIPE, SIG_IGN);

    CHECK(access(KIRA_INIT_BIN, X_OK) == 0, "binary ./build/kira-init is executable");
    CHECK(access(KIRA_CTL_BIN,  X_OK) == 0, "binary ./build/kira-ctl is executable");
    CHECK(access(KIRA_PKG_BIN,  X_OK) == 0, "binary ./build/kira-pkg is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave13_metrics_pkg_hardening (required ./build/* binaries missing)\n");
        return 1;
    }

    /* Relative ./build/ path keeps AF_UNIX sun_path comfortably under 108 bytes */
    char tmpdir[] = "./build/kira_t1w13_XXXXXX";
    if (mkdtemp(tmpdir) == NULL) {
        fprintf(stderr, "FAIL: mkdtemp(%s) failed: %s\n", tmpdir, strerror(errno));
        return 1;
    }

    char *out = (char *)malloc(CMD_OUT_CAP);
    if (!out) {
        (void)rm_rf(tmpdir);
        fprintf(stderr, "FAIL: out of memory allocating command buffer\n");
        return 1;
    }

    test_suite1_supervisor_metrics_and_sigterm(tmpdir, out, CMD_OUT_CAP);
    test_suite2_ctl_help(out, CMD_OUT_CAP);
    test_suite3_pkg_selftest(out, CMD_OUT_CAP);

    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory ./build/kira_t1w13_XXXXXX");

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave13_metrics_pkg_hardening (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave13_metrics_pkg_hardening (3/3 suites, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
