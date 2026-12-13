/*
 * test_team1_wave8_audit_diff_ping.c — KiraOS v0.1.0-alpha Team 1 Wave 8
 * Supervisor Ping/Version/Health, Package Manifest Diff & JSON Error, and
 * CLI Service-Restart Name Validation End-to-End Integration Test
 *
 * Validates all 3 Team 1 Wave 8 end-to-end suites using live ./build/ binaries
 * and an isolated temporary directory under getcwd()/build/kira_t1w8_XXXXXX
 * (cleanly removed on exit with zero stray daemons or temporary files):
 *   Suite 1: kira-init --supervise <sock> + kira-ctl ping <sock> --json
 *            (exit 0, "ok":true, "rtt_ms"), raw AF_UNIX "version\n"
 *            ("component":"kira-init"), raw AF_UNIX "health\n"
 *            ("stopped_services"), and clean SIGTERM + reap.
 *   Suite 2: kira-pkg keygen/pack/install/export-manifest (v1 & v2) +
 *            diff-manifest m1 m1 --json ("identical":true, "changed":0),
 *            diff-manifest m1 m2 --json ("identical":false, "changed":1),
 *            and PKG-W7-2 verify-manifest <store> /nonexistent.json --json
 *            (non-zero exit + valid JSON with "ok":false).
 *   Suite 3: CTL-W7-2 kira-ctl service-restart /tmp/no.sock "bad.name"
 *            exits non-zero immediately.
 */
#define _POSIX_C_SOURCE 200809L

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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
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

#define STARTUP_WAIT_MS      4000LL
#define SHUTDOWN_WAIT_MS     4000LL
#define CMD_TIMEOUT_MS       5000LL
#define IMMEDIATE_REJECT_MS  2000LL
#define POLL_INTERVAL_MS     20L
#define SOCK_IO_TIMEOUT_SEC  3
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
 * Time, filesystem, and process helpers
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

static bool write_bytes_file(const char *path, const void *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return false;
    }
    bool ok = (len == 0U || fwrite(data, 1U, len, fp) == len);
    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok;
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

static bool is_unix_socket_present(const char *path) {
    struct stat st;
    return (path != NULL && lstat(path, &st) == 0 && S_ISSOCK(st.st_mode));
}

static bool reap_child_with_timeout(pid_t pid, long long timeout_ms, int *status_out) {
    if (pid <= 0) {
        return false;
    }
    int status = 0;
    long long deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() <= deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (status_out) {
                *status_out = status;
            }
            return true;
        }
        if (w < 0 && errno != EINTR) {
            return false;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    return false;
}

static void force_kill_and_reap(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    (void)kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        /* wait for forced termination */
    }
}

static void redirect_stdio_devnull(void) {
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        (void)dup2(devnull, STDIN_FILENO);
        (void)dup2(devnull, STDOUT_FILENO);
        (void)dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO) {
            close(devnull);
        }
    }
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

/* ----------------------------------------------------------------------
 * AF_UNIX raw IPC client helper
 * ---------------------------------------------------------------------- */

static bool send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0U;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static bool unix_ipc_query(const char *sock_path,
                           const char *req,
                           char *resp_buf,
                           size_t resp_cap) {
    if (!sock_path || !req || !resp_buf || resp_cap == 0U) {
        return false;
    }
    resp_buf[0] = '\0';

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return false;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1U);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }

    struct timeval tv;
    tv.tv_sec = SOCK_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return false;
    }

    if (!send_all(fd, req, strlen(req))) {
        close(fd);
        return false;
    }

    size_t total = 0U;
    while (total + 1U < resp_cap) {
        ssize_t n = recv(fd, resp_buf + total, resp_cap - 1U - total, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    close(fd);
    resp_buf[total] = '\0';
    return total > 0U;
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

static bool json_has_number_field(const char *json, const char *key) {
    const char *val = json_find_field_value(json, key);
    if (!val) {
        return false;
    }
    const char *p = val;
    if (!json_parse_number(&p)) {
        return false;
    }
    return (*p == ',' || *p == '}' || *p == ']' ||
            *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == '\0');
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

static bool json_get_string_field(const char *json,
                                  const char *key,
                                  char *out_buf,
                                  size_t out_cap) {
    const char *val = json_find_field_value(json, key);
    if (!val || *val != '"' || !out_buf || out_cap == 0U) {
        return false;
    }
    val++;
    size_t len = 0U;
    while (*val != '\0' && *val != '"') {
        if (*val == '\\') {
            val++;
            if (*val == '\0') {
                return false;
            }
        }
        if (len + 1U >= out_cap) {
            return false;
        }
        out_buf[len++] = *val++;
    }
    if (*val != '"') {
        return false;
    }
    out_buf[len] = '\0';
    return true;
}

/* ----------------------------------------------------------------------
 * Suite 1: kira-ctl ping + kira-init raw AF_UNIX version & stopped_services
 * ---------------------------------------------------------------------- */
static void test_suite1_ping_version_health(const char *tmpdir,
                                            char *out,
                                            size_t out_cap) {
    char init_sock[108];
    bool path_ok = join_path(init_sock, sizeof(init_sock), tmpdir, "init.sock") &&
                   strlen(init_sock) < sizeof(((struct sockaddr_un *)0)->sun_path);
    CHECK(path_ok, "Suite 1 (ping/version/health): formatted AF_UNIX socket path within sun_path limit");
    if (!path_ok) {
        return;
    }
    (void)unlink(init_sock);

    pid_t sup_pid = fork();
    CHECK(sup_pid >= 0, "Suite 1 (ping/version/health): fork() for kira-init --supervise succeeded");
    if (sup_pid < 0) {
        return;
    }

    if (sup_pid == 0) {
        redirect_stdio_devnull();
        char *const argv[] = {
            (char *)KIRA_INIT_BIN,
            (char *)"--supervise",
            init_sock,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    bool ready = false;
    bool sup_exited_early = false;
    int early_status = 0;
    long long deadline = monotonic_ms() + STARTUP_WAIT_MS;
    while (monotonic_ms() <= deadline) {
        pid_t w = waitpid(sup_pid, &early_status, WNOHANG);
        if (w == sup_pid) {
            sup_exited_early = true;
            break;
        }
        if (is_unix_socket_present(init_sock) &&
            unix_ipc_query(init_sock, "health\n", out, out_cap) &&
            is_valid_json_object(out)) {
            ready = true;
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    CHECK(!sup_exited_early && ready,
          "Suite 1 (ping/version/health): kira-init --supervise started and accepted AF_UNIX IPC");

    if (!sup_exited_early && ready) {
        /* 1a. kira-ctl ping <sock> --json */
        int ping_rc = -1;
        const char *ping_argv[] = {
            KIRA_CTL_BIN, "ping", init_sock, "--json", NULL
        };
        CHECK(run_command_capture_stdout(ping_argv, out, out_cap, &ping_rc) == 0 && ping_rc == 0,
              "Suite 1 (ping/version/health): kira-ctl ping <sock> --json exited 0");
        CHECK(is_valid_json_object(out),
              "Suite 1 (ping/version/health): kira-ctl ping --json emitted valid JSON");
        CHECK(json_has_bool_field(out, "ok", true),
              "Suite 1 (ping/version/health): kira-ctl ping JSON contains \"ok\":true");
        CHECK(json_has_number_field(out, "rtt_ms"),
              "Suite 1 (ping/version/health): kira-ctl ping JSON contains numeric \"rtt_ms\"");

        /* 1b. Raw AF_UNIX "version\n" */
        bool ver_io = unix_ipc_query(init_sock, "version\n", out, out_cap);
        CHECK(ver_io,
              "Suite 1 (ping/version/health): raw AF_UNIX \"version\\n\" received response");
        CHECK(ver_io && is_valid_json_object(out),
              "Suite 1 (ping/version/health): raw \"version\\n\" response is valid JSON");

        char comp_buf[64];
        CHECK(ver_io &&
              json_get_string_field(out, "component", comp_buf, sizeof(comp_buf)) &&
              strcmp(comp_buf, "kira-init") == 0,
              "Suite 1 (ping/version/health): raw \"version\\n\" JSON contains \"component\":\"kira-init\"");

        /* 1c. Raw AF_UNIX "health\n" */
        bool health_io = unix_ipc_query(init_sock, "health\n", out, out_cap);
        CHECK(health_io,
              "Suite 1 (ping/version/health): raw AF_UNIX \"health\\n\" received response");
        CHECK(health_io && is_valid_json_object(out),
              "Suite 1 (ping/version/health): raw \"health\\n\" response is valid JSON");
        CHECK(health_io && json_find_field_value(out, "stopped_services") != NULL,
              "Suite 1 (ping/version/health): raw \"health\\n\" JSON contains \"stopped_services\"");
    }

    /* Cleanly SIGTERM and reap kira-init */
    if (!sup_exited_early) {
        (void)kill(sup_pid, SIGTERM);
        int sup_status = 0;
        bool sup_reaped = reap_child_with_timeout(sup_pid, SHUTDOWN_WAIT_MS, &sup_status);
        if (!sup_reaped) {
            force_kill_and_reap(sup_pid);
            CHECK(false, "Suite 1 (ping/version/health): kira-init exited cleanly on SIGTERM");
        } else {
            bool clean_exit = (WIFEXITED(sup_status) && WEXITSTATUS(sup_status) == 0) ||
                              (WIFSIGNALED(sup_status) && WTERMSIG(sup_status) == SIGTERM);
            CHECK(clean_exit, "Suite 1 (ping/version/health): kira-init exited cleanly on SIGTERM");
        }
    }

    (void)unlink(init_sock);
}

/* ----------------------------------------------------------------------
 * Suite 2: kira-pkg diff-manifest & PKG-W7-2 verify-manifest JSON error
 * ---------------------------------------------------------------------- */
static void test_suite2_pkg_diff_and_json_error(const char *tmpdir,
                                                char *out,
                                                size_t out_cap) {
    char keys_dir[PATH_MAX];
    char priv_key[PATH_MAX];
    char pub_key[PATH_MAX];
    char payload_v1_path[PATH_MAX];
    char payload_v2_path[PATH_MAX];
    char bundle_v1_path[PATH_MAX];
    char bundle_v2_path[PATH_MAX];
    char store_dir[PATH_MAX];
    char m1_path[PATH_MAX];
    char m2_path[PATH_MAX];

    static const char app_id[] = "w8.diff.manifest.app";
    static const char payload_v1[] = "kira-wave8-manifest-diff-payload-v1\n";
    static const char payload_v2[] = "kira-wave8-manifest-diff-payload-v2-updated\n";

    bool paths_ok = join_path(keys_dir, sizeof(keys_dir), tmpdir, "pkg_keys") &&
                    join_path(priv_key, sizeof(priv_key), keys_dir, "kira.key") &&
                    join_path(pub_key, sizeof(pub_key), keys_dir, "kira.pub") &&
                    join_path(payload_v1_path, sizeof(payload_v1_path), tmpdir, "w8_payload_v1.bin") &&
                    join_path(payload_v2_path, sizeof(payload_v2_path), tmpdir, "w8_payload_v2.bin") &&
                    join_path(bundle_v1_path, sizeof(bundle_v1_path), tmpdir, "w8_app_v1.kira") &&
                    join_path(bundle_v2_path, sizeof(bundle_v2_path), tmpdir, "w8_app_v2.kira") &&
                    join_path(store_dir, sizeof(store_dir), tmpdir, "pkg_store") &&
                    join_path(m1_path, sizeof(m1_path), tmpdir, "m1.json") &&
                    join_path(m2_path, sizeof(m2_path), tmpdir, "m2.json");

    CHECK(paths_ok, "Suite 2 (kira-pkg diff/verify): constructed fixture paths");
    if (!paths_ok) {
        return;
    }

    /* 2a. keygen */
    int rc = -1;
    const char *keygen_argv[] = { KIRA_PKG_BIN, "keygen", keys_dir, NULL };
    CHECK(run_command_capture_stdout(keygen_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg diff/verify): keygen exited 0");

    /* 2b. v1: pack -> install -> export-manifest -> m1.json */
    CHECK(write_bytes_file(payload_v1_path, payload_v1, sizeof(payload_v1) - 1U),
          "Suite 2 (kira-pkg diff/verify): wrote v1 payload fixture");

    rc = -1;
    const char *pack_v1_argv[] = {
        KIRA_PKG_BIN, "pack", "--key", priv_key,
        app_id, payload_v1_path, bundle_v1_path, NULL
    };
    CHECK(run_command_capture_stdout(pack_v1_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg diff/verify): pack v1 bundle exited 0");

    rc = -1;
    const char *install_v1_argv[] = {
        KIRA_PKG_BIN, "install", bundle_v1_path, store_dir, "--pubkey", pub_key, NULL
    };
    CHECK(run_command_capture_stdout(install_v1_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg diff/verify): install v1 bundle exited 0");

    rc = -1;
    const char *export_argv[] = {
        KIRA_PKG_BIN, "export-manifest", store_dir, "--json", NULL
    };
    CHECK(run_command_capture_stdout(export_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg diff/verify): export-manifest v1 exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 2 (kira-pkg diff/verify): export-manifest v1 emitted valid JSON");
    CHECK(write_bytes_file(m1_path, out, strlen(out)),
          "Suite 2 (kira-pkg diff/verify): wrote m1.json");

    /* 2c. v2: pack -> install -> export-manifest -> m2.json */
    CHECK(write_bytes_file(payload_v2_path, payload_v2, sizeof(payload_v2) - 1U),
          "Suite 2 (kira-pkg diff/verify): wrote v2 payload fixture");

    rc = -1;
    const char *pack_v2_argv[] = {
        KIRA_PKG_BIN, "pack", "--key", priv_key,
        app_id, payload_v2_path, bundle_v2_path, NULL
    };
    CHECK(run_command_capture_stdout(pack_v2_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg diff/verify): pack v2 bundle exited 0");

    rc = -1;
    const char *install_v2_argv[] = {
        KIRA_PKG_BIN, "install", bundle_v2_path, store_dir, "--pubkey", pub_key, NULL
    };
    CHECK(run_command_capture_stdout(install_v2_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg diff/verify): install v2 bundle exited 0");

    rc = -1;
    CHECK(run_command_capture_stdout(export_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg diff/verify): export-manifest v2 exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 2 (kira-pkg diff/verify): export-manifest v2 emitted valid JSON");
    CHECK(write_bytes_file(m2_path, out, strlen(out)),
          "Suite 2 (kira-pkg diff/verify): wrote m2.json");

    /* 2d. diff-manifest m1 m1 --json -> identical:true, changed:0 */
    rc = -1;
    const char *diff_same_argv[] = {
        KIRA_PKG_BIN, "diff-manifest", m1_path, m1_path, "--json", NULL
    };
    CHECK(run_command_capture_stdout(diff_same_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg diff/verify): diff-manifest m1 m1 --json exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 2 (kira-pkg diff/verify): diff-manifest m1 m1 emitted valid JSON");
    CHECK(json_has_bool_field(out, "identical", true),
          "Suite 2 (kira-pkg diff/verify): diff-manifest m1 m1 has \"identical\":true");

    long long changed = -1;
    CHECK(json_get_int_field(out, "changed", &changed) && changed == 0,
          "Suite 2 (kira-pkg diff/verify): diff-manifest m1 m1 has \"changed\":0");

    /* 2e. diff-manifest m1 m2 --json -> identical:false, changed:1 */
    rc = -1;
    const char *diff_mod_argv[] = {
        KIRA_PKG_BIN, "diff-manifest", m1_path, m2_path, "--json", NULL
    };
    CHECK(run_command_capture_stdout(diff_mod_argv, out, out_cap, &rc) == 0 &&
          (rc == 0 || rc == 1),
          "Suite 2 (kira-pkg diff/verify): diff-manifest m1 m2 --json completed cleanly");
    CHECK(is_valid_json_object(out),
          "Suite 2 (kira-pkg diff/verify): diff-manifest m1 m2 emitted valid JSON");
    CHECK(json_has_bool_field(out, "identical", false),
          "Suite 2 (kira-pkg diff/verify): diff-manifest m1 m2 has \"identical\":false");

    changed = -1;
    CHECK(json_get_int_field(out, "changed", &changed) && changed == 1,
          "Suite 2 (kira-pkg diff/verify): diff-manifest m1 m2 has \"changed\":1");

    /* 2f. PKG-W7-2: verify-manifest <store> /nonexistent.json --json -> non-zero + valid JSON ok:false */
    rc = -1;
    const char *verify_missing_argv[] = {
        KIRA_PKG_BIN, "verify-manifest", store_dir, "/nonexistent.json", "--json", NULL
    };
    CHECK(run_command_capture_stdout(verify_missing_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 2 (kira-pkg diff/verify): verify-manifest /nonexistent.json --json exited non-zero");
    CHECK(is_valid_json_object(out),
          "Suite 2 (kira-pkg diff/verify): verify-manifest /nonexistent.json --json emitted valid JSON");
    CHECK(json_has_bool_field(out, "ok", false),
          "Suite 2 (kira-pkg diff/verify): verify-manifest /nonexistent.json --json has \"ok\":false");
}

/* ----------------------------------------------------------------------
 * Suite 3: CTL-W7-2 kira-ctl service-restart invalid service name rejection
 * ---------------------------------------------------------------------- */
static void test_suite3_ctl_service_restart_name_rejection(char *out, size_t out_cap) {
    int rc = -1;
    const char *restart_argv[] = {
        KIRA_CTL_BIN, "service-restart", "/tmp/no.sock", "bad.name", NULL
    };
    long long t0 = monotonic_ms();
    int run_ok = run_command_capture_stdout(restart_argv, out, out_cap, &rc);
    long long elapsed_ms = monotonic_ms() - t0;

    CHECK(run_ok == 0 && rc != 0,
          "Suite 3 (CTL-W7-2): kira-ctl service-restart /tmp/no.sock \"bad.name\" exited non-zero");
    CHECK(run_ok == 0 && elapsed_ms < IMMEDIATE_REJECT_MS,
          "Suite 3 (CTL-W7-2): kira-ctl service-restart rejected \"bad.name\" immediately");
}

int main(void) {
    (void)unsetenv("BASH_ENV");
    signal(SIGPIPE, SIG_IGN);

    CHECK(access(KIRA_INIT_BIN, X_OK) == 0, "binary ./build/kira-init is executable");
    CHECK(access(KIRA_CTL_BIN,  X_OK) == 0, "binary ./build/kira-ctl is executable");
    CHECK(access(KIRA_PKG_BIN,  X_OK) == 0, "binary ./build/kira-pkg is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave8_audit_diff_ping (required ./build/* binaries missing)\n");
        return 1;
    }

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        fprintf(stderr, "FAIL: getcwd() failed: %s\n", strerror(errno));
        return 1;
    }

    char tmpdir[PATH_MAX];
    int n = snprintf(tmpdir, sizeof(tmpdir), "%s/build/kira_t1w8_XXXXXX", cwd);
    if (n <= 0 || (size_t)n >= sizeof(tmpdir)) {
        fprintf(stderr, "FAIL: temporary directory path overflow\n");
        return 1;
    }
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

    test_suite1_ping_version_health(tmpdir, out, CMD_OUT_CAP);
    test_suite2_pkg_diff_and_json_error(tmpdir, out, CMD_OUT_CAP);
    test_suite3_ctl_service_restart_name_rejection(out, CMD_OUT_CAP);

    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory getcwd()/build/kira_t1w8_XXXXXX");

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave8_audit_diff_ping (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave8_audit_diff_ping (3/3 suites, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
