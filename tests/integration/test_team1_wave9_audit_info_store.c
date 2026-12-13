/*
 * test_team1_wave9_audit_info_store.c — KiraOS v0.1.0-alpha Team 1 Wave 9
 * Supervisor Info/Reset-Restarts, CLI Hardening, Manifest Count Validation,
 * and Package Store Audit End-to-End Integration Test
 *
 * Validates all 4 Team 1 Wave 9 end-to-end suites using live ./build/ binaries
 * and an isolated temporary directory under getcwd()/build/kira_t1w9_XXXXXX
 * (cleanly removed on exit with zero stray daemons or temporary files):
 *   Suite 1: Core binary --selftest gates:
 *            - kira-init --selftest PASS (service-info & reset-restarts IPC)
 *            - kira-ctl  --selftest PASS (CTL-W8-1 portless Host rejection)
 *            - kira-pkg  --selftest PASS
 *   Suite 2: kira-ctl CLI flag & service-name validation:
 *            - kira-ctl ping --bogus-flag exits non-zero (CTL-W8-1)
 *            - kira-ctl service-info & reset-restarts reject invalid names
 *              ("../etc", "bad name", "") with immediate non-zero exit
 *   Suite 3: kira-pkg verify-manifest structured JSON errors (PKG-W8-1):
 *            - Mismatched "count": 99 with 0 packages fails cleanly with
 *              valid JSON error ("ok":false, "error")
 *            - verify-manifest --json with missing file arg emits valid JSON
 *              error on stdout ("ok":false)
 *   Suite 4: kira-pkg audit-store --store <tmp_store> --json:
 *            - Clean empty store & clean store with signed/installed package:
 *              exits 0, valid JSON with "ok":true and "failed":0
 *            - Tampered store (world-writable chmod 0777 and modified/truncated
 *              installed payload.bin): exits non-zero, valid JSON "ok":false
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
#include <sys/stat.h>
#include <sys/types.h>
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
#define IMMEDIATE_REJECT_MS  2000LL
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
 * Suite 1: Core binary --selftest gates (kira-init, kira-ctl, kira-pkg)
 * ---------------------------------------------------------------------- */
static void test_suite1_binary_selftests(char *out, size_t out_cap) {
    int rc = -1;
    const char *init_selftest_argv[] = { KIRA_INIT_BIN, "--selftest", NULL };
    CHECK(run_command_capture_stdout(init_selftest_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 1 (selftests): kira-init --selftest exited 0 (service-info & reset-restarts IPC)");
    CHECK(strstr(out, "PASS") != NULL,
          "Suite 1 (selftests): kira-init --selftest reported PASS");

    rc = -1;
    const char *ctl_selftest_argv[] = { KIRA_CTL_BIN, "--selftest", NULL };
    CHECK(run_command_capture_stdout(ctl_selftest_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 1 (selftests): kira-ctl --selftest exited 0 (CTL-W8-1 portless Host rejection)");
    CHECK(strstr(out, "PASS") != NULL,
          "Suite 1 (selftests): kira-ctl --selftest reported PASS");

    rc = -1;
    const char *pkg_selftest_argv[] = { KIRA_PKG_BIN, "--selftest", NULL };
    CHECK(run_command_capture_stdout(pkg_selftest_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 1 (selftests): kira-pkg --selftest exited 0");
    CHECK(strstr(out, "PASS") != NULL,
          "Suite 1 (selftests): kira-pkg --selftest reported PASS");
}

/* ----------------------------------------------------------------------
 * Suite 2: kira-ctl unknown flag rejection & service-info/reset-restarts
 *          invalid service-name rejection
 * ---------------------------------------------------------------------- */
static void test_suite2_ctl_flags_and_service_names(char *out, size_t out_cap) {
    /* 2a. CTL-W8-1: kira-ctl ping --bogus-flag exits non-zero immediately */
    int rc = -1;
    const char *ping_bogus_argv[] = {
        KIRA_CTL_BIN, "ping", "--bogus-flag", NULL
    };
    long long t0 = monotonic_ms();
    int run_ok = run_command_capture_stdout(ping_bogus_argv, out, out_cap, &rc);
    long long elapsed_ms = monotonic_ms() - t0;

    CHECK(run_ok == 0 && rc != 0,
          "Suite 2 (CTL-W8-1): kira-ctl ping --bogus-flag exited non-zero");
    CHECK(run_ok == 0 && elapsed_ms < IMMEDIATE_REJECT_MS,
          "Suite 2 (CTL-W8-1): kira-ctl ping --bogus-flag rejected immediately");

    /* 2b. CTL-W8-1: kira-ctl ping <sock> --bogus-flag exits non-zero immediately */
    rc = -1;
    const char *ping_sock_bogus_argv[] = {
        KIRA_CTL_BIN, "ping", "/tmp/no.sock", "--bogus-flag", NULL
    };
    t0 = monotonic_ms();
    run_ok = run_command_capture_stdout(ping_sock_bogus_argv, out, out_cap, &rc);
    elapsed_ms = monotonic_ms() - t0;

    CHECK(run_ok == 0 && rc != 0,
          "Suite 2 (CTL-W8-1): kira-ctl ping /tmp/no.sock --bogus-flag exited non-zero");
    CHECK(run_ok == 0 && elapsed_ms < IMMEDIATE_REJECT_MS,
          "Suite 2 (CTL-W8-1): kira-ctl ping /tmp/no.sock --bogus-flag rejected immediately");

    /* 2c. service-info and reset-restarts reject invalid service names */
    static const char *const bad_names[] = {
        "../etc",
        "bad name",
        ""
    };
    static const char *const cmds[] = {
        "service-info",
        "reset-restarts"
    };

    for (size_t c = 0U; c < (sizeof(cmds) / sizeof(cmds[0])); c++) {
        for (size_t i = 0U; i < (sizeof(bad_names) / sizeof(bad_names[0])); i++) {
            rc = -1;
            const char *argv[] = {
                KIRA_CTL_BIN, cmds[c], "/tmp/no.sock", bad_names[i], NULL
            };
            t0 = monotonic_ms();
            run_ok = run_command_capture_stdout(argv, out, out_cap, &rc);
            elapsed_ms = monotonic_ms() - t0;

            char msg[160];
            (void)snprintf(msg, sizeof(msg),
                           "Suite 2 (service-name): kira-ctl %s rejected \"%s\" with non-zero exit",
                           cmds[c], bad_names[i]);
            CHECK(run_ok == 0 && rc != 0, msg);

            (void)snprintf(msg, sizeof(msg),
                           "Suite 2 (service-name): kira-ctl %s rejected \"%s\" immediately",
                           cmds[c], bad_names[i]);
            CHECK(run_ok == 0 && elapsed_ms < IMMEDIATE_REJECT_MS, msg);
        }
    }
}

/* ----------------------------------------------------------------------
 * Suite 3: kira-pkg verify-manifest PKG-W8-1 count mismatch & missing arg JSON
 * ---------------------------------------------------------------------- */
static void test_suite3_pkg_verify_manifest_json_errors(const char *tmpdir,
                                                        char *out,
                                                        size_t out_cap) {
    char vm_store[PATH_MAX];
    char bad_manifest[PATH_MAX];

    bool paths_ok = join_path(vm_store, sizeof(vm_store), tmpdir, "vm_store") &&
                    join_path(bad_manifest, sizeof(bad_manifest), tmpdir, "bad_count.json");
    CHECK(paths_ok, "Suite 3 (PKG-W8-1): constructed verify-manifest fixture paths");
    if (!paths_ok) {
        return;
    }

    CHECK(mkdir(vm_store, 0755) == 0 && chmod(vm_store, 0755) == 0,
          "Suite 3 (PKG-W8-1): created clean verify-manifest store directory");

    static const char mismatch_json[] =
        "{\"version\":\"0.1.0-alpha\",\"count\":99,\"packages\":[]}\n";
    CHECK(write_bytes_file(bad_manifest, mismatch_json, sizeof(mismatch_json) - 1U),
          "Suite 3 (PKG-W8-1): wrote manifest with mismatched count:99 and 0 packages");

    /* 3a. verify-manifest with mismatched "count":99 -> non-zero + structured JSON error */
    int rc = -1;
    const char *mismatch_argv[] = {
        KIRA_PKG_BIN, "verify-manifest", vm_store, bad_manifest, "--json", NULL
    };
    CHECK(run_command_capture_stdout(mismatch_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 3 (PKG-W8-1): verify-manifest mismatched count exited non-zero");
    CHECK(is_valid_json_object(out),
          "Suite 3 (PKG-W8-1): verify-manifest mismatched count emitted valid JSON");
    CHECK(json_has_bool_field(out, "ok", false),
          "Suite 3 (PKG-W8-1): verify-manifest mismatched count JSON has \"ok\":false");
    CHECK(json_find_field_value(out, "error") != NULL,
          "Suite 3 (PKG-W8-1): verify-manifest mismatched count JSON contains \"error\"");

    /* 3b. verify-manifest --json with missing file arguments -> non-zero + valid JSON error */
    rc = -1;
    const char *missing_both_argv[] = {
        KIRA_PKG_BIN, "verify-manifest", "--json", NULL
    };
    CHECK(run_command_capture_stdout(missing_both_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 3 (PKG-W8-1): verify-manifest --json (no args) exited non-zero");
    CHECK(is_valid_json_object(out),
          "Suite 3 (PKG-W8-1): verify-manifest --json (no args) emitted valid JSON on stdout");
    CHECK(json_has_bool_field(out, "ok", false),
          "Suite 3 (PKG-W8-1): verify-manifest --json (no args) JSON has \"ok\":false");

    /* 3c. verify-manifest <store> --json with missing manifest file arg -> non-zero + valid JSON error */
    rc = -1;
    const char *missing_file_argv[] = {
        KIRA_PKG_BIN, "verify-manifest", vm_store, "--json", NULL
    };
    CHECK(run_command_capture_stdout(missing_file_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 3 (PKG-W8-1): verify-manifest <store> --json (missing file arg) exited non-zero");
    CHECK(is_valid_json_object(out),
          "Suite 3 (PKG-W8-1): verify-manifest <store> --json emitted valid JSON on stdout");
    CHECK(json_has_bool_field(out, "ok", false),
          "Suite 3 (PKG-W8-1): verify-manifest <store> --json JSON has \"ok\":false");
}

/* ----------------------------------------------------------------------
 * Suite 4: kira-pkg audit-store --store <tmp_store> --json (clean & tampered)
 * ---------------------------------------------------------------------- */
static void test_suite4_pkg_audit_store(const char *tmpdir,
                                        char *out,
                                        size_t out_cap) {
    char empty_store[PATH_MAX];
    char keys_dir[PATH_MAX];
    char priv_key[PATH_MAX];
    char pub_key[PATH_MAX];
    char payload_path[PATH_MAX];
    char bundle_path[PATH_MAX];
    char pkg_store[PATH_MAX];
    char active_payload[PATH_MAX];

    static const char app_id[] = "w9.audit.store.app";
    static const char payload_data[] = "kira-wave9-audit-store-signed-payload-v1\n";

    bool paths_ok = join_path(empty_store, sizeof(empty_store), tmpdir, "empty_store") &&
                    join_path(keys_dir, sizeof(keys_dir), tmpdir, "pkg_keys") &&
                    join_path(priv_key, sizeof(priv_key), keys_dir, "kira.key") &&
                    join_path(pub_key, sizeof(pub_key), keys_dir, "kira.pub") &&
                    join_path(payload_path, sizeof(payload_path), tmpdir, "w9_payload.bin") &&
                    join_path(bundle_path, sizeof(bundle_path), tmpdir, "w9_app.kira") &&
                    join_path(pkg_store, sizeof(pkg_store), tmpdir, "pkg_store");
    if (paths_ok) {
        int n = snprintf(active_payload, sizeof(active_payload),
                         "%s/active/%s/payload.bin", pkg_store, app_id);
        paths_ok = (n > 0 && (size_t)n < sizeof(active_payload));
    }

    CHECK(paths_ok, "Suite 4 (audit-store): constructed fixture paths");
    if (!paths_ok) {
        return;
    }

    /* 4a. Clean empty store: exits 0, "ok":true, "failed":0 */
    CHECK(mkdir(empty_store, 0755) == 0 && chmod(empty_store, 0755) == 0,
          "Suite 4 (audit-store): created clean empty store");

    int rc = -1;
    const char *audit_empty_argv[] = {
        KIRA_PKG_BIN, "audit-store", "--store", empty_store, "--json", NULL
    };
    CHECK(run_command_capture_stdout(audit_empty_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 4 (audit-store): clean empty store exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 4 (audit-store): clean empty store emitted valid JSON");
    CHECK(json_has_bool_field(out, "ok", true),
          "Suite 4 (audit-store): clean empty store JSON has \"ok\":true");

    long long failed_count = -1;
    CHECK(json_get_int_field(out, "failed", &failed_count) && failed_count == 0,
          "Suite 4 (audit-store): clean empty store JSON has \"failed\":0");

    /* 4b. Clean store with signed/installed package: exits 0, "ok":true, "failed":0 */
    rc = -1;
    const char *keygen_argv[] = { KIRA_PKG_BIN, "keygen", keys_dir, NULL };
    CHECK(run_command_capture_stdout(keygen_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 4 (audit-store): keygen exited 0");

    CHECK(write_bytes_file(payload_path, payload_data, sizeof(payload_data) - 1U),
          "Suite 4 (audit-store): wrote payload fixture");

    rc = -1;
    const char *pack_argv[] = {
        KIRA_PKG_BIN, "pack", "--key", priv_key,
        app_id, payload_path, bundle_path, NULL
    };
    CHECK(run_command_capture_stdout(pack_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 4 (audit-store): pack signed bundle exited 0");

    rc = -1;
    const char *install_argv[] = {
        KIRA_PKG_BIN, "install", bundle_path, pkg_store, "--pubkey", pub_key, NULL
    };
    CHECK(run_command_capture_stdout(install_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 4 (audit-store): install signed bundle exited 0");
    CHECK(chmod(pkg_store, 0755) == 0,
          "Suite 4 (audit-store): ensured clean 0755 permissions on pkg_store");

    rc = -1;
    const char *audit_pkg_argv[] = {
        KIRA_PKG_BIN, "audit-store", "--store", pkg_store, "--json", NULL
    };
    CHECK(run_command_capture_stdout(audit_pkg_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 4 (audit-store): clean populated store exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 4 (audit-store): clean populated store emitted valid JSON");
    CHECK(json_has_bool_field(out, "ok", true),
          "Suite 4 (audit-store): clean populated store JSON has \"ok\":true");

    failed_count = -1;
    CHECK(json_get_int_field(out, "failed", &failed_count) && failed_count == 0,
          "Suite 4 (audit-store): clean populated store JSON has \"failed\":0");

    /* 4c. Tampered store (world-writable chmod 0777): exits non-zero, "ok":false */
    CHECK(chmod(pkg_store, 0777) == 0,
          "Suite 4 (audit-store): set world-writable mode 0777 on pkg_store");

    rc = -1;
    CHECK(run_command_capture_stdout(audit_pkg_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 4 (audit-store): world-writable store exited non-zero");
    CHECK(is_valid_json_object(out),
          "Suite 4 (audit-store): world-writable store emitted valid JSON");
    CHECK(json_has_bool_field(out, "ok", false),
          "Suite 4 (audit-store): world-writable store JSON has \"ok\":false");

    /* Restore safe permissions before payload tamper test and cleanup */
    CHECK(chmod(pkg_store, 0755) == 0,
          "Suite 4 (audit-store): restored 0755 permissions on pkg_store");

    /* 4d. Tampered store (corrupted/truncated installed payload.bin): exits non-zero, "ok":false */
    CHECK(write_bytes_file(active_payload, "", 0U),
          "Suite 4 (audit-store): tampered installed active payload.bin");

    rc = -1;
    CHECK(run_command_capture_stdout(audit_pkg_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 4 (audit-store): tampered payload store exited non-zero");
    CHECK(is_valid_json_object(out),
          "Suite 4 (audit-store): tampered payload store emitted valid JSON");
    CHECK(json_has_bool_field(out, "ok", false),
          "Suite 4 (audit-store): tampered payload store JSON has \"ok\":false");
}

int main(void) {
    (void)unsetenv("BASH_ENV");
    signal(SIGPIPE, SIG_IGN);

    CHECK(access(KIRA_INIT_BIN, X_OK) == 0, "binary ./build/kira-init is executable");
    CHECK(access(KIRA_CTL_BIN,  X_OK) == 0, "binary ./build/kira-ctl is executable");
    CHECK(access(KIRA_PKG_BIN,  X_OK) == 0, "binary ./build/kira-pkg is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave9_audit_info_store (required ./build/* binaries missing)\n");
        return 1;
    }

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        fprintf(stderr, "FAIL: getcwd() failed: %s\n", strerror(errno));
        return 1;
    }

    char tmpdir[PATH_MAX];
    int n = snprintf(tmpdir, sizeof(tmpdir), "%s/build/kira_t1w9_XXXXXX", cwd);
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

    test_suite1_binary_selftests(out, CMD_OUT_CAP);
    test_suite2_ctl_flags_and_service_names(out, CMD_OUT_CAP);
    test_suite3_pkg_verify_manifest_json_errors(tmpdir, out, CMD_OUT_CAP);
    test_suite4_pkg_audit_store(tmpdir, out, CMD_OUT_CAP);

    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory getcwd()/build/kira_t1w9_XXXXXX");

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave9_audit_info_store (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave9_audit_info_store (4/4 suites, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
