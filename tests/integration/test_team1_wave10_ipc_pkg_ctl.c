/*
 * test_team1_wave10_ipc_pkg_ctl.c — KiraOS v0.1.0-alpha Team 1 Wave 10
 * IPC Truncation Detection, Supervisor Uptime/Error Normalization,
 * CLI HTTP Header Hardening, and Package Keystore Listing Integration Test
 *
 * Validates all 4 Team 1 Wave 10 end-to-end & security suites using live
 * ./build/ binaries, direct AF_UNIX kira_ipc_request() socket verification,
 * and an isolated temporary directory under getcwd()/build/kira_t1w10_XXXXXX
 * (cleanly removed on exit with zero stray daemons or temporary files):
 *   Suite 1: kira-init --selftest exits 0 and passes uptime IPC + normalized
 *            "service_not_found" checks
 *   Suite 2: kira-ctl --selftest exits 0 and passes RFC 9112 §5.1 malformed
 *            header rejection checks
 *   Suite 3: kira-pkg list-keys --store <tmp> --json on a fresh keygen store
 *            returns valid JSON with "ok":true, "count":1, 64-hex "sha256",
 *            and never exposes .key private material
 *   Suite 4: kira_ipc_request() truncation detection on a local AF_UNIX socket:
 *            128-byte reply into a 32-byte buffer returns -5 (errno == EMSGSIZE)
 *            instead of silently returning 0, while a smaller reply succeeds (0)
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * scripts/kira-qa-suite.sh compiles tests/test_team1_*.c standalone without
 * linking src/kira_ipc.c; include ../../src/common/kira_ipc.c directly so make qa builds
 * and links Suite 4 cleanly with -std=c11 -O2 -Wall -Wextra -Werror -Iinclude.
 */
#include "../../src/common/kira_ipc.c"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_INIT_BIN        "./build/kira-init"
#define KIRA_CTL_BIN         "./build/kira-ctl"
#define KIRA_PKG_BIN         "./build/kira-pkg"

#define CMD_TIMEOUT_MS       10000LL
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

static bool read_file_bytes(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || cap == 0U || !out_len) {
        return false;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return false;
    }
    size_t n = fread(buf, 1U, cap, fp);
    bool ok = (ferror(fp) == 0);
    if (fclose(fp) != 0) {
        ok = false;
    }
    if (ok) {
        *out_len = n;
    }
    return ok;
}

static void bytes_to_hex(const uint8_t *src, size_t len, char *dst, bool upper) {
    static const char lower_hex[] = "0123456789abcdef";
    static const char upper_hex[] = "0123456789ABCDEF";
    const char *lut = upper ? upper_hex : lower_hex;
    for (size_t i = 0U; i < len; i++) {
        dst[i * 2U] = lut[(src[i] >> 4) & 0x0FU];
        dst[i * 2U + 1U] = lut[src[i] & 0x0FU];
    }
    dst[len * 2U] = '\0';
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

static bool json_extract_string_field(const char *json,
                                      const char *key,
                                      char *dst,
                                      size_t cap) {
    if (!json || !key || !dst || cap == 0U) {
        return false;
    }
    const char *val = json_find_field_value(json, key);
    if (!val || *val != '"') {
        return false;
    }
    val++;
    size_t len = 0U;
    while (*val != '\0' && *val != '"') {
        if (*val == '\\') {
            return false;
        }
        if (len + 1U >= cap) {
            return false;
        }
        dst[len++] = *val++;
    }
    if (*val != '"') {
        return false;
    }
    dst[len] = '\0';
    return true;
}

static bool is_hex_string_len(const char *s, size_t expected_len) {
    if (!s || strlen(s) != expected_len) {
        return false;
    }
    for (size_t i = 0U; i < expected_len; i++) {
        if (!isxdigit((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

/* ----------------------------------------------------------------------
 * Suite 1: kira-init --selftest (uptime IPC + normalized service_not_found)
 * ---------------------------------------------------------------------- */
static void test_suite1_init_selftest(char *out, size_t out_cap) {
    int rc = -1;
    const char *init_selftest_argv[] = { KIRA_INIT_BIN, "--selftest", NULL };
    CHECK(run_command_capture_stdout(init_selftest_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 1 (kira-init): kira-init --selftest exited 0 (uptime IPC & normalized service_not_found)");
    CHECK(strstr(out, "PASS") != NULL,
          "Suite 1 (kira-init): kira-init --selftest reported PASS");
    CHECK(strstr(out, "FAIL") == NULL,
          "Suite 1 (kira-init): kira-init --selftest reported zero FAIL entries");
}

/* ----------------------------------------------------------------------
 * Suite 2: kira-ctl --selftest (RFC 9112 §5.1 malformed header rejection)
 * ---------------------------------------------------------------------- */
static void test_suite2_ctl_selftest(char *out, size_t out_cap) {
    int rc = -1;
    const char *ctl_selftest_argv[] = { KIRA_CTL_BIN, "--selftest", NULL };
    CHECK(run_command_capture_stdout(ctl_selftest_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-ctl): kira-ctl --selftest exited 0 (RFC 9112 §5.1 malformed header rejection)");
    CHECK(strstr(out, "PASS") != NULL,
          "Suite 2 (kira-ctl): kira-ctl --selftest reported PASS");
    CHECK(strstr(out, "FAIL") == NULL,
          "Suite 2 (kira-ctl): kira-ctl --selftest reported zero FAIL entries");
}

/* ----------------------------------------------------------------------
 * Suite 3: kira-pkg list-keys --store <tmp> --json on a fresh keygen store
 * ---------------------------------------------------------------------- */
static void test_suite3_pkg_list_keys(const char *tmpdir,
                                      char *out,
                                      size_t out_cap) {
    char key_store[PATH_MAX];
    char keys_subdir[PATH_MAX];
    char priv_key[PATH_MAX];
    char pub_key[PATH_MAX];

    bool paths_ok = join_path(key_store, sizeof(key_store), tmpdir, "key_store") &&
                    join_path(keys_subdir, sizeof(keys_subdir), key_store, "keys") &&
                    join_path(priv_key, sizeof(priv_key), keys_subdir, "kira.key") &&
                    join_path(pub_key, sizeof(pub_key), keys_subdir, "kira.pub");
    CHECK(paths_ok, "Suite 3 (list-keys): constructed fresh keygen store fixture paths");
    if (!paths_ok) {
        return;
    }

    CHECK(mkdir(key_store, 0755) == 0 && chmod(key_store, 0755) == 0,
          "Suite 3 (list-keys): created fresh store root directory");

    int rc = -1;
    const char *keygen_argv[] = { KIRA_PKG_BIN, "keygen", keys_subdir, NULL };
    CHECK(run_command_capture_stdout(keygen_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 3 (list-keys): kira-pkg keygen populated <store>/keys");
    CHECK(access(priv_key, R_OK) == 0 && access(pub_key, R_OK) == 0,
          "Suite 3 (list-keys): kira.key and kira.pub exist in <store>/keys");

    uint8_t priv_bytes[64];
    size_t priv_len = 0U;
    bool read_priv_ok = read_file_bytes(priv_key, priv_bytes, sizeof(priv_bytes), &priv_len) &&
                        priv_len >= 16U;
    CHECK(read_priv_ok, "Suite 3 (list-keys): read generated kira.key private seed bytes");

    char priv_hex_lower[129];
    char priv_hex_upper[129];
    priv_hex_lower[0] = '\0';
    priv_hex_upper[0] = '\0';
    if (read_priv_ok) {
        bytes_to_hex(priv_bytes, priv_len, priv_hex_lower, false);
        bytes_to_hex(priv_bytes, priv_len, priv_hex_upper, true);
    }

    rc = -1;
    const char *list_keys_argv[] = {
        KIRA_PKG_BIN, "list-keys", "--store", key_store, "--json", NULL
    };
    CHECK(run_command_capture_stdout(list_keys_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 3 (list-keys): kira-pkg list-keys --store <tmp> --json exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 3 (list-keys): list-keys emitted valid RFC 8259 JSON object");
    CHECK(json_has_bool_field(out, "ok", true),
          "Suite 3 (list-keys): JSON contains \"ok\":true");

    long long key_count = -1;
    CHECK(json_get_int_field(out, "count", &key_count) && key_count == 1,
          "Suite 3 (list-keys): JSON contains \"count\":1");

    char sha256_hex[128];
    bool has_sha = json_extract_string_field(out, "sha256", sha256_hex, sizeof(sha256_hex));
    CHECK(has_sha && is_hex_string_len(sha256_hex, 64U),
          "Suite 3 (list-keys): JSON contains 64-hex-character \"sha256\" fingerprint");

    CHECK(strstr(out, ".key") == NULL,
          "Suite 3 (list-keys): JSON never exposes .key filenames or extensions");
    CHECK(strstr(out, "kira.key") == NULL,
          "Suite 3 (list-keys): JSON never exposes kira.key");
    if (read_priv_ok) {
        CHECK(strstr(out, priv_hex_lower) == NULL && strstr(out, priv_hex_upper) == NULL,
              "Suite 3 (list-keys): JSON never leaks private key hex material");
    }
}

/* ----------------------------------------------------------------------
 * Suite 4: kira_ipc_request() truncation detection (EMSGSIZE / -5)
 * ---------------------------------------------------------------------- */
static bool send_all_bytes(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0U;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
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

static void drain_client_request(int fd) {
    char scratch[128];
    for (;;) {
        ssize_t n = recv(fd, scratch, sizeof(scratch), 0);
        if (n > 0) {
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
}

static void test_suite4_ipc_truncation_detection(const char *tmpdir) {
    char sock_path[PATH_MAX];
    bool use_fallback_tmp = false;
    struct sockaddr_un probe_addr;
    size_t max_sun_path = sizeof(probe_addr.sun_path) - 1U;

    bool path_ok = join_path(sock_path, sizeof(sock_path), tmpdir, "ipc_trunc.sock");
    if (!path_ok || strlen(sock_path) >= max_sun_path) {
        int n = snprintf(sock_path, sizeof(sock_path),
                         "/tmp/kira_t1w10_ipc_%ld.sock", (long)getpid());
        path_ok = (n > 0 && (size_t)n < max_sun_path);
        use_fallback_tmp = true;
    }
    CHECK(path_ok, "Suite 4 (IPC truncation): constructed AF_UNIX test socket path");
    if (!path_ok) {
        return;
    }

    int srv_fd = kira_ipc_listen(sock_path);
    CHECK(srv_fd >= 0, "Suite 4 (IPC truncation): bound local AF_UNIX test socket");
    if (srv_fd < 0) {
        return;
    }

    static const char ok_reply[] = "{\"ok\":true}\n";
    pid_t pid = fork();
    CHECK(pid >= 0, "Suite 4 (IPC truncation): forked local AF_UNIX test responder");
    if (pid < 0) {
        close(srv_fd);
        (void)unlink(sock_path);
        return;
    }

    if (pid == 0) {
        char payload128[128];
        memset(payload128, 'A', sizeof(payload128));

        /* Connection 1: send 128 bytes to trigger truncation on 32-byte client buffer */
        int c1 = -1;
        do {
            c1 = accept(srv_fd, NULL, NULL);
        } while (c1 < 0 && errno == EINTR);
        if (c1 >= 0) {
            drain_client_request(c1);
            (void)send_all_bytes(c1, payload128, sizeof(payload128));
            close(c1);
        }

        /* Connection 2: send 12-byte normal reply that fits cleanly in 32-byte buffer */
        int c2 = -1;
        do {
            c2 = accept(srv_fd, NULL, NULL);
        } while (c2 < 0 && errno == EINTR);
        if (c2 >= 0) {
            drain_client_request(c2);
            (void)send_all_bytes(c2, ok_reply, sizeof(ok_reply) - 1U);
            close(c2);
        }

        close(srv_fd);
        _exit(0);
    }

    close(srv_fd);

    /* 4a. 128-byte reply into 32-byte buffer must return -5 with errno == EMSGSIZE */
    char small_buf[32];
    memset(small_buf, 0x5A, sizeof(small_buf));
    errno = 0;
    int trunc_rc = kira_ipc_request(sock_path, "ping\n", small_buf, sizeof(small_buf));
    int trunc_errno = errno;

    CHECK(trunc_rc == -5,
          "Suite 4 (IPC truncation): kira_ipc_request returned -5 instead of 0 on 128B->32B overflow");
    CHECK(trunc_errno == EMSGSIZE,
          "Suite 4 (IPC truncation): kira_ipc_request set errno == EMSGSIZE on truncation");
    CHECK(small_buf[sizeof(small_buf) - 1U] == '\0',
          "Suite 4 (IPC truncation): response buffer remained NUL-terminated on truncation");

    /* 4b. Normal 12-byte reply into 32-byte buffer must succeed with rc == 0 */
    char ok_buf[32];
    memset(ok_buf, 0, sizeof(ok_buf));
    errno = 0;
    int ok_rc = kira_ipc_request(sock_path, "ping\n", ok_buf, sizeof(ok_buf));

    CHECK(ok_rc == 0,
          "Suite 4 (IPC truncation): kira_ipc_request returned 0 for non-truncated 12B->32B reply");
    CHECK(strcmp(ok_buf, ok_reply) == 0,
          "Suite 4 (IPC truncation): non-truncated reply matched server payload verbatim");

    /* Reap child responder with bounded timeout */
    int status = 0;
    bool reaped = false;
    long long deadline = monotonic_ms() + CMD_TIMEOUT_MS;
    while (!reaped) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid || (w < 0 && errno != EINTR)) {
            reaped = true;
            break;
        }
        if (monotonic_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
                /* wait */
            }
            reaped = true;
            break;
        }
        sleep_ms(10);
    }

    CHECK(reaped && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "Suite 4 (IPC truncation): AF_UNIX test responder exited cleanly");

    int unlink_rc = unlink(sock_path);
    if (use_fallback_tmp) {
        CHECK(unlink_rc == 0 || errno == ENOENT,
              "Suite 4 (IPC truncation): removed fallback /tmp AF_UNIX test socket");
    } else {
        CHECK(unlink_rc == 0 || errno == ENOENT,
              "Suite 4 (IPC truncation): removed AF_UNIX test socket");
    }
}

int main(void) {
    (void)unsetenv("BASH_ENV");
    signal(SIGPIPE, SIG_IGN);

    CHECK(access(KIRA_INIT_BIN, X_OK) == 0, "binary ./build/kira-init is executable");
    CHECK(access(KIRA_CTL_BIN,  X_OK) == 0, "binary ./build/kira-ctl is executable");
    CHECK(access(KIRA_PKG_BIN,  X_OK) == 0, "binary ./build/kira-pkg is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave10_ipc_pkg_ctl (required ./build/* binaries missing)\n");
        return 1;
    }

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        fprintf(stderr, "FAIL: getcwd() failed: %s\n", strerror(errno));
        return 1;
    }

    char tmpdir[PATH_MAX];
    int n = snprintf(tmpdir, sizeof(tmpdir), "%s/build/kira_t1w10_XXXXXX", cwd);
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

    test_suite1_init_selftest(out, CMD_OUT_CAP);
    test_suite2_ctl_selftest(out, CMD_OUT_CAP);
    test_suite3_pkg_list_keys(tmpdir, out, CMD_OUT_CAP);
    test_suite4_ipc_truncation_detection(tmpdir);

    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory getcwd()/build/kira_t1w10_XXXXXX");

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave10_ipc_pkg_ctl (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave10_ipc_pkg_ctl (4/4 suites, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
