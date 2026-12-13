/*
 * test_team1_wave7_lifecycle_manifest.c — KiraOS v0.1.0-alpha Team 1 Wave 7
 * Supervisor Service Lifecycle, Package Manifest Verification, & HTTP /api/version
 * End-to-End Integration Test
 *
 * Validates all 3 Team 1 Wave 7 end-to-end suites using live ./build/ binaries
 * and an isolated temporary directory under getcwd()/build/kira_t1w7_XXXXXX
 * (cleanly removed on exit with zero stray daemons):
 *   Suite 1: kira-init --supervise <init_sock> --spawn-ai <ai_sock> +
 *            kira-ctl service-stop / services (stopped, not auto-restarted) /
 *            service-start / ai <ai_sock> "JSON:status"
 *   Suite 2: kira-pkg keygen -> pack -> install -> export-manifest --json ->
 *            verify-manifest --json (ok:true, mismatches:0) -> tamper active
 *            payload.bin -> verify-manifest --json (non-zero, ok:false, mismatches:1)
 *   Suite 3: kira-ctl serve-http <port> --init-sock <init_sock> +
 *            GET /api/version with Host: 127.0.0.1:<port> -> HTTP/1.1 200
 *            with JSON containing "version":"0.1.0-alpha" and "/api/version"
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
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
#define POLL_INTERVAL_MS     20L
#define SOCK_IO_TIMEOUT_SEC  3
#define CMD_OUT_CAP          65536U
#define HTTP_RESP_CAP        65536U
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

static bool flip_first_byte_in_file(const char *path) {
    FILE *fp = fopen(path, "r+b");
    if (!fp) {
        return false;
    }
    unsigned char byte = 0U;
    if (fread(&byte, 1U, 1U, fp) != 1U) {
        (void)fclose(fp);
        return false;
    }
    byte ^= 0xFFU;
    if (fseek(fp, 0L, SEEK_SET) != 0) {
        (void)fclose(fp);
        return false;
    }
    bool ok = (fwrite(&byte, 1U, 1U, fp) == 1U);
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

/*
 * Checks whether the service entry with "name":"<svc_name>" inside a supervisor
 * services JSON payload currently has "state":"<expected_state>".
 */
static bool json_service_has_state(const char *json,
                                   const char *svc_name,
                                   const char *expected_state) {
    if (!json || !svc_name || !expected_state) {
        return false;
    }
    char name_pat[128];
    int nn = snprintf(name_pat, sizeof(name_pat), "\"name\":\"%s\"", svc_name);
    if (nn <= 0 || (size_t)nn >= sizeof(name_pat)) {
        return false;
    }
    const char *entry = strstr(json, name_pat);
    if (!entry) {
        return false;
    }
    const char *end = strchr(entry, '}');
    if (!end) {
        return false;
    }
    size_t seg_len = (size_t)(end - entry);
    char seg[512];
    if (seg_len >= sizeof(seg)) {
        seg_len = sizeof(seg) - 1U;
    }
    memcpy(seg, entry, seg_len);
    seg[seg_len] = '\0';

    char state_buf[64];
    if (!json_get_string_field(seg, "status", state_buf, sizeof(state_buf)) &&
        !json_get_string_field(seg, "state", state_buf, sizeof(state_buf))) {
        return false;
    }
    return strcmp(state_buf, expected_state) == 0;
}

/* ----------------------------------------------------------------------
 * HTTP loopback client helpers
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

static int connect_loopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = SOCK_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool parse_content_length(const char *headers, size_t hdr_len, size_t *out_len) {
    static const char key[] = "content-length:";
    size_t klen = sizeof(key) - 1U;
    for (size_t i = 0U; i + klen < hdr_len; i++) {
        if (i > 0U && headers[i - 1U] != '\n') {
            continue;
        }
        bool match = true;
        for (size_t j = 0U; j < klen; j++) {
            if (tolower((unsigned char)headers[i + j]) != (int)key[j]) {
                match = false;
                break;
            }
        }
        if (!match) {
            continue;
        }
        const char *p = headers + i + klen;
        const char *end = headers + hdr_len;
        while (p < end && (*p == ' ' || *p == '\t')) {
            p++;
        }
        if (p >= end || !isdigit((unsigned char)*p)) {
            return false;
        }
        size_t val = 0U;
        while (p < end && isdigit((unsigned char)*p)) {
            val = val * 10U + (size_t)(*p - '0');
            p++;
        }
        *out_len = val;
        return true;
    }
    return false;
}

static bool http_send_raw(uint16_t port,
                          const char *req,
                          size_t req_len,
                          char *out_buf,
                          size_t out_cap,
                          size_t *out_len) {
    if (!req || !out_buf || out_cap == 0U) {
        return false;
    }
    out_buf[0] = '\0';
    if (out_len) {
        *out_len = 0U;
    }

    int fd = connect_loopback(port);
    if (fd < 0) {
        return false;
    }
    if (!send_all(fd, req, req_len)) {
        close(fd);
        return false;
    }

    size_t total = 0U;
    bool headers_done = false;
    bool has_content_len = false;
    size_t body_offset = 0U;
    size_t expected_body_len = 0U;

    while (total + 1U < out_cap) {
        ssize_t n = recv(fd, out_buf + total, out_cap - 1U - total, 0);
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
        out_buf[total] = '\0';

        if (!headers_done) {
            const char *sep = strstr(out_buf, "\r\n\r\n");
            size_t sep_len = 4U;
            if (!sep) {
                sep = strstr(out_buf, "\n\n");
                sep_len = 2U;
            }
            if (sep) {
                headers_done = true;
                size_t hdr_len = (size_t)(sep - out_buf);
                body_offset = hdr_len + sep_len;
                has_content_len = parse_content_length(out_buf, hdr_len, &expected_body_len);
            }
        }

        if (headers_done && has_content_len && total >= body_offset + expected_body_len) {
            break;
        }
    }

    close(fd);
    out_buf[total] = '\0';
    if (out_len) {
        *out_len = total;
    }
    return total > 0U;
}

static bool extract_status_line(const char *resp, char *status_line, size_t status_cap) {
    if (!resp || !status_line || status_cap == 0U) {
        return false;
    }
    const char *eol = strstr(resp, "\r\n");
    if (!eol) {
        eol = strchr(resp, '\n');
    }
    if (!eol) {
        return false;
    }
    size_t slen = (size_t)(eol - resp);
    if (slen >= status_cap) {
        slen = status_cap - 1U;
    }
    memcpy(status_line, resp, slen);
    status_line[slen] = '\0';
    return true;
}

static const char *extract_http_body(const char *resp) {
    if (!resp) {
        return NULL;
    }
    const char *sep = strstr(resp, "\r\n\r\n");
    if (sep) {
        return sep + 4;
    }
    sep = strstr(resp, "\n\n");
    if (sep) {
        return sep + 2;
    }
    return NULL;
}

static bool wait_for_http_ready(pid_t child_pid, uint16_t port, bool *died_early) {
    if (died_early) {
        *died_early = false;
    }
    long long deadline = monotonic_ms() + STARTUP_WAIT_MS;
    while (monotonic_ms() <= deadline) {
        int st = 0;
        pid_t w = waitpid(child_pid, &st, WNOHANG);
        if (w == child_pid) {
            if (died_early) {
                *died_early = true;
            }
            return false;
        }
        int fd = connect_loopback(port);
        if (fd >= 0) {
            close(fd);
            return true;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    return false;
}

/* ----------------------------------------------------------------------
 * Suite 1: Supervisor service-stop & service-start lifecycle
 * ---------------------------------------------------------------------- */
static void test_suite1_supervisor_service_lifecycle(const char *tmpdir,
                                                     char *out,
                                                     size_t out_cap) {
    char init_sock[108];
    char ai_sock[108];
    bool paths_ok = join_path(init_sock, sizeof(init_sock), tmpdir, "init.sock") &&
                    join_path(ai_sock, sizeof(ai_sock), tmpdir, "ai.sock") &&
                    strlen(init_sock) < sizeof(((struct sockaddr_un *)0)->sun_path) &&
                    strlen(ai_sock) < sizeof(((struct sockaddr_un *)0)->sun_path);
    CHECK(paths_ok, "Suite 1 (supervisor): formatted AF_UNIX socket paths within sun_path limit");
    if (!paths_ok) {
        return;
    }
    (void)unlink(init_sock);
    (void)unlink(ai_sock);

    pid_t sup_pid = fork();
    CHECK(sup_pid >= 0, "Suite 1 (supervisor): fork() for kira-init --supervise --spawn-ai succeeded");
    if (sup_pid < 0) {
        return;
    }

    if (sup_pid == 0) {
        redirect_stdio_devnull();
        char *const argv[] = {
            (char *)KIRA_INIT_BIN,
            (char *)"--supervise",
            init_sock,
            (char *)"--spawn-ai",
            ai_sock,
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
        if (is_unix_socket_present(init_sock) && is_unix_socket_present(ai_sock)) {
            int svc_rc = -1;
            const char *svc_argv[] = { KIRA_CTL_BIN, "services", init_sock, NULL };
            if (run_command_capture_stdout(svc_argv, out, out_cap, &svc_rc) == 0 &&
                svc_rc == 0 &&
                is_valid_json_object(out) &&
                json_service_has_state(out, "kira-ai-daemon", "running")) {
                ready = true;
                break;
            }
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    CHECK(!sup_exited_early && ready,
          "Suite 1 (supervisor): kira-init --supervise --spawn-ai started and kira-ai-daemon is running");

    if (!sup_exited_early && ready) {
        /* 1a. Stop kira-ai-daemon via kira-ctl service-stop */
        int stop_rc = -1;
        const char *stop_argv[] = {
            KIRA_CTL_BIN, "service-stop", init_sock, "kira-ai-daemon", NULL
        };
        CHECK(run_command_capture_stdout(stop_argv, out, out_cap, &stop_rc) == 0 && stop_rc == 0,
              "Suite 1 (supervisor): kira-ctl service-stop kira-ai-daemon exited 0");
        CHECK(is_valid_json_object(out),
              "Suite 1 (supervisor): service-stop emitted valid JSON");
        CHECK(json_has_bool_field(out, "ok", true),
              "Suite 1 (supervisor): service-stop JSON contains \"ok\":true");

        /* 1b. Sleep 200ms and verify kira-ai-daemon stays stopped (NOT auto-restarted) */
        sleep_ms(200L);

        int svc_rc = -1;
        const char *svc_argv[] = { KIRA_CTL_BIN, "services", init_sock, NULL };
        CHECK(run_command_capture_stdout(svc_argv, out, out_cap, &svc_rc) == 0 && svc_rc == 0,
              "Suite 1 (supervisor): kira-ctl services exited 0 after service-stop");
        CHECK(is_valid_json_object(out),
              "Suite 1 (supervisor): services response is valid JSON after service-stop");
        CHECK(json_service_has_state(out, "kira-ai-daemon", "stopped"),
              "Suite 1 (supervisor): kira-ai-daemon remains \"stopped\" after 200ms (not auto-restarted)");

        /* 1c. Start kira-ai-daemon via kira-ctl service-start */
        int start_rc = -1;
        const char *start_argv[] = {
            KIRA_CTL_BIN, "service-start", init_sock, "kira-ai-daemon", NULL
        };
        CHECK(run_command_capture_stdout(start_argv, out, out_cap, &start_rc) == 0 && start_rc == 0,
              "Suite 1 (supervisor): kira-ctl service-start kira-ai-daemon exited 0");
        CHECK(is_valid_json_object(out),
              "Suite 1 (supervisor): service-start emitted valid JSON");
        CHECK(json_has_bool_field(out, "ok", true),
              "Suite 1 (supervisor): service-start JSON contains \"ok\":true");

        /* 1d. Wait briefly for kira-ai-daemon socket and verify JSON:status returns valid JSON */
        bool ai_ok = false;
        long long ai_deadline = monotonic_ms() + STARTUP_WAIT_MS;
        while (monotonic_ms() <= ai_deadline) {
            if (is_unix_socket_present(ai_sock)) {
                int ai_rc = -1;
                const char *ai_argv[] = {
                    KIRA_CTL_BIN, "ai", ai_sock, "JSON:status", NULL
                };
                if (run_command_capture_stdout(ai_argv, out, out_cap, &ai_rc) == 0 &&
                    ai_rc == 0 &&
                    is_valid_json_object(out)) {
                    ai_ok = true;
                    break;
                }
            }
            sleep_ms(POLL_INTERVAL_MS);
        }
        CHECK(ai_ok,
              "Suite 1 (supervisor): kira-ctl ai <ai_sock> \"JSON:status\" returned valid JSON after service-start");
    }

    /* Cleanly SIGTERM and reap kira-init */
    if (!sup_exited_early) {
        (void)kill(sup_pid, SIGTERM);
        int sup_status = 0;
        bool sup_reaped = reap_child_with_timeout(sup_pid, SHUTDOWN_WAIT_MS, &sup_status);
        if (!sup_reaped) {
            force_kill_and_reap(sup_pid);
            CHECK(false, "Suite 1 (supervisor): kira-init exited cleanly on SIGTERM");
        } else {
            bool clean_exit = (WIFEXITED(sup_status) && WEXITSTATUS(sup_status) == 0) ||
                              (WIFSIGNALED(sup_status) && WTERMSIG(sup_status) == SIGTERM);
            CHECK(clean_exit, "Suite 1 (supervisor): kira-init exited cleanly on SIGTERM");
        }
    }

    (void)unlink(init_sock);
    (void)unlink(ai_sock);
}

/* ----------------------------------------------------------------------
 * Suite 2: kira-pkg export-manifest + verify-manifest tamper detection
 * ---------------------------------------------------------------------- */
static void test_suite2_pkg_verify_manifest(const char *tmpdir,
                                            char *out,
                                            size_t out_cap) {
    char keys_dir[PATH_MAX];
    char priv_key[PATH_MAX];
    char pub_key[PATH_MAX];
    char payload_path[PATH_MAX];
    char bundle_path[PATH_MAX];
    char store_dir[PATH_MAX];
    char manifest_path[PATH_MAX];
    char active_dir[PATH_MAX];
    char active_app_dir[PATH_MAX];
    char active_payload[PATH_MAX];

    static const char app_id[] = "w7.manifest.app";
    static const char payload[] = "kira-wave7-manifest-integrity-payload-v1\n";

    bool paths_ok = join_path(keys_dir, sizeof(keys_dir), tmpdir, "pkg_keys") &&
                    join_path(priv_key, sizeof(priv_key), keys_dir, "kira.key") &&
                    join_path(pub_key, sizeof(pub_key), keys_dir, "kira.pub") &&
                    join_path(payload_path, sizeof(payload_path), tmpdir, "w7_payload.bin") &&
                    join_path(bundle_path, sizeof(bundle_path), tmpdir, "w7_app.kira") &&
                    join_path(store_dir, sizeof(store_dir), tmpdir, "pkg_store") &&
                    join_path(manifest_path, sizeof(manifest_path), tmpdir, "manifest.json") &&
                    join_path(active_dir, sizeof(active_dir), store_dir, "active") &&
                    join_path(active_app_dir, sizeof(active_app_dir), active_dir, app_id) &&
                    join_path(active_payload, sizeof(active_payload), active_app_dir, "payload.bin");

    CHECK(paths_ok, "Suite 2 (kira-pkg): constructed keygen, bundle, store, and manifest paths");
    if (!paths_ok) {
        return;
    }

    /* 2a. keygen -> pack -> install */
    int rc = -1;
    const char *keygen_argv[] = { KIRA_PKG_BIN, "keygen", keys_dir, NULL };
    CHECK(run_command_capture_stdout(keygen_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): keygen exited 0");

    CHECK(write_bytes_file(payload_path, payload, sizeof(payload) - 1U),
          "Suite 2 (kira-pkg): wrote payload fixture");

    rc = -1;
    const char *pack_argv[] = {
        KIRA_PKG_BIN, "pack", "--key", priv_key,
        app_id, payload_path, bundle_path, NULL
    };
    CHECK(run_command_capture_stdout(pack_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): pack .kira v2 bundle exited 0");

    rc = -1;
    const char *install_argv[] = {
        KIRA_PKG_BIN, "install", bundle_path, store_dir, "--pubkey", pub_key, NULL
    };
    CHECK(run_command_capture_stdout(install_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): install bundle into store exited 0");

    /* 2b. export-manifest <store> --json -> write to manifest.json */
    rc = -1;
    const char *export_argv[] = {
        KIRA_PKG_BIN, "export-manifest", store_dir, "--json", NULL
    };
    CHECK(run_command_capture_stdout(export_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): export-manifest <store> --json exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 2 (kira-pkg): export-manifest --json emitted valid JSON");
    CHECK(write_bytes_file(manifest_path, out, strlen(out)),
          "Suite 2 (kira-pkg): wrote exported manifest to manifest.json");

    /* 2c. verify-manifest <store> <manifest.json> --json (clean store) */
    rc = -1;
    const char *verify_argv[] = {
        KIRA_PKG_BIN, "verify-manifest", store_dir, manifest_path, "--json", NULL
    };
    CHECK(run_command_capture_stdout(verify_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Suite 2 (kira-pkg): verify-manifest on clean store exited 0");
    CHECK(is_valid_json_object(out),
          "Suite 2 (kira-pkg): clean verify-manifest emitted valid JSON");
    CHECK(json_has_bool_field(out, "ok", true),
          "Suite 2 (kira-pkg): clean verify-manifest JSON contains \"ok\":true");

    long long mismatches = -1;
    CHECK(json_get_int_field(out, "mismatches", &mismatches) && mismatches == 0,
          "Suite 2 (kira-pkg): clean verify-manifest JSON contains \"mismatches\":0");

    /* 2d. Tamper a byte in active payload.bin and re-verify */
    CHECK(flip_first_byte_in_file(active_payload),
          "Suite 2 (kira-pkg): flipped 1 byte in active payload.bin");

    rc = -1;
    CHECK(run_command_capture_stdout(verify_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Suite 2 (kira-pkg): verify-manifest on tampered store exited non-zero");
    CHECK(is_valid_json_object(out),
          "Suite 2 (kira-pkg): tampered verify-manifest emitted valid JSON");
    CHECK(json_has_bool_field(out, "ok", false),
          "Suite 2 (kira-pkg): tampered verify-manifest JSON contains \"ok\":false");

    mismatches = -1;
    CHECK(json_get_int_field(out, "mismatches", &mismatches) && mismatches == 1,
          "Suite 2 (kira-pkg): tampered verify-manifest JSON contains \"mismatches\":1");
}

/* ----------------------------------------------------------------------
 * Suite 3: kira-ctl serve-http /api/version endpoint
 * ---------------------------------------------------------------------- */
static void test_suite3_http_api_version(const char *tmpdir) {
    char init_sock[108];
    bool path_ok = join_path(init_sock, sizeof(init_sock), tmpdir, "http_init.sock") &&
                   strlen(init_sock) < sizeof(((struct sockaddr_un *)0)->sun_path);
    CHECK(path_ok, "Suite 3 (HTTP /api/version): formatted --init-sock path");
    if (!path_ok) {
        return;
    }

    uint16_t port = (uint16_t)(19300 + (getpid() % 400));
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    pid_t http_pid = fork();
    CHECK(http_pid >= 0, "Suite 3 (HTTP /api/version): fork() for serve-http succeeded");
    if (http_pid < 0) {
        return;
    }

    if (http_pid == 0) {
        redirect_stdio_devnull();
        char *const argv[] = {
            (char *)KIRA_CTL_BIN,
            (char *)"serve-http",
            port_str,
            (char *)"--init-sock",
            init_sock,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    bool http_died_early = false;
    bool http_ready = wait_for_http_ready(http_pid, port, &http_died_early);
    CHECK(!http_died_early && http_ready,
          "Suite 3 (HTTP /api/version): kira-ctl serve-http <port> --init-sock <sock> ready");

    char *resp = (char *)calloc(1U, HTTP_RESP_CAP);
    CHECK(resp != NULL, "Suite 3 (HTTP /api/version): allocated HTTP response buffer");

    if (http_ready && resp != NULL) {
        char req[256];
        int req_len = snprintf(req, sizeof(req),
                               "GET /api/version HTTP/1.1\r\n"
                               "Host: 127.0.0.1:%u\r\n"
                               "Connection: close\r\n"
                               "\r\n",
                               (unsigned)port);
        if (req_len > 0 && (size_t)req_len < sizeof(req)) {
            size_t resp_len = 0U;
            char status_line[256];
            bool io_ok = http_send_raw(port, req, (size_t)req_len,
                                       resp, HTTP_RESP_CAP, &resp_len);
            bool status_ok = io_ok &&
                             extract_status_line(resp, status_line, sizeof(status_line));
            CHECK(status_ok &&
                  strncmp(status_line, "HTTP/1.1 200", 12U) == 0,
                  "Suite 3 (HTTP /api/version): GET /api/version returned HTTP/1.1 200");

            const char *body = extract_http_body(resp);
            CHECK(body != NULL && is_valid_json_object(body),
                  "Suite 3 (HTTP /api/version): /api/version response body is valid JSON");

            if (body != NULL) {
                char ver_buf[64];
                CHECK(json_get_string_field(body, "version", ver_buf, sizeof(ver_buf)) &&
                      strcmp(ver_buf, "0.1.0-alpha") == 0,
                      "Suite 3 (HTTP /api/version): JSON contains \"version\":\"0.1.0-alpha\"");
                CHECK(strstr(body, "\"/api/version\"") != NULL,
                      "Suite 3 (HTTP /api/version): JSON contains \"/api/version\"");
            }
        } else {
            CHECK(false, "Suite 3 (HTTP /api/version): formatted GET /api/version request");
        }
    }

    free(resp);

    if (!http_died_early) {
        (void)kill(http_pid, SIGTERM);
        int http_status = 0;
        bool http_reaped = reap_child_with_timeout(http_pid, SHUTDOWN_WAIT_MS, &http_status);
        if (!http_reaped) {
            force_kill_and_reap(http_pid);
            CHECK(false, "Suite 3 (HTTP /api/version): serve-http exited cleanly on SIGTERM");
        } else {
            bool clean_exit = (WIFEXITED(http_status) && WEXITSTATUS(http_status) == 0) ||
                              (WIFSIGNALED(http_status) && WTERMSIG(http_status) == SIGTERM);
            CHECK(clean_exit, "Suite 3 (HTTP /api/version): serve-http exited cleanly on SIGTERM");
        }
    }
}

int main(void) {
    (void)unsetenv("BASH_ENV");
    signal(SIGPIPE, SIG_IGN);

    CHECK(access(KIRA_INIT_BIN, X_OK) == 0, "binary ./build/kira-init is executable");
    CHECK(access(KIRA_CTL_BIN,  X_OK) == 0, "binary ./build/kira-ctl is executable");
    CHECK(access(KIRA_PKG_BIN,  X_OK) == 0, "binary ./build/kira-pkg is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave7_lifecycle_manifest (required ./build/* binaries missing)\n");
        return 1;
    }

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        fprintf(stderr, "FAIL: getcwd() failed: %s\n", strerror(errno));
        return 1;
    }

    char tmpdir[PATH_MAX];
    int n = snprintf(tmpdir, sizeof(tmpdir), "%s/build/kira_t1w7_XXXXXX", cwd);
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

    test_suite1_supervisor_service_lifecycle(tmpdir, out, CMD_OUT_CAP);
    test_suite2_pkg_verify_manifest(tmpdir, out, CMD_OUT_CAP);
    test_suite3_http_api_version(tmpdir);

    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory getcwd()/build/kira_t1w7_XXXXXX");

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave7_lifecycle_manifest (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave7_lifecycle_manifest (3/3 suites, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
