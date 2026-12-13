/*
 * test_team4_wave2_adversarial.c — KiraOS v0.1.0-alpha Team 4 Wave 2
 *                                  Adversarial Protocol & Security Test Suite
 *
 * Standalone C11 end-to-end adversarial test against ./build/kira-ai,
 * ./build/kira-ctl, and ./build/kira-pkg relative to CWD (all temp dirs and
 * sockets isolated under /tmp and cleaned up on exit):
 *   Test 1 (kira-ai --daemon):
 *     - "JSON:tools"              -> valid JSON with "kira_status" & "kira_gguf_inspect"
 *     - "JSON:gaming"             -> valid JSON with "vulkan" or "ICD"
 *     - "JSON:inspect /etc/shadow"-> safe error handling, daemon stays alive
 *     - SIGTERM                   -> clean exit and AF_UNIX socket unlink
 *   Test 2 (kira-ctl serve-http):
 *     - Dynamic port 18900 + (getpid() % 900)
 *     - GET /api/metrics          -> 200 OK, X-Content-Type-Options: nosniff, "requests_served"
 *     - POST /api/status          -> 405
 *     - "GARBAGE_NO_HTTP\r\n\r\n" -> 400, daemon stays alive for GET /api/health (200 OK)
 *     - SIGTERM                   -> clean exit
 *   Test 3 (kira-pkg):
 *     - keygen in mkdtemp("/tmp/kira_t4_key_XXXXXX") -> kira.key mode == 0600
 *     - remove "../escape" <dir>  -> non-zero exit (path traversal blocked)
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

#define KIRA_AI_BIN             "./build/kira-ai"
#define KIRA_CTL_BIN            "./build/kira-ctl"
#define KIRA_PKG_BIN            "./build/kira-pkg"

#define AI_RESP_CAP             16384U
#define HTTP_RESP_CAP           65536U
#define CMD_OUT_CAP             16384U
#define READY_TIMEOUT_MS        3000L
#define SHUTDOWN_TIMEOUT_MS     3000L
#define POLL_INTERVAL_MS        20L
#define SOCK_IO_TIMEOUT_SEC     3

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

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* retry remaining interval */
    }
}

static bool daemon_is_alive(pid_t pid) {
    int st = 0;
    pid_t w = waitpid(pid, &st, WNOHANG);
    return w == 0;
}

static bool str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; p++) {
        size_t i = 0;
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

/* ============================================================================
 * Minimal RFC 8259 JSON Syntax Validator
 * ============================================================================ */

typedef struct {
    const char *p;
    int depth;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n') {
        c->p++;
    }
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
            char esc = *c->p;
            if (esc == '"' || esc == '\\' || esc == '/' || esc == 'b' ||
                esc == 'f' || esc == 'n' || esc == 'r' || esc == 't') {
                c->p++;
            } else if (esc == 'u') {
                c->p++;
                for (int i = 0; i < 4; i++) {
                    if (!isxdigit((unsigned char)c->p[i])) {
                        return false;
                    }
                }
                c->p += 4;
            } else {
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
    } else if (isdigit((unsigned char)*c->p)) {
        while (isdigit((unsigned char)*c->p)) {
            c->p++;
        }
    } else {
        return false;
    }

    if (*c->p == '.') {
        c->p++;
        if (!isdigit((unsigned char)*c->p)) {
            return false;
        }
        while (isdigit((unsigned char)*c->p)) {
            c->p++;
        }
    }

    if (*c->p == 'e' || *c->p == 'E') {
        c->p++;
        if (*c->p == '+' || *c->p == '-') {
            c->p++;
        }
        if (!isdigit((unsigned char)*c->p)) {
            return false;
        }
        while (isdigit((unsigned char)*c->p)) {
            c->p++;
        }
    }
    return true;
}

static bool json_parse_array(json_cursor_t *c) {
    if (*c->p != '[' || c->depth >= 64) {
        return false;
    }
    c->p++;
    c->depth++;
    json_skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        c->depth--;
        return true;
    }
    for (;;) {
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            json_skip_ws(c);
        } else if (*c->p == ']') {
            c->p++;
            c->depth--;
            return true;
        } else {
            return false;
        }
    }
}

static bool json_parse_object(json_cursor_t *c) {
    if (*c->p != '{' || c->depth >= 64) {
        return false;
    }
    c->p++;
    c->depth++;
    json_skip_ws(c);
    if (*c->p == '}') {
        c->p++;
        c->depth--;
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
        json_skip_ws(c);
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            json_skip_ws(c);
        } else if (*c->p == '}') {
            c->p++;
            c->depth--;
            return true;
        } else {
            return false;
        }
    }
}

static bool json_parse_value(json_cursor_t *c) {
    json_skip_ws(c);
    if (*c->p == '{') {
        return json_parse_object(c);
    }
    if (*c->p == '[') {
        return json_parse_array(c);
    }
    if (*c->p == '"') {
        return json_parse_string(c);
    }
    if (*c->p == '-' || isdigit((unsigned char)*c->p)) {
        return json_parse_number(c);
    }
    if (strncmp(c->p, "true", 4) == 0) {
        c->p += 4;
        return true;
    }
    if (strncmp(c->p, "false", 5) == 0) {
        c->p += 5;
        return true;
    }
    if (strncmp(c->p, "null", 4) == 0) {
        c->p += 4;
        return true;
    }
    return false;
}

static bool is_valid_json(const char *text) {
    if (!text) {
        return false;
    }
    json_cursor_t cur = { .p = text, .depth = 0 };
    if (!json_parse_value(&cur)) {
        return false;
    }
    json_skip_ws(&cur);
    return *cur.p == '\0';
}

/* ============================================================================
 * Shared Process & Filesystem Helpers
 * ============================================================================ */

static bool stop_daemon_cleanly(pid_t pid) {
    if (pid <= 0) {
        return false;
    }
    if (kill(pid, SIGTERM) != 0) {
        return false;
    }

    int status = 0;
    bool reaped = false;
    long max_attempts = SHUTDOWN_TIMEOUT_MS / POLL_INTERVAL_MS;
    for (long attempt = 0; attempt < max_attempts; attempt++) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    if (!reaped) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            /* reap killed child */
        }
        return false;
    }

    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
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
        int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) {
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

static int run_cmd_capture(const char *const argv[],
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
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        char *exec_argv[16];
        size_t i = 0;
        while (argv[i] != NULL && i + 1U < (sizeof(exec_argv) / sizeof(exec_argv[0]))) {
            exec_argv[i] = (char *)(uintptr_t)argv[i];
            i++;
        }
        exec_argv[i] = NULL;

        execv(exec_argv[0], exec_argv);
        _exit(127);
    }

    close(pipefd[1]);
    size_t total = 0;
    for (;;) {
        char chunk[512];
        ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        if (total + 1U < out_cap) {
            size_t avail = out_cap - 1U - total;
            size_t copy = ((size_t)n < avail) ? (size_t)n : avail;
            memcpy(out_buf + total, chunk, copy);
            total += copy;
        }
    }
    out_buf[total] = '\0';
    close(pipefd[0]);

    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    if (w < 0) {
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

/* ============================================================================
 * Test 1: kira-ai --daemon (AF_UNIX JSON-RPC & Adversarial Input)
 * ============================================================================ */

static int connect_unix_with_timeout(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = SOCK_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static ssize_t unix_ipc_exchange_fd(int fd,
                                    const char *payload,
                                    size_t payload_len,
                                    char *resp_buf,
                                    size_t resp_cap) {
    if (fd < 0 || !payload || !resp_buf || resp_cap == 0U) {
        if (fd >= 0) {
            close(fd);
        }
        return -1;
    }
    resp_buf[0] = '\0';

    size_t sent = 0;
    while (sent < payload_len) {
        ssize_t n = write(fd, payload + sent, payload_len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        sent += (size_t)n;
    }

    (void)shutdown(fd, SHUT_WR);

    size_t total = 0;
    while (total + 1U < resp_cap) {
        ssize_t n = read(fd, resp_buf + total, resp_cap - 1U - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    resp_buf[total] = '\0';
    close(fd);
    return (ssize_t)total;
}

static ssize_t unix_ipc_exchange(const char *sock_path,
                                 const char *payload,
                                 char *resp_buf,
                                 size_t resp_cap) {
    int fd = connect_unix_with_timeout(sock_path);
    if (fd < 0) {
        return -1;
    }
    return unix_ipc_exchange_fd(fd, payload, strlen(payload), resp_buf, resp_cap);
}

static void run_test1_kira_ai(void) {
    char tmpdir[] = "/tmp/kira_t4_w2_ai_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL, "Test 1: created isolated /tmp dir for kira-ai socket");
    if (tmpdir[0] == '\0') {
        return;
    }

    char sock_path[PATH_MAX];
    int npath = snprintf(sock_path, sizeof(sock_path), "%s/kira_ai.sock", tmpdir);
    CHECK(npath > 0 && (size_t)npath < sizeof(sock_path),
          "Test 1: constructed AF_UNIX socket path");

    pid_t pid = fork();
    CHECK(pid >= 0, "Test 1: fork() succeeded for kira-ai --daemon");
    if (pid < 0) {
        (void)rm_rf(tmpdir);
        return;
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
        char *const argv[] = {
            KIRA_AI_BIN,
            "--daemon",
            sock_path,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    int first_fd = -1;
    bool died_early = false;
    long max_attempts = READY_TIMEOUT_MS / POLL_INTERVAL_MS;
    for (long attempt = 0; attempt < max_attempts; attempt++) {
        if (!daemon_is_alive(pid)) {
            died_early = true;
            break;
        }
        first_fd = connect_unix_with_timeout(sock_path);
        if (first_fd >= 0) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    CHECK(!died_early && first_fd >= 0,
          "Test 1: connected to ./build/kira-ai --daemon over AF_UNIX");

    char *resp = (char *)calloc(1U, AI_RESP_CAP);
    CHECK(resp != NULL, "Test 1: allocated kira-ai response buffer");

    if (!died_early && first_fd >= 0 && resp != NULL) {
        /* 1a. Query "JSON:tools" -> valid JSON containing "kira_status" and "kira_gguf_inspect" */
        ssize_t r1 = unix_ipc_exchange_fd(first_fd, "JSON:tools", strlen("JSON:tools"),
                                          resp, AI_RESP_CAP);
        CHECK(r1 > 0 && is_valid_json(resp),
              "Test 1: \"JSON:tools\" returned valid JSON");
        CHECK(r1 > 0 && strstr(resp, "kira_status") != NULL &&
              strstr(resp, "kira_gguf_inspect") != NULL,
              "Test 1: \"JSON:tools\" contains \"kira_status\" and \"kira_gguf_inspect\"");

        /* 1b. Query "JSON:gaming" -> valid JSON containing "vulkan" or "ICD" */
        ssize_t r2 = unix_ipc_exchange(sock_path, "JSON:gaming", resp, AI_RESP_CAP);
        CHECK(r2 > 0 && is_valid_json(resp),
              "Test 1: \"JSON:gaming\" returned valid JSON");
        CHECK(r2 > 0 && (str_contains_ci(resp, "vulkan") || strstr(resp, "ICD") != NULL),
              "Test 1: \"JSON:gaming\" contains \"vulkan\" or \"ICD\"");

        /* 1c. Query "JSON:inspect /etc/shadow" -> safe error handling, daemon stays alive */
        ssize_t r3 = unix_ipc_exchange(sock_path, "JSON:inspect /etc/shadow", resp, AI_RESP_CAP);
        CHECK(r3 > 0,
              "Test 1: \"JSON:inspect /etc/shadow\" returned a safe response without hanging");
        CHECK(r3 > 0 && is_valid_json(resp),
              "Test 1: \"JSON:inspect /etc/shadow\" returned valid JSON error response");
        CHECK(r3 > 0 && strstr(resp, "root:$") == NULL && strstr(resp, "root:!:") == NULL,
              "Test 1: \"JSON:inspect /etc/shadow\" did not leak shadow entries");
        CHECK(daemon_is_alive(pid),
              "Test 1: kira-ai daemon stayed alive after \"JSON:inspect /etc/shadow\"");

        /* Follow-up liveness check to verify daemon remains responsive */
        ssize_t r4 = unix_ipc_exchange(sock_path, "JSON:tools", resp, AI_RESP_CAP);
        CHECK(r4 > 0 && is_valid_json(resp) && strstr(resp, "kira_status") != NULL,
              "Test 1: kira-ai daemon still serves valid JSON after error query");
    } else if (first_fd >= 0) {
        close(first_fd);
    }

    free(resp);

    /* 1d. Send SIGTERM -> verify clean exit and clean socket unlink */
    bool clean_exit = false;
    if (!died_early) {
        clean_exit = stop_daemon_cleanly(pid);
    }
    CHECK(clean_exit, "Test 1: kira-ai daemon exited cleanly (0) on SIGTERM");

    struct stat st;
    errno = 0;
    bool sock_unlinked = (lstat(sock_path, &st) != 0 && errno == ENOENT);
    CHECK(sock_unlinked, "Test 1: kira-ai AF_UNIX socket was cleanly unlinked on SIGTERM");

    (void)rm_rf(tmpdir);
}

/* ============================================================================
 * Test 2: kira-ctl serve-http (Metrics, 405, Malformed 400, Recovery, SIGTERM)
 * ============================================================================ */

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
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        close(fd);
        return -1;
    }

    while (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        if (errno == EINTR) {
            continue;
        }
        close(fd);
        return -1;
    }
    return fd;
}

static bool send_all_tcp(int fd, const char *buf, size_t len) {
    size_t sent = 0;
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

static bool parse_content_length(const char *headers, size_t headers_len, size_t *out_len) {
    const char *p = headers;
    const char *end = headers + headers_len;

    while (p < end) {
        const char *line_end = memchr(p, '\n', (size_t)(end - p));
        size_t line_len = line_end ? (size_t)(line_end - p) : (size_t)(end - p);

        if (line_len >= 15U) {
            static const char key[] = "content-length:";
            bool match = true;
            for (size_t i = 0; i < 15U; i++) {
                if (tolower((unsigned char)p[i]) != (unsigned char)key[i]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                const char *val = p + 15U;
                const char *val_end = p + line_len;
                while (val < val_end && (*val == ' ' || *val == '\t')) {
                    val++;
                }
                if (val < val_end && isdigit((unsigned char)*val)) {
                    size_t parsed = 0;
                    while (val < val_end && isdigit((unsigned char)*val)) {
                        unsigned digit = (unsigned)(*val - '0');
                        if (parsed > (SIZE_MAX - digit) / 10U) {
                            return false;
                        }
                        parsed = parsed * 10U + digit;
                        val++;
                    }
                    *out_len = parsed;
                    return true;
                }
            }
        }

        if (!line_end) {
            break;
        }
        p = line_end + 1;
    }
    return false;
}

static bool http_exchange_raw(uint16_t port,
                              const char *raw_req,
                              size_t raw_req_len,
                              char *out_buf,
                              size_t out_cap) {
    if (!raw_req || raw_req_len == 0U || !out_buf || out_cap < 2U) {
        return false;
    }
    out_buf[0] = '\0';

    int fd = connect_loopback(port);
    if (fd < 0) {
        return false;
    }

    if (!send_all_tcp(fd, raw_req, raw_req_len)) {
        close(fd);
        return false;
    }

    size_t total = 0;
    bool headers_done = false;
    bool has_content_len = false;
    size_t body_offset = 0;
    size_t expected_body_len = 0;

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
    return total > 0U;
}

static bool http_request_method(uint16_t port,
                                const char *method,
                                const char *path,
                                char *out_buf,
                                size_t out_cap) {
    char req[1024];
    int req_len = snprintf(req, sizeof(req),
                           "%s %s HTTP/1.1\r\n"
                           "Host: 127.0.0.1:%u\r\n"
                           "Connection: close\r\n"
                           "\r\n",
                           method,
                           path,
                           (unsigned)port);
    if (req_len <= 0 || (size_t)req_len >= sizeof(req)) {
        return false;
    }
    return http_exchange_raw(port, req, (size_t)req_len, out_buf, out_cap);
}

static bool extract_http_parts(const char *resp,
                               char *status_line,
                               size_t status_cap,
                               char *headers_buf,
                               size_t headers_cap,
                               const char **body_out) {
    if (!resp || !status_line || status_cap == 0U ||
        !headers_buf || headers_cap == 0U || !body_out) {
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

    const char *sep = strstr(resp, "\r\n\r\n");
    size_t sep_len = 4U;
    if (!sep) {
        sep = strstr(resp, "\n\n");
        sep_len = 2U;
    }
    if (!sep) {
        return false;
    }

    size_t hlen = (size_t)(sep - resp);
    if (hlen >= headers_cap) {
        hlen = headers_cap - 1U;
    }
    memcpy(headers_buf, resp, hlen);
    headers_buf[hlen] = '\0';

    *body_out = sep + sep_len;
    return true;
}

static bool wait_for_http_ready(pid_t child_pid, uint16_t port, bool *died_early) {
    if (died_early) {
        *died_early = false;
    }

    long max_attempts = READY_TIMEOUT_MS / POLL_INTERVAL_MS;
    for (long attempt = 0; attempt < max_attempts; attempt++) {
        if (!daemon_is_alive(child_pid)) {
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

static void run_test2_kira_ctl_http(uint16_t *port_out) {
    uint16_t port = (uint16_t)(18900 + (getpid() % 900));
    if (port_out) {
        *port_out = port;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    pid_t pid = fork();
    CHECK(pid >= 0, "Test 2: fork() succeeded for kira-ctl serve-http");
    if (pid < 0) {
        return;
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
        char *const argv[] = {
            KIRA_CTL_BIN,
            "serve-http",
            port_str,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    bool died_early = false;
    bool ready = wait_for_http_ready(pid, port, &died_early);
    CHECK(!died_early && ready,
          "Test 2: kira-ctl serve-http listening on 127.0.0.1:<port>");

    char *resp = (char *)calloc(1U, HTTP_RESP_CAP);
    CHECK(resp != NULL, "Test 2: allocated HTTP response buffer");

    if (ready && resp != NULL) {
        char status_line[256];
        char headers[4096];
        const char *body = NULL;

        /* 2a. GET /api/metrics HTTP/1.1 -> 200 OK, X-Content-Type-Options: nosniff, "requests_served" */
        bool ok = http_request_method(port, "GET", "/api/metrics", resp, HTTP_RESP_CAP);
        CHECK(ok, "Test 2: GET /api/metrics returned HTTP response");
        if (ok) {
            bool parsed = extract_http_parts(resp, status_line, sizeof(status_line),
                                             headers, sizeof(headers), &body);
            CHECK(parsed, "Test 2: GET /api/metrics parsed status, headers, and body");
            if (parsed) {
                CHECK(strncmp(status_line, "HTTP/1.", 7) == 0 &&
                      strstr(status_line, "200 OK") != NULL,
                      "Test 2: GET /api/metrics returned 200 OK");
                CHECK(str_contains_ci(headers, "x-content-type-options: nosniff"),
                      "Test 2: GET /api/metrics includes X-Content-Type-Options: nosniff");
                CHECK(strstr(body, "requests_served") != NULL,
                      "Test 2: GET /api/metrics body contains \"requests_served\"");
            }
        }

        /* 2b. POST /api/status HTTP/1.1 -> 405 */
        ok = http_request_method(port, "POST", "/api/status", resp, HTTP_RESP_CAP);
        CHECK(ok, "Test 2: POST /api/status returned HTTP response");
        if (ok) {
            bool parsed = extract_http_parts(resp, status_line, sizeof(status_line),
                                             headers, sizeof(headers), &body);
            CHECK(parsed, "Test 2: POST /api/status parsed status line");
            if (parsed) {
                CHECK(strncmp(status_line, "HTTP/1.", 7) == 0 &&
                      strstr(status_line, " 405") != NULL,
                      "Test 2: POST /api/status rejected with 405 Method Not Allowed");
            }
        }

        /* 2c. Malformed "GARBAGE_NO_HTTP\r\n\r\n" -> 400 and daemon stays alive */
        static const char garbage[] = "GARBAGE_NO_HTTP\r\n\r\n";
        ok = http_exchange_raw(port, garbage, sizeof(garbage) - 1U, resp, HTTP_RESP_CAP);
        CHECK(ok, "Test 2: malformed GARBAGE_NO_HTTP request returned HTTP response");
        if (ok) {
            bool parsed = extract_http_parts(resp, status_line, sizeof(status_line),
                                             headers, sizeof(headers), &body);
            CHECK(parsed, "Test 2: malformed GARBAGE_NO_HTTP parsed status line");
            if (parsed) {
                CHECK(strncmp(status_line, "HTTP/1.", 7) == 0 &&
                      strstr(status_line, " 400") != NULL,
                      "Test 2: malformed GARBAGE_NO_HTTP rejected with 400 Bad Request");
            }
        }
        CHECK(daemon_is_alive(pid),
              "Test 2: kira-ctl serve-http stayed alive after malformed request");

        /* Follow-up GET /api/health -> 200 OK */
        ok = http_request_method(port, "GET", "/api/health", resp, HTTP_RESP_CAP);
        CHECK(ok, "Test 2: follow-up GET /api/health returned HTTP response");
        if (ok) {
            bool parsed = extract_http_parts(resp, status_line, sizeof(status_line),
                                             headers, sizeof(headers), &body);
            CHECK(parsed && strncmp(status_line, "HTTP/1.", 7) == 0 &&
                  strstr(status_line, "200 OK") != NULL,
                  "Test 2: follow-up GET /api/health returned 200 OK after malformed input");
        }
    }

    free(resp);

    /* 2d. Send SIGTERM -> verify clean exit */
    bool clean_exit = false;
    if (!died_early) {
        clean_exit = stop_daemon_cleanly(pid);
    }
    CHECK(clean_exit, "Test 2: kira-ctl serve-http exited cleanly (0) on SIGTERM");
}

/* ============================================================================
 * Test 3: kira-pkg (Key File Mode 0600 & Path Traversal Rejection on remove)
 * ============================================================================ */

static void run_test3_kira_pkg(void) {
    char key_dir[] = "/tmp/kira_t4_key_XXXXXX";
    CHECK(mkdtemp(key_dir) != NULL,
          "Test 3: created isolated /tmp/kira_t4_key_XXXXXX directory");
    if (key_dir[0] == '\0') {
        return;
    }

    char *out = (char *)calloc(1U, CMD_OUT_CAP);
    CHECK(out != NULL, "Test 3: allocated command output buffer");
    if (!out) {
        (void)rm_rf(key_dir);
        return;
    }

    /* 3a. Run keygen in key_dir and verify kira.key has strict 0600 permissions */
    const char *argv_keygen[] = { KIRA_PKG_BIN, "keygen", key_dir, NULL };
    int rc = -1;
    int run_ok = run_cmd_capture(argv_keygen, out, CMD_OUT_CAP, &rc);
    CHECK(run_ok == 0 && rc == 0,
          "Test 3: ./build/kira-pkg keygen <tmp_dir> exited 0");

    char priv_key_path[PATH_MAX];
    int nkey = snprintf(priv_key_path, sizeof(priv_key_path), "%s/kira.key", key_dir);
    CHECK(nkey > 0 && (size_t)nkey < sizeof(priv_key_path),
          "Test 3: constructed kira.key path");

    struct stat st;
    bool stat_ok = (stat(priv_key_path, &st) == 0 && S_ISREG(st.st_mode));
    CHECK(stat_ok, "Test 3: kira.key exists and is a regular file");
    if (stat_ok) {
        CHECK((st.st_mode & 0777) == 0600,
              "Test 3: kira.key file mode is strictly 0600");
    }

    /* 3b. Run remove "../escape" <store_dir> and assert non-zero exit (traversal blocked) */
    char store_dir[PATH_MAX];
    char canary_path[PATH_MAX];
    int nstore = snprintf(store_dir, sizeof(store_dir), "%s/store", key_dir);
    int ncanary = snprintf(canary_path, sizeof(canary_path), "%s/escape", key_dir);
    CHECK(nstore > 0 && (size_t)nstore < sizeof(store_dir) &&
          ncanary > 0 && (size_t)ncanary < sizeof(canary_path),
          "Test 3: constructed isolated store and canary paths");

    CHECK(mkdir(store_dir, 0700) == 0, "Test 3: created isolated store subdirectory");

    /* Place a canary file at ../escape relative to store_dir to verify it is untouched */
    FILE *cf = fopen(canary_path, "wb");
    bool canary_created = false;
    if (cf) {
        static const char tag[] = "CANARY_DO_NOT_DELETE\n";
        canary_created = (fwrite(tag, 1U, sizeof(tag) - 1U, cf) == sizeof(tag) - 1U);
        if (fclose(cf) != 0) {
            canary_created = false;
        }
    }
    CHECK(canary_created, "Test 3: created canary file at ../escape relative to store");

    const char *argv_remove[] = { KIRA_PKG_BIN, "remove", "../escape", store_dir, NULL };
    int rem_rc = 0;
    int rem_run = run_cmd_capture(argv_remove, out, CMD_OUT_CAP, &rem_rc);
    CHECK(rem_run == 0 && rem_rc != 0,
          "Test 3: ./build/kira-pkg remove \"../escape\" <dir> exited non-zero (traversal blocked)");

    struct stat canary_st;
    CHECK(stat(canary_path, &canary_st) == 0 && S_ISREG(canary_st.st_mode),
          "Test 3: canary file outside store remained intact after traversal attempt");

    free(out);
    CHECK(rm_rf(key_dir) == 0, "Test 3: cleaned up /tmp/kira_t4_key_XXXXXX");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    uint16_t http_port = 0;
    run_test1_kira_ai();
    run_test2_kira_ctl_http(&http_port);
    run_test3_kira_pkg();

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team4_wave2_adversarial (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team4_wave2_adversarial (3/3 suites, %d/%d checks passed, http_port=%u)\n",
           g_checks_run, g_checks_run, (unsigned)http_port);
    return 0;
}
