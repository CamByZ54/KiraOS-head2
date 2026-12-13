/*
 * test_team4_wave4_ai_hardening.c — KiraOS v0.1.0-alpha Team 4 Wave 4
 *                                   kira-ai Hardening & KiraMCP v2 Integration Test
 *
 * Standalone C11 integration test suite against ./build/kira-ai:
 *   1. ./build/kira-ai --daemon <sock> creates <sock> with mode 0600
 *      ((st.st_mode & 0777) == 0600).
 *   2. Live AF_UNIX query "JSON:uptime" returns valid JSON with "ok":true and "kira_uptime".
 *   3. Live AF_UNIX query "JSON:disk" returns valid JSON with "ok":true and "kira_disk".
 *   4. Live AF_UNIX query "JSON:tools" returns valid JSON listing kira_uptime and kira_disk.
 *   5. Embedded NUL payload sent over AF_UNIX returns valid JSON with "ok":false and
 *      invalid_payload, while keeping the daemon alive.
 *   6. SIGTERM causes clean daemon exit (0) and unlinks <sock>.
 *   7. ./build/kira-ai --inspect-gguf <valid.gguf> --json exits 0 and emits valid JSON
 *      containing "ok":true, while a DoS GGUF (tensor_count = 0xFFFFFFFFFFFFFFFFULL)
 *      exits non-zero.
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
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

#define KIRA_AI_BIN         "./build/kira-ai"
#define IPC_RESP_CAP        16384U
#define CMD_OUT_CAP         16384U
#define READY_TIMEOUT_MS    3000L
#define SHUTDOWN_TIMEOUT_MS 3000L
#define CMD_TIMEOUT_MS      3000L
#define POLL_INTERVAL_MS    20L
#define SOCK_IO_TIMEOUT_SEC 3
#define JSON_MAX_DEPTH      64

static int g_checks_run = 0;
static int g_checks_failed = 0;

static pid_t g_active_ai_pid = -1;
static char  g_tmpdir[PATH_MAX];
static char  g_sock_path[PATH_MAX];
static char  g_valid_gguf[PATH_MAX];
static char  g_dos_gguf[PATH_MAX];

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
    if (pid <= 0) {
        return false;
    }
    int st = 0;
    pid_t w = waitpid(pid, &st, WNOHANG);
    return w == 0;
}

static void cleanup_child(pid_t *pid_ptr) {
    if (!pid_ptr || *pid_ptr <= 0) {
        return;
    }
    pid_t pid = *pid_ptr;
    *pid_ptr = -1;

    int st = 0;
    if (waitpid(pid, &st, WNOHANG) == pid) {
        return;
    }

    if (kill(pid, SIGTERM) == 0) {
        for (long waited = 0; waited < 500L; waited += POLL_INTERVAL_MS) {
            if (waitpid(pid, &st, WNOHANG) == pid) {
                return;
            }
            sleep_ms(POLL_INTERVAL_MS);
        }
        (void)kill(pid, SIGKILL);
    }
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        /* retry */
    }
}

static void cleanup_all(void) {
    cleanup_child(&g_active_ai_pid);
    if (g_sock_path[0] != '\0') {
        (void)unlink(g_sock_path);
        g_sock_path[0] = '\0';
    }
    if (g_valid_gguf[0] != '\0') {
        (void)unlink(g_valid_gguf);
        g_valid_gguf[0] = '\0';
    }
    if (g_dos_gguf[0] != '\0') {
        (void)unlink(g_dos_gguf);
        g_dos_gguf[0] = '\0';
    }
    if (g_tmpdir[0] != '\0') {
        (void)rmdir(g_tmpdir);
        g_tmpdir[0] = '\0';
    }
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
    } else if (*c->p >= '1' && *c->p <= '9') {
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
    if (*c->p != '[' || c->depth >= JSON_MAX_DEPTH) {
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
        json_skip_ws(c);
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == ']') {
            c->p++;
            c->depth--;
            return true;
        }
        return false;
    }
}

static bool json_parse_object(json_cursor_t *c) {
    if (*c->p != '{' || c->depth >= JSON_MAX_DEPTH) {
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
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == '}') {
            c->p++;
            c->depth--;
            return true;
        }
        return false;
    }
}

static bool json_parse_value(json_cursor_t *c) {
    json_skip_ws(c);
    switch (*c->p) {
        case '{':
            return json_parse_object(c);
        case '[':
            return json_parse_array(c);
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
            if (*c->p == '-' || isdigit((unsigned char)*c->p)) {
                return json_parse_number(c);
            }
            return false;
    }
}

static bool is_valid_json(const char *text) {
    if (!text || *text == '\0') {
        return false;
    }
    json_cursor_t c = { text, 0 };
    if (!json_parse_value(&c)) {
        return false;
    }
    json_skip_ws(&c);
    return *c.p == '\0';
}

/* ============================================================================
 * Binary & File I/O Helpers
 * ============================================================================ */

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFULL);
    }
}

static bool write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool write_gguf_v3_file(const char *path, uint64_t tensor_count, uint64_t kv_count) {
    uint8_t hdr[24];
    memcpy(hdr, "GGUF", 4);
    put_le32(hdr + 4, 3U);
    put_le64(hdr + 8, tensor_count);
    put_le64(hdr + 16, kv_count);

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return false;
    }
    bool ok = write_all_fd(fd, hdr, sizeof(hdr));
    if (close(fd) != 0) {
        ok = false;
    }
    return ok;
}

/* ============================================================================
 * Process & AF_UNIX IPC Helpers
 * ============================================================================ */

static pid_t spawn_daemon(const char *bin, char *const argv[]) {
    fflush(stdout);
    fflush(stderr);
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
        execv(bin, argv);
        _exit(127);
    }
    return pid;
}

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

static bool wait_for_socket_ready(const char *sock_path, pid_t pid, long timeout_ms) {
    for (long waited = 0; waited < timeout_ms; waited += POLL_INTERVAL_MS) {
        if (!daemon_is_alive(pid)) {
            return false;
        }
        struct stat st;
        if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            int fd = connect_unix_with_timeout(sock_path);
            if (fd >= 0) {
                close(fd);
                return true;
            }
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    return false;
}

static ssize_t ipc_exchange_raw(const char *sock_path,
                                const char *payload,
                                size_t payload_len,
                                char *resp_buf,
                                size_t resp_cap) {
    if (!sock_path || !payload || !resp_buf || resp_cap == 0) {
        return -1;
    }
    resp_buf[0] = '\0';

    int fd = connect_unix_with_timeout(sock_path);
    if (fd < 0) {
        return -1;
    }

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

static int run_command_capture(const char *bin,
                               char *const argv[],
                               char *stdout_buf,
                               size_t stdout_cap,
                               int *exit_code_out) {
    if (!bin || !argv || !exit_code_out) {
        return -1;
    }
    *exit_code_out = -1;
    if (stdout_buf && stdout_cap > 0) {
        stdout_buf[0] = '\0';
    }

    int pfd[2];
    if (pipe(pfd) != 0) {
        return -1;
    }

    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    if (pid == 0) {
        close(pfd[0]);
        (void)dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);

        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execv(bin, argv);
        _exit(127);
    }

    close(pfd[1]);

    size_t total = 0;
    long elapsed_ms = 0;
    bool eof = false;
    while (!eof && elapsed_ms < CMD_TIMEOUT_MS) {
        struct pollfd fds;
        fds.fd = pfd[0];
        fds.events = POLLIN | POLLHUP;
        fds.revents = 0;

        int pr = poll(&fds, 1, (int)POLL_INTERVAL_MS);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            elapsed_ms += POLL_INTERVAL_MS;
            continue;
        }

        char chunk[512];
        ssize_t n = read(pfd[0], chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            eof = true;
            break;
        }
        if (stdout_buf && stdout_cap > 1U && total + 1U < stdout_cap) {
            size_t avail = stdout_cap - 1U - total;
            size_t copy_n = ((size_t)n < avail) ? (size_t)n : avail;
            memcpy(stdout_buf + total, chunk, copy_n);
            total += copy_n;
        }
    }
    close(pfd[0]);

    if (stdout_buf && stdout_cap > 0) {
        stdout_buf[total] = '\0';
    }

    int status = 0;
    bool reaped = false;
    for (long waited = 0; waited < CMD_TIMEOUT_MS; waited += POLL_INTERVAL_MS) {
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
            /* reap */
        }
        return -1;
    }

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
        return 0;
    }
    return -1;
}

/* ============================================================================
 * Test Cases
 * ============================================================================ */

static void test_daemon_hardening_and_mcp_v2(void) {
    int npath = snprintf(g_sock_path, sizeof(g_sock_path), "%s/kira_ai.sock", g_tmpdir);
    CHECK(npath > 0 && (size_t)npath < sizeof(g_sock_path),
          "daemon: formatted AF_UNIX socket path");
    if (npath <= 0 || (size_t)npath >= sizeof(g_sock_path)) {
        return;
    }

    char *const argv[] = {
        KIRA_AI_BIN,
        "--daemon",
        g_sock_path,
        NULL
    };
    g_active_ai_pid = spawn_daemon(KIRA_AI_BIN, argv);
    CHECK(g_active_ai_pid > 0, "daemon: spawned ./build/kira-ai --daemon <sock>");
    if (g_active_ai_pid <= 0) {
        return;
    }

    bool ready = wait_for_socket_ready(g_sock_path, g_active_ai_pid, READY_TIMEOUT_MS);
    CHECK(ready, "daemon: AF_UNIX socket became ready");
    if (!ready) {
        cleanup_child(&g_active_ai_pid);
        return;
    }

    /* 1. Socket mode must be 0600 */
    struct stat st;
    memset(&st, 0, sizeof(st));
    int lst_rc = lstat(g_sock_path, &st);
    CHECK(lst_rc == 0 && S_ISSOCK(st.st_mode),
          "hardening: <sock> exists and is an AF_UNIX socket");
    CHECK(lst_rc == 0 && (st.st_mode & 0777) == 0600,
          "hardening: <sock> permissions are strictly 0600");

    char resp[IPC_RESP_CAP];

    /* 2. Live AF_UNIX query "JSON:uptime" */
    ssize_t r_up = ipc_exchange_raw(g_sock_path, "JSON:uptime", strlen("JSON:uptime"),
                                    resp, sizeof(resp));
    CHECK(r_up > 0, "mcp_v2: JSON:uptime returned non-empty response");
    CHECK(r_up > 0 && is_valid_json(resp),
          "mcp_v2: JSON:uptime returned valid JSON");
    CHECK(r_up > 0 && strstr(resp, "\"ok\":true") != NULL,
          "mcp_v2: JSON:uptime returned \"ok\":true");
    CHECK(r_up > 0 && strstr(resp, "\"kira_uptime\"") != NULL,
          "mcp_v2: JSON:uptime returned \"kira_uptime\"");

    /* 3. Live AF_UNIX query "JSON:disk" */
    ssize_t r_disk = ipc_exchange_raw(g_sock_path, "JSON:disk", strlen("JSON:disk"),
                                      resp, sizeof(resp));
    CHECK(r_disk > 0, "mcp_v2: JSON:disk returned non-empty response");
    CHECK(r_disk > 0 && is_valid_json(resp),
          "mcp_v2: JSON:disk returned valid JSON");
    CHECK(r_disk > 0 && strstr(resp, "\"ok\":true") != NULL,
          "mcp_v2: JSON:disk returned \"ok\":true");
    CHECK(r_disk > 0 && strstr(resp, "\"kira_disk\"") != NULL,
          "mcp_v2: JSON:disk returned \"kira_disk\"");

    /* 4. Live AF_UNIX query "JSON:tools" */
    ssize_t r_tools = ipc_exchange_raw(g_sock_path, "JSON:tools", strlen("JSON:tools"),
                                       resp, sizeof(resp));
    CHECK(r_tools > 0, "mcp_v2: JSON:tools returned non-empty response");
    CHECK(r_tools > 0 && is_valid_json(resp),
          "mcp_v2: JSON:tools returned valid JSON");
    CHECK(r_tools > 0 && strstr(resp, "\"ok\":true") != NULL,
          "mcp_v2: JSON:tools returned \"ok\":true");
    CHECK(r_tools > 0 && strstr(resp, "kira_uptime") != NULL,
          "mcp_v2: JSON:tools lists kira_uptime");
    CHECK(r_tools > 0 && strstr(resp, "kira_disk") != NULL,
          "mcp_v2: JSON:tools lists kira_disk");

    /* 5. Embedded NUL payload sent over AF_UNIX */
    const char nul_payload[] = "JSON:status\0injected";
    const size_t nul_payload_len = sizeof(nul_payload) - 1U;
    ssize_t r_nul = ipc_exchange_raw(g_sock_path, nul_payload, nul_payload_len,
                                     resp, sizeof(resp));
    CHECK(r_nul > 0, "hardening: embedded NUL payload returned non-empty response");
    CHECK(r_nul > 0 && is_valid_json(resp),
          "hardening: embedded NUL response is valid JSON");
    CHECK(r_nul > 0 && strstr(resp, "\"ok\":false") != NULL,
          "hardening: embedded NUL payload returned \"ok\":false");
    CHECK(r_nul > 0 && strstr(resp, "invalid_payload") != NULL,
          "hardening: embedded NUL payload returned invalid_payload");
    CHECK(daemon_is_alive(g_active_ai_pid),
          "hardening: daemon stayed alive after embedded NUL payload");

    /* 6. Graceful SIGTERM shutdown and socket unlink */
    pid_t pid = g_active_ai_pid;
    CHECK(kill(pid, SIGTERM) == 0, "daemon: sent SIGTERM to kira-ai");

    int status = 0;
    bool reaped = false;
    for (long waited = 0; waited < SHUTDOWN_TIMEOUT_MS; waited += POLL_INTERVAL_MS) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            g_active_ai_pid = -1;
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    if (!reaped) {
        cleanup_child(&g_active_ai_pid);
    }

    CHECK(reaped && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "daemon: exited cleanly (code 0) on SIGTERM");

    errno = 0;
    bool unlinked = (lstat(g_sock_path, &st) != 0 && errno == ENOENT);
    CHECK(unlinked, "daemon: unlinked AF_UNIX socket on SIGTERM");
}

static void test_gguf_inspect_json_and_dos(void) {
    int nv = snprintf(g_valid_gguf, sizeof(g_valid_gguf), "%s/valid.gguf", g_tmpdir);
    int nd = snprintf(g_dos_gguf, sizeof(g_dos_gguf), "%s/dos.gguf", g_tmpdir);
    CHECK(nv > 0 && (size_t)nv < sizeof(g_valid_gguf) &&
          nd > 0 && (size_t)nd < sizeof(g_dos_gguf),
          "gguf: formatted temp GGUF paths");
    if (nv <= 0 || (size_t)nv >= sizeof(g_valid_gguf) ||
        nd <= 0 || (size_t)nd >= sizeof(g_dos_gguf)) {
        return;
    }

    CHECK(write_gguf_v3_file(g_valid_gguf, 32ULL, 16ULL),
          "gguf: wrote valid 24-byte GGUF v3 header");
    CHECK(write_gguf_v3_file(g_dos_gguf, 0xFFFFFFFFFFFFFFFFULL, 16ULL),
          "gguf: wrote DoS 24-byte GGUF v3 header (tensor_count=0xFFFFFFFFFFFFFFFF)");

    /* Valid GGUF with --json must exit 0 and emit JSON with "ok":true */
    char *const argv_valid[] = {
        KIRA_AI_BIN,
        "--inspect-gguf",
        g_valid_gguf,
        "--json",
        NULL
    };
    char out_valid[CMD_OUT_CAP];
    int rc_valid = -1;
    int run_valid = run_command_capture(KIRA_AI_BIN, argv_valid,
                                        out_valid, sizeof(out_valid), &rc_valid);
    CHECK(run_valid == 0 && rc_valid == 0,
          "gguf: --inspect-gguf <valid.gguf> --json exited 0");
    CHECK(run_valid == 0 && is_valid_json(out_valid),
          "gguf: --inspect-gguf <valid.gguf> --json emitted valid JSON");
    CHECK(run_valid == 0 && strstr(out_valid, "\"ok\":true") != NULL,
          "gguf: --inspect-gguf <valid.gguf> --json emitted \"ok\":true");

    /* DoS GGUF with --json must exit non-zero */
    char *const argv_dos[] = {
        KIRA_AI_BIN,
        "--inspect-gguf",
        g_dos_gguf,
        "--json",
        NULL
    };
    char out_dos[CMD_OUT_CAP];
    int rc_dos = 0;
    int run_dos = run_command_capture(KIRA_AI_BIN, argv_dos,
                                      out_dos, sizeof(out_dos), &rc_dos);
    CHECK(run_dos == 0 && rc_dos != 0,
          "gguf: --inspect-gguf <dos.gguf> --json exited non-zero on 0xFFFFFFFFFFFFFFFF tensor count");
}

int main(void) {
    (void)signal(SIGPIPE, SIG_IGN);
    (void)atexit(cleanup_all);

    char tmpl[] = "/tmp/kira_t4w4_XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "setup: mkdtemp() created isolated temporary directory");
    if (!dir) {
        return 1;
    }
    snprintf(g_tmpdir, sizeof(g_tmpdir), "%s", dir);

    test_daemon_hardening_and_mcp_v2();
    test_gguf_inspect_json_and_dos();

    cleanup_all();

    printf("[test_team4_wave4_ai_hardening] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
