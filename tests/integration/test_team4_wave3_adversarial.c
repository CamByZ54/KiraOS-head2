/*
 * test_team4_wave3_adversarial.c — KiraOS v0.1.0-alpha Team 4 Wave 3
 *                                  Adversarial Edge-Case Test Suite
 *
 * Standalone C11 adversarial test suite against ./build/kira-ai and
 * ./build/kira-init relative to CWD (all temporary files and AF_UNIX sockets
 * are isolated under /tmp and cleaned up on exit):
 *   Test 1 (kira-ai):
 *     - Malicious 24-byte GGUF v3 file with tensor_count = 0xFFFFFFFFFFFFFFFFULL
 *       -> ./build/kira-ai --inspect-gguf <file> must exit non-zero (DoS/overflow rejected)
 *     - ./build/kira-ai --daemon <tmp_sock>:
 *         "JSON:mem"     -> valid JSON containing "jsonrpc"
 *         "JSON:version" -> valid JSON containing "jsonrpc" and "0.1.0-alpha"
 *         SIGTERM        -> clean exit and AF_UNIX socket unlink
 *   Test 2 (kira-init --supervise):
 *     - ./build/kira-init --supervise <init_sock>:
 *         "restart ../evil" -> valid JSON containing "\"ok\":false"
 *         "status"          -> supervisor still alive, valid JSON containing "0.1.0-alpha"
 *         SIGTERM           -> clean exit and AF_UNIX socket unlink
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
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

#define KIRA_AI_BIN         "./build/kira-ai"
#define KIRA_INIT_BIN       "./build/kira-init"
#define KIRA_CTL_BIN        "./build/kira-ctl"

#define IPC_RESP_CAP        16384U
#define READY_TIMEOUT_MS    3000L
#define SHUTDOWN_TIMEOUT_MS 3000L
#define POLL_INTERVAL_MS    20L
#define SOCK_IO_TIMEOUT_SEC 3
#define JSON_MAX_DEPTH      64

typedef struct {
    char     magic[4];
    uint32_t version;
    uint64_t tensor_count;
    uint64_t metadata_kv_count;
} gguf_v3_hdr_t;

_Static_assert(sizeof(gguf_v3_hdr_t) == 24, "gguf_v3_hdr_t must be 24 bytes");

static int g_checks_run = 0;
static int g_checks_failed = 0;

static pid_t g_active_ai_pid = -1;
static pid_t g_active_init_pid = -1;
static char  g_tmp_gguf[128];
static char  g_tmp_ai_sock[128];
static char  g_tmp_init_sock[128];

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
    if (kill(pid, SIGTERM) == 0) {
        for (long waited = 0; waited < 500L; waited += POLL_INTERVAL_MS) {
            int st = 0;
            if (waitpid(pid, &st, WNOHANG) == pid) {
                return;
            }
            sleep_ms(POLL_INTERVAL_MS);
        }
        (void)kill(pid, SIGKILL);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        /* retry */
    }
}

static void cleanup_all(void) {
    cleanup_child(&g_active_ai_pid);
    cleanup_child(&g_active_init_pid);
    if (g_tmp_gguf[0] != '\0') {
        (void)unlink(g_tmp_gguf);
    }
    if (g_tmp_ai_sock[0] != '\0') {
        (void)unlink(g_tmp_ai_sock);
    }
    if (g_tmp_init_sock[0] != '\0') {
        (void)unlink(g_tmp_init_sock);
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

static int run_command_exit_code(const char *bin, char *const argv[], int *exit_code_out) {
    pid_t pid = spawn_daemon(bin, argv);
    if (pid < 0) {
        return -1;
    }
    int status = 0;
    pid_t r;
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
    if (r != pid) {
        return -1;
    }
    if (WIFEXITED(status)) {
        if (exit_code_out) {
            *exit_code_out = WEXITSTATUS(status);
        }
        return 0;
    }
    if (WIFSIGNALED(status)) {
        if (exit_code_out) {
            *exit_code_out = 128 + WTERMSIG(status);
        }
        return 0;
    }
    return -1;
}

static bool wait_for_socket_ready(const char *sock_path, pid_t pid, long timeout_ms) {
    for (long waited = 0; waited < timeout_ms; waited += POLL_INTERVAL_MS) {
        struct stat sb;
        if (stat(sock_path, &sb) == 0 && S_ISSOCK(sb.st_mode)) {
            return true;
        }
        if (!daemon_is_alive(pid)) {
            return false;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }
    return false;
}

static int unix_ipc_roundtrip(const char *sock_path, const char *req,
                              char *resp, size_t cap) {
    if (!sock_path || !req || !resp || cap < 2U) {
        return -1;
    }
    resp[0] = '\0';

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -1;
    }
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1U);

    int fd = -1;
    for (int attempt = 0; attempt < 25; attempt++) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            return -1;
        }
        struct timeval tv;
        tv.tv_sec = SOCK_IO_TIMEOUT_SEC;
        tv.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            break;
        }
        int err = errno;
        close(fd);
        fd = -1;
        if (err == ENOENT || err == ECONNREFUSED || err == EAGAIN) {
            sleep_ms(POLL_INTERVAL_MS);
            continue;
        }
        return -1;
    }
    if (fd < 0) {
        return -1;
    }

    size_t req_len = strlen(req);
    size_t sent = 0;
    while (sent < req_len) {
        ssize_t n = send(fd, req + sent, req_len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }
    (void)shutdown(fd, SHUT_WR);

    size_t total = 0;
    while (total + 1U < cap) {
        ssize_t n = recv(fd, resp + total, cap - 1U - total, 0);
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
    resp[total] = '\0';
    close(fd);
    return (total > 0U) ? 0 : -1;
}

static bool stop_daemon_and_verify_unlink(pid_t *pid_ptr, const char *sock_path,
                                          const char *label) {
    pid_t pid = *pid_ptr;
    bool exited_cleanly = false;
    int status = 0;

    if (kill(pid, SIGTERM) != 0) {
        fprintf(stderr, "FAIL: %s kill(SIGTERM) failed: %s\n", label, strerror(errno));
        return false;
    }

    for (long waited = 0; waited < SHUTDOWN_TIMEOUT_MS; waited += POLL_INTERVAL_MS) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            *pid_ptr = -1;
            exited_cleanly = WIFEXITED(status) && (WEXITSTATUS(status) == 0);
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    if (*pid_ptr > 0) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            /* retry */
        }
        *pid_ptr = -1;
        exited_cleanly = false;
    }

    struct stat sb;
    bool unlinked = (stat(sock_path, &sb) != 0 && errno == ENOENT);
    if (!unlinked) {
        (void)unlink(sock_path);
    }

    char msg[160];
    snprintf(msg, sizeof(msg), "%s exited cleanly on SIGTERM (status=%d)", label, status);
    CHECK(exited_cleanly, msg);

    snprintf(msg, sizeof(msg), "%s unlinked AF_UNIX socket on SIGTERM", label);
    CHECK(unlinked, msg);

    return exited_cleanly && unlinked;
}

/* ============================================================================
 * Test 1: kira-ai (Malicious GGUF v3 DoS/Overflow + Daemon JSON:mem/version)
 * ============================================================================ */

static void test_kira_ai_adversarial(void) {
    /* 1a. Create malicious 24-byte GGUF v3 file with tensor_count = UINT64_MAX */
    gguf_v3_hdr_t evil_hdr;
    evil_hdr.magic[0] = 'G';
    evil_hdr.magic[1] = 'G';
    evil_hdr.magic[2] = 'U';
    evil_hdr.magic[3] = 'F';
    evil_hdr.version = 3U;
    evil_hdr.tensor_count = 0xFFFFFFFFFFFFFFFFULL;
    evil_hdr.metadata_kv_count = 0ULL;

    int fd = open(g_tmp_gguf, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0, "create malicious 24-byte GGUF v3 temp file under /tmp");
    if (fd >= 0) {
        ssize_t written = write(fd, &evil_hdr, sizeof(evil_hdr));
        int close_rc = close(fd);
        CHECK(written == (ssize_t)sizeof(evil_hdr) && close_rc == 0,
              "write exact 24-byte malicious GGUF v3 header");

        struct stat sb;
        CHECK(stat(g_tmp_gguf, &sb) == 0 && sb.st_size == 24,
              "malicious GGUF v3 file size is exactly 24 bytes");

        char *inspect_argv[] = {
            (char *)KIRA_AI_BIN,
            (char *)"--inspect-gguf",
            g_tmp_gguf,
            NULL
        };
        int exit_code = 0;
        int run_rc = run_command_exit_code(KIRA_AI_BIN, inspect_argv, &exit_code);
        CHECK(run_rc == 0, "execute ./build/kira-ai --inspect-gguf <malicious_gguf>");
        CHECK(exit_code != 0,
              "kira-ai --inspect-gguf rejects tensor_count=0xFFFFFFFFFFFFFFFFULL with non-zero exit");

        (void)unlink(g_tmp_gguf);
    }

    /* 1b. Spawn ./build/kira-ai --daemon <tmp_sock> and query JSON:mem & JSON:version */
    (void)unlink(g_tmp_ai_sock);
    char *ai_argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--daemon",
        g_tmp_ai_sock,
        NULL
    };
    g_active_ai_pid = spawn_daemon(KIRA_AI_BIN, ai_argv);
    CHECK(g_active_ai_pid > 0, "spawn ./build/kira-ai --daemon");
    if (g_active_ai_pid <= 0) {
        return;
    }

    bool ready = wait_for_socket_ready(g_tmp_ai_sock, g_active_ai_pid, READY_TIMEOUT_MS);
    CHECK(ready, "kira-ai daemon AF_UNIX socket ready");
    if (!ready) {
        cleanup_child(&g_active_ai_pid);
        return;
    }

    char resp[IPC_RESP_CAP];

    /* Query JSON:mem */
    int rc_mem = unix_ipc_roundtrip(g_tmp_ai_sock, "JSON:mem", resp, sizeof(resp));
    CHECK(rc_mem == 0, "kira-ai AF_UNIX roundtrip for JSON:mem");
    if (rc_mem == 0) {
        CHECK(is_valid_json(resp), "JSON:mem response is valid RFC 8259 JSON");
        CHECK(strstr(resp, "\"jsonrpc\"") != NULL,
              "JSON:mem response contains \"jsonrpc\"");
    }

    /* Query JSON:version */
    int rc_ver = unix_ipc_roundtrip(g_tmp_ai_sock, "JSON:version", resp, sizeof(resp));
    CHECK(rc_ver == 0, "kira-ai AF_UNIX roundtrip for JSON:version");
    if (rc_ver == 0) {
        CHECK(is_valid_json(resp), "JSON:version response is valid RFC 8259 JSON");
        CHECK(strstr(resp, "\"jsonrpc\"") != NULL,
              "JSON:version response contains \"jsonrpc\"");
        CHECK(strstr(resp, "0.1.0-alpha") != NULL,
              "JSON:version response contains \"0.1.0-alpha\"");
    }

    /* SIGTERM and verify socket unlink */
    (void)stop_daemon_and_verify_unlink(&g_active_ai_pid, g_tmp_ai_sock, "kira-ai");
}

/* ============================================================================
 * Test 2: kira-init --supervise (Path-Traversal Restart Rejection + Status)
 * ============================================================================ */

static void test_kira_init_supervise_adversarial(void) {
    (void)unlink(g_tmp_init_sock);
    char *init_argv[] = {
        (char *)KIRA_INIT_BIN,
        (char *)"--supervise",
        g_tmp_init_sock,
        NULL
    };
    g_active_init_pid = spawn_daemon(KIRA_INIT_BIN, init_argv);
    CHECK(g_active_init_pid > 0, "spawn ./build/kira-init --supervise");
    if (g_active_init_pid <= 0) {
        return;
    }

    bool ready = wait_for_socket_ready(g_tmp_init_sock, g_active_init_pid, READY_TIMEOUT_MS);
    CHECK(ready, "kira-init supervisor AF_UNIX socket ready");
    if (!ready) {
        cleanup_child(&g_active_init_pid);
        return;
    }

    char resp[IPC_RESP_CAP];

    /* Adversarial path-traversal restart attempt */
    int rc_evil = unix_ipc_roundtrip(g_tmp_init_sock, "restart ../evil", resp, sizeof(resp));
    CHECK(rc_evil == 0, "kira-init AF_UNIX roundtrip for \"restart ../evil\"");
    if (rc_evil == 0) {
        CHECK(is_valid_json(resp), "restart ../evil response is valid RFC 8259 JSON");
        CHECK(strstr(resp, "\"ok\":false") != NULL,
              "restart ../evil rejected with \"ok\":false");
    }

    /* Supervisor must remain alive and serve valid status */
    CHECK(daemon_is_alive(g_active_init_pid),
          "kira-init supervisor remains alive after adversarial restart");

    int rc_status = unix_ipc_roundtrip(g_tmp_init_sock, "status", resp, sizeof(resp));
    CHECK(rc_status == 0, "kira-init AF_UNIX roundtrip for \"status\"");
    if (rc_status == 0) {
        CHECK(is_valid_json(resp), "status response is valid RFC 8259 JSON");
        CHECK(strstr(resp, "0.1.0-alpha") != NULL,
              "status response contains \"0.1.0-alpha\"");
    }

    /* SIGTERM and verify socket unlink */
    (void)stop_daemon_and_verify_unlink(&g_active_init_pid, g_tmp_init_sock, "kira-init");
}

int main(void) {
    (void)signal(SIGPIPE, SIG_IGN);
    (void)atexit(cleanup_all);

    long pid = (long)getpid();
    snprintf(g_tmp_gguf, sizeof(g_tmp_gguf), "/tmp/kira_t4w3_malicious_%ld.gguf", pid);
    snprintf(g_tmp_ai_sock, sizeof(g_tmp_ai_sock), "/tmp/kira_t4w3_ai_%ld.sock", pid);
    snprintf(g_tmp_init_sock, sizeof(g_tmp_init_sock), "/tmp/kira_t4w3_init_%ld.sock", pid);

    /* Ensure relative binary references stay anchored to CWD */
    (void)KIRA_CTL_BIN;

    test_kira_ai_adversarial();
    test_kira_init_supervise_adversarial();

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team4_wave3_adversarial (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team4_wave3_adversarial (%d/%d checks passed: "
           "kira-ai GGUF overflow rejection + JSON:mem/version + "
           "kira-init restart traversal rejection + SIGTERM socket unlink)\n",
           g_checks_run, g_checks_run);
    return 0;
}
