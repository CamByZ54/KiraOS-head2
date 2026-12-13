/*
 * test_team4_ai_mcp.c — KiraOS v0.1.0-alpha Team 4 Adversarial Security & IPC Test Suite
 *
 * End-to-end tests against the compiled ./build/kira-ai binary via fork/exec and AF_UNIX:
 *   1. Spawn ./build/kira-ai --daemon <tmp_sock>, send "launch sample_app.exe" -> verify "kira_execute".
 *   2. Send "JSON:status" -> verify response starts with '{' and contains "jsonrpc" and "2.0".
 *   3. Adversarial injection payload ("run \" ; rm -rf / \n\r") -> verify no raw unescaped
 *      newline/CR inside payload and daemon stays alive.
 *   4. Oversized 1024-byte payload -> verify daemon handles safely without crashing.
 *   5. Send SIGTERM to daemon -> verify clean exit (0) and <tmp_sock> is unlinked.
 *   6. Run ./build/kira-ai --inspect-gguf on a valid 24-byte GGUF v3 file (exit 0) and a
 *      corrupt "BAD!" file (non-zero exit), then unlink both temp files.
 */
#define _POSIX_C_SOURCE 200809L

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

#define KIRA_AI_BIN "./build/kira-ai"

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

static bool write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += (size_t)n;
    }
    return true;
}

static bool daemon_is_alive(pid_t pid) {
    int st = 0;
    pid_t w = waitpid(pid, &st, WNOHANG);
    return w == 0;
}

static int connect_unix_with_timeout(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct timeval tv;
    tv.tv_sec = 3;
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

/*
 * Send payload on an already-connected AF_UNIX fd (tolerating early peer close
 * when allow_partial_write is true for oversized payloads), read response, and close fd.
 */
static ssize_t ipc_exchange_fd(int fd,
                               const char *payload,
                               size_t payload_len,
                               bool allow_partial_write,
                               char *resp_buf,
                               size_t resp_cap) {
    if (fd < 0 || !payload || !resp_buf || resp_cap == 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    resp_buf[0] = '\0';

    size_t sent = 0;
    while (sent < payload_len) {
        ssize_t n = write(fd, payload + sent, payload_len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (allow_partial_write && (errno == EPIPE || errno == ECONNRESET)) {
                break;
            }
            close(fd);
            return -1;
        }
        if (n == 0) break;
        sent += (size_t)n;
    }

    (void)shutdown(fd, SHUT_WR);

    size_t total = 0;
    while (total + 1U < resp_cap) {
        ssize_t n = read(fd, resp_buf + total, resp_cap - 1U - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (allow_partial_write && errno == ECONNRESET && total > 0) {
                break;
            }
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    resp_buf[total] = '\0';
    close(fd);
    return (ssize_t)total;
}

static ssize_t ipc_exchange(const char *sock_path,
                            const char *payload,
                            size_t payload_len,
                            bool allow_partial_write,
                            char *resp_buf,
                            size_t resp_cap) {
    int fd = connect_unix_with_timeout(sock_path);
    if (fd < 0) return -1;
    return ipc_exchange_fd(fd, payload, payload_len, allow_partial_write, resp_buf, resp_cap);
}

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

/*
 * Fork and exec ./build/kira-ai with argv[], discarding child stdout/stderr.
 * Returns 0 if child exited normally (setting *exit_code_out), or -1 on error/signal.
 */
static int run_kira_ai_cmd(char *const argv[], int *exit_code_out) {
    if (!argv || !argv[0] || !exit_code_out) return -1;
    *exit_code_out = -1;

    pid_t pid = fork();
    if (pid < 0) return -1;

    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execv(argv[0], argv);
        _exit(127);
    }

    int status = 0;
    for (int attempt = 0; attempt < 200; attempt++) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                *exit_code_out = WEXITSTATUS(status);
                return 0;
            }
            return -1;
        }
        if (w < 0 && errno != EINTR) {
            return -1;
        }
        sleep_ms(20);
    }

    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        /* reap killed child */
    }
    return -1;
}

static void run_daemon_ipc_tests(void) {
    char tmpdir[] = "/tmp/kira_t4_ai_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL, "daemon: mkdtemp() created isolated socket directory");
    if (tmpdir[0] == '\0') return;

    char sock_path[PATH_MAX];
    int npath = snprintf(sock_path, sizeof(sock_path), "%s/kira_ai.sock", tmpdir);
    CHECK(npath > 0 && (size_t)npath < sizeof(sock_path), "daemon: formatted AF_UNIX socket path");

    pid_t pid = fork();
    CHECK(pid >= 0, "daemon: fork() succeeded");
    if (pid < 0) {
        (void)rmdir(tmpdir);
        return;
    }

    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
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

    /* Wait for daemon to bind and listen by establishing the Test 1 AF_UNIX connection */
    int first_fd = -1;
    bool died_early = false;
    for (int attempt = 0; attempt < 150; attempt++) {
        if (!daemon_is_alive(pid)) {
            died_early = true;
            break;
        }
        first_fd = connect_unix_with_timeout(sock_path);
        if (first_fd >= 0) {
            break;
        }
        sleep_ms(20);
    }
    CHECK(!died_early && first_fd >= 0, "Test 1: connected to kira-ai daemon over AF_UNIX");

    if (!died_early && first_fd >= 0) {
        char resp[4096];

        /* Test 1: "launch sample_app.exe" -> response contains "kira_execute" */
        ssize_t r1 = ipc_exchange_fd(first_fd, "launch sample_app.exe", strlen("launch sample_app.exe"),
                                     false, resp, sizeof(resp));
        CHECK(r1 > 0 && strstr(resp, "kira_execute") != NULL,
              "Test 1: \"run gta\" response contains \"kira_execute\"");

        /* Test 2: "JSON:status" -> starts with '{' and contains "jsonrpc" and "2.0" */
        ssize_t r2 = ipc_exchange(sock_path, "JSON:status", strlen("JSON:status"),
                                  false, resp, sizeof(resp));
        CHECK(r2 > 0 && resp[0] == '{',
              "Test 2: \"JSON:status\" response starts with '{'");
        CHECK(r2 > 0 && strstr(resp, "\"jsonrpc\"") != NULL && strstr(resp, "\"2.0\"") != NULL,
              "Test 2: \"JSON:status\" response contains \"jsonrpc\" and \"2.0\"");

        /* Test 3: Adversarial injection payload -> no raw unescaped CR/LF inside payload, daemon stays alive */
        const char *adv = "run \" ; rm -rf / \n\r";
        ssize_t r3 = ipc_exchange(sock_path, adv, strlen(adv),
                                  false, resp, sizeof(resp));
        CHECK(r3 > 0, "Test 3: adversarial injection payload returned a response");
        if (r3 > 0) {
            size_t payload_len = (size_t)r3;
            /* Allow at most a single protocol-terminating trailing '\n' if present */
            if (payload_len > 0 && resp[payload_len - 1U] == '\n') {
                payload_len--;
            }
            bool has_raw_nl = (memchr(resp, '\n', payload_len) != NULL);
            bool has_raw_cr = (memchr(resp, '\r', (size_t)r3) != NULL);
            CHECK(!has_raw_nl && !has_raw_cr,
                  "Test 3: response contains no raw unescaped newline/CR inside payload");
        }
        CHECK(daemon_is_alive(pid), "Test 3: daemon remained alive after adversarial injection payload");

        /* Test 4: Oversized 1024-byte payload -> daemon handles safely without crashing */
        char oversized[1024];
        memcpy(oversized, "run ", 4);
        memset(oversized + 4, 'A', sizeof(oversized) - 4);
        ssize_t r4 = ipc_exchange(sock_path, oversized, sizeof(oversized),
                                  true, resp, sizeof(resp));
        CHECK(r4 >= 0, "Test 4: oversized 1024-byte payload handled safely over AF_UNIX");
        CHECK(daemon_is_alive(pid), "Test 4: daemon remained alive after 1024-byte payload");

        /* Follow-up liveness probe to confirm daemon still serves requests cleanly */
        ssize_t r4_probe = ipc_exchange(sock_path, "launch sample_app.exe", strlen("launch sample_app.exe"),
                                        false, resp, sizeof(resp));
        CHECK(r4_probe > 0 && strstr(resp, "kira_execute") != NULL,
              "Test 4: daemon still responds normally after oversized payload");
    }

    /* Test 5: Send SIGTERM -> verify clean exit (0) and <tmp_sock> unlinked */
    bool exited_cleanly = false;
    if (!died_early) {
        CHECK(kill(pid, SIGTERM) == 0, "Test 5: sent SIGTERM to kira-ai daemon");

        int status = 0;
        bool reaped = false;
        for (int attempt = 0; attempt < 150; attempt++) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                reaped = true;
                break;
            }
            if (w < 0 && errno != EINTR) {
                break;
            }
            sleep_ms(20);
        }

        if (!reaped) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
                /* wait for SIGKILL */
            }
        } else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            exited_cleanly = true;
        }
    }
    CHECK(exited_cleanly, "Test 5: daemon exited cleanly (exit code 0) on SIGTERM");

    struct stat st;
    errno = 0;
    bool unlinked = (lstat(sock_path, &st) != 0 && errno == ENOENT);
    CHECK(unlinked, "Test 5: AF_UNIX socket was unlinked on SIGTERM shutdown");

    (void)unlink(sock_path);
    (void)rmdir(tmpdir);
}

static void run_gguf_inspect_tests(void) {
    char valid_path[] = "/tmp/kira_t4_gguf_valid_XXXXXX";
    char corrupt_path[] = "/tmp/kira_t4_gguf_corrupt_XXXXXX";

    int vfd = mkstemp(valid_path);
    CHECK(vfd >= 0, "Test 6: created valid GGUF v3 temp file in /tmp");

    int cfd = mkstemp(corrupt_path);
    CHECK(cfd >= 0, "Test 6: created corrupt GGUF temp file in /tmp");

    if (vfd >= 0) {
        uint8_t hdr[24];
        memcpy(hdr, "GGUF", 4);
        put_le32(hdr + 4, 3U);
        put_le64(hdr + 8, 32ULL);
        put_le64(hdr + 16, 16ULL);
        bool wrote_valid = write_all_fd(vfd, hdr, sizeof(hdr));
        (void)close(vfd);
        CHECK(wrote_valid, "Test 6: wrote 24-byte GGUF v3 header (v3, tensors=32, kv=16)");

        char *const argv_valid[] = {
            KIRA_AI_BIN,
            "--inspect-gguf",
            valid_path,
            NULL
        };
        int rc_valid = -1;
        int run_ok = run_kira_ai_cmd(argv_valid, &rc_valid);
        CHECK(run_ok == 0 && rc_valid == 0,
              "Test 6: ./build/kira-ai --inspect-gguf returned 0 on valid 24-byte GGUF v3 file");
    }

    if (cfd >= 0) {
        const char bad_magic[4] = {'B', 'A', 'D', '!'};
        bool wrote_corrupt = write_all_fd(cfd, bad_magic, sizeof(bad_magic));
        (void)close(cfd);
        CHECK(wrote_corrupt, "Test 6: wrote corrupt \"BAD!\" temp file");

        char *const argv_corrupt[] = {
            KIRA_AI_BIN,
            "--inspect-gguf",
            corrupt_path,
            NULL
        };
        int rc_corrupt = 0;
        int run_ok = run_kira_ai_cmd(argv_corrupt, &rc_corrupt);
        CHECK(run_ok == 0 && rc_corrupt != 0,
              "Test 6: ./build/kira-ai --inspect-gguf returned non-zero on corrupt \"BAD!\" file");
    }

    if (vfd >= 0) {
        CHECK(unlink(valid_path) == 0, "Test 6: unlinked valid GGUF temp file");
    }
    if (cfd >= 0) {
        CHECK(unlink(corrupt_path) == 0, "Test 6: unlinked corrupt GGUF temp file");
    }
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    run_daemon_ipc_tests();
    run_gguf_inspect_tests();

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team4_ai_mcp (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team4_ai_mcp (6/6 tests, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
