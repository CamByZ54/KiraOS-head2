/*
 * test_team1_supervisor_ipc.c — KiraOS v0.1.0-alpha Team 1 Supervisor IPC Integration Test
 *
 * Verifies live supervisor IPC end-to-end using binaries relative to CWD:
 *   Test 1: Fork/exec ./build/kira-init --supervise /tmp/kira_init_sup_<pid>.sock
 *           and wait up to 3s for the AF_UNIX socket to appear.
 *   Test 2: Run ./build/kira-ctl services <tmp_sock> and verify exit code 0
 *           and JSON output containing "0.1.0-alpha" and "services".
 *   Test 3: Send SIGTERM to kira-init, wait up to 3s for clean exit, and
 *           assert <tmp_sock> was cleanly unlinked.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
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

#define KIRA_INIT_BIN        "./build/kira-init"
#define KIRA_CTL_BIN         "./build/kira-ctl"
#define KIRA_EXPECTED_VER    "0.1.0-alpha"
#define SOCKET_WAIT_MS       3000LL
#define SHUTDOWN_WAIT_MS     3000LL
#define CTL_TIMEOUT_MS       5000LL
#define POLL_INTERVAL_MS     20L
#define CMD_OUT_CAP          65536U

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
        /* continue remaining sleep */
    }
}

static int run_command_capture(char *const argv[], char *out_buf, size_t out_cap,
                               int *exit_code_out) {
    if (!argv || !argv[0] || !out_buf || out_cap == 0 || !exit_code_out) {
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
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(pipefd[1]);
        execv(argv[0], argv);
        _exit(127);
    }

    close(pipefd[1]);

    /* Set read end non-blocking so we can enforce CTL_TIMEOUT_MS */
    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    size_t total = 0;
    bool eof_reached = false;
    bool reaped = false;
    int status = 0;
    long long deadline = monotonic_ms() + CTL_TIMEOUT_MS;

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
    return -1;
}

static bool has_json_object_delimiters(const char *s) {
    if (!s) return false;
    const char *open_brace = strchr(s, '{');
    const char *close_brace = strrchr(s, '}');
    return open_brace != NULL && close_brace != NULL && close_brace > open_brace;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    char sock_path[104];
    int sn = snprintf(sock_path, sizeof(sock_path), "/tmp/kira_init_sup_%ld.sock",
                      (long)getpid());
    bool path_ok = (sn > 0 && (size_t)sn < sizeof(sock_path));
    CHECK(path_ok, "unique /tmp/kira_init_sup_<pid>.sock path formatted");
    if (!path_ok) {
        return 1;
    }

    /* Ensure no stale socket file exists before starting */
    (void)unlink(sock_path);

    /* ------------------------------------------------------------------
     * Test 1: Fork/exec ./build/kira-init --supervise <tmp_sock>
     *         Wait up to 3s for the socket to appear.
     * ------------------------------------------------------------------ */
    pid_t sup_pid = fork();
    CHECK(sup_pid >= 0, "Test 1: fork() for kira-init supervisor succeeded");
    if (sup_pid < 0) {
        return 1;
    }

    if (sup_pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char *const argv[] = {
            KIRA_INIT_BIN,
            "--supervise",
            sock_path,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    bool sock_ready = false;
    bool sup_exited_early = false;
    int early_status = 0;
    long long sock_deadline = monotonic_ms() + SOCKET_WAIT_MS;

    while (monotonic_ms() <= sock_deadline) {
        pid_t w = waitpid(sup_pid, &early_status, WNOHANG);
        if (w == sup_pid) {
            sup_exited_early = true;
            break;
        }

        struct stat st;
        if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            sock_ready = true;
            break;
        }

        sleep_ms(POLL_INTERVAL_MS);
    }

    CHECK(!sup_exited_early, "Test 1: kira-init supervisor remained running during startup");
    CHECK(sock_ready, "Test 1: supervisor AF_UNIX socket appeared within 3s");

    /* ------------------------------------------------------------------
     * Test 2: Run ./build/kira-ctl services <tmp_sock>
     *         Verify exit 0 and JSON output containing "0.1.0-alpha"
     *         and "services".
     * ------------------------------------------------------------------ */
    if (sock_ready && !sup_exited_early) {
        char *const ctl_argv[] = {
            KIRA_CTL_BIN,
            "services",
            sock_path,
            NULL
        };
        char out_buf[CMD_OUT_CAP];
        int ctl_exit = -1;
        int rc = run_command_capture(ctl_argv, out_buf, sizeof(out_buf), &ctl_exit);

        CHECK(rc == 0 && ctl_exit == 0,
              "Test 2: ./build/kira-ctl services <tmp_sock> exited with code 0");
        CHECK(has_json_object_delimiters(out_buf),
              "Test 2: kira-ctl services output is a JSON object");
        CHECK(strstr(out_buf, "\"" KIRA_EXPECTED_VER "\"") != NULL,
              "Test 2: kira-ctl services JSON contains \"0.1.0-alpha\"");
        CHECK(strstr(out_buf, "\"services\"") != NULL,
              "Test 2: kira-ctl services JSON contains \"services\"");
    } else {
        CHECK(false, "Test 2: skipped because supervisor socket was not ready");
    }

    /* ------------------------------------------------------------------
     * Test 3: Send SIGTERM to kira-init, wait up to 3s for clean exit,
     *         and assert <tmp_sock> was cleanly unlinked.
     * ------------------------------------------------------------------ */
    bool exited_cleanly = false;
    if (!sup_exited_early) {
        CHECK(kill(sup_pid, SIGTERM) == 0, "Test 3: sent SIGTERM to kira-init");

        int status = 0;
        bool reaped = false;
        long long stop_deadline = monotonic_ms() + SHUTDOWN_WAIT_MS;

        while (monotonic_ms() <= stop_deadline) {
            pid_t w = waitpid(sup_pid, &status, WNOHANG);
            if (w == sup_pid) {
                reaped = true;
                break;
            }
            if (w < 0 && errno != EINTR) {
                break;
            }
            sleep_ms(POLL_INTERVAL_MS);
        }

        if (!reaped) {
            (void)kill(sup_pid, SIGKILL);
            while (waitpid(sup_pid, &status, 0) < 0 && errno == EINTR) {
                /* wait for forced termination */
            }
        } else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            exited_cleanly = true;
        }
    }

    CHECK(exited_cleanly, "Test 3: kira-init exited cleanly (exit code 0) within 3s on SIGTERM");

    struct stat st_after;
    errno = 0;
    bool sock_unlinked = (lstat(sock_path, &st_after) != 0 && errno == ENOENT);
    CHECK(sock_unlinked, "Test 3: supervisor socket was cleanly unlinked on shutdown");

    /* Best-effort cleanup if test failed and left socket behind */
    if (!sock_unlinked) {
        (void)unlink(sock_path);
    }

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_supervisor_ipc (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_supervisor_ipc (3/3 tests, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
