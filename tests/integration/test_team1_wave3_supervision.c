/*
 * test_team1_wave3_supervision.c — KiraOS v0.1.0-alpha Team 1 Wave 3
 * Live Multi-Daemon Supervision & Live Service-Restart End-to-End Test
 *
 * Verifies live multi-daemon supervision and zero-downtime service-restart
 * using binaries relative to CWD and unique temporary sockets under /tmp:
 *   Test 1: Fork/exec ./build/kira-init --supervise <init_sock> --spawn-ai <ai_sock>
 *           and wait up to 4s for both AF_UNIX sockets to appear.
 *   Test 2: Query ./build/kira-ctl ai <ai_sock> "JSON:status"
 *           and assert exit code 0 and "jsonrpc" in output.
 *   Test 3: Run ./build/kira-ctl service-restart <init_sock> kira-ai-daemon
 *           and assert exit code 0 and "restarted" in JSON output.
 *   Test 4: Wait up to 3s for <ai_sock> to be ready again and query
 *           ./build/kira-ctl ai <ai_sock> "JSON:status" -> assert exit code 0.
 *   Test 5: Send SIGTERM to kira-init, wait for clean exit, and assert
 *           <init_sock> was unlinked.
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
#define STARTUP_WAIT_MS      4000LL
#define RESTART_WAIT_MS      3000LL
#define SHUTDOWN_WAIT_MS     4000LL
#define CTL_TIMEOUT_MS       5000LL
#define POLL_INTERVAL_MS     25L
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

static bool is_unix_socket_present(const char *path) {
    struct stat st;
    return (path != NULL && lstat(path, &st) == 0 && S_ISSOCK(st.st_mode));
}

static bool has_json_object_delimiters(const char *s) {
    if (!s) {
        return false;
    }
    const char *open_brace = strchr(s, '{');
    const char *close_brace = strrchr(s, '}');
    return open_brace != NULL && close_brace != NULL && close_brace > open_brace;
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

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    char init_sock[104];
    char ai_sock[104];
    long self_pid = (long)getpid();

    int sn1 = snprintf(init_sock, sizeof(init_sock),
                       "/tmp/kira_w3_init_%ld.sock", self_pid);
    int sn2 = snprintf(ai_sock, sizeof(ai_sock),
                       "/tmp/kira_w3_ai_%ld.sock", self_pid);

    bool paths_ok = (sn1 > 0 && (size_t)sn1 < sizeof(init_sock) &&
                     sn2 > 0 && (size_t)sn2 < sizeof(ai_sock));
    CHECK(paths_ok, "unique /tmp socket paths formatted for kira-init and kira-ai");
    if (!paths_ok) {
        return 1;
    }

    /* Clean up any stale sockets before starting */
    (void)unlink(init_sock);
    (void)unlink(ai_sock);

    /* ------------------------------------------------------------------
     * Test 1: Fork/exec ./build/kira-init --supervise <init_sock> --spawn-ai <ai_sock>
     *         and wait up to 4s for both sockets to appear.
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
            init_sock,
            "--spawn-ai",
            ai_sock,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    bool init_sock_ready = false;
    bool ai_sock_ready = false;
    bool sup_exited_early = false;
    int early_status = 0;
    long long startup_deadline = monotonic_ms() + STARTUP_WAIT_MS;

    while (monotonic_ms() <= startup_deadline) {
        pid_t w = waitpid(sup_pid, &early_status, WNOHANG);
        if (w == sup_pid) {
            sup_exited_early = true;
            break;
        }

        init_sock_ready = is_unix_socket_present(init_sock);
        ai_sock_ready = is_unix_socket_present(ai_sock);
        if (init_sock_ready && ai_sock_ready) {
            break;
        }

        sleep_ms(POLL_INTERVAL_MS);
    }

    CHECK(!sup_exited_early,
          "Test 1: kira-init supervisor remained running during startup");
    CHECK(init_sock_ready,
          "Test 1: kira-init AF_UNIX socket appeared within 4s");
    CHECK(ai_sock_ready,
          "Test 1: spawned kira-ai AF_UNIX socket appeared within 4s");

    /* ------------------------------------------------------------------
     * Test 2: Query ./build/kira-ctl ai <ai_sock> "JSON:status"
     *         -> assert exit 0 and "jsonrpc" in output.
     * ------------------------------------------------------------------ */
    bool test2_ok = false;
    if (init_sock_ready && ai_sock_ready && !sup_exited_early) {
        char *const ai_argv[] = {
            KIRA_CTL_BIN,
            "ai",
            ai_sock,
            "JSON:status",
            NULL
        };
        char out_buf[CMD_OUT_CAP];
        int ctl_exit = -1;
        int rc = -1;

        /* Brief retry window in case bind() just completed before listen() */
        long long t2_deadline = monotonic_ms() + 1000LL;
        do {
            rc = run_command_capture(ai_argv, out_buf, sizeof(out_buf), &ctl_exit);
            if (rc == 0 && ctl_exit == 0) {
                break;
            }
            sleep_ms(POLL_INTERVAL_MS);
        } while (monotonic_ms() <= t2_deadline);

        CHECK(rc == 0 && ctl_exit == 0,
              "Test 2: ./build/kira-ctl ai <ai_sock> \"JSON:status\" exited with code 0");
        CHECK(strstr(out_buf, "\"jsonrpc\"") != NULL,
              "Test 2: kira-ctl ai status output contains \"jsonrpc\"");
        test2_ok = (rc == 0 && ctl_exit == 0 && strstr(out_buf, "\"jsonrpc\"") != NULL);
    } else {
        CHECK(false, "Test 2: skipped because supervisor/ai sockets were not ready");
    }
    (void)test2_ok;

    /* ------------------------------------------------------------------
     * Test 3: Run ./build/kira-ctl service-restart <init_sock> kira-ai-daemon
     *         -> assert exit 0 and "restarted" in JSON output.
     * ------------------------------------------------------------------ */
    bool restart_ok = false;
    if (init_sock_ready && !sup_exited_early) {
        char *const restart_argv[] = {
            KIRA_CTL_BIN,
            "service-restart",
            init_sock,
            "kira-ai-daemon",
            NULL
        };
        char out_buf[CMD_OUT_CAP];
        int ctl_exit = -1;
        int rc = run_command_capture(restart_argv, out_buf, sizeof(out_buf), &ctl_exit);

        CHECK(rc == 0 && ctl_exit == 0,
              "Test 3: ./build/kira-ctl service-restart <init_sock> kira-ai-daemon exited with code 0");
        CHECK(has_json_object_delimiters(out_buf),
              "Test 3: service-restart output is a JSON object");
        CHECK(strstr(out_buf, "restarted") != NULL,
              "Test 3: service-restart JSON output contains \"restarted\"");
        restart_ok = (rc == 0 && ctl_exit == 0 && strstr(out_buf, "restarted") != NULL);
    } else {
        CHECK(false, "Test 3: skipped because supervisor socket was not ready");
    }

    /* ------------------------------------------------------------------
     * Test 4: Wait up to 3s for <ai_sock> to be ready again and query
     *         ./build/kira-ctl ai <ai_sock> "JSON:status" again
     *         -> assert exit 0 (proving live zero-downtime restart).
     * ------------------------------------------------------------------ */
    if (restart_ok && !sup_exited_early) {
        char *const ai_argv[] = {
            KIRA_CTL_BIN,
            "ai",
            ai_sock,
            "JSON:status",
            NULL
        };
        char out_buf[CMD_OUT_CAP];
        out_buf[0] = '\0';
        int ctl_exit = -1;
        int rc = -1;
        bool post_restart_ready = false;
        long long restart_deadline = monotonic_ms() + RESTART_WAIT_MS;

        while (monotonic_ms() <= restart_deadline) {
            pid_t w = waitpid(sup_pid, &early_status, WNOHANG);
            if (w == sup_pid) {
                sup_exited_early = true;
                break;
            }

            if (is_unix_socket_present(ai_sock)) {
                rc = run_command_capture(ai_argv, out_buf, sizeof(out_buf), &ctl_exit);
                if (rc == 0 && ctl_exit == 0 && strstr(out_buf, "\"jsonrpc\"") != NULL) {
                    post_restart_ready = true;
                    break;
                }
            }

            sleep_ms(POLL_INTERVAL_MS);
        }

        CHECK(!sup_exited_early,
              "Test 4: kira-init supervisor remained running after service-restart");
        CHECK(post_restart_ready && rc == 0 && ctl_exit == 0,
              "Test 4: ./build/kira-ctl ai <ai_sock> \"JSON:status\" succeeded within 3s after restart");
        CHECK(strstr(out_buf, "\"jsonrpc\"") != NULL,
              "Test 4: post-restart kira-ctl ai status output contains \"jsonrpc\"");
    } else {
        CHECK(false, "Test 4: skipped because service-restart did not succeed");
    }

    /* ------------------------------------------------------------------
     * Test 5: Send SIGTERM to kira-init, wait for clean exit, and assert
     *         <init_sock> was unlinked.
     * ------------------------------------------------------------------ */
    bool exited_cleanly = false;
    if (!sup_exited_early) {
        CHECK(kill(sup_pid, SIGTERM) == 0, "Test 5: sent SIGTERM to kira-init");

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

    CHECK(exited_cleanly,
          "Test 5: kira-init exited cleanly (exit code 0) on SIGTERM");

    struct stat st_after;
    errno = 0;
    bool init_sock_unlinked = (lstat(init_sock, &st_after) != 0 && errno == ENOENT);
    CHECK(init_sock_unlinked,
          "Test 5: kira-init socket was cleanly unlinked on shutdown");

    /* Best-effort cleanup of temp sockets */
    if (!init_sock_unlinked) {
        (void)unlink(init_sock);
    }
    (void)unlink(ai_sock);

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave3_supervision (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_wave3_supervision (5/5 tests, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
