/*
 * test_team1_wave15_core_crypto_config.c — KiraOS v0.1.0-alpha Team 1 Wave 15
 * Core CLI, ai-inspect Symlink Rejection & Daemon Self-Test Verification
 *
 * Verifies Team 1 Wave 15 behaviors against compiled binaries in ./build/:
 *   1. ./build/kira-ctl --help exits 0 and advertises "ai-inspect" and
 *      "hardware-telemetry".
 *   2. Creates a temporary symlink under ./build/ and verifies
 *      ./build/kira-ctl ai-inspect /tmp/nonexistent_kira.sock <symlink>
 *      exits cleanly with a non-zero status (symlink rejected before IPC),
 *      cleaning up temporary files afterwards.
 *   3. Verifies ./build/kira-init --selftest, ./build/kira-pkg --selftest,
 *      and ./build/kira-ctl --selftest each exit cleanly with status 0.
 *
 * Auto-discovered by Makefile during `make qa`.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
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

#define KIRA_CTL_BIN            "./build/kira-ctl"
#define KIRA_INIT_BIN           "./build/kira-init"
#define KIRA_PKG_BIN            "./build/kira-pkg"

#define CMD_READ_TIMEOUT_MS     10000LL
#define SHUTDOWN_TIMEOUT_MS     2000LL
#define POLL_INTERVAL_MS        15L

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
 * Time & subprocess helpers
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

static void reap_child(pid_t child_pid) {
    if (child_pid <= 0) {
        return;
    }

    int status = 0;
    pid_t w = waitpid(child_pid, &status, WNOHANG);
    if (w == child_pid) {
        return;
    }

    (void)kill(child_pid, SIGTERM);
    long long deadline = monotonic_ms() + SHUTDOWN_TIMEOUT_MS;
    while (monotonic_ms() < deadline) {
        w = waitpid(child_pid, &status, WNOHANG);
        if (w == child_pid || (w < 0 && errno != EINTR)) {
            return;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    (void)kill(child_pid, SIGKILL);
    while (waitpid(child_pid, &status, 0) < 0 && errno == EINTR) {
        /* wait for SIGKILL reap */
    }
}

/*
 * Executes argv[0] capturing combined stdout+stderr up to out_cap - 1 bytes.
 * Returns the normal exit code (0..255) on WIFEXITED, or -1 on error/signal/timeout.
 */
static int run_cmd_capture(char *const argv[], char *out_buf, size_t out_cap) {
    if (out_buf && out_cap > 0U) {
        out_buf[0] = '\0';
    }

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
        if (pipefd[1] > STDERR_FILENO) {
            close(pipefd[1]);
        }

        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }

        execv(argv[0], argv);
        _exit(127);
    }

    close(pipefd[1]);

    size_t total = 0U;
    long long deadline = monotonic_ms() + CMD_READ_TIMEOUT_MS;
    char discard[256];

    for (;;) {
        long long remaining = deadline - monotonic_ms();
        if (remaining <= 0) {
            break;
        }

        struct pollfd pfd;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN;
        pfd.revents = 0;

        int prc = poll(&pfd, 1, (int)remaining);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            break;
        }

        ssize_t n;
        if (out_buf && out_cap > 1U && total + 1U < out_cap) {
            n = read(pipefd[0], out_buf + total, out_cap - 1U - total);
            if (n > 0) {
                total += (size_t)n;
                out_buf[total] = '\0';
                continue;
            }
        } else {
            n = read(pipefd[0], discard, sizeof(discard));
            if (n > 0) {
                continue;
            }
        }

        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        break;
    }
    close(pipefd[0]);

    int status = 0;
    long long wait_deadline = monotonic_ms() + SHUTDOWN_TIMEOUT_MS;
    while (monotonic_ms() < wait_deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                return WEXITSTATUS(status);
            }
            return -1;
        }
        if (w < 0 && errno != EINTR) {
            return -1;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    reap_child(pid);
    return -1;
}

/* ----------------------------------------------------------------------
 * Test 1: kira-ctl --help advertises ai-inspect and hardware-telemetry
 * ---------------------------------------------------------------------- */

static void test_kira_ctl_help_advertises_subcommands(void) {
    char *const argv[] = { KIRA_CTL_BIN, "--help", NULL };
    char out[16384];
    int rc = run_cmd_capture(argv, out, sizeof(out));

    CHECK(rc == 0, "./build/kira-ctl --help must exit 0");
    CHECK(strstr(out, "ai-inspect") != NULL,
          "./build/kira-ctl --help must advertise ai-inspect");
    CHECK(strstr(out, "hardware-telemetry") != NULL,
          "./build/kira-ctl --help must advertise hardware-telemetry");
}

/* ----------------------------------------------------------------------
 * Test 2: kira-ctl ai-inspect rejects temp symlink under ./build/
 * ---------------------------------------------------------------------- */

static void test_kira_ctl_ai_inspect_rejects_symlink(void) {
    char target_path[PATH_MAX];
    char link_path[PATH_MAX];
    int tn = snprintf(target_path, sizeof(target_path),
                      "./build/kira_t1w15_tgt_XXXXXX");
    CHECK(tn > 0 && (size_t)tn < sizeof(target_path),
          "construct temp target path under ./build/");
    if (tn <= 0 || (size_t)tn >= sizeof(target_path)) {
        return;
    }

    int fd = mkstemp(target_path);
    CHECK(fd >= 0, "create temp regular target file under ./build/");
    if (fd < 0) {
        return;
    }

    const char *sample = "kiraos wave15 symlink test payload\n";
    ssize_t w = write(fd, sample, strlen(sample));
    (void)close(fd);
    CHECK(w == (ssize_t)strlen(sample), "write temp target file payload");

    int ln = snprintf(link_path, sizeof(link_path),
                      "./build/kira_t1w15_sym_%ld.txt", (long)getpid());
    CHECK(ln > 0 && (size_t)ln < sizeof(link_path),
          "construct temp symlink path under ./build/");
    if (ln <= 0 || (size_t)ln >= sizeof(link_path)) {
        (void)unlink(target_path);
        return;
    }

    (void)unlink(link_path);
    int sret = symlink(target_path, link_path);
    CHECK(sret == 0, "create temp symlink under ./build/");
    if (sret != 0) {
        (void)unlink(target_path);
        return;
    }

    struct stat lst;
    CHECK(lstat(link_path, &lst) == 0 && S_ISLNK(lst.st_mode),
          "verify temp path is a symbolic link");

    char *const argv[] = {
        KIRA_CTL_BIN,
        "ai-inspect",
        "/tmp/nonexistent_kira.sock",
        link_path,
        NULL
    };
    char out[4096];
    int rc = run_cmd_capture(argv, out, sizeof(out));

    (void)unlink(link_path);
    (void)unlink(target_path);

    CHECK(rc > 0,
          "./build/kira-ctl ai-inspect must exit cleanly non-zero on symlink input");
}

/* ----------------------------------------------------------------------
 * Test 3: kira-init, kira-pkg, and kira-ctl --selftest exit 0
 * ---------------------------------------------------------------------- */

static void test_core_daemons_selftest(void) {
    char out[8192];

    char *const init_argv[] = { KIRA_INIT_BIN, "--selftest", NULL };
    int init_rc = run_cmd_capture(init_argv, out, sizeof(out));
    CHECK(init_rc == 0, "./build/kira-init --selftest must exit 0");

    char *const pkg_argv[] = { KIRA_PKG_BIN, "--selftest", NULL };
    int pkg_rc = run_cmd_capture(pkg_argv, out, sizeof(out));
    CHECK(pkg_rc == 0, "./build/kira-pkg --selftest must exit 0");

    char *const ctl_argv[] = { KIRA_CTL_BIN, "--selftest", NULL };
    int ctl_rc = run_cmd_capture(ctl_argv, out, sizeof(out));
    CHECK(ctl_rc == 0, "./build/kira-ctl --selftest must exit 0");
}

int main(void) {
    test_kira_ctl_help_advertises_subcommands();
    test_kira_ctl_ai_inspect_rejects_symlink();
    test_core_daemons_selftest();

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "test_team1_wave15_core_crypto_config: %d/%d checks failed\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("test_team1_wave15_core_crypto_config: %d/%d checks passed\n",
           g_checks_run, g_checks_run);
    return 0;
}
