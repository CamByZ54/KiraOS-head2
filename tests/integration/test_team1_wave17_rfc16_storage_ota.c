/*
 * test_team1_wave17_rfc16_storage_ota.c — KiraOS v0.1.0-alpha Team 1 Wave 17
 * RFC-W16-T1-A/B Live Integration Test (Storage/OTA Hardening & Live CLI/Selftests)
 *
 * Verifies Team 1 Wave 17 behaviors against compiled binaries in ./build/:
 *   1. Runs ./build/kira-ctl --help and asserts exit 0 plus output containing
 *      "ota-status" and "ota-rollback".
 *   2. Creates a clean temporary directory via mkdtemp("/tmp/kira_w17_XXXXXX"),
 *      runs ./build/kira-ctl ota-status --state <tmp>/missing.txt --json and
 *      asserts exit 0 plus JSON containing "ok":true and "initialized":false.
 *   3. Runs ./build/kira-ctl ota-rollback --state <tmp>/missing.txt --json and
 *      asserts clean non-zero exit (no crash/signal) plus JSON containing
 *      "ok":false.
 *   4. Runs ./build/kira-init --selftest and ./build/kira-ctl --selftest and
 *      asserts both exit 0.
 *
 * Auto-discovered by scripts/kira-qa-suite.sh during `make qa`.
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
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_CTL_BIN            "./build/kira-ctl"
#define KIRA_INIT_BIN           "./build/kira-init"

#define CMD_READ_TIMEOUT_MS     15000LL
#define SHUTDOWN_TIMEOUT_MS     3000LL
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
 * Time, JSON & subprocess helpers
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

static bool json_has_field_bool(const char *s, const char *key, bool val) {
    if (s == NULL || key == NULL) {
        return false;
    }
    char compact[128];
    char spaced[128];
    const char *vstr = val ? "true" : "false";
    int n1 = snprintf(compact, sizeof(compact), "\"%s\":%s", key, vstr);
    int n2 = snprintf(spaced, sizeof(spaced), "\"%s\": %s", key, vstr);
    if (n1 <= 0 || (size_t)n1 >= sizeof(compact) ||
        n2 <= 0 || (size_t)n2 >= sizeof(spaced)) {
        return false;
    }
    return strstr(s, compact) != NULL || strstr(s, spaced) != NULL;
}

static void terminate_and_reap(pid_t child_pid) {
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
        if (w == child_pid) {
            return;
        }
        if (w < 0 && errno != EINTR) {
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

    terminate_and_reap(pid);
    return -1;
}

/* ----------------------------------------------------------------------
 * Test 1: kira-ctl --help advertises ota-status and ota-rollback
 * ---------------------------------------------------------------------- */

static void test_ctl_help_ota_commands(void) {
    char *const argv[] = {
        KIRA_CTL_BIN,
        "--help",
        NULL
    };
    char out[16384];
    int rc = run_cmd_capture(argv, out, sizeof(out));

    CHECK(rc == 0,
          "Test 1: ./build/kira-ctl --help must exit 0");
    CHECK(strstr(out, "ota-status") != NULL,
          "Test 1: ./build/kira-ctl --help output must contain \"ota-status\"");
    CHECK(strstr(out, "ota-rollback") != NULL,
          "Test 1: ./build/kira-ctl --help output must contain \"ota-rollback\"");
}

/* ----------------------------------------------------------------------
 * Tests 2 & 3: kira-ctl ota-status and ota-rollback on missing state file
 * ---------------------------------------------------------------------- */

static void test_ctl_ota_missing_state(void) {
    char dir_tmpl[PATH_MAX];
    int dn = snprintf(dir_tmpl, sizeof(dir_tmpl), "/tmp/kira_w17_XXXXXX");
    CHECK(dn > 0 && (size_t)dn < sizeof(dir_tmpl),
          "Test 2/3: format mkdtemp template /tmp/kira_w17_XXXXXX");
    if (dn <= 0 || (size_t)dn >= sizeof(dir_tmpl)) {
        return;
    }

    char *dir_path = mkdtemp(dir_tmpl);
    CHECK(dir_path != NULL,
          "Test 2/3: mkdtemp(\"/tmp/kira_w17_XXXXXX\") created temp directory");
    if (dir_path == NULL) {
        return;
    }

    char missing_path[PATH_MAX];
    int mn = snprintf(missing_path, sizeof(missing_path), "%s/missing.txt", dir_path);
    CHECK(mn > 0 && (size_t)mn < sizeof(missing_path),
          "Test 2/3: format missing OTA state file path");
    if (mn <= 0 || (size_t)mn >= sizeof(missing_path)) {
        (void)rmdir(dir_path);
        return;
    }

    /* Test 2: ota-status on missing state must exit 0 with ok:true & initialized:false */
    {
        char *const argv[] = {
            KIRA_CTL_BIN,
            "ota-status",
            "--state",
            missing_path,
            "--json",
            NULL
        };
        char out[8192];
        int rc = run_cmd_capture(argv, out, sizeof(out));

        CHECK(rc == 0,
              "Test 2: ./build/kira-ctl ota-status --state <tmp>/missing.txt --json must exit 0");
        CHECK(json_has_field_bool(out, "ok", true),
              "Test 2: ota-status JSON output must contain \"ok\":true");
        CHECK(json_has_field_bool(out, "initialized", false),
              "Test 2: ota-status JSON output must contain \"initialized\":false");
    }

    /* Test 3: ota-rollback on missing state must exit non-zero cleanly with ok:false */
    {
        char *const argv[] = {
            KIRA_CTL_BIN,
            "ota-rollback",
            "--state",
            missing_path,
            "--json",
            NULL
        };
        char out[8192];
        int rc = run_cmd_capture(argv, out, sizeof(out));

        CHECK(rc > 0,
              "Test 3: ./build/kira-ctl ota-rollback --state <tmp>/missing.txt --json must exit non-zero cleanly");
        CHECK(json_has_field_bool(out, "ok", false),
              "Test 3: ota-rollback JSON output must contain \"ok\":false");
    }

    (void)unlink(missing_path);
    (void)rmdir(dir_path);
}

/* ----------------------------------------------------------------------
 * Test 4: kira-init --selftest and kira-ctl --selftest exit 0
 * ---------------------------------------------------------------------- */

static void test_init_and_ctl_selftests(void) {
    {
        char *const argv[] = {
            KIRA_INIT_BIN,
            "--selftest",
            NULL
        };
        char out[16384];
        int rc = run_cmd_capture(argv, out, sizeof(out));
        CHECK(rc == 0,
              "Test 4a: ./build/kira-init --selftest must exit 0");
    }

    {
        char *const argv[] = {
            KIRA_CTL_BIN,
            "--selftest",
            NULL
        };
        char out[16384];
        int rc = run_cmd_capture(argv, out, sizeof(out));
        CHECK(rc == 0,
              "Test 4b: ./build/kira-ctl --selftest must exit 0");
    }
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    test_ctl_help_ota_commands();
    test_ctl_ota_missing_state();
    test_init_and_ctl_selftests();

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "test_team1_wave17_rfc16_storage_ota: %d/%d checks failed\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("test_team1_wave17_rfc16_storage_ota: %d/%d checks passed\n",
           g_checks_run, g_checks_run);
    return 0;
}
