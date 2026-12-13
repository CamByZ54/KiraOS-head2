/*
 * test_team1_wave16_rfc15_dag_crash_toml.c — KiraOS v0.1.0-alpha Team 1 Wave 16
 * RFC-W15-T1-A/B Live Integration Test (DAG Boot-Plan, Crash List/Show & Symlink Rejection)
 *
 * Verifies Team 1 Wave 16 behaviors against compiled binaries in ./build/:
 *   1. Spawns ./build/kira-init --supervise <tmp_sock>, waits for socket readiness,
 *      runs ./build/kira-ctl boot-plan --sock <tmp_sock> --json and asserts exit 0
 *      plus JSON containing "ok":true, "waves", and "critical_path_ms", then cleanly
 *      terminates the supervisor via SIGTERM + waitpid().
 *   2. Runs ./build/kira-ctl crash-list --dir <empty_tmp_dir> --json and asserts
 *      exit 0 plus "count":0 (or "count": 0).
 *   3. Writes a minimal valid crash report file inside <tmp_dir>/test.crash, runs
 *      ./build/kira-ctl crash-show <tmp_dir>/test.crash --json and asserts exit 0
 *      plus "ok":true.
 *   4. Creates a symlink <tmp_dir>/link.crash -> test.crash, runs
 *      ./build/kira-ctl crash-show <tmp_dir>/link.crash --json and asserts non-zero
 *      exit (symlink rejected via O_NOFOLLOW), then cleans up all temp files.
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

#define SOCKET_WAIT_MS          4000LL
#define CMD_READ_TIMEOUT_MS     10000LL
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

static bool json_has_ok_true(const char *s) {
    if (s == NULL) {
        return false;
    }
    return strstr(s, "\"ok\":true") != NULL || strstr(s, "\"ok\": true") != NULL;
}

static bool json_has_count_zero(const char *s) {
    if (s == NULL) {
        return false;
    }
    return strstr(s, "\"count\":0") != NULL || strstr(s, "\"count\": 0") != NULL;
}

/*
 * Sends SIGTERM to child_pid and waits up to SHUTDOWN_TIMEOUT_MS via waitpid().
 * Falls back to SIGKILL if the child does not exit cleanly within the timeout.
 * Returns true if the child terminated cleanly on SIGTERM (without SIGKILL).
 */
static bool terminate_and_reap(pid_t child_pid) {
    if (child_pid <= 0) {
        return true;
    }

    int status = 0;
    pid_t w = waitpid(child_pid, &status, WNOHANG);
    if (w == child_pid) {
        return true;
    }

    (void)kill(child_pid, SIGTERM);
    long long deadline = monotonic_ms() + SHUTDOWN_TIMEOUT_MS;
    while (monotonic_ms() < deadline) {
        w = waitpid(child_pid, &status, WNOHANG);
        if (w == child_pid) {
            return true;
        }
        if (w < 0 && errno != EINTR) {
            return true;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    (void)kill(child_pid, SIGKILL);
    while (waitpid(child_pid, &status, 0) < 0 && errno == EINTR) {
        /* wait for SIGKILL reap */
    }
    return false;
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

    (void)terminate_and_reap(pid);
    return -1;
}

static bool write_all(int fd, const char *buf, size_t len) {
    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        written += (size_t)n;
    }
    return true;
}

/* ----------------------------------------------------------------------
 * Test 1: Live kira-init --supervise + kira-ctl boot-plan --sock --json
 * ---------------------------------------------------------------------- */

static void test_boot_plan_live_supervisor(void) {
    char sock_path[104];
    int sn = snprintf(sock_path, sizeof(sock_path),
                      "/tmp/kira_t1w16_sup_%ld.sock", (long)getpid());
    CHECK(sn > 0 && (size_t)sn < sizeof(sock_path),
          "Test 1: format unique supervisor socket path");
    if (sn <= 0 || (size_t)sn >= sizeof(sock_path)) {
        return;
    }

    (void)unlink(sock_path);

    pid_t sup_pid = fork();
    CHECK(sup_pid >= 0, "Test 1: fork() for kira-init --supervise succeeded");
    if (sup_pid < 0) {
        return;
    }

    if (sup_pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        char *const sup_argv[] = {
            KIRA_INIT_BIN,
            "--supervise",
            sock_path,
            NULL
        };
        execv(sup_argv[0], sup_argv);
        _exit(127);
    }

    bool sock_ready = false;
    bool exited_early = false;
    int early_status = 0;
    long long deadline = monotonic_ms() + SOCKET_WAIT_MS;

    while (monotonic_ms() <= deadline) {
        pid_t w = waitpid(sup_pid, &early_status, WNOHANG);
        if (w == sup_pid) {
            exited_early = true;
            break;
        }

        struct stat st;
        if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            sock_ready = true;
            break;
        }
        sleep_ms(POLL_INTERVAL_MS);
    }

    CHECK(!exited_early, "Test 1: kira-init supervisor remained alive during startup");
    CHECK(sock_ready, "Test 1: kira-init AF_UNIX socket became ready within 4s");

    if (sock_ready && !exited_early) {
        char *const ctl_argv[] = {
            KIRA_CTL_BIN,
            "boot-plan",
            "--sock",
            sock_path,
            "--json",
            NULL
        };
        char out[16384];
        int rc = run_cmd_capture(ctl_argv, out, sizeof(out));

        CHECK(rc == 0,
              "Test 1: ./build/kira-ctl boot-plan --sock <tmp_sock> --json must exit 0");
        CHECK(json_has_ok_true(out),
              "Test 1: boot-plan JSON output must contain \"ok\":true");
        CHECK(strstr(out, "\"waves\"") != NULL,
              "Test 1: boot-plan JSON output must contain \"waves\"");
        CHECK(strstr(out, "\"critical_path_ms\"") != NULL,
              "Test 1: boot-plan JSON output must contain \"critical_path_ms\"");
    }

    bool clean_stop = terminate_and_reap(sup_pid);
    CHECK(clean_stop, "Test 1: kira-init supervisor terminated cleanly on SIGTERM");
    (void)unlink(sock_path);
}

/* ----------------------------------------------------------------------
 * Test 2: kira-ctl crash-list --dir <empty_tmp_dir> --json
 * ---------------------------------------------------------------------- */

static void test_crash_list_empty_dir(void) {
    char dir_tmpl[PATH_MAX];
    int dn = snprintf(dir_tmpl, sizeof(dir_tmpl), "/tmp/kira_t1w16_empty_XXXXXX");
    CHECK(dn > 0 && (size_t)dn < sizeof(dir_tmpl),
          "Test 2: format temp empty dir template");
    if (dn <= 0 || (size_t)dn >= sizeof(dir_tmpl)) {
        return;
    }

    char *dir_path = mkdtemp(dir_tmpl);
    CHECK(dir_path != NULL, "Test 2: mkdtemp() created empty crash directory");
    if (dir_path == NULL) {
        return;
    }

    char *const argv[] = {
        KIRA_CTL_BIN,
        "crash-list",
        "--dir",
        dir_path,
        "--json",
        NULL
    };
    char out[8192];
    int rc = run_cmd_capture(argv, out, sizeof(out));

    (void)rmdir(dir_path);

    CHECK(rc == 0,
          "Test 2: ./build/kira-ctl crash-list --dir <empty_tmp_dir> --json must exit 0");
    CHECK(json_has_count_zero(out),
          "Test 2: crash-list JSON output on empty dir must contain \"count\":0");
}

/* ----------------------------------------------------------------------
 * Tests 3 & 4: kira-ctl crash-show valid report + O_NOFOLLOW symlink rejection
 * ---------------------------------------------------------------------- */

static void test_crash_show_valid_and_symlink_rejection(void) {
    char dir_tmpl[PATH_MAX];
    int dn = snprintf(dir_tmpl, sizeof(dir_tmpl), "/tmp/kira_t1w16_crash_XXXXXX");
    CHECK(dn > 0 && (size_t)dn < sizeof(dir_tmpl),
          "Test 3/4: format temp crash dir template");
    if (dn <= 0 || (size_t)dn >= sizeof(dir_tmpl)) {
        return;
    }

    char *dir_path = mkdtemp(dir_tmpl);
    CHECK(dir_path != NULL, "Test 3/4: mkdtemp() created temp crash directory");
    if (dir_path == NULL) {
        return;
    }

    char report_path[PATH_MAX];
    char link_path[PATH_MAX];
    int rn = snprintf(report_path, sizeof(report_path), "%s/test.crash", dir_path);
    int ln = snprintf(link_path, sizeof(link_path), "%s/link.crash", dir_path);
    CHECK(rn > 0 && (size_t)rn < sizeof(report_path),
          "Test 3/4: format test.crash path");
    CHECK(ln > 0 && (size_t)ln < sizeof(link_path),
          "Test 3/4: format link.crash path");
    if (rn <= 0 || (size_t)rn >= sizeof(report_path) ||
        ln <= 0 || (size_t)ln >= sizeof(link_path)) {
        (void)rmdir(dir_path);
        return;
    }

    static const char k_valid_crash_report[] =
        "KIRA_CRASH_REPORT_V1\n"
        "os_version=KiraOS v0.1.0-alpha\n"
        "component=kira-init\n"
        "reason=wave16-integration-test\n"
        "signal_num=11\n"
        "signal_name=SIGSEGV\n"
        "signal_desc=Segmentation fault\n"
        "fault_addr=0x0\n"
        "pid=1234\n"
        "ppid=1\n"
        "uid=0\n"
        "sysname=Linux\n"
        "kernel_release=6.12.0\n"
        "machine=x86_64\n"
        "timestamp_epoch=1796688000\n"
        "timestamp_utc=2026-12-08T00:00:00Z\n"
        "frame_count=1\n"
        "frame[0]=0x401000 kira_test_frame\n"
        "END_KIRA_CRASH_REPORT\n";

    int fd = open(report_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    CHECK(fd >= 0, "Test 3: create minimal valid test.crash file (0600)");
    if (fd < 0) {
        (void)rmdir(dir_path);
        return;
    }

    bool wrote = write_all(fd, k_valid_crash_report, sizeof(k_valid_crash_report) - 1U);
    (void)close(fd);
    CHECK(wrote, "Test 3: write minimal valid crash report payload");

    /* Test 3: crash-show on regular valid report must exit 0 with "ok":true */
    {
        char *const argv[] = {
            KIRA_CTL_BIN,
            "crash-show",
            report_path,
            "--json",
            NULL
        };
        char out[16384];
        int rc = run_cmd_capture(argv, out, sizeof(out));

        CHECK(rc == 0,
              "Test 3: ./build/kira-ctl crash-show <tmp_dir>/test.crash --json must exit 0");
        CHECK(json_has_ok_true(out),
              "Test 3: crash-show JSON output must contain \"ok\":true");
    }

    /* Test 4: crash-show on symlink link.crash -> test.crash must exit non-zero */
    {
        int sret = symlink("test.crash", link_path);
        CHECK(sret == 0, "Test 4: create symlink link.crash -> test.crash");
        if (sret == 0) {
            struct stat lst;
            CHECK(lstat(link_path, &lst) == 0 && S_ISLNK(lst.st_mode),
                  "Test 4: verify link.crash is a symbolic link");

            char *const argv[] = {
                KIRA_CTL_BIN,
                "crash-show",
                link_path,
                "--json",
                NULL
            };
            char out[8192];
            int rc = run_cmd_capture(argv, out, sizeof(out));

            CHECK(rc > 0,
                  "Test 4: ./build/kira-ctl crash-show must reject symlink with non-zero exit");
        }
    }

    (void)unlink(link_path);
    (void)unlink(report_path);
    (void)rmdir(dir_path);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    test_boot_plan_live_supervisor();
    test_crash_list_empty_dir();
    test_crash_show_valid_and_symlink_rejection();

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "test_team1_wave16_rfc15_dag_crash_toml: %d/%d checks failed\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("test_team1_wave16_rfc15_dag_crash_toml: %d/%d checks passed\n",
           g_checks_run, g_checks_run);
    return 0;
}
