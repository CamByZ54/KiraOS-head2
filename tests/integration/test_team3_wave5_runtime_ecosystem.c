/*
 * test_team3_wave5_runtime_ecosystem.c — KiraOS v0.1.0-alpha Team 3 Wave 5 Integration Test
 *
 * Standalone C11 integration test verifying Team 3 Wave 5 runtime, gaming,
 * Android/PWA, and initramfs ecosystem features:
 *   Test 1: ./build/kira-run --audit-sandbox --json exits 0 and emits
 *           "version", "landlock_abi", and "seccomp_available".
 *   Test 2: scripts/kira-wine-prefix.sh lifecycle with XDG_DATA_HOME=<tmp>/data:
 *           init cyberpunk2077 -> status cyberpunk2077 --json -> list --json ->
 *           clean cyberpunk2077, plus rejects init ../evil cleanly.
 *   Test 3: scripts/kira-proton-launch.sh --list-prefixes --json exits 0 and
 *           emits "0.1.0-alpha".
 *   Test 4: scripts/kira-waydroid-bridge.sh --status --json exits 0 and emits
 *           "0.1.0-alpha".
 *   Test 5: scripts/kira-pwa-launch.sh rejects --remove-manifest ../evil cleanly.
 *   Test 6: scripts/kira-initramfs-stage.sh --stage <tmp>/stage
 *           --pack <tmp>/initramfs.cpio.gz followed by
 *           --verify <tmp>/initramfs.cpio.gz exits 0.
 */
#define _XOPEN_SOURCE 700

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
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

#define KIRA_RUN_BIN        "./build/kira-run"
#define WINE_PREFIX_SH      "scripts/kira-wine-prefix.sh"
#define PROTON_LAUNCH_SH    "scripts/kira-proton-launch.sh"
#define WAYDROID_BRIDGE_SH  "scripts/kira-waydroid-bridge.sh"
#define PWA_LAUNCH_SH       "scripts/kira-pwa-launch.sh"
#define INITRAMFS_STAGE_SH  "scripts/kira-initramfs-stage.sh"

#define OUT_BUF_CAP         65536U
#define CMD_TIMEOUT_MS      60000L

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

static long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

static bool join_path(char *dst, size_t cap, const char *dir, const char *name) {
    if (!dst || cap == 0U || !dir || !name) {
        return false;
    }
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap;
}

static bool file_exists_nonempty(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) {
        return false;
    }
    return S_ISREG(st.st_mode) && st.st_size > 0;
}

static int remove_tree(const char *path) {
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
        if (remove_tree(child) != 0) {
            rc = -1;
        }
    }
    closedir(dir);

    if (rmdir(path) != 0) {
        rc = -1;
    }
    return rc;
}

static bool make_abs_temp_dir(char *out_dir, size_t cap) {
    if (!out_dir || cap == 0U) {
        return false;
    }

    char build_abs[PATH_MAX];
    char tmpl[PATH_MAX];
    int n = 0;

    if (realpath("build", build_abs) != NULL && build_abs[0] == '/') {
        n = snprintf(tmpl, sizeof(tmpl), "%s/kira_t3w5_XXXXXX", build_abs);
    } else {
        n = snprintf(tmpl, sizeof(tmpl), "/tmp/kira_t3w5_XXXXXX");
    }
    if (n <= 0 || (size_t)n >= sizeof(tmpl)) {
        return false;
    }

    char *created = mkdtemp(tmpl);
    if (!created || created[0] != '/') {
        return false;
    }

    size_t len = strlen(created);
    if (len + 1U > cap) {
        (void)remove_tree(created);
        return false;
    }
    memcpy(out_dir, created, len + 1U);
    return true;
}

static void drain_pipe_fd(int fd, char *out_buf, size_t out_cap, size_t *out_len) {
    char discard[1024];
    for (;;) {
        ssize_t n;
        if (out_buf && out_cap > 0U && *out_len + 1U < out_cap) {
            n = read(fd, out_buf + *out_len, out_cap - 1U - *out_len);
            if (n > 0) {
                *out_len += (size_t)n;
                continue;
            }
        } else {
            n = read(fd, discard, sizeof(discard));
            if (n > 0) {
                continue;
            }
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
}

/*
 * Run an executable via fork()+execvp(), always calling unsetenv("BASH_ENV")
 * in the child before execvp(), optionally setting one environment variable
 * (env_key=env_val), capturing stdout into out_buf, and enforcing a bounded
 * timeout.
 */
static int run_cmd_capture_env(const char *const argv[],
                               const char *env_key,
                               const char *env_val,
                               char *out_buf,
                               size_t out_cap,
                               int *exit_code_out) {
    if (!argv || !argv[0] || !exit_code_out) {
        return -1;
    }
    *exit_code_out = -1;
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
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        close(pipefd[1]);

        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        unsetenv("BASH_ENV");
        if (env_key && env_val) {
            (void)setenv(env_key, env_val, 1);
        }

        char *exec_argv[32];
        size_t i = 0U;
        while (argv[i] != NULL && i + 1U < (sizeof(exec_argv) / sizeof(exec_argv[0]))) {
            exec_argv[i] = (char *)(uintptr_t)argv[i];
            i++;
        }
        exec_argv[i] = NULL;

        execvp(exec_argv[0], exec_argv);
        _exit(127);
    }

    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    size_t out_len = 0U;
    int status = 0;
    bool child_exited = false;
    long deadline = monotonic_ms() + CMD_TIMEOUT_MS;

    for (;;) {
        struct pollfd pfd;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN | POLLHUP;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, 50);
        if (pr > 0) {
            drain_pipe_fd(pipefd[0], out_buf, out_cap, &out_len);
        }

        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            child_exited = true;
            drain_pipe_fd(pipefd[0], out_buf, out_cap, &out_len);
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }

        if (monotonic_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
            close(pipefd[0]);
            if (out_buf && out_cap > 0U) {
                out_buf[out_len] = '\0';
            }
            return -2;
        }
    }

    close(pipefd[0]);
    if (out_buf && out_cap > 0U) {
        out_buf[out_len] = '\0';
    }

    if (!child_exited) {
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

static int run_cmd_capture(const char *const argv[],
                           char *out_buf,
                           size_t out_cap,
                           int *exit_code_out) {
    return run_cmd_capture_env(argv, NULL, NULL, out_buf, out_cap, exit_code_out);
}

/* --------------------------------------------------------------------------
 * Test 1: ./build/kira-run --audit-sandbox --json
 * -------------------------------------------------------------------------- */
static void test_kira_run_audit_sandbox(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        KIRA_RUN_BIN, "--audit-sandbox", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-run --audit-sandbox --json exits 0");
    CHECK(strstr(out_buf, "\"version\"") != NULL,
          "kira-run --audit-sandbox --json emits \"version\"");
    CHECK(strstr(out_buf, "\"landlock_abi\"") != NULL,
          "kira-run --audit-sandbox --json emits \"landlock_abi\"");
    CHECK(strstr(out_buf, "\"seccomp_available\"") != NULL,
          "kira-run --audit-sandbox --json emits \"seccomp_available\"");
}

/* --------------------------------------------------------------------------
 * Test 2: scripts/kira-wine-prefix.sh lifecycle & traversal rejection
 * -------------------------------------------------------------------------- */
static void test_wine_prefix_lifecycle(const char *tmp_dir,
                                       char *out_buf,
                                       size_t out_cap) {
    char xdg_data[PATH_MAX];
    CHECK(join_path(xdg_data, sizeof(xdg_data), tmp_dir, "data"),
          "construct absolute <tmp>/data XDG_DATA_HOME path");

    int rc = -1;
    const char *const init_argv[] = {
        "/bin/bash", WINE_PREFIX_SH, "init", "cyberpunk2077", NULL
    };
    CHECK(run_cmd_capture_env(init_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-wine-prefix.sh init cyberpunk2077 exits 0");

    rc = -1;
    const char *const status_argv[] = {
        "/bin/bash", WINE_PREFIX_SH, "status", "cyberpunk2077", "--json", NULL
    };
    CHECK(run_cmd_capture_env(status_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-wine-prefix.sh status cyberpunk2077 --json exits 0");
    CHECK(strchr(out_buf, '{') != NULL && strstr(out_buf, "cyberpunk2077") != NULL,
          "kira-wine-prefix.sh status cyberpunk2077 --json emits JSON mentioning cyberpunk2077");

    rc = -1;
    const char *const list_argv[] = {
        "/bin/bash", WINE_PREFIX_SH, "list", "--json", NULL
    };
    CHECK(run_cmd_capture_env(list_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-wine-prefix.sh list --json exits 0");
    CHECK(strchr(out_buf, '{') != NULL && strstr(out_buf, "cyberpunk2077") != NULL,
          "kira-wine-prefix.sh list --json emits JSON listing cyberpunk2077");

    rc = -1;
    const char *const clean_argv[] = {
        "/bin/bash", WINE_PREFIX_SH, "clean", "cyberpunk2077", NULL
    };
    CHECK(run_cmd_capture_env(clean_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-wine-prefix.sh clean cyberpunk2077 exits 0");

    rc = 0;
    const char *const evil_argv[] = {
        "/bin/bash", WINE_PREFIX_SH, "init", "../evil", NULL
    };
    CHECK(run_cmd_capture_env(evil_argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc != 0 && rc < 128,
          "kira-wine-prefix.sh rejects init ../evil cleanly (non-zero exit)");
}

/* --------------------------------------------------------------------------
 * Test 3: scripts/kira-proton-launch.sh --list-prefixes --json
 * -------------------------------------------------------------------------- */
static void test_proton_list_prefixes(const char *tmp_dir,
                                      char *out_buf,
                                      size_t out_cap) {
    char xdg_data[PATH_MAX];
    CHECK(join_path(xdg_data, sizeof(xdg_data), tmp_dir, "data"),
          "construct <tmp>/data XDG_DATA_HOME path for proton-launch");

    int rc = -1;
    const char *const argv[] = {
        "/bin/bash", PROTON_LAUNCH_SH, "--list-prefixes", "--json", NULL
    };
    CHECK(run_cmd_capture_env(argv, "XDG_DATA_HOME", xdg_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-proton-launch.sh --list-prefixes --json exits 0");
    CHECK(strstr(out_buf, "\"0.1.0-alpha\"") != NULL,
          "kira-proton-launch.sh --list-prefixes --json emits \"0.1.0-alpha\"");
}

/* --------------------------------------------------------------------------
 * Test 4: scripts/kira-waydroid-bridge.sh --status --json
 * -------------------------------------------------------------------------- */
static void test_waydroid_status_json(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "/bin/bash", WAYDROID_BRIDGE_SH, "--status", "--json", NULL
    };
    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-waydroid-bridge.sh --status --json exits 0");
    CHECK(strstr(out_buf, "\"0.1.0-alpha\"") != NULL,
          "kira-waydroid-bridge.sh --status --json emits \"0.1.0-alpha\"");
}

/* --------------------------------------------------------------------------
 * Test 5: scripts/kira-pwa-launch.sh --remove-manifest ../evil rejection
 * -------------------------------------------------------------------------- */
static void test_pwa_remove_manifest_rejection(const char *tmp_dir,
                                               char *out_buf,
                                               size_t out_cap) {
    char pwa_data[PATH_MAX];
    CHECK(join_path(pwa_data, sizeof(pwa_data), tmp_dir, "pwa_data"),
          "construct <tmp>/pwa_data XDG_DATA_HOME path");

    int rc = 0;
    const char *const argv[] = {
        "/bin/bash", PWA_LAUNCH_SH, "--remove-manifest", "../evil", NULL
    };
    CHECK(run_cmd_capture_env(argv, "XDG_DATA_HOME", pwa_data,
                              out_buf, out_cap, &rc) == 0 && rc != 0 && rc < 128,
          "kira-pwa-launch.sh rejects --remove-manifest ../evil cleanly");
}

/* --------------------------------------------------------------------------
 * Test 6: scripts/kira-initramfs-stage.sh --stage --pack followed by --verify
 * -------------------------------------------------------------------------- */
static void test_initramfs_stage_pack_verify(const char *tmp_dir,
                                             char *out_buf,
                                             size_t out_cap) {
    char stage_dir[PATH_MAX];
    char cpio_path[PATH_MAX];

    CHECK(join_path(stage_dir, sizeof(stage_dir), tmp_dir, "initramfs"),
          "construct absolute <tmp>/stage path");
    CHECK(join_path(cpio_path, sizeof(cpio_path), tmp_dir, "initramfs.cpio.gz"),
          "construct absolute <tmp>/initramfs.cpio.gz path");

    int rc = -1;
    const char *const pack_argv[] = {
        "/bin/bash", INITRAMFS_STAGE_SH,
        "--stage", stage_dir,
        "--pack",
        NULL
    };
    CHECK(run_cmd_capture(pack_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-initramfs-stage.sh --stage <tmp>/stage --pack <tmp>/initramfs.cpio.gz exits 0");
    CHECK(file_exists_nonempty(cpio_path),
          "<tmp>/initramfs.cpio.gz exists and is non-empty");

    rc = -1;
    const char *const verify_argv[] = {
        "/bin/bash", INITRAMFS_STAGE_SH,
        "--verify", cpio_path,
        NULL
    };
    CHECK(run_cmd_capture(verify_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-initramfs-stage.sh --verify <tmp>/initramfs.cpio.gz exits 0");
}

int main(void) {
    char tmp_dir[PATH_MAX];
    if (!make_abs_temp_dir(tmp_dir, sizeof(tmp_dir))) {
        fprintf(stderr, "FAIL: failed to create absolute temp directory: %s\n",
                strerror(errno));
        return 1;
    }

    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        (void)remove_tree(tmp_dir);
        return 1;
    }

    test_kira_run_audit_sandbox(out_buf, OUT_BUF_CAP);
    test_wine_prefix_lifecycle(tmp_dir, out_buf, OUT_BUF_CAP);
    test_proton_list_prefixes(tmp_dir, out_buf, OUT_BUF_CAP);
    test_waydroid_status_json(out_buf, OUT_BUF_CAP);
    test_pwa_remove_manifest_rejection(tmp_dir, out_buf, OUT_BUF_CAP);
    test_initramfs_stage_pack_verify(tmp_dir, out_buf, OUT_BUF_CAP);

    free(out_buf);
    if (remove_tree(tmp_dir) != 0) {
        fprintf(stderr, "WARN: failed to clean up %s\n", tmp_dir);
    }

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave5_runtime_ecosystem (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave5_runtime_ecosystem (%d checks)\n", g_checks_run);
    return 0;
}
