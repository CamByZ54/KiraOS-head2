/*
 * test_team3_wave3_pkg_exec_boot.c — KiraOS v0.1.0-alpha Team 3 Wave 3 E2E Test
 *
 * Standalone C11 end-to-end integration test verifying:
 *   Test 1: Real end-to-end kira-pkg -> kira-run --exec-pkg:
 *           Pack ./build/kira-ai into <tmp>/ai.kira as ai.app, install into
 *           <tmp>/store, run ./build/kira-run --mem-mb 256 --cpu-sec 5
 *           --exec-pkg <tmp>/store ai.app --query version (exit 0, output
 *           contains "KiraOS v0.1.0-alpha"), and verify path traversal
 *           ../escape exits non-zero.
 *   Test 2: scripts/kira-shader-cache.sh with XDG_CACHE_HOME=<tmp>/cache:
 *           init cyberpunk2077, stats --json (contains "0.1.0-alpha"),
 *           and clean cyberpunk2077.
 *   Test 3: scripts/kira-apk-inspect.sh:
 *           Create a valid synthetic .apk ZIP via python3 containing
 *           AndroidManifest.xml, classes.dex, and lib/x86_64/libdemo.so;
 *           run scripts/kira-apk-inspect.sh <tmp>/demo.apk --json
 *           (exit 0, output contains "x86_64" and "has_manifest").
 *   Test 4: scripts/kira-qemu-boot.sh --dry-run and
 *           scripts/kira-rootfs-bundle.sh <tmp>/boot_bundle:
 *           Verify both exit 0 and <tmp>/boot_bundle/initramfs.cpio.gz
 *           and <tmp>/boot_bundle/manifest.json exist.
 */
#define _POSIX_C_SOURCE 200809L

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

#define KIRA_PKG_BIN       "./build/kira-pkg"
#define KIRA_RUN_BIN       "./build/kira-run"
#define KIRA_AI_BIN        "./build/kira-ai"
#define SHADER_CACHE_SH    "scripts/kira-shader-cache.sh"
#define APK_INSPECT_SH     "scripts/kira-apk-inspect.sh"
#define QEMU_BOOT_SH       "scripts/kira-qemu-boot.sh"
#define ROOTFS_BUNDLE_SH   "scripts/kira-rootfs-bundle.sh"

#define OUT_BUF_CAP        65536U
#define CMD_TIMEOUT_MS     60000L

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
 * Run an executable via fork()+execvp(), always unsetting BASH_ENV in the
 * child, optionally setting one environment variable (env_key=env_val),
 * capturing stdout into out_buf, and enforcing a bounded timeout.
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
 * Test 1: Real End-to-End kira-pkg -> kira-run --exec-pkg
 * -------------------------------------------------------------------------- */
static void test_pkg_exec_e2e(const char *tmp_dir, char *out_buf, size_t out_cap) {
    char ai_kira[PATH_MAX];
    char store_dir[PATH_MAX];

    CHECK(join_path(ai_kira, sizeof(ai_kira), tmp_dir, "ai.kira"),
          "construct <tmp>/ai.kira path");
    CHECK(join_path(store_dir, sizeof(store_dir), tmp_dir, "store"),
          "construct <tmp>/store path");

    int rc = -1;
    const char *const pack_argv[] = {
        KIRA_PKG_BIN, "pack", "ai.app", KIRA_AI_BIN, ai_kira, NULL
    };
    CHECK(run_cmd_capture(pack_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-pkg pack ai.app ./build/kira-ai <tmp>/ai.kira exits 0");
    CHECK(file_exists_nonempty(ai_kira),
          "<tmp>/ai.kira bundle exists and is non-empty");

    rc = -1;
    const char *const install_argv[] = {
        KIRA_PKG_BIN, "install", ai_kira, store_dir, NULL
    };
    CHECK(run_cmd_capture(install_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-pkg install <tmp>/ai.kira <tmp>/store exits 0");

    rc = -1;
    const char *const exec_argv[] = {
        KIRA_RUN_BIN,
        "--mem-mb", "256",
        "--cpu-sec", "5",
        "--exec-pkg", store_dir, "ai.app",
        "--query", "version",
        NULL
    };
    CHECK(run_cmd_capture(exec_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-run --mem-mb 256 --cpu-sec 5 --exec-pkg <tmp>/store ai.app --query version exits 0");
    CHECK(strstr(out_buf, "KiraOS v0.1.0-alpha") != NULL,
          "kira-run --exec-pkg output contains \"KiraOS v0.1.0-alpha\"");

    rc = 0;
    const char *const traversal_argv[] = {
        KIRA_RUN_BIN, "--exec-pkg", store_dir, "../escape", NULL
    };
    CHECK(run_cmd_capture(traversal_argv, out_buf, out_cap, &rc) == 0 && rc != 0,
          "kira-run --exec-pkg <tmp>/store ../escape exits non-zero (traversal blocked)");
}

/* --------------------------------------------------------------------------
 * Test 2: scripts/kira-shader-cache.sh
 * -------------------------------------------------------------------------- */
static void test_shader_cache(const char *tmp_dir, char *out_buf, size_t out_cap) {
    char cache_dir[PATH_MAX];
    CHECK(join_path(cache_dir, sizeof(cache_dir), tmp_dir, "cache"),
          "construct <tmp>/cache path");

    int rc = -1;
    const char *const init_argv[] = {
        "/bin/bash", SHADER_CACHE_SH, "init", "cyberpunk2077", NULL
    };
    CHECK(run_cmd_capture_env(init_argv, "XDG_CACHE_HOME", cache_dir,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-shader-cache.sh init cyberpunk2077 exits 0");

    rc = -1;
    const char *const stats_argv[] = {
        "/bin/bash", SHADER_CACHE_SH, "stats", "--json", NULL
    };
    CHECK(run_cmd_capture_env(stats_argv, "XDG_CACHE_HOME", cache_dir,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-shader-cache.sh stats --json exits 0");
    CHECK(strstr(out_buf, "0.1.0-alpha") != NULL,
          "kira-shader-cache.sh stats --json output contains \"0.1.0-alpha\"");

    rc = -1;
    const char *const clean_argv[] = {
        "/bin/bash", SHADER_CACHE_SH, "clean", "cyberpunk2077", NULL
    };
    CHECK(run_cmd_capture_env(clean_argv, "XDG_CACHE_HOME", cache_dir,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-shader-cache.sh clean cyberpunk2077 exits 0");
}

/* --------------------------------------------------------------------------
 * Test 3: scripts/kira-apk-inspect.sh
 * -------------------------------------------------------------------------- */
static void test_apk_inspect(const char *tmp_dir, char *out_buf, size_t out_cap) {
    char apk_path[PATH_MAX];
    CHECK(join_path(apk_path, sizeof(apk_path), tmp_dir, "demo.apk"),
          "construct <tmp>/demo.apk path");

    const char *py_gen =
        "import sys, zipfile\n"
        "with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as zf:\n"
        "    zf.writestr('AndroidManifest.xml', b'\\x03\\x00\\x08\\x00KIRA_DEMO_MANIFEST')\n"
        "    zf.writestr('classes.dex', b'dex\\n035\\x00' + b'\\x00' * 32)\n"
        "    zf.writestr('lib/x86_64/libdemo.so', b'\\x7fELF\\x02\\x01\\x01' + b'\\x00' * 57)\n";

    int rc = -1;
    const char *const py_argv[] = {
        "python3", "-c", py_gen, apk_path, NULL
    };
    CHECK(run_cmd_capture(py_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "python3 creates valid synthetic <tmp>/demo.apk ZIP");
    CHECK(file_exists_nonempty(apk_path),
          "<tmp>/demo.apk exists and is non-empty");

    rc = -1;
    const char *const inspect_argv[] = {
        "/bin/bash", APK_INSPECT_SH, apk_path, "--json", NULL
    };
    CHECK(run_cmd_capture(inspect_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-apk-inspect.sh <tmp>/demo.apk --json exits 0");
    CHECK(strstr(out_buf, "x86_64") != NULL,
          "kira-apk-inspect.sh JSON output contains \"x86_64\"");
    CHECK(strstr(out_buf, "has_manifest") != NULL,
          "kira-apk-inspect.sh JSON output contains \"has_manifest\"");
}

/* --------------------------------------------------------------------------
 * Test 4: scripts/kira-qemu-boot.sh & scripts/kira-rootfs-bundle.sh
 * -------------------------------------------------------------------------- */
static void test_qemu_and_rootfs_bundle(const char *tmp_dir, char *out_buf, size_t out_cap) {
    char bundle_dir[PATH_MAX];
    char initramfs_path[PATH_MAX];
    char manifest_path[PATH_MAX];

    CHECK(join_path(bundle_dir, sizeof(bundle_dir), tmp_dir, "boot_bundle"),
          "construct <tmp>/boot_bundle path");
    CHECK(join_path(initramfs_path, sizeof(initramfs_path), bundle_dir, "initramfs.cpio.gz"),
          "construct <tmp>/boot_bundle/initramfs.cpio.gz path");
    CHECK(join_path(manifest_path, sizeof(manifest_path), bundle_dir, "manifest.json"),
          "construct <tmp>/boot_bundle/manifest.json path");

    int rc = -1;
    const char *const qemu_argv[] = {
        "/bin/bash", QEMU_BOOT_SH, "--dry-run", NULL
    };
    CHECK(run_cmd_capture(qemu_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-qemu-boot.sh --dry-run exits 0");

    rc = -1;
    const char *const bundle_argv[] = {
        "/bin/bash", ROOTFS_BUNDLE_SH, bundle_dir, NULL
    };
    CHECK(run_cmd_capture(bundle_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-rootfs-bundle.sh <tmp>/boot_bundle exits 0");
    CHECK(file_exists_nonempty(initramfs_path),
          "<tmp>/boot_bundle/initramfs.cpio.gz exists and is non-empty");
    CHECK(file_exists_nonempty(manifest_path),
          "<tmp>/boot_bundle/manifest.json exists and is non-empty");
}

int main(void) {
    char cwd[PATH_MAX];
    char tmp_template[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)) || snprintf(tmp_template, sizeof(tmp_template), "%s/build/kira_t3w3_XXXXXX", cwd) >= (int)sizeof(tmp_template)) { return 1; }
    char *tmp_dir = mkdtemp(tmp_template);
    if (!tmp_dir) {
        fprintf(stderr, "FAIL: mkdtemp(%s) failed: %s\n", tmp_template, strerror(errno));
        return 1;
    }

    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        (void)remove_tree(tmp_dir);
        return 1;
    }

    test_pkg_exec_e2e(tmp_dir, out_buf, OUT_BUF_CAP);
    test_shader_cache(tmp_dir, out_buf, OUT_BUF_CAP);
    test_apk_inspect(tmp_dir, out_buf, OUT_BUF_CAP);
    test_qemu_and_rootfs_bundle(tmp_dir, out_buf, OUT_BUF_CAP);

    free(out_buf);
    if (remove_tree(tmp_dir) != 0) {
        fprintf(stderr, "WARN: failed to clean up %s\n", tmp_dir);
    }

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave3_pkg_exec_boot (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave3_pkg_exec_boot (%d checks)\n", g_checks_run);
    return 0;
}
