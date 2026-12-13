/*
 * test_team3_wave4_runtime_hardening.c — KiraOS v0.1.0-alpha Team 3 Wave 4 Integration Test
 *
 * Standalone C11 integration test verifying Team 3 Wave 4 runtime, gaming,
 * Android/PWA, and boot hardening closures:
 *   Test 1: kira-run --exec-pkg <tmp_store> evil.link where payload.bin is a
 *           symlink to ./build/kira-ai exits non-zero (O_NOFOLLOW rejection).
 *   Test 2: scripts/kira-qemu-boot.sh rejects invalid --memory abc and
 *           comma-injected --ovmf /tmp/a,readonly=off.fd with non-zero exit,
 *           while --memory 2048 --smp 2 --dry-run exits 0.
 *   Test 3: scripts/kira-shader-cache.sh rejects a symlinked game directory
 *           during init.
 *   Test 4: scripts/kira-proton-launch.sh --shader-cache cyberpunk2077
 *           --dry-run exits 0 and mentions DXVK_STATE_CACHE_PATH or
 *           VKD3D_SHADER_CACHE_PATH.
 *   Test 5: scripts/kira-waydroid-bridge.sh --inspect <valid.apk> --json
 *           exits 0 and contains "signature_check" and "structural_v1_sf".
 *   Test 6: scripts/kira-pwa-launch.sh --list-manifests --json exits 0 and
 *           contains "0.1.0-alpha".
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
#define KIRA_AI_BIN         "./build/kira-ai"
#define QEMU_BOOT_SH        "scripts/kira-qemu-boot.sh"
#define SHADER_CACHE_SH     "scripts/kira-shader-cache.sh"
#define PROTON_LAUNCH_SH    "scripts/kira-proton-launch.sh"
#define WAYDROID_BRIDGE_SH  "scripts/kira-waydroid-bridge.sh"
#define PWA_LAUNCH_SH       "scripts/kira-pwa-launch.sh"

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

static bool mkdir_single(const char *path) {
    if (mkdir(path, 0755) == 0) {
        return true;
    }
    return errno == EEXIST;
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
 * child before execvp(), optionally setting one environment variable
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
 * Test 1: kira-run --exec-pkg O_NOFOLLOW symlink rejection
 * -------------------------------------------------------------------------- */
static void test_exec_pkg_symlink_rejection(const char *tmp_dir,
                                            char *out_buf,
                                            size_t out_cap) {
    char store_dir[PATH_MAX];
    char active_dir[PATH_MAX];
    char pkg_dir[PATH_MAX];
    char payload_link[PATH_MAX];
    char ai_abs[PATH_MAX];

    CHECK(join_path(store_dir, sizeof(store_dir), tmp_dir, "store"),
          "construct <tmp>/store path");
    CHECK(join_path(active_dir, sizeof(active_dir), store_dir, "active"),
          "construct <tmp>/store/active path");
    CHECK(join_path(pkg_dir, sizeof(pkg_dir), active_dir, "evil.link"),
          "construct <tmp>/store/active/evil.link path");
    CHECK(join_path(payload_link, sizeof(payload_link), pkg_dir, "payload.bin"),
          "construct <tmp>/store/active/evil.link/payload.bin path");
    CHECK(realpath(KIRA_AI_BIN, ai_abs) != NULL,
          "resolve absolute path of ./build/kira-ai");

    CHECK(mkdir_single(store_dir) && mkdir_single(active_dir) && mkdir_single(pkg_dir),
          "create synthetic store directory tree under build/");
    CHECK(symlink(ai_abs, payload_link) == 0,
          "create symlink payload.bin -> ./build/kira-ai");

    int rc = 0;
    const char *const exec_argv[] = {
        KIRA_RUN_BIN, "--exec-pkg", store_dir, "evil.link", "--query", "version", NULL
    };
    CHECK(run_cmd_capture(exec_argv, out_buf, out_cap, &rc) == 0 && rc != 0,
          "kira-run --exec-pkg <tmp_store> evil.link rejects symlinked payload.bin (non-zero exit)");
    CHECK(strstr(out_buf, "KiraOS v0.1.0-alpha") == NULL,
          "kira-run --exec-pkg evil.link did not execute symlink target kira-ai");
}

/* --------------------------------------------------------------------------
 * Test 2: kira-qemu-boot.sh numeric & OVMF option injection validation
 * -------------------------------------------------------------------------- */
static void test_qemu_boot_hardening(char *out_buf, size_t out_cap) {
    int rc = 0;
    const char *const bad_mem_argv[] = {
        "/bin/bash", QEMU_BOOT_SH, "--memory", "abc", "--dry-run", NULL
    };
    CHECK(run_cmd_capture(bad_mem_argv, out_buf, out_cap, &rc) == 0 && rc != 0,
          "kira-qemu-boot.sh --memory abc --dry-run exits non-zero");

    rc = 0;
    const char *const bad_ovmf_argv[] = {
        "/bin/bash", QEMU_BOOT_SH, "--ovmf", "/tmp/a,readonly=off.fd", "--dry-run", NULL
    };
    CHECK(run_cmd_capture(bad_ovmf_argv, out_buf, out_cap, &rc) == 0 && rc != 0,
          "kira-qemu-boot.sh --ovmf /tmp/a,readonly=off.fd --dry-run exits non-zero");

    rc = -1;
    const char *const valid_argv[] = {
        "/bin/bash", QEMU_BOOT_SH, "--memory", "2048", "--smp", "2", "--dry-run", NULL
    };
    CHECK(run_cmd_capture(valid_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-qemu-boot.sh --memory 2048 --smp 2 --dry-run exits 0");
    CHECK(strstr(out_buf, "-m 2048") != NULL && strstr(out_buf, "-smp 2") != NULL,
          "kira-qemu-boot.sh --dry-run output includes -m 2048 and -smp 2");
}

/* --------------------------------------------------------------------------
 * Test 3: kira-shader-cache.sh symlinked game directory rejection in init
 * -------------------------------------------------------------------------- */
static void test_shader_cache_symlink_rejection(const char *tmp_dir,
                                                char *out_buf,
                                                size_t out_cap) {
    char cache_home[PATH_MAX];
    char kiraos_dir[PATH_MAX];
    char shaders_dir[PATH_MAX];
    char target_dir[PATH_MAX];
    char target_abs[PATH_MAX];
    char game_link[PATH_MAX];
    char leaked_meta[PATH_MAX];

    CHECK(join_path(cache_home, sizeof(cache_home), tmp_dir, "shader_cache"),
          "construct <tmp>/shader_cache path");
    CHECK(join_path(kiraos_dir, sizeof(kiraos_dir), cache_home, "kiraos"),
          "construct <tmp>/shader_cache/kiraos path");
    CHECK(join_path(shaders_dir, sizeof(shaders_dir), kiraos_dir, "shaders"),
          "construct <tmp>/shader_cache/kiraos/shaders path");
    CHECK(join_path(target_dir, sizeof(target_dir), tmp_dir, "shader_symlink_target"),
          "construct <tmp>/shader_symlink_target path");
    CHECK(join_path(game_link, sizeof(game_link), shaders_dir, "evilgame"),
          "construct symlinked game directory path");
    CHECK(join_path(leaked_meta, sizeof(leaked_meta), target_dir, "metadata.json"),
          "construct target metadata.json path");

    CHECK(mkdir_single(cache_home) &&
          mkdir_single(kiraos_dir) &&
          mkdir_single(shaders_dir) &&
          mkdir_single(target_dir),
          "create shader cache parent dirs and symlink target dir");
    CHECK(realpath(target_dir, target_abs) != NULL,
          "resolve absolute path of shader symlink target");
    CHECK(symlink(target_abs, game_link) == 0,
          "create symlinked game directory in shader cache");

    int rc = 0;
    const char *const init_argv[] = {
        "/bin/bash", SHADER_CACHE_SH, "init", "evilgame", NULL
    };
    CHECK(run_cmd_capture_env(init_argv, "XDG_CACHE_HOME", cache_home,
                              out_buf, out_cap, &rc) == 0 && rc != 0,
          "kira-shader-cache.sh init rejects symlinked game directory");
    CHECK(access(leaked_meta, F_OK) != 0,
          "kira-shader-cache.sh did not write metadata.json through symlink");
}

/* --------------------------------------------------------------------------
 * Test 4: kira-proton-launch.sh --shader-cache integration
 * -------------------------------------------------------------------------- */
static void test_proton_shader_cache_dry_run(const char *tmp_dir,
                                             char *out_buf,
                                             size_t out_cap) {
    char proton_cache[PATH_MAX];
    CHECK(join_path(proton_cache, sizeof(proton_cache), tmp_dir, "proton_cache"),
          "construct <tmp>/proton_cache path");

    int rc = -1;
    const char *const proton_argv[] = {
        "/bin/bash", PROTON_LAUNCH_SH, "--shader-cache", "cyberpunk2077", "--dry-run", NULL
    };
    CHECK(run_cmd_capture_env(proton_argv, "XDG_CACHE_HOME", proton_cache,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-proton-launch.sh --shader-cache cyberpunk2077 --dry-run exits 0");
    CHECK(strstr(out_buf, "DXVK_STATE_CACHE_PATH") != NULL ||
          strstr(out_buf, "VKD3D_SHADER_CACHE_PATH") != NULL,
          "kira-proton-launch.sh output mentions DXVK_STATE_CACHE_PATH or VKD3D_SHADER_CACHE_PATH");
}

/* --------------------------------------------------------------------------
 * Test 5: kira-waydroid-bridge.sh --inspect <valid.apk> --json
 * -------------------------------------------------------------------------- */
static void test_waydroid_apk_inspect(const char *tmp_dir,
                                      char *out_buf,
                                      size_t out_cap) {
    char apk_path[PATH_MAX];
    CHECK(join_path(apk_path, sizeof(apk_path), tmp_dir, "valid.apk"),
          "construct <tmp>/valid.apk path");

    const char *py_gen =
        "import sys, zipfile\n"
        "with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as zf:\n"
        "    zf.writestr('AndroidManifest.xml', b'\\x03\\x00\\x08\\x00KIRA_VALID_MANIFEST')\n"
        "    zf.writestr('classes.dex', b'dex\\n035\\x00' + b'\\x00' * 32)\n"
        "    zf.writestr('lib/x86_64/libdemo.so', b'\\x7fELF\\x02\\x01\\x01' + b'\\x00' * 57)\n"
        "    zf.writestr('META-INF/MANIFEST.MF', b'Manifest-Version: 1.0\\r\\n\\r\\n')\n"
        "    zf.writestr('META-INF/CERT.SF', b'Signature-Version: 1.0\\r\\n\\r\\n')\n";

    int rc = -1;
    const char *const py_argv[] = {
        "python3", "-c", py_gen, apk_path, NULL
    };
    CHECK(run_cmd_capture(py_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "python3 creates valid synthetic <tmp>/valid.apk ZIP");
    CHECK(file_exists_nonempty(apk_path),
          "<tmp>/valid.apk exists and is non-empty");

    rc = -1;
    const char *const inspect_argv[] = {
        "/bin/bash", WAYDROID_BRIDGE_SH, "--inspect", apk_path, "--json", NULL
    };
    CHECK(run_cmd_capture(inspect_argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-waydroid-bridge.sh --inspect <valid.apk> --json exits 0");
    CHECK(strstr(out_buf, "\"signature_check\"") != NULL,
          "kira-waydroid-bridge.sh JSON output contains \"signature_check\"");
    CHECK(strstr(out_buf, "\"structural_v1_sf\"") != NULL,
          "kira-waydroid-bridge.sh JSON output contains \"structural_v1_sf\"");
}

/* --------------------------------------------------------------------------
 * Test 6: kira-pwa-launch.sh --list-manifests --json
 * -------------------------------------------------------------------------- */
static void test_pwa_list_manifests(const char *tmp_dir,
                                    char *out_buf,
                                    size_t out_cap) {
    char pwa_data[PATH_MAX];
    CHECK(join_path(pwa_data, sizeof(pwa_data), tmp_dir, "pwa_data"),
          "construct <tmp>/pwa_data path");

    int rc = -1;
    const char *const list_argv[] = {
        "/bin/bash", PWA_LAUNCH_SH, "--list-manifests", "--json", NULL
    };
    CHECK(run_cmd_capture_env(list_argv, "XDG_DATA_HOME", pwa_data,
                              out_buf, out_cap, &rc) == 0 && rc == 0,
          "kira-pwa-launch.sh --list-manifests --json exits 0");
    CHECK(strstr(out_buf, "\"0.1.0-alpha\"") != NULL,
          "kira-pwa-launch.sh --list-manifests --json output contains \"0.1.0-alpha\"");
}

int main(void) {
    char tmp_template[] = "build/kira_t3w4_XXXXXX";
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

    test_exec_pkg_symlink_rejection(tmp_dir, out_buf, OUT_BUF_CAP);
    test_qemu_boot_hardening(out_buf, OUT_BUF_CAP);
    test_shader_cache_symlink_rejection(tmp_dir, out_buf, OUT_BUF_CAP);
    test_proton_shader_cache_dry_run(tmp_dir, out_buf, OUT_BUF_CAP);
    test_waydroid_apk_inspect(tmp_dir, out_buf, OUT_BUF_CAP);
    test_pwa_list_manifests(tmp_dir, out_buf, OUT_BUF_CAP);

    free(out_buf);
    if (remove_tree(tmp_dir) != 0) {
        fprintf(stderr, "WARN: failed to clean up %s\n", tmp_dir);
    }

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave4_runtime_hardening (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave4_runtime_hardening (%d checks)\n", g_checks_run);
    return 0;
}
