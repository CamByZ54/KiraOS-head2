/*
 * test_team1_wave3_pkg_rlimit.c — KiraOS v0.1.0-alpha Wave 3 E2E Test
 *
 * Standalone C11 end-to-end test exercising relative ./build/ binaries in an
 * isolated mkdtemp("/tmp/kira_w3_pkg_XXXXXX") workspace (cleaned up on exit):
 *   Test 1: kira-pkg info <bundle> --json
 *           Pack a bundle, inspect with `kira-pkg info <bundle> --json`, and
 *           verify exit 0 plus JSON containing "signature_valid": true and
 *           "sha256".
 *   Test 2: kira-pkg gc + kira-ctl pkg-status --json + rollback
 *           Install 3 versions (v1, v2, v3) of gc.app into <tmp>/store,
 *           run `kira-pkg gc <tmp>/store` (exit 0), verify
 *           `kira-ctl pkg-status <tmp>/store --json` reports "count": 1,
 *           and verify `kira-pkg rollback gc.app <tmp>/store` restores v2.
 *   Test 3: kira-run resource limits (--mem-mb / --cpu-sec)
 *           Verify `./build/kira-run --mem-mb 256 --cpu-sec 5 --exec
 *           ./build/kira-ai --query status` exits 0, and
 *           `./build/kira-run --mem-mb 0 --exec ./build/kira-ai` exits
 *           non-zero (invalid limit rejected).
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_PKG_BIN "./build/kira-pkg"
#define KIRA_CTL_BIN "./build/kira-ctl"
#define KIRA_RUN_BIN "./build/kira-run"
#define KIRA_AI_BIN  "./build/kira-ai"
#define CMD_OUT_CAP  65536U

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

static bool join_path(char *dst, size_t cap, const char *dir, const char *name) {
    if (!dst || cap == 0 || !dir || !name) return false;
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap;
}

static bool write_bytes_file(const char *path, const void *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = (len == 0 || fwrite(data, 1, len, fp) == len);
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool read_exact_file(const char *path, uint8_t *buf, size_t expected_len) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    if ((uint64_t)st.st_size != (uint64_t)expected_len) {
        return false;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    bool ok = (expected_len == 0 || fread(buf, 1, expected_len, fp) == expected_len);
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool file_matches_bytes(const char *path, const char *expected, size_t expected_len) {
    if (expected_len > 256U) return false;
    uint8_t buf[256];
    if (!read_exact_file(path, buf, expected_len)) {
        return false;
    }
    return memcmp(buf, expected, expected_len) == 0;
}

static int count_subdirs(const char *dir_path) {
    DIR *dir = opendir(dir_path);
    if (!dir) return -1;

    int count = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[PATH_MAX];
        if (!join_path(child, sizeof(child), dir_path, ent->d_name)) {
            continue;
        }
        struct stat st;
        if (stat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            count++;
        }
    }
    closedir(dir);
    return count;
}

static int rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }

    DIR *dir = opendir(path);
    if (!dir) return -1;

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
        if (rm_rf(child) != 0) {
            rc = -1;
        }
    }
    closedir(dir);

    if (rmdir(path) != 0) {
        rc = -1;
    }
    return rc;
}

/*
 * Run an executable via fork()+execv(), capturing combined stdout+stderr
 * into out_buf and storing the child exit code (or 128+sig) in exit_code_out.
 */
static int run_cmd_capture(const char *const argv[],
                           char *out_buf,
                           size_t out_cap,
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
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        char *exec_argv[24];
        size_t i = 0;
        while (argv[i] != NULL && i + 1 < (sizeof(exec_argv) / sizeof(exec_argv[0]))) {
            exec_argv[i] = (char *)(uintptr_t)argv[i];
            i++;
        }
        exec_argv[i] = NULL;

        execv(exec_argv[0], exec_argv);
        _exit(127);
    }

    close(pipefd[1]);
    size_t total = 0;
    for (;;) {
        char chunk[1024];
        ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (total + 1 < out_cap) {
            size_t avail = out_cap - 1 - total;
            size_t copy = ((size_t)n < avail) ? (size_t)n : avail;
            memcpy(out_buf + total, chunk, copy);
            total += copy;
        }
    }
    out_buf[total] = '\0';
    close(pipefd[0]);

    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    if (w < 0) {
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

static bool json_has_bool_true(const char *json, const char *key) {
    if (!json || !key) return false;
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) return false;

    const char *p = json;
    while ((p = strstr(p, needle)) != NULL) {
        p += (size_t)n;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p != ':') continue;
        p++;
        while (*p && isspace((unsigned char)*p)) p++;
        if (strncmp(p, "true", 4) == 0) {
            unsigned char next = (unsigned char)p[4];
            if (next == '\0' || (!isalnum(next) && next != '_')) {
                return true;
            }
        }
    }
    return false;
}

static bool json_has_int(const char *json, const char *key, long expected) {
    if (!json || !key) return false;
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) return false;

    const char *p = json;
    while ((p = strstr(p, needle)) != NULL) {
        p += (size_t)n;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p != ':') continue;
        p++;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '-' || isdigit((unsigned char)*p)) {
            char *endptr = NULL;
            errno = 0;
            long val = strtol(p, &endptr, 10);
            if (errno == 0 && endptr != p && val == expected) {
                unsigned char next = (unsigned char)*endptr;
                if (next == '\0' || (!isalnum(next) && next != '_')) {
                    return true;
                }
            }
        }
    }
    return false;
}

static void test_pkg_info_json(const char *tmpdir, char *out, size_t out_cap) {
    char payload_path[PATH_MAX];
    char bundle_path[PATH_MAX];
    CHECK(join_path(payload_path, sizeof(payload_path), tmpdir, "info_payload.bin") &&
          join_path(bundle_path, sizeof(bundle_path), tmpdir, "info_app.kira"),
          "Test 1: constructed info bundle paths");

    const char *payload = "kira-wave3-info-payload-v1\n";
    CHECK(write_bytes_file(payload_path, payload, strlen(payload)),
          "Test 1: wrote payload fixture for kira-pkg info");

    int rc = -1;
    const char *pack_argv[] = {
        KIRA_PKG_BIN, "pack", "info.app", payload_path, bundle_path, NULL
    };
    CHECK(run_cmd_capture(pack_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Test 1: kira-pkg pack info.app exited 0");

    rc = -1;
    const char *info_argv[] = {
        KIRA_PKG_BIN, "info", bundle_path, "--json", NULL
    };
    CHECK(run_cmd_capture(info_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Test 1: kira-pkg info <bundle> --json exited 0");

    CHECK(json_has_bool_true(out, "signature_valid"),
          "Test 1: kira-pkg info --json contains \"signature_valid\": true");
    CHECK(strstr(out, "\"sha256\"") != NULL,
          "Test 1: kira-pkg info --json contains \"sha256\"");
}

static void test_pkg_gc_ctl_status_rollback(const char *tmpdir, char *out, size_t out_cap) {
    char store_dir[PATH_MAX];
    char slots_gc_dir[PATH_MAX];
    char active_payload[PATH_MAX];
    char in_v1[PATH_MAX], in_v2[PATH_MAX], in_v3[PATH_MAX];
    char pkg_v1[PATH_MAX], pkg_v2[PATH_MAX], pkg_v3[PATH_MAX];

    bool paths_ok =
        join_path(store_dir, sizeof(store_dir), tmpdir, "store") &&
        join_path(slots_gc_dir, sizeof(slots_gc_dir), tmpdir, "store/slots/gc.app") &&
        join_path(active_payload, sizeof(active_payload), tmpdir, "store/active/gc.app/payload.bin") &&
        join_path(in_v1, sizeof(in_v1), tmpdir, "gc_v1.bin") &&
        join_path(in_v2, sizeof(in_v2), tmpdir, "gc_v2.bin") &&
        join_path(in_v3, sizeof(in_v3), tmpdir, "gc_v3.bin") &&
        join_path(pkg_v1, sizeof(pkg_v1), tmpdir, "gc_v1.kira") &&
        join_path(pkg_v2, sizeof(pkg_v2), tmpdir, "gc_v2.kira") &&
        join_path(pkg_v3, sizeof(pkg_v3), tmpdir, "gc_v3.kira");
    CHECK(paths_ok, "Test 2: constructed store and versioned bundle paths");
    if (!paths_ok) return;

    const char *p_v1 = "gc-app-payload-v1\n";
    const char *p_v2 = "gc-app-payload-v2\n";
    const char *p_v3 = "gc-app-payload-v3\n";

    CHECK(write_bytes_file(in_v1, p_v1, strlen(p_v1)) &&
          write_bytes_file(in_v2, p_v2, strlen(p_v2)) &&
          write_bytes_file(in_v3, p_v3, strlen(p_v3)),
          "Test 2: wrote v1, v2, v3 payload fixtures");

    const char *inputs[3] = { in_v1, in_v2, in_v3 };
    const char *bundles[3] = { pkg_v1, pkg_v2, pkg_v3 };
    const char *payloads[3] = { p_v1, p_v2, p_v3 };

    for (int i = 0; i < 3; i++) {
        int rc = -1;
        const char *pack_argv[] = {
            KIRA_PKG_BIN, "pack", "gc.app", inputs[i], bundles[i], NULL
        };
        CHECK(run_cmd_capture(pack_argv, out, out_cap, &rc) == 0 && rc == 0,
              "Test 2: kira-pkg pack gc.app version succeeded");

        rc = -1;
        const char *inst_argv[] = {
            KIRA_PKG_BIN, "install", bundles[i], store_dir, NULL
        };
        CHECK(run_cmd_capture(inst_argv, out, out_cap, &rc) == 0 && rc == 0,
              "Test 2: kira-pkg install gc.app version succeeded");

        CHECK(file_matches_bytes(active_payload, payloads[i], strlen(payloads[i])),
              "Test 2: active gc.app payload matches newly installed version");
    }

    int slots_before = count_subdirs(slots_gc_dir);
    CHECK(slots_before == 3, "Test 2: 3 distinct slots exist for gc.app before gc");

    int rc = -1;
    const char *gc_argv[] = { KIRA_PKG_BIN, "gc", store_dir, NULL };
    CHECK(run_cmd_capture(gc_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Test 2: kira-pkg gc <tmp>/store exited 0");

    int slots_after = count_subdirs(slots_gc_dir);
    CHECK(slots_after >= 2 && slots_after < slots_before,
          "Test 2: kira-pkg gc reclaimed unreferenced v1 slot while retaining active/prev");

    rc = -1;
    const char *status_argv[] = {
        KIRA_CTL_BIN, "pkg-status", store_dir, "--json", NULL
    };
    CHECK(run_cmd_capture(status_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Test 2: kira-ctl pkg-status <tmp>/store --json exited 0");
    CHECK(json_has_int(out, "count", 1),
          "Test 2: kira-ctl pkg-status --json contains \"count\": 1");

    rc = -1;
    const char *rollback_argv[] = {
        KIRA_PKG_BIN, "rollback", "gc.app", store_dir, NULL
    };
    CHECK(run_cmd_capture(rollback_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Test 2: kira-pkg rollback gc.app <tmp>/store exited 0 after gc");
    CHECK(file_matches_bytes(active_payload, p_v2, strlen(p_v2)),
          "Test 2: active gc.app payload restored to v2 after rollback");
}

static void test_run_rlimits(char *out, size_t out_cap) {
    int rc = -1;
    const char *valid_argv[] = {
        KIRA_RUN_BIN, "--mem-mb", "256", "--cpu-sec", "5",
        "--exec", KIRA_AI_BIN, "--query", "status", NULL
    };
    CHECK(run_cmd_capture(valid_argv, out, out_cap, &rc) == 0 && rc == 0,
          "Test 3: kira-run --mem-mb 256 --cpu-sec 5 --exec ./build/kira-ai --query status exited 0");

    rc = -1;
    const char *invalid_argv[] = {
        KIRA_RUN_BIN, "--mem-mb", "0", "--exec", KIRA_AI_BIN, NULL
    };
    CHECK(run_cmd_capture(invalid_argv, out, out_cap, &rc) == 0 && rc != 0,
          "Test 3: kira-run --mem-mb 0 --exec ./build/kira-ai rejected with non-zero exit");
}

int main(void) {
    CHECK(access(KIRA_PKG_BIN, X_OK) == 0, "binary ./build/kira-pkg is executable");
    CHECK(access(KIRA_CTL_BIN, X_OK) == 0, "binary ./build/kira-ctl is executable");
    CHECK(access(KIRA_RUN_BIN, X_OK) == 0, "binary ./build/kira-run is executable");
    CHECK(access(KIRA_AI_BIN,  X_OK) == 0, "binary ./build/kira-ai is executable");
    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_wave3_pkg_rlimit (required ./build/* binaries missing)\n");
        return 1;
    }

    char tmpdir[] = "/tmp/kira_w3_pkg_XXXXXX";
    if (mkdtemp(tmpdir) == NULL) {
        fprintf(stderr, "FAIL: mkdtemp(%s) failed: %s\n", tmpdir, strerror(errno));
        return 1;
    }

    char *out = (char *)malloc(CMD_OUT_CAP);
    if (!out) {
        (void)rm_rf(tmpdir);
        fprintf(stderr, "FAIL: out of memory allocating command buffer\n");
        return 1;
    }

    test_pkg_info_json(tmpdir, out, CMD_OUT_CAP);
    test_pkg_gc_ctl_status_rollback(tmpdir, out, CMD_OUT_CAP);
    test_run_rlimits(out, CMD_OUT_CAP);

    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory /tmp/kira_w3_pkg_XXXXXX");

    if (g_checks_failed == 0) {
        printf("PASS: test_team1_wave3_pkg_rlimit (%d/%d checks: kira-pkg info --json, "
               "kira-pkg gc + kira-ctl pkg-status --json + rollback v2, kira-run rlimits)\n",
               g_checks_run, g_checks_run);
        return 0;
    }

    fprintf(stderr, "FAIL: test_team1_wave3_pkg_rlimit (%d/%d checks failed)\n",
            g_checks_failed, g_checks_run);
    return 1;
}
