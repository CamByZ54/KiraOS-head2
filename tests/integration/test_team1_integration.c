/*
 * test_team1_integration.c — KiraOS v0.1.0-alpha Team 1 End-to-End Integration Test
 *
 * Exercises compiled binaries relative to CWD (./build/...):
 *   1. ./build/kira-ctl (status --json, security-audit --json, run-plan Cyberpunk2077.exe --json)
 *   2. ./build/kira-pkg full lifecycle in mkdtemp("/tmp/kira_t1_XXXXXX"):
 *      pack v1 -> verify -> install v1 -> pack v2 -> install v2 -> rollback ->
 *      verify active symlink points back to v1 -> list -> cleanup
 *   3. ./build/kira-ai --daemon <tmp_sock>:
 *      AF_UNIX connect -> send "run gta" -> verify "kira_execute" ->
 *      SIGTERM -> clean exit -> verify <tmp_sock> unlinked
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <dirent.h>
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
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_EXPECTED_VERSION "0.1.0-alpha"
#define CMD_OUT_CAP           65536U
#define MAX_EXEC_ARGS         16U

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
        /* retry remaining sleep */
    }
}

static bool join_path(char *dst, size_t cap, const char *dir, const char *name) {
    if (!dst || cap == 0 || !dir || !name) return false;
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap;
}

static bool write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    size_t len = strlen(content);
    bool ok = (fwrite(content, 1, len, fp) == len);
    if (fclose(fp) != 0) ok = false;
    return ok;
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
 * Run an executable via fork()+execv(), capturing combined stdout (and stderr)
 * into out_buf. Optionally sets KIRA_PKG_ROOT/KIRA_PKG_STORE/KIRA_PKG_DIR
 * in the child process when pkg_root_env != NULL.
 */
static int run_cmd_capture(const char *const argv[],
                           const char *pkg_root_env,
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

        if (pkg_root_env && pkg_root_env[0] != '\0') {
            (void)setenv("KIRA_PKG_ROOT", pkg_root_env, 1);
            (void)setenv("KIRA_PKG_STORE", pkg_root_env, 1);
            (void)setenv("KIRA_PKG_DIR", pkg_root_env, 1);
        }

        char *exec_argv[MAX_EXEC_ARGS];
        size_t i = 0;
        while (i + 1U < MAX_EXEC_ARGS && argv[i] != NULL) {
            exec_argv[i] = (char *)(uintptr_t)argv[i];
            i++;
        }
        exec_argv[i] = NULL;

        execv(argv[0], exec_argv);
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
        if (total + 1U < out_cap) {
            size_t avail = out_cap - 1U - total;
            size_t copy_n = ((size_t)n < avail) ? (size_t)n : avail;
            memcpy(out_buf + total, chunk, copy_n);
            total += copy_n;
        }
    }
    out_buf[total] = '\0';
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
        return 0;
    }
    if (WIFSIGNALED(status)) {
        *exit_code_out = 128 + WTERMSIG(status);
        return 0;
    }
    return -1;
}

/*
 * Structural JSON object validation:
 * - Trimmed output starts with '{' and ends with '}'
 * - Balanced braces/brackets outside string literals
 * - Properly terminated strings with backslash escape handling
 */
static bool validate_json_object(const char *raw, size_t *trim_len_out) {
    if (!raw) return false;

    const char *start = raw;
    while (*start && isspace((unsigned char)*start)) {
        start++;
    }
    size_t len = strlen(start);
    while (len > 0 && isspace((unsigned char)start[len - 1U])) {
        len--;
    }

    if (trim_len_out) *trim_len_out = len;
    if (len < 2U || start[0] != '{' || start[len - 1U] != '}') {
        return false;
    }

    int brace_depth = 0;
    int bracket_depth = 0;
    bool in_string = false;
    bool escaped = false;

    for (size_t i = 0; i < len; i++) {
        char c = start[i];
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            } else if ((unsigned char)c < 0x20U) {
                return false;
            }
            continue;
        }

        if (c == '"') {
            in_string = true;
        } else if (c == '{') {
            brace_depth++;
        } else if (c == '}') {
            brace_depth--;
            if (brace_depth < 0) return false;
            if (brace_depth == 0 && i + 1U < len) {
                /* Trailing tokens after closing root object */
                return false;
            }
        } else if (c == '[') {
            bracket_depth++;
        } else if (c == ']') {
            bracket_depth--;
            if (bracket_depth < 0) return false;
        }
    }

    return !in_string && !escaped && brace_depth == 0 && bracket_depth == 0;
}

/* ============================================================================
 * Test 1: ./build/kira-ctl JSON subcommands
 * ============================================================================ */

static void check_kira_ctl_json_cmd(const char *const argv[], const char *label) {
    char *out = (char *)malloc(CMD_OUT_CAP);
    if (!out) {
        CHECK(false, "malloc output buffer for kira-ctl");
        return;
    }

    int exit_code = -1;
    int rc = run_cmd_capture(argv, NULL, out, CMD_OUT_CAP, &exit_code);

    char msg[256];
    snprintf(msg, sizeof(msg), "%s: fork/exec succeeded and exited 0 (rc=%d, exit=%d)",
             label, rc, exit_code);
    CHECK(rc == 0 && exit_code == 0, msg);

    size_t trim_len = 0;
    bool json_ok = validate_json_object(out, &trim_len);
    snprintf(msg, sizeof(msg), "%s: output is valid JSON object { ... } (len=%zu)",
             label, trim_len);
    CHECK(json_ok, msg);

    bool has_ver = (strstr(out, "\"" KIRA_EXPECTED_VERSION "\"") != NULL);
    snprintf(msg, sizeof(msg), "%s: JSON contains \"" KIRA_EXPECTED_VERSION "\"", label);
    CHECK(has_ver, msg);

    free(out);
}

static void test_kira_ctl_json(void) {
    const char *const cmd_status[] = {
        "./build/kira-ctl", "status", "--json", NULL
    };
    const char *const cmd_audit[] = {
        "./build/kira-ctl", "security-audit", "--json", NULL
    };
    const char *const cmd_runplan[] = {
        "./build/kira-ctl", "run-plan", "Cyberpunk2077.exe", "--json", NULL
    };

    check_kira_ctl_json_cmd(cmd_status, "kira-ctl status --json");
    check_kira_ctl_json_cmd(cmd_audit, "kira-ctl security-audit --json");
    check_kira_ctl_json_cmd(cmd_runplan, "kira-ctl run-plan Cyberpunk2077.exe --json");
}

/* ============================================================================
 * Test 2: ./build/kira-pkg full lifecycle
 * ============================================================================ */

typedef enum {
    PKG_CLI_UNKNOWN = 0,
    PKG_CLI_DASH_POS_ROOT,   /* --install <bundle> <root> / --rollback <app> <root> / --list <root> */
    PKG_CLI_BARE_POS_ROOT,   /* install <bundle> <root> / rollback <app> <root> / list <root> */
    PKG_CLI_DASH_OPT_ROOT,   /* --install --root <root> <bundle> / --rollback --root <root> <app> / --list --root <root> */
    PKG_CLI_BARE_OPT_ROOT,   /* install --root <root> <bundle> / rollback --root <root> <app> / list --root <root> */
    PKG_CLI_OPT_ROOT_FIRST,  /* --root <root> install <bundle> / --root <root> rollback <app> / --root <root> list */
    PKG_CLI_DASH_ENV_ROOT,   /* --install <bundle> (with KIRA_PKG_ROOT) */
    PKG_CLI_BARE_ENV_ROOT    /* install <bundle> (with KIRA_PKG_ROOT) */
} pkg_cli_style_t;

static bool is_usage_only_output(const char *out) {
    if (!out) return false;
    while (*out && isspace((unsigned char)*out)) out++;
    return strncmp(out, "Usage:", 6) == 0;
}

/*
 * Recursively find an active symlink under dir_path.
 * Prefers symlinks named "active" or "current"; falls back to any symlink found.
 */
static bool find_active_symlink_rec(const char *dir_path,
                                    char *best_path,
                                    size_t best_cap,
                                    int *best_priority) {
    DIR *dir = opendir(dir_path);
    if (!dir) return false;

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char full[PATH_MAX];
        if (!join_path(full, sizeof(full), dir_path, ent->d_name)) {
            continue;
        }

        struct stat st;
        if (lstat(full, &st) != 0) {
            continue;
        }

        if (S_ISLNK(st.st_mode)) {
            int prio = 1;
            if (strcmp(ent->d_name, "active") == 0) {
                prio = 3;
            } else if (strcmp(ent->d_name, "current") == 0) {
                prio = 2;
            }
            if (prio > *best_priority) {
                *best_priority = prio;
                snprintf(best_path, best_cap, "%s", full);
            }
        } else if (S_ISDIR(st.st_mode)) {
            (void)find_active_symlink_rec(full, best_path, best_cap, best_priority);
        }
    }

    closedir(dir);
    return (*best_priority > 0);
}

static bool find_active_symlink(const char *store_dir, char *out_path, size_t out_cap) {
    int prio = 0;
    out_path[0] = '\0';
    return find_active_symlink_rec(store_dir, out_path, out_cap, &prio);
}

static bool read_symlink_target(const char *link_path, char *target_buf, size_t cap) {
    if (!link_path || !target_buf || cap < 2U) return false;
    ssize_t n = readlink(link_path, target_buf, cap - 1U);
    if (n <= 0 || (size_t)n >= cap) {
        target_buf[0] = '\0';
        return false;
    }
    target_buf[n] = '\0';
    return true;
}

static bool run_pkg_pack(const char *app_id,
                         const char *payload_path,
                         const char *bundle_path,
                         const char *store_dir,
                         char *out_buf,
                         size_t out_cap) {
    const char *const dash_argv[] = {
        "./build/kira-pkg", "--pack", app_id, payload_path, bundle_path, NULL
    };
    int code = -1;
    if (run_cmd_capture(dash_argv, store_dir, out_buf, out_cap, &code) == 0 &&
        code == 0 && !is_usage_only_output(out_buf) && access(bundle_path, R_OK) == 0) {
        return true;
    }

    const char *const bare_argv[] = {
        "./build/kira-pkg", "pack", app_id, payload_path, bundle_path, NULL
    };
    code = -1;
    return run_cmd_capture(bare_argv, store_dir, out_buf, out_cap, &code) == 0 &&
           code == 0 && !is_usage_only_output(out_buf) && access(bundle_path, R_OK) == 0;
}

static bool run_pkg_verify(const char *bundle_path,
                           const char *store_dir,
                           char *out_buf,
                           size_t out_cap) {
    const char *const dash_argv[] = {
        "./build/kira-pkg", "--verify", bundle_path, NULL
    };
    int code = -1;
    if (run_cmd_capture(dash_argv, store_dir, out_buf, out_cap, &code) == 0 &&
        code == 0 && !is_usage_only_output(out_buf)) {
        return true;
    }

    const char *const bare_argv[] = {
        "./build/kira-pkg", "verify", bundle_path, NULL
    };
    code = -1;
    return run_cmd_capture(bare_argv, store_dir, out_buf, out_cap, &code) == 0 &&
           code == 0 && !is_usage_only_output(out_buf);
}

static bool run_pkg_install_style(pkg_cli_style_t style,
                                  const char *bundle_path,
                                  const char *store_dir,
                                  char *out_buf,
                                  size_t out_cap) {
    const char *argv[8];
    switch (style) {
        case PKG_CLI_DASH_POS_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--install";
            argv[2] = bundle_path; argv[3] = store_dir; argv[4] = NULL;
            break;
        case PKG_CLI_BARE_POS_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "install";
            argv[2] = bundle_path; argv[3] = store_dir; argv[4] = NULL;
            break;
        case PKG_CLI_DASH_OPT_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--install";
            argv[2] = "--root"; argv[3] = store_dir; argv[4] = bundle_path; argv[5] = NULL;
            break;
        case PKG_CLI_BARE_OPT_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "install";
            argv[2] = "--root"; argv[3] = store_dir; argv[4] = bundle_path; argv[5] = NULL;
            break;
        case PKG_CLI_OPT_ROOT_FIRST:
            argv[0] = "./build/kira-pkg"; argv[1] = "--root";
            argv[2] = store_dir; argv[3] = "install"; argv[4] = bundle_path; argv[5] = NULL;
            break;
        case PKG_CLI_DASH_ENV_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--install";
            argv[2] = bundle_path; argv[3] = NULL;
            break;
        case PKG_CLI_BARE_ENV_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "install";
            argv[2] = bundle_path; argv[3] = NULL;
            break;
        default:
            return false;
    }

    int code = -1;
    if (run_cmd_capture(argv, store_dir, out_buf, out_cap, &code) != 0) {
        return false;
    }
    return code == 0 && !is_usage_only_output(out_buf);
}

static bool run_pkg_rollback_style(pkg_cli_style_t style,
                                   const char *app_id,
                                   const char *store_dir,
                                   char *out_buf,
                                   size_t out_cap) {
    const char *argv[8];
    switch (style) {
        case PKG_CLI_DASH_POS_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--rollback";
            argv[2] = app_id; argv[3] = store_dir; argv[4] = NULL;
            break;
        case PKG_CLI_BARE_POS_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "rollback";
            argv[2] = app_id; argv[3] = store_dir; argv[4] = NULL;
            break;
        case PKG_CLI_DASH_OPT_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--rollback";
            argv[2] = "--root"; argv[3] = store_dir; argv[4] = app_id; argv[5] = NULL;
            break;
        case PKG_CLI_BARE_OPT_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "rollback";
            argv[2] = "--root"; argv[3] = store_dir; argv[4] = app_id; argv[5] = NULL;
            break;
        case PKG_CLI_OPT_ROOT_FIRST:
            argv[0] = "./build/kira-pkg"; argv[1] = "--root";
            argv[2] = store_dir; argv[3] = "rollback"; argv[4] = app_id; argv[5] = NULL;
            break;
        case PKG_CLI_DASH_ENV_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--rollback";
            argv[2] = app_id; argv[3] = NULL;
            break;
        case PKG_CLI_BARE_ENV_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "rollback";
            argv[2] = app_id; argv[3] = NULL;
            break;
        default:
            return false;
    }

    int code = -1;
    if (run_cmd_capture(argv, store_dir, out_buf, out_cap, &code) != 0) {
        return false;
    }
    return code == 0 && !is_usage_only_output(out_buf);
}

static bool run_pkg_list_style(pkg_cli_style_t style,
                               const char *store_dir,
                               char *out_buf,
                               size_t out_cap) {
    const char *argv[8];
    switch (style) {
        case PKG_CLI_DASH_POS_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--list";
            argv[2] = store_dir; argv[3] = NULL;
            break;
        case PKG_CLI_BARE_POS_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "list";
            argv[2] = store_dir; argv[3] = NULL;
            break;
        case PKG_CLI_DASH_OPT_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--list";
            argv[2] = "--root"; argv[3] = store_dir; argv[4] = NULL;
            break;
        case PKG_CLI_BARE_OPT_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "list";
            argv[2] = "--root"; argv[3] = store_dir; argv[4] = NULL;
            break;
        case PKG_CLI_OPT_ROOT_FIRST:
            argv[0] = "./build/kira-pkg"; argv[1] = "--root";
            argv[2] = store_dir; argv[3] = "list"; argv[4] = NULL;
            break;
        case PKG_CLI_DASH_ENV_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "--list";
            argv[2] = NULL;
            break;
        case PKG_CLI_BARE_ENV_ROOT:
            argv[0] = "./build/kira-pkg"; argv[1] = "list";
            argv[2] = NULL;
            break;
        default:
            return false;
    }

    int code = -1;
    if (run_cmd_capture(argv, store_dir, out_buf, out_cap, &code) != 0) {
        return false;
    }
    return code == 0 && !is_usage_only_output(out_buf);
}

static void test_kira_pkg_lifecycle(void) {
    char tmpdir[] = "/tmp/kira_t1_XXXXXX";
    if (mkdtemp(tmpdir) == NULL) {
        CHECK(false, "mkdtemp(/tmp/kira_t1_XXXXXX) succeeded");
        return;
    }

    char *out = (char *)malloc(CMD_OUT_CAP);
    if (!out) {
        CHECK(false, "malloc output buffer for kira-pkg");
        (void)rm_rf(tmpdir);
        return;
    }

    const char *app_id = "org.kiraos.t1.app";
    char store_dir[PATH_MAX];
    char payload_v1[PATH_MAX];
    char payload_v2[PATH_MAX];
    char bundle_v1[PATH_MAX];
    char bundle_v2[PATH_MAX];
    char active_link[PATH_MAX];
    char v1_target[PATH_MAX];
    char v2_target[PATH_MAX];
    char rb_target[PATH_MAX];

    bool paths_ok = join_path(store_dir, sizeof(store_dir), tmpdir, "store") &&
                    join_path(payload_v1, sizeof(payload_v1), tmpdir, "payload_v1.bin") &&
                    join_path(payload_v2, sizeof(payload_v2), tmpdir, "payload_v2.bin") &&
                    join_path(bundle_v1, sizeof(bundle_v1), tmpdir, "app_v1.kira") &&
                    join_path(bundle_v2, sizeof(bundle_v2), tmpdir, "app_v2.kira");
    CHECK(paths_ok, "kira-pkg: constructed temp paths");
    if (!paths_ok) goto cleanup;

    CHECK(mkdir(store_dir, 0700) == 0, "kira-pkg: created temp store dir");
    CHECK(write_text_file(payload_v1, "KIRA_T1_PAYLOAD_VERSION_1\n"),
          "kira-pkg: wrote v1 payload");
    CHECK(write_text_file(payload_v2, "KIRA_T1_PAYLOAD_VERSION_2_UPDATED\n"),
          "kira-pkg: wrote v2 payload");

    /* 1. pack v1 */
    bool pack_v1_ok = run_pkg_pack(app_id, payload_v1, bundle_v1, store_dir, out, CMD_OUT_CAP);
    CHECK(pack_v1_ok, "kira-pkg: pack v1 succeeded");
    if (!pack_v1_ok) goto cleanup;

    /* 2. verify v1 */
    bool verify_v1_ok = run_pkg_verify(bundle_v1, store_dir, out, CMD_OUT_CAP);
    CHECK(verify_v1_ok, "kira-pkg: verify v1 succeeded");
    if (!verify_v1_ok) goto cleanup;

    /* 3. install v1 (discover supported CLI root/flag style and verify symlink creation) */
    static const pkg_cli_style_t k_styles[] = {
        PKG_CLI_DASH_POS_ROOT,
        PKG_CLI_BARE_POS_ROOT,
        PKG_CLI_DASH_OPT_ROOT,
        PKG_CLI_BARE_OPT_ROOT,
        PKG_CLI_OPT_ROOT_FIRST,
        PKG_CLI_DASH_ENV_ROOT,
        PKG_CLI_BARE_ENV_ROOT
    };

    pkg_cli_style_t active_style = PKG_CLI_UNKNOWN;
    bool install_v1_ok = false;
    for (size_t i = 0; i < sizeof(k_styles) / sizeof(k_styles[0]); i++) {
        if (run_pkg_install_style(k_styles[i], bundle_v1, store_dir, out, CMD_OUT_CAP) &&
            find_active_symlink(store_dir, active_link, sizeof(active_link))) {
            active_style = k_styles[i];
            install_v1_ok = true;
            break;
        }
    }
    CHECK(install_v1_ok, "kira-pkg: install v1 created active symlink in temp store");
    if (!install_v1_ok) goto cleanup;

    bool read_v1_ok = read_symlink_target(active_link, v1_target, sizeof(v1_target));
    CHECK(read_v1_ok, "kira-pkg: readlink active symlink after v1 install");
    if (!read_v1_ok) goto cleanup;

    /* 4. pack v2 */
    bool pack_v2_ok = run_pkg_pack(app_id, payload_v2, bundle_v2, store_dir, out, CMD_OUT_CAP);
    CHECK(pack_v2_ok, "kira-pkg: pack v2 succeeded");
    if (!pack_v2_ok) goto cleanup;

    /* 5. install v2 */
    bool install_v2_ok = run_pkg_install_style(active_style, bundle_v2, store_dir, out, CMD_OUT_CAP);
    CHECK(install_v2_ok, "kira-pkg: install v2 succeeded");
    if (!install_v2_ok) goto cleanup;

    bool read_v2_ok = read_symlink_target(active_link, v2_target, sizeof(v2_target));
    CHECK(read_v2_ok && strcmp(v2_target, v1_target) != 0,
          "kira-pkg: active symlink updated to v2 target");
    if (!read_v2_ok) goto cleanup;

    /* 6. rollback */
    bool rollback_ok = run_pkg_rollback_style(active_style, app_id, store_dir, out, CMD_OUT_CAP);
    if (!rollback_ok) {
        for (size_t i = 0; i < sizeof(k_styles) / sizeof(k_styles[0]); i++) {
            if (k_styles[i] == active_style) continue;
            if (run_pkg_rollback_style(k_styles[i], app_id, store_dir, out, CMD_OUT_CAP)) {
                rollback_ok = true;
                break;
            }
        }
    }
    CHECK(rollback_ok, "kira-pkg: rollback succeeded");

    /* 7. verify active symlink points back to v1 */
    bool read_rb_ok = read_symlink_target(active_link, rb_target, sizeof(rb_target));
    CHECK(read_rb_ok && strcmp(rb_target, v1_target) == 0,
          "kira-pkg: active symlink points back to v1 after rollback");

    /* 8. list */
    bool list_ok = run_pkg_list_style(active_style, store_dir, out, CMD_OUT_CAP);
    if (!list_ok) {
        for (size_t i = 0; i < sizeof(k_styles) / sizeof(k_styles[0]); i++) {
            if (k_styles[i] == active_style) continue;
            if (run_pkg_list_style(k_styles[i], store_dir, out, CMD_OUT_CAP)) {
                list_ok = true;
                break;
            }
        }
    }
    CHECK(list_ok, "kira-pkg: list command exited 0");
    CHECK(list_ok && strstr(out, app_id) != NULL,
          "kira-pkg: list output includes installed app_id");

cleanup:
    free(out);
    int rm_rc = rm_rf(tmpdir);
    CHECK(rm_rc == 0 && access(tmpdir, F_OK) != 0,
          "kira-pkg: cleaned up temporary directory");
}

/* ============================================================================
 * Test 3: ./build/kira-ai --daemon <tmp_sock> over AF_UNIX + SIGTERM cleanup
 * ============================================================================ */

static void test_kira_ai_daemon(void) {
    char tmpdir[] = "/tmp/kira_t1_ai_XXXXXX";
    if (mkdtemp(tmpdir) == NULL) {
        CHECK(false, "kira-ai: mkdtemp(/tmp/kira_t1_ai_XXXXXX) succeeded");
        return;
    }

    char sock_path[104];
    int sn = snprintf(sock_path, sizeof(sock_path), "%s/ai.sock", tmpdir);
    bool path_ok = (sn > 0 && (size_t)sn < sizeof(sock_path));
    CHECK(path_ok, "kira-ai: AF_UNIX socket path fits sun_path");
    if (!path_ok) {
        (void)rm_rf(tmpdir);
        return;
    }

    pid_t pid = fork();
    CHECK(pid >= 0, "kira-ai: fork() succeeded");
    if (pid < 0) {
        (void)rm_rf(tmpdir);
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
            "./build/kira-ai",
            "--daemon",
            sock_path,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    /* Wait for daemon to bind and listen on AF_UNIX socket */
    int cli_fd = -1;
    bool daemon_died_early = false;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    for (int attempt = 0; attempt < 150; attempt++) {
        int st = 0;
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            daemon_died_early = true;
            break;
        }

        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0) {
            if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                cli_fd = fd;
                break;
            }
            close(fd);
        }
        sleep_ms(20);
    }

    CHECK(!daemon_died_early && cli_fd >= 0,
          "kira-ai: connected to daemon over AF_UNIX socket");

    if (cli_fd >= 0) {
        const char *req = "launch sample_app.exe";
        size_t req_len = strlen(req);
        size_t sent = 0;
        bool write_ok = true;
        while (sent < req_len) {
            ssize_t n = write(cli_fd, req + sent, req_len - sent);
            if (n < 0) {
                if (errno == EINTR) continue;
                write_ok = false;
                break;
            }
            sent += (size_t)n;
        }
        (void)shutdown(cli_fd, SHUT_WR);
        CHECK(write_ok && sent == req_len, "kira-ai: sent \"launch sample_app.exe\" over AF_UNIX");

        char resp[4096];
        size_t total = 0;
        for (;;) {
            if (total + 1U >= sizeof(resp)) break;
            ssize_t n = read(cli_fd, resp + total, sizeof(resp) - 1U - total);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            total += (size_t)n;
        }
        resp[total] = '\0';
        close(cli_fd);

        CHECK(total > 0 && strstr(resp, "kira_execute") != NULL,
              "kira-ai: response contains \"kira_execute\"");
    }

    /* Send SIGTERM and wait for clean exit */
    bool exited_cleanly = false;
    if (!daemon_died_early) {
        CHECK(kill(pid, SIGTERM) == 0, "kira-ai: sent SIGTERM to daemon");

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
    CHECK(exited_cleanly, "kira-ai: daemon exited cleanly (exit code 0) on SIGTERM");

    /* Verify socket file was unlinked by daemon */
    struct stat st;
    errno = 0;
    bool unlinked = (lstat(sock_path, &st) != 0 && errno == ENOENT);
    CHECK(unlinked, "kira-ai: AF_UNIX socket was unlinked on shutdown");

    (void)rm_rf(tmpdir);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    test_kira_ctl_json();
    test_kira_pkg_lifecycle();
    test_kira_ai_daemon();

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team1_integration (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team1_integration (3/3 suites, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
