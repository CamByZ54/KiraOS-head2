/*
 * test_team3_wave13_rfc16_oci_landlock_android.c — KiraOS v0.1.0-alpha Team 3 Wave 13 / RFC-W16 Integration Test
 *
 * Standalone C11 end-to-end integration test validating Team 3 Wave 13 (RFC-W16-T3-A/B):
 *   Test 1: Write a minimal valid OCI manifest JSON to a temp file (mkdtemp), run
 *           ./build/kira-run --inspect-oci <manifest> --json and assert exit 0 +
 *           valid JSON + "ok":true + "layer_count":1.
 *   Test 2: Create a symlink pointing to <manifest>, run
 *           ./build/kira-run --inspect-oci <symlink> --json and assert non-zero exit
 *           (symlink rejected via O_NOFOLLOW).
 *   Test 3: Run ./build/kira-run --inspect-oci Makefile --json and assert non-zero exit
 *           + valid JSON + "ok":false.
 *   Test 4: Run scripts/kira-waydroid-bridge.sh --status --json and assert exit 0 +
 *           valid JSON containing "version".
 */
#define _XOPEN_SOURCE 700

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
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

#define OUT_BUF_CAP     65536U
#define CMD_TIMEOUT_MS  30000L
#define JSON_MAX_DEPTH  64

#define TEST_SHA256_A "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define TEST_SHA256_B "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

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

/* --------------------------------------------------------------------------
 * Lightweight RFC 8259 JSON structural validator & key/value matcher
 * -------------------------------------------------------------------------- */
typedef struct {
    const char *p;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n') {
        c->p++;
    }
}

static bool json_parse_value(json_cursor_t *c, int depth);

static bool json_parse_string(json_cursor_t *c) {
    if (*c->p != '"') {
        return false;
    }
    c->p++;
    while (*c->p != '\0') {
        unsigned char ch = (unsigned char)*c->p++;
        if (ch == '"') {
            return true;
        }
        if (ch < 0x20U) {
            return false;
        }
        if (ch == '\\') {
            char esc = *c->p++;
            switch (esc) {
                case '"':
                case '\\':
                case '/':
                case 'b':
                case 'f':
                case 'n':
                case 'r':
                case 't':
                    break;
                case 'u':
                    for (int i = 0; i < 4; i++) {
                        if (!isxdigit((unsigned char)c->p[i])) {
                            return false;
                        }
                    }
                    c->p += 4;
                    break;
                default:
                    return false;
            }
        }
    }
    return false;
}

static bool json_parse_number(json_cursor_t *c) {
    if (*c->p == '-') {
        c->p++;
    }
    if (*c->p == '0') {
        c->p++;
    } else if (*c->p >= '1' && *c->p <= '9') {
        while (*c->p >= '0' && *c->p <= '9') {
            c->p++;
        }
    } else {
        return false;
    }

    if (*c->p == '.') {
        c->p++;
        if (!(*c->p >= '0' && *c->p <= '9')) {
            return false;
        }
        while (*c->p >= '0' && *c->p <= '9') {
            c->p++;
        }
    }

    if (*c->p == 'e' || *c->p == 'E') {
        c->p++;
        if (*c->p == '+' || *c->p == '-') {
            c->p++;
        }
        if (!(*c->p >= '0' && *c->p <= '9')) {
            return false;
        }
        while (*c->p >= '0' && *c->p <= '9') {
            c->p++;
        }
    }
    return true;
}

static bool json_parse_array(json_cursor_t *c, int depth) {
    if (*c->p != '[' || depth > JSON_MAX_DEPTH) {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        return true;
    }
    for (;;) {
        json_skip_ws(c);
        if (!json_parse_value(c, depth + 1)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == ']') {
            c->p++;
            return true;
        }
        return false;
    }
}

static bool json_parse_object(json_cursor_t *c, int depth) {
    if (*c->p != '{' || depth > JSON_MAX_DEPTH) {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == '}') {
        c->p++;
        return true;
    }
    for (;;) {
        json_skip_ws(c);
        if (!json_parse_string(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p != ':') {
            return false;
        }
        c->p++;
        json_skip_ws(c);
        if (!json_parse_value(c, depth + 1)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == '}') {
            c->p++;
            return true;
        }
        return false;
    }
}

static bool json_parse_value(json_cursor_t *c, int depth) {
    if (depth > JSON_MAX_DEPTH) {
        return false;
    }
    json_skip_ws(c);
    switch (*c->p) {
        case '{':
            return json_parse_object(c, depth);
        case '[':
            return json_parse_array(c, depth);
        case '"':
            return json_parse_string(c);
        case 't':
            if (strncmp(c->p, "true", 4) == 0) {
                c->p += 4;
                return true;
            }
            return false;
        case 'f':
            if (strncmp(c->p, "false", 5) == 0) {
                c->p += 5;
                return true;
            }
            return false;
        case 'n':
            if (strncmp(c->p, "null", 4) == 0) {
                c->p += 4;
                return true;
            }
            return false;
        default:
            if (*c->p == '-' || (*c->p >= '0' && *c->p <= '9')) {
                return json_parse_number(c);
            }
            return false;
    }
}

static bool is_valid_json_container(const char *text) {
    if (!text) {
        return false;
    }
    json_cursor_t c = { text };
    json_skip_ws(&c);
    if (*c.p != '{' && *c.p != '[') {
        return false;
    }
    if (!json_parse_value(&c, 0)) {
        return false;
    }
    json_skip_ws(&c);
    return *c.p == '\0';
}

/* Matches "<key>" : <val> with optional JSON whitespace around ':' */
static bool json_has_kv(const char *text, const char *key, const char *val) {
    if (!text || !key || !val) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }

    size_t val_len = strlen(val);
    const char *p = text;
    while ((p = strstr(p, needle)) != NULL) {
        p += (size_t)n;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p != ':') {
            continue;
        }
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (strncmp(p, val, val_len) == 0) {
            char next = p[val_len];
            if (next == ',' || next == '}' || next == ']' ||
                next == ' ' || next == '\t' || next == '\r' || next == '\n' ||
                next == '\0') {
                return true;
            }
        }
    }
    return false;
}

/* --------------------------------------------------------------------------
 * Subprocess execution helper (fork + unsetenv("BASH_ENV") + poll timeout)
 * -------------------------------------------------------------------------- */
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

static int run_cmd_capture(const char *const argv[],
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

        (void)unsetenv("BASH_ENV");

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

static bool write_text_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    size_t len = strlen(content);
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, content + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        off += (size_t)n;
    }
    return close(fd) == 0;
}

/* --------------------------------------------------------------------------
 * Test 1 & Test 2: --inspect-oci valid manifest & O_NOFOLLOW symlink rejection
 * -------------------------------------------------------------------------- */
static void test1_and_2_inspect_oci_manifest_and_symlink(char *out_buf, size_t out_cap) {
    char tmpdir[] = "/tmp/kira_t3w13_oci_XXXXXX";
    char manifest_path[512];
    char symlink_path[512];

    if (mkdtemp(tmpdir) == NULL) {
        CHECK(false, "Test 1: mkdtemp temporary directory creation");
        return;
    }

    snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json", tmpdir);
    snprintf(symlink_path, sizeof(symlink_path), "%s/manifest_link.json", tmpdir);

    const char *minimal_manifest =
        "{\n"
        "  \"schemaVersion\": 2,\n"
        "  \"mediaType\": \"application/vnd.oci.image.manifest.v1+json\",\n"
        "  \"config\": {\n"
        "    \"mediaType\": \"application/vnd.oci.image.config.v1+json\",\n"
        "    \"digest\": \"" TEST_SHA256_A "\",\n"
        "    \"size\": 7023\n"
        "  },\n"
        "  \"layers\": [\n"
        "    {\n"
        "      \"mediaType\": \"application/vnd.oci.image.layer.v1.tar+zstd\",\n"
        "      \"digest\": \"" TEST_SHA256_B "\",\n"
        "      \"size\": 4096\n"
        "    }\n"
        "  ]\n"
        "}\n";

    CHECK(write_text_file(manifest_path, minimal_manifest),
          "Test 1: write minimal valid OCI manifest JSON");

    /* Test 1: valid OCI manifest */
    int rc = -1;
    const char *const argv_valid[] = {
        "./build/kira-run", "--inspect-oci", manifest_path, "--json", NULL
    };
    CHECK(run_cmd_capture(argv_valid, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Test 1: ./build/kira-run --inspect-oci <manifest> --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Test 1: --inspect-oci --json output is valid RFC 8259 JSON");
    CHECK(json_has_kv(out_buf, "ok", "true"),
          "Test 1: --inspect-oci --json contains \"ok\":true");
    CHECK(json_has_kv(out_buf, "layer_count", "1"),
          "Test 1: --inspect-oci --json contains \"layer_count\":1");

    /* Test 2: symlink pointing to <manifest> rejected via O_NOFOLLOW */
    CHECK(symlink(manifest_path, symlink_path) == 0,
          "Test 2: create symlink pointing to OCI manifest");

    struct stat st_link;
    CHECK(lstat(symlink_path, &st_link) == 0 && S_ISLNK(st_link.st_mode),
          "Test 2: symlink exists before --inspect-oci");

    struct stat st_target;
    CHECK(stat(symlink_path, &st_target) == 0 && S_ISREG(st_target.st_mode),
          "Test 2: symlink resolves to regular manifest file");

    rc = -1;
    const char *const argv_symlink[] = {
        "./build/kira-run", "--inspect-oci", symlink_path, "--json", NULL
    };
    CHECK(run_cmd_capture(argv_symlink, out_buf, out_cap, &rc) == 0 && rc != 0,
          "Test 2: ./build/kira-run --inspect-oci <symlink> --json exits non-zero (O_NOFOLLOW)");

    /* Clean up all temp files and directory */
    CHECK(unlink(symlink_path) == 0,
          "Cleanup: unlink temporary symlink");
    CHECK(unlink(manifest_path) == 0,
          "Cleanup: unlink temporary OCI manifest");
    CHECK(rmdir(tmpdir) == 0,
          "Cleanup: remove temporary directory");

    struct stat st_gone;
    CHECK(lstat(tmpdir, &st_gone) != 0,
          "Cleanup: temporary directory removed cleanly");
}

/* --------------------------------------------------------------------------
 * Test 3: kira-run --inspect-oci Makefile --json rejects non-JSON manifest
 * -------------------------------------------------------------------------- */
static void test3_inspect_oci_invalid_manifest_json(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--inspect-oci", "Makefile", "--json", NULL
    };

    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc != 0,
          "Test 3: ./build/kira-run --inspect-oci Makefile --json exits non-zero");
    CHECK(is_valid_json_container(out_buf),
          "Test 3: --inspect-oci Makefile --json output is valid RFC 8259 JSON");
    CHECK(json_has_kv(out_buf, "ok", "false"),
          "Test 3: --inspect-oci Makefile --json contains \"ok\":false");
}

/* --------------------------------------------------------------------------
 * Test 4: scripts/kira-waydroid-bridge.sh --status --json valid JSON
 * -------------------------------------------------------------------------- */
static void test4_waydroid_bridge_status_json(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "bash", "scripts/kira-waydroid-bridge.sh", "--status", "--json", NULL
    };

    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Test 4: scripts/kira-waydroid-bridge.sh --status --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Test 4: --status --json output is valid RFC 8259 JSON");
    CHECK(strstr(out_buf, "\"version\"") != NULL,
          "Test 4: --status --json contains \"version\" key");
}

int main(void) {
    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        return 1;
    }

    test1_and_2_inspect_oci_manifest_and_symlink(out_buf, OUT_BUF_CAP);
    test3_inspect_oci_invalid_manifest_json(out_buf, OUT_BUF_CAP);
    test4_waydroid_bridge_status_json(out_buf, OUT_BUF_CAP);

    free(out_buf);

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave13_rfc16_oci_landlock_android (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave13_rfc16_oci_landlock_android (%d checks)\n", g_checks_run);
    return 0;
}
