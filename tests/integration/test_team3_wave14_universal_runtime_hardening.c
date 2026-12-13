/*
 * test_team3_wave14_universal_runtime_hardening.c — KiraOS v0.1.0-alpha Team 3 Wave 14 Integration Test
 *
 * Standalone C11 end-to-end integration test validating Team 3 Wave 14 Universal Runtime Hardening:
 *   Test 1: ./build/kira-run --selftest exits 0.
 *   Test 2: ./build/kira-run --inspect ./build/kira-run --json exits 0 with valid
 *           RFC 8259 JSON containing "relro".
 *   Test 3: Write a minimal valid 64-bit Mach-O header (0xFEEDFACF, x86_64, MH_PIE)
 *           into mkdtemp("/tmp/kira_t3w14_XXXXXX") at <tmp>/sample.macho, run
 *           ./build/kira-run --inspect <tmp>/sample.macho --json and assert exit 0,
 *           valid JSON, and identification of "Mach-O".
 *   Test 4: ./build/kira-run --list-profiles --json exits 0 with valid RFC 8259 JSON
 *           listing all 4 sandbox profiles (strict, gaming, network, pwa).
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

static bool write_binary_file(const char *path, const uint8_t *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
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

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* --------------------------------------------------------------------------
 * Test 1: ./build/kira-run --selftest exits 0
 * -------------------------------------------------------------------------- */
static void test1_kira_run_selftest(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--selftest", NULL
    };

    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Test 1: ./build/kira-run --selftest exits 0");
}

/* --------------------------------------------------------------------------
 * Test 2: ./build/kira-run --inspect ./build/kira-run --json contains "relro"
 * -------------------------------------------------------------------------- */
static void test2_inspect_elf_json_relro(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--inspect", "./build/kira-run", "--json", NULL
    };

    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Test 2: ./build/kira-run --inspect ./build/kira-run --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Test 2: --inspect ./build/kira-run --json output is valid RFC 8259 JSON");
    CHECK(strstr(out_buf, "\"relro\"") != NULL,
          "Test 2: --inspect ./build/kira-run --json contains \"relro\"");
}

/* --------------------------------------------------------------------------
 * Test 3: Minimal valid 64-bit Mach-O header inspection via --inspect --json
 * -------------------------------------------------------------------------- */
static void test3_inspect_macho64_json(char *out_buf, size_t out_cap) {
    char tmpdir[] = "/tmp/kira_t3w14_XXXXXX";
    char macho_path[512];

    if (mkdtemp(tmpdir) == NULL) {
        CHECK(false, "Test 3: mkdtemp temporary directory creation");
        return;
    }

    snprintf(macho_path, sizeof(macho_path), "%s/sample.macho", tmpdir);

    /* Minimal valid 64-bit little-endian Mach-O header (32 bytes):
     *   magic      = 0xFEEDFACF (MH_MAGIC_64)
     *   cputype    = 0x01000007 (CPU_TYPE_X86_64)
     *   cpusubtype = 0x00000003 (CPU_SUBTYPE_X86_64_ALL)
     *   filetype   = 0x00000002 (MH_EXECUTE)
     *   ncmds      = 0
     *   sizeofcmds = 0
     *   flags      = 0x00200000 (MH_PIE)
     *   reserved   = 0
     */
    uint8_t macho_hdr[32];
    memset(macho_hdr, 0, sizeof(macho_hdr));
    put_le32(macho_hdr + 0U,  0xFEEDFACFU);
    put_le32(macho_hdr + 4U,  0x01000007U);
    put_le32(macho_hdr + 8U,  0x00000003U);
    put_le32(macho_hdr + 12U, 0x00000002U);
    put_le32(macho_hdr + 16U, 0x00000000U);
    put_le32(macho_hdr + 20U, 0x00000000U);
    put_le32(macho_hdr + 24U, 0x00200000U);
    put_le32(macho_hdr + 28U, 0x00000000U);

    CHECK(write_binary_file(macho_path, macho_hdr, sizeof(macho_hdr)),
          "Test 3: write minimal valid 64-bit Mach-O header (0xFEEDFACF, x86_64, MH_PIE)");

    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--inspect", macho_path, "--json", NULL
    };

    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Test 3: ./build/kira-run --inspect <tmp>/sample.macho --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Test 3: --inspect sample.macho --json output is valid RFC 8259 JSON");
    CHECK(strstr(out_buf, "Mach-O") != NULL,
          "Test 3: --inspect sample.macho --json identifies \"Mach-O\"");

    CHECK(unlink(macho_path) == 0,
          "Cleanup: unlink temporary sample.macho");
    CHECK(rmdir(tmpdir) == 0,
          "Cleanup: remove temporary directory");

    struct stat st_gone;
    CHECK(lstat(tmpdir, &st_gone) != 0,
          "Cleanup: temporary directory removed cleanly");
}

/* --------------------------------------------------------------------------
 * Test 4: ./build/kira-run --list-profiles --json lists all 4 profiles
 * -------------------------------------------------------------------------- */
static void test4_list_profiles_json(char *out_buf, size_t out_cap) {
    int rc = -1;
    const char *const argv[] = {
        "./build/kira-run", "--list-profiles", "--json", NULL
    };

    CHECK(run_cmd_capture(argv, out_buf, out_cap, &rc) == 0 && rc == 0,
          "Test 4: ./build/kira-run --list-profiles --json exits 0");
    CHECK(is_valid_json_container(out_buf),
          "Test 4: --list-profiles --json output is valid RFC 8259 JSON");
    CHECK(json_has_kv(out_buf, "count", "4"),
          "Test 4: --list-profiles --json reports \"count\":4");
    CHECK(json_has_kv(out_buf, "name", "\"strict\""),
          "Test 4: --list-profiles --json includes \"strict\" profile");
    CHECK(json_has_kv(out_buf, "name", "\"gaming\""),
          "Test 4: --list-profiles --json includes \"gaming\" profile");
    CHECK(json_has_kv(out_buf, "name", "\"network\""),
          "Test 4: --list-profiles --json includes \"network\" profile");
    CHECK(json_has_kv(out_buf, "name", "\"pwa\""),
          "Test 4: --list-profiles --json includes \"pwa\" profile");
}

int main(void) {
    char *out_buf = (char *)malloc(OUT_BUF_CAP);
    if (!out_buf) {
        fprintf(stderr, "FAIL: out_buf allocation failed\n");
        return 1;
    }

    test1_kira_run_selftest(out_buf, OUT_BUF_CAP);
    test2_inspect_elf_json_relro(out_buf, OUT_BUF_CAP);
    test3_inspect_macho64_json(out_buf, OUT_BUF_CAP);
    test4_list_profiles_json(out_buf, OUT_BUF_CAP);

    free(out_buf);

    if (g_checks_failed != 0) {
        fprintf(stderr,
                "FAIL: test_team3_wave14_universal_runtime_hardening (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave14_universal_runtime_hardening (%d checks)\n", g_checks_run);
    return 0;
}
