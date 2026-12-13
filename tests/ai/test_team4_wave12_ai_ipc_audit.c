/*
 * test_team4_wave12_ai_ipc_audit.c — KiraOS v0.1.0-alpha Team 4 Wave 12
 *                                    KiraAI CLI, KiraMCP v2 Tool Catalog,
 *                                    GGUF v3 Metadata, & JSON Telemetry Audit
 *
 * Standalone C11 integration audit test validating:
 *   Suite 1: ./build/kira-ai --selftest
 *            - exits 0 and emits SELFTEST PASS (GGUF v3 + KiraMCP v2).
 *   Suite 2: ./build/kira-ai --list-tools --json
 *            - exits 0, valid JSON, version 0.1.0-alpha, protocol KiraMCP-v2,
 *              count=22, and exactly 22 tool strings in the "tools" array.
 *   Suite 3: Temporary minimal synthetic valid GGUF v3 file under ./build/
 *            - ./build/kira-ai --inspect-gguf <tmp_gguf> exits 0 and reports
 *              expected GGUF v3 metadata (version=3, tensor_count=64,
 *              metadata_kv_count=8); JSON mode matches; file cleaned up on exit.
 *   Suite 4: ./build/kira-ai --query "JSON:mem"
 *            - exits 0, valid JSON-RPC 2.0, "ok":true, "tool":"kira_mem",
 *              contains Committed_AS=, CommitLimit=, psi_some10=, pgmajfault=.
 *   Suite 5: ./build/kira-ai --query "JSON:caps"
 *            - exits 0, valid JSON-RPC 2.0, "ok":true, "tool":"kira_caps",
 *              contains CapEff=, CapInh=, CapAmb=.
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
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

#define KIRA_AI_BIN           "./build/kira-ai"
#define KIRA_VERSION_STR      "0.1.0-alpha"
#define KIRA_MCP_PROTOCOL_STR "KiraMCP-v2"
#define KIRA_MCP_TOOL_COUNT   22
#define CMD_OUT_CAP           32768U
#define CMD_TIMEOUT_MS        5000L
#define JSON_MAX_DEPTH        64

static int  g_checks_run    = 0;
static int  g_checks_failed = 0;
static char g_tmp_gguf_path[PATH_MAX];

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
        /* continue sleeping remaining interval */
    }
}

static long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

static void cleanup_all(void) {
    if (g_tmp_gguf_path[0] != '\0') {
        (void)unlink(g_tmp_gguf_path);
        g_tmp_gguf_path[0] = '\0';
    }
}

/* -------------------------------------------------------------------------
 * Minimal strict JSON syntax validator (RFC 8259)
 * ------------------------------------------------------------------------- */
typedef struct {
    const char *p;
    int         depth;
} json_parser_t;

static void json_skip_ws(json_parser_t *jp) {
    while (*jp->p == ' ' || *jp->p == '\t' || *jp->p == '\r' || *jp->p == '\n') {
        jp->p++;
    }
}

static bool json_parse_value(json_parser_t *jp);

static bool json_parse_string(json_parser_t *jp) {
    if (*jp->p != '"') {
        return false;
    }
    jp->p++;
    while (*jp->p != '\0') {
        unsigned char c = (unsigned char)*jp->p++;
        if (c == '"') {
            return true;
        }
        if (c < 0x20U) {
            return false;
        }
        if (c == '\\') {
            char esc = *jp->p++;
            switch (esc) {
            case '"': case '\\': case '/': case 'b':
            case 'f': case 'n': case 'r': case 't':
                break;
            case 'u':
                for (int i = 0; i < 4; i++) {
                    if (!isxdigit((unsigned char)jp->p[i])) {
                        return false;
                    }
                }
                jp->p += 4;
                break;
            default:
                return false;
            }
        }
    }
    return false;
}

static bool json_parse_number(json_parser_t *jp) {
    if (*jp->p == '-') {
        jp->p++;
    }
    if (*jp->p == '0') {
        jp->p++;
    } else if (isdigit((unsigned char)*jp->p)) {
        while (isdigit((unsigned char)*jp->p)) {
            jp->p++;
        }
    } else {
        return false;
    }
    if (*jp->p == '.') {
        jp->p++;
        if (!isdigit((unsigned char)*jp->p)) {
            return false;
        }
        while (isdigit((unsigned char)*jp->p)) {
            jp->p++;
        }
    }
    if (*jp->p == 'e' || *jp->p == 'E') {
        jp->p++;
        if (*jp->p == '+' || *jp->p == '-') {
            jp->p++;
        }
        if (!isdigit((unsigned char)*jp->p)) {
            return false;
        }
        while (isdigit((unsigned char)*jp->p)) {
            jp->p++;
        }
    }
    return true;
}

static bool json_parse_array(json_parser_t *jp) {
    if (*jp->p != '[') {
        return false;
    }
    jp->p++;
    json_skip_ws(jp);
    if (*jp->p == ']') {
        jp->p++;
        return true;
    }
    for (;;) {
        if (!json_parse_value(jp)) {
            return false;
        }
        json_skip_ws(jp);
        if (*jp->p == ',') {
            jp->p++;
            json_skip_ws(jp);
            continue;
        }
        if (*jp->p == ']') {
            jp->p++;
            return true;
        }
        return false;
    }
}

static bool json_parse_object(json_parser_t *jp) {
    if (*jp->p != '{') {
        return false;
    }
    jp->p++;
    json_skip_ws(jp);
    if (*jp->p == '}') {
        jp->p++;
        return true;
    }
    for (;;) {
        json_skip_ws(jp);
        if (!json_parse_string(jp)) {
            return false;
        }
        json_skip_ws(jp);
        if (*jp->p != ':') {
            return false;
        }
        jp->p++;
        if (!json_parse_value(jp)) {
            return false;
        }
        json_skip_ws(jp);
        if (*jp->p == ',') {
            jp->p++;
            continue;
        }
        if (*jp->p == '}') {
            jp->p++;
            return true;
        }
        return false;
    }
}

static bool json_parse_value(json_parser_t *jp) {
    if (jp->depth >= JSON_MAX_DEPTH) {
        return false;
    }
    jp->depth++;
    json_skip_ws(jp);
    bool ok = false;
    char c = *jp->p;
    if (c == '{') {
        ok = json_parse_object(jp);
    } else if (c == '[') {
        ok = json_parse_array(jp);
    } else if (c == '"') {
        ok = json_parse_string(jp);
    } else if (c == '-' || isdigit((unsigned char)c)) {
        ok = json_parse_number(jp);
    } else if (strncmp(jp->p, "true", 4) == 0) {
        jp->p += 4;
        ok = true;
    } else if (strncmp(jp->p, "false", 5) == 0) {
        jp->p += 5;
        ok = true;
    } else if (strncmp(jp->p, "null", 4) == 0) {
        jp->p += 4;
        ok = true;
    }
    jp->depth--;
    return ok;
}

static bool is_valid_json(const char *s) {
    if (!s || s[0] == '\0') {
        return false;
    }
    json_parser_t jp;
    jp.p = s;
    jp.depth = 0;
    if (!json_parse_value(&jp)) {
        return false;
    }
    json_skip_ws(&jp);
    return *jp.p == '\0';
}

static bool json_has_bool_field(const char *s, const char *key, bool expected) {
    if (!s || !key) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
    const char *lit = expected ? "true" : "false";
    size_t lit_len = strlen(lit);
    const char *p = s;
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
        if (strncmp(p, lit, lit_len) == 0 &&
            !isalnum((unsigned char)p[lit_len]) && p[lit_len] != '_') {
            return true;
        }
    }
    return false;
}

static bool json_has_string_field(const char *s, const char *key, const char *expected) {
    if (!s || !key || !expected) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
    size_t elen = strlen(expected);
    const char *p = s;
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
        if (*p != '"') {
            continue;
        }
        p++;
        if (strncmp(p, expected, elen) == 0 && p[elen] == '"') {
            return true;
        }
    }
    return false;
}

static bool json_extract_int_field(const char *s, const char *key, long *out_val) {
    if (!s || !key || !out_val) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
    const char *p = s;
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
        if (*p == '-' || isdigit((unsigned char)*p)) {
            char *endp = NULL;
            errno = 0;
            long v = strtol(p, &endp, 10);
            if (errno == 0 && endp != p) {
                *out_val = v;
                return true;
            }
        }
    }
    return false;
}

static bool json_count_string_array_elements(const char *s, const char *key, int *out_count) {
    if (!s || !key || !out_count) {
        return false;
    }
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
    const char *p = s;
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
        if (*p != '[') {
            continue;
        }
        json_parser_t jp;
        jp.p = p + 1;
        jp.depth = 0;
        json_skip_ws(&jp);
        if (*jp.p == ']') {
            *out_count = 0;
            return true;
        }
        int count = 0;
        for (;;) {
            if (!json_parse_string(&jp)) {
                return false;
            }
            count++;
            json_skip_ws(&jp);
            if (*jp.p == ',') {
                jp.p++;
                json_skip_ws(&jp);
                continue;
            }
            if (*jp.p == ']') {
                *out_count = count;
                return true;
            }
            return false;
        }
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Subprocess execution helper (invokes relative ./build/kira-ai)
 * ------------------------------------------------------------------------- */
typedef struct {
    int  exit_code;
    bool exited_normally;
    bool timed_out;
    char out[CMD_OUT_CAP];
} cmd_result_t;

static bool run_kira_ai(char *const argv[], cmd_result_t *res) {
    if (!argv || !res) {
        return false;
    }
    memset(res, 0, sizeof(*res));
    res->exit_code = -1;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }

    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(pipefd[1]);

        execv(KIRA_AI_BIN, argv);
        _exit(127);
    }

    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    size_t total = 0;
    bool eof = false;
    long deadline = monotonic_ms() + CMD_TIMEOUT_MS;

    while (!eof) {
        long rem = deadline - monotonic_ms();
        if (rem <= 0) {
            res->timed_out = true;
            break;
        }
        struct pollfd pfd;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, (int)(rem > 200L ? 200L : rem));
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            continue;
        }
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            for (;;) {
                char buf[1024];
                ssize_t n = read(pipefd[0], buf, sizeof(buf));
                if (n > 0) {
                    size_t copy_len = (size_t)n;
                    if (total + copy_len >= sizeof(res->out)) {
                        copy_len = (sizeof(res->out) - 1U) - total;
                    }
                    if (copy_len > 0U) {
                        memcpy(res->out + total, buf, copy_len);
                        total += copy_len;
                    }
                } else if (n == 0) {
                    eof = true;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    if (errno == EINTR) {
                        continue;
                    }
                    eof = true;
                    break;
                }
            }
        }
    }
    res->out[total] = '\0';
    close(pipefd[0]);

    int status = 0;
    if (res->timed_out) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        return false;
    }

    while (monotonic_ms() < deadline) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                res->exited_normally = true;
                res->exit_code = WEXITSTATUS(status);
            }
            return true;
        }
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        sleep_ms(10L);
    }

    res->timed_out = true;
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Suite 1: ./build/kira-ai --selftest
 * ------------------------------------------------------------------------- */
static void test_suite1_selftest(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--selftest",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 1: --selftest completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 1: --selftest exits 0");
    CHECK(strstr(res.out, "SELFTEST PASS") != NULL,
          "Suite 1: --selftest output contains SELFTEST PASS");
    CHECK(strstr(res.out, "GGUF v3") != NULL,
          "Suite 1: --selftest verifies GGUF v3");
    CHECK(strstr(res.out, "KiraMCP v2") != NULL,
          "Suite 1: --selftest verifies KiraMCP v2");
}

/* -------------------------------------------------------------------------
 * Suite 2: ./build/kira-ai --list-tools --json
 *          - valid JSON with 22 KiraMCP v2 tools
 * ------------------------------------------------------------------------- */
static void test_suite2_list_tools_json(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--list-tools",
        (char *)"--json",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 2: --list-tools --json completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 2: --list-tools --json exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 2: --list-tools --json output is valid JSON");
    CHECK(json_has_string_field(res.out, "version", KIRA_VERSION_STR),
          "Suite 2: --list-tools --json reports version 0.1.0-alpha");
    CHECK(json_has_string_field(res.out, "protocol", KIRA_MCP_PROTOCOL_STR),
          "Suite 2: --list-tools --json reports protocol KiraMCP-v2");

    long reported_count = -1;
    CHECK(json_extract_int_field(res.out, "count", &reported_count) &&
          reported_count >= (long)KIRA_MCP_TOOL_COUNT,
          "Suite 2: --list-tools --json reports \"count\">=22");

    int array_count = -1;
    CHECK(json_count_string_array_elements(res.out, "tools", &array_count) &&
          (long)array_count == reported_count && array_count >= KIRA_MCP_TOOL_COUNT,
          "Suite 2: --list-tools --json \"tools\" array matches count (>=22 entries)");

    CHECK(strstr(res.out, "\"kira_status\"") != NULL,
          "Suite 2: --list-tools --json lists kira_status");
    CHECK(strstr(res.out, "\"kira_gguf_inspect\"") != NULL,
          "Suite 2: --list-tools --json lists kira_gguf_inspect");
    CHECK(strstr(res.out, "\"kira_mem\"") != NULL,
          "Suite 2: --list-tools --json lists kira_mem");
    CHECK(strstr(res.out, "\"kira_caps\"") != NULL,
          "Suite 2: --list-tools --json lists kira_caps");
}

/* -------------------------------------------------------------------------
 * Suite 3: Temporary minimal synthetic valid GGUF v3 file under ./build/
 *          - ./build/kira-ai --inspect-gguf <tmp_gguf> exits 0 and reports
 *            expected GGUF v3 metadata; cleaned up on exit
 * ------------------------------------------------------------------------- */
static void test_suite3_inspect_gguf_v3(void) {
    int plen = snprintf(g_tmp_gguf_path, sizeof(g_tmp_gguf_path),
                        "./build/kira_t4w12_synth_%ld.gguf", (long)getpid());
    bool path_ok = (plen > 0 && (size_t)plen < sizeof(g_tmp_gguf_path));
    CHECK(path_ok, "Suite 3: constructed temporary GGUF v3 path under ./build/");
    if (!path_ok) {
        g_tmp_gguf_path[0] = '\0';
        return;
    }

    /* 24-byte GGUF v3 header: "GGUF" + version=3 (LE u32) + tensors=64 (LE u64) + kv=8 (LE u64) */
    static const unsigned char gguf_v3_hdr[24] = {
        'G',  'G',  'U',  'F',
        0x03, 0x00, 0x00, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    int fd = open(g_tmp_gguf_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0, "Suite 3: created temporary GGUF v3 file under ./build/");
    if (fd < 0) {
        g_tmp_gguf_path[0] = '\0';
        return;
    }
    ssize_t wr = write(fd, gguf_v3_hdr, sizeof(gguf_v3_hdr));
    close(fd);
    CHECK(wr == (ssize_t)sizeof(gguf_v3_hdr),
          "Suite 3: wrote 24-byte GGUF v3 header");
    if (wr != (ssize_t)sizeof(gguf_v3_hdr)) {
        cleanup_all();
        return;
    }

    /* 3a. Plain --inspect-gguf <tmp_gguf> */
    char *argv_plain[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--inspect-gguf",
        g_tmp_gguf_path,
        NULL
    };
    cmd_result_t res_plain;
    bool ran_plain = run_kira_ai(argv_plain, &res_plain);

    CHECK(ran_plain && !res_plain.timed_out,
          "Suite 3a: --inspect-gguf v3 completed without timeout");
    CHECK(res_plain.exited_normally && res_plain.exit_code == 0,
          "Suite 3a: --inspect-gguf v3 exits 0");
    CHECK(strstr(res_plain.out, "GGUF v3 valid") != NULL,
          "Suite 3a: --inspect-gguf v3 reports GGUF v3 valid");
    CHECK(strstr(res_plain.out, "version=3") != NULL,
          "Suite 3a: --inspect-gguf v3 reports version=3");
    CHECK(strstr(res_plain.out, "tensor_count=64") != NULL,
          "Suite 3a: --inspect-gguf v3 reports tensor_count=64");
    CHECK(strstr(res_plain.out, "metadata_kv_count=8") != NULL,
          "Suite 3a: --inspect-gguf v3 reports metadata_kv_count=8");

    /* 3b. JSON --inspect-gguf <tmp_gguf> --json */
    char *argv_json[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--inspect-gguf",
        g_tmp_gguf_path,
        (char *)"--json",
        NULL
    };
    cmd_result_t res_json;
    bool ran_json = run_kira_ai(argv_json, &res_json);

    CHECK(ran_json && !res_json.timed_out,
          "Suite 3b: --inspect-gguf v3 --json completed without timeout");
    CHECK(res_json.exited_normally && res_json.exit_code == 0,
          "Suite 3b: --inspect-gguf v3 --json exits 0");
    CHECK(is_valid_json(res_json.out),
          "Suite 3b: --inspect-gguf v3 --json output is valid JSON");
    CHECK(json_has_string_field(res_json.out, "version", KIRA_VERSION_STR),
          "Suite 3b: --inspect-gguf v3 --json reports version 0.1.0-alpha");
    CHECK(json_has_bool_field(res_json.out, "ok", true),
          "Suite 3b: --inspect-gguf v3 --json reports \"ok\":true");

    long gguf_ver = -1;
    long tensors = -1;
    long kv_count = -1;
    CHECK(json_extract_int_field(res_json.out, "gguf_version", &gguf_ver) && gguf_ver == 3L,
          "Suite 3b: --inspect-gguf v3 --json reports \"gguf_version\":3");
    CHECK(json_extract_int_field(res_json.out, "tensors", &tensors) && tensors == 64L,
          "Suite 3b: --inspect-gguf v3 --json reports \"tensors\":64");
    CHECK(json_extract_int_field(res_json.out, "kv_count", &kv_count) && kv_count == 8L,
          "Suite 3b: --inspect-gguf v3 --json reports \"kv_count\":8");

    /* Verify cleanup removes the temporary GGUF file */
    char saved_path[PATH_MAX];
    snprintf(saved_path, sizeof(saved_path), "%s", g_tmp_gguf_path);
    cleanup_all();

    struct stat st;
    errno = 0;
    CHECK(lstat(saved_path, &st) != 0 && errno == ENOENT,
          "Suite 3: temporary GGUF v3 file cleaned up from ./build/");
}

/* -------------------------------------------------------------------------
 * Suite 4: ./build/kira-ai --query "JSON:mem"
 * ------------------------------------------------------------------------- */
static void test_suite4_query_mem(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:mem",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 4: --query JSON:mem completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 4: --query JSON:mem exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 4: --query JSON:mem output is valid JSON");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 4: --query JSON:mem has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 4: --query JSON:mem has \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_mem"),
          "Suite 4: --query JSON:mem has \"tool\":\"kira_mem\"");
    CHECK(strstr(res.out, "\"result\"") != NULL,
          "Suite 4: --query JSON:mem includes \"result\" field");
    CHECK(strstr(res.out, "Committed_AS=") != NULL,
          "Suite 4: --query JSON:mem contains Committed_AS=");
    CHECK(strstr(res.out, "CommitLimit=") != NULL,
          "Suite 4: --query JSON:mem contains CommitLimit=");
    CHECK(strstr(res.out, "psi_some10=") != NULL,
          "Suite 4: --query JSON:mem contains psi_some10=");
    CHECK(strstr(res.out, "pgmajfault=") != NULL,
          "Suite 4: --query JSON:mem contains pgmajfault=");
}

/* -------------------------------------------------------------------------
 * Suite 5: ./build/kira-ai --query "JSON:caps"
 * ------------------------------------------------------------------------- */
static void test_suite5_query_caps(void) {
    char *argv[] = {
        (char *)KIRA_AI_BIN,
        (char *)"--query",
        (char *)"JSON:caps",
        NULL
    };
    cmd_result_t res;
    bool ran = run_kira_ai(argv, &res);

    CHECK(ran && !res.timed_out,
          "Suite 5: --query JSON:caps completed without timeout");
    CHECK(res.exited_normally && res.exit_code == 0,
          "Suite 5: --query JSON:caps exits 0");
    CHECK(is_valid_json(res.out),
          "Suite 5: --query JSON:caps output is valid JSON");
    CHECK(json_has_string_field(res.out, "jsonrpc", "2.0"),
          "Suite 5: --query JSON:caps has \"jsonrpc\":\"2.0\"");
    CHECK(json_has_bool_field(res.out, "ok", true),
          "Suite 5: --query JSON:caps has \"ok\":true");
    CHECK(json_has_string_field(res.out, "tool", "kira_caps"),
          "Suite 5: --query JSON:caps has \"tool\":\"kira_caps\"");
    CHECK(strstr(res.out, "\"result\"") != NULL,
          "Suite 5: --query JSON:caps includes \"result\" field");
    CHECK(strstr(res.out, "CapEff=") != NULL,
          "Suite 5: --query JSON:caps contains CapEff=");
    CHECK(strstr(res.out, "CapInh=") != NULL,
          "Suite 5: --query JSON:caps contains CapInh=");
    CHECK(strstr(res.out, "CapAmb=") != NULL,
          "Suite 5: --query JSON:caps contains CapAmb=");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    atexit(cleanup_all);

    struct stat bin_st;
    CHECK(stat(KIRA_AI_BIN, &bin_st) == 0 && S_ISREG(bin_st.st_mode),
          "Precondition: ./build/kira-ai exists");
    if (g_checks_failed > 0) {
        fprintf(stderr, "test_team4_wave12_ai_ipc_audit: missing %s\n", KIRA_AI_BIN);
        return 1;
    }

    test_suite1_selftest();
    test_suite2_list_tools_json();
    test_suite3_inspect_gguf_v3();
    test_suite4_query_mem();
    test_suite5_query_caps();

    cleanup_all();

    printf("[test_team4_wave12_ai_ipc_audit] %d/%d checks passed\n",
           g_checks_run - g_checks_failed, g_checks_run);
    return (g_checks_failed == 0) ? 0 : 1;
}
