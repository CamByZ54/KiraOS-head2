/*
 * test_team3_wave2_inspect_iso.c — KiraOS v0.1.0-alpha Team 3 Wave 2 Integration Tests
 *
 * Standalone C11 end-to-end integration tests verifying:
 *   Test 1: ./build/kira-run --inspect ./build/kira-ai --json exits 0 and emits
 *           valid JSON containing "ELF64" and "e_entry".
 *   Test 2: Minimal valid 256-byte PE64 stub written to temp dir;
 *           ./build/kira-run --inspect <pe_file> --json exits 0 and emits
 *           valid JSON containing "PE64".
 *   Test 3: scripts/kira-build-iso.sh --stage-rootfs <tmp>/rootfs followed by
 *           scripts/kira-build-iso.sh --verify-rootfs <tmp>/rootfs both exit 0
 *           with SHA256SUMS verification.
 *   Test 4: scripts/kira-initramfs-stage.sh --stage <tmp>/initramfs --pack exits 0
 *           and produces <tmp>/initramfs.cpio.gz with gzip magic (0x1f 0x8b) and
 *           size > 100000 bytes.
 *   Test 5: Team 3 JSON/manifest scripts all exit 0:
 *           - scripts/kira-proton-launch.sh --json Cyberpunk2077.exe
 *           - scripts/kira-waydroid-bridge.sh --check --json
 *           - scripts/kira-pwa-launch.sh --install-manifest Gemini
 *             https://gemini.google.com <tmp>/pwa (creates gemini.kira-pwa.json)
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

#define KIRA_RUN_BIN    "./build/kira-run"
#define KIRA_AI_BIN     "./build/kira-ai"
#define OUT_BUF_CAP     65536U
#define CMD_TIMEOUT_MS  30000L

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
 * Minimal strict RFC 8259 JSON syntax validator
 * -------------------------------------------------------------------------- */
typedef struct {
    const char *p;
    int depth;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n') {
        c->p++;
    }
}

static bool json_is_hex(char ch) {
    return (ch >= '0' && ch <= '9') ||
           (ch >= 'a' && ch <= 'f') ||
           (ch >= 'A' && ch <= 'F');
}

static bool json_parse_value(json_cursor_t *c);

static bool json_parse_string(json_cursor_t *c) {
    if (*c->p != '"') {
        return false;
    }
    c->p++;
    while (*c->p != '\0') {
        unsigned char ch = (unsigned char)*c->p;
        if (ch == '"') {
            c->p++;
            return true;
        }
        if (ch < 0x20U) {
            return false;
        }
        if (ch == '\\') {
            c->p++;
            switch (*c->p) {
                case '"':
                case '\\':
                case '/':
                case 'b':
                case 'f':
                case 'n':
                case 'r':
                case 't':
                    c->p++;
                    break;
                case 'u':
                    c->p++;
                    for (int i = 0; i < 4; i++) {
                        if (!json_is_hex(*c->p)) {
                            return false;
                        }
                        c->p++;
                    }
                    break;
                default:
                    return false;
            }
        } else {
            c->p++;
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

static bool json_parse_array(json_cursor_t *c) {
    if (*c->p != '[') {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        return true;
    }
    for (;;) {
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == ']') {
            c->p++;
            return true;
        }
        if (*c->p != ',') {
            return false;
        }
        c->p++;
        json_skip_ws(c);
    }
}

static bool json_parse_object(json_cursor_t *c) {
    if (*c->p != '{') {
        return false;
    }
    c->p++;
    json_skip_ws(c);
    if (*c->p == '}') {
        c->p++;
        return true;
    }
    for (;;) {
        if (!json_parse_string(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p != ':') {
            return false;
        }
        c->p++;
        if (!json_parse_value(c)) {
            return false;
        }
        json_skip_ws(c);
        if (*c->p == '}') {
            c->p++;
            return true;
        }
        if (*c->p != ',') {
            return false;
        }
        c->p++;
        json_skip_ws(c);
    }
}

static bool json_parse_value(json_cursor_t *c) {
    if (c->depth >= 64) {
        return false;
    }
    c->depth++;
    json_skip_ws(c);

    bool ok = false;
    switch (*c->p) {
        case '{':
            ok = json_parse_object(c);
            break;
        case '[':
            ok = json_parse_array(c);
            break;
        case '"':
            ok = json_parse_string(c);
            break;
        case 't':
            if (strncmp(c->p, "true", 4) == 0) {
                c->p += 4;
                ok = true;
            }
            break;
        case 'f':
            if (strncmp(c->p, "false", 5) == 0) {
                c->p += 5;
                ok = true;
            }
            break;
        case 'n':
            if (strncmp(c->p, "null", 4) == 0) {
                c->p += 4;
                ok = true;
            }
            break;
        default:
            if (*c->p == '-' || (*c->p >= '0' && *c->p <= '9')) {
                ok = json_parse_number(c);
            }
            break;
    }

    c->depth--;
    return ok;
}

static bool is_valid_json_object(const char *text) {
    if (!text) {
        return false;
    }
    json_cursor_t c = { .p = text, .depth = 0 };
    json_skip_ws(&c);
    if (*c.p != '{') {
        return false;
    }
    if (!json_parse_object(&c)) {
        return false;
    }
    json_skip_ws(&c);
    return *c.p == '\0';
}

/* --------------------------------------------------------------------------
 * Filesystem helpers: safe recursive cleanup and small file read
 * -------------------------------------------------------------------------- */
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
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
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

static bool read_text_file(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap == 0U) {
        return false;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return false;
    }
    size_t n = fread(buf, 1U, cap - 1U, fp);
    int err = ferror(fp);
    fclose(fp);
    if (err != 0) {
        return false;
    }
    buf[n] = '\0';
    return true;
}

/* --------------------------------------------------------------------------
 * Subprocess execution helper (fork/execvp + unsetenv("BASH_ENV") + capture)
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

static int run_cmd_capture(char *const argv[],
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
        execvp(argv[0], argv);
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
            break;
        }
    }

    if (!child_exited) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            /* reap killed child */
        }
        close(pipefd[0]);
        if (out_buf && out_cap > 0U) {
            out_buf[out_len] = '\0';
        }
        return -1;
    }

    close(pipefd[0]);
    if (out_buf && out_cap > 0U) {
        out_buf[out_len] = '\0';
    }

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
        return 0;
    }
    return -1;
}

/* --------------------------------------------------------------------------
 * Minimal valid 256-byte PE64 (PE32+) stub builder
 * -------------------------------------------------------------------------- */
static void wr_u16_le(uint8_t *buf, size_t off, uint16_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void wr_u32_le(uint8_t *buf, size_t off, uint32_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8U) & 0xFFU);
    buf[off + 2U] = (uint8_t)((v >> 16U) & 0xFFU);
    buf[off + 3U] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void wr_u64_le(uint8_t *buf, size_t off, uint64_t v) {
    wr_u32_le(buf, off, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_u32_le(buf, off + 4U, (uint32_t)((v >> 32U) & 0xFFFFFFFFULL));
}

static bool write_pe64_stub(const char *path) {
    uint8_t pe[256];
    memset(pe, 0, sizeof(pe));

    /* DOS Header: 'MZ' magic + e_lfanew = 0x40 */
    pe[0x00] = 'M';
    pe[0x01] = 'Z';
    wr_u32_le(pe, 0x3CU, 0x00000040U);

    /* NT PE signature: "PE\0\0" at 0x40 */
    pe[0x40] = 'P';
    pe[0x41] = 'E';
    pe[0x42] = 0x00;
    pe[0x43] = 0x00;

    /* COFF File Header at 0x44 (20 bytes) */
    wr_u16_le(pe, 0x44U, 0x8664U);  /* Machine = IMAGE_FILE_MACHINE_AMD64 */
    wr_u16_le(pe, 0x46U, 0x0000U);  /* NumberOfSections = 0 */
    wr_u16_le(pe, 0x54U, 0x0070U);  /* SizeOfOptionalHeader = 112 (fits within 256B) */
    wr_u16_le(pe, 0x56U, 0x0022U);  /* Characteristics = EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE */

    /* Optional Header (PE32+ / PE64) at 0x58 (112 bytes: 0x58..0xC7) */
    wr_u16_le(pe, 0x58U, 0x020BU);  /* Magic = PE32+ (0x020b) */
    wr_u32_le(pe, 0x68U, 0x00001000U); /* AddressOfEntryPoint */
    wr_u64_le(pe, 0x70U, 0x0000000140000000ULL); /* ImageBase */
    wr_u32_le(pe, 0x78U, 0x00001000U); /* SectionAlignment */
    wr_u32_le(pe, 0x7CU, 0x00000200U); /* FileAlignment */
    wr_u32_le(pe, 0x90U, 0x00002000U); /* SizeOfImage */
    wr_u32_le(pe, 0x94U, 0x00000100U); /* SizeOfHeaders */
    wr_u16_le(pe, 0x9CU, 0x0003U);     /* Subsystem = WINDOWS_CUI */
    wr_u32_le(pe, 0xC4U, 0x00000000U); /* NumberOfRvaAndSizes = 0 */

    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return false;
    }
    size_t written = fwrite(pe, 1U, sizeof(pe), fp);
    int close_rc = fclose(fp);
    return written == sizeof(pe) && close_rc == 0;
}

/* --------------------------------------------------------------------------
 * Test 1: ./build/kira-run --inspect ./build/kira-ai --json
 * -------------------------------------------------------------------------- */
static void test_inspect_elf64(void) {
    static char out[OUT_BUF_CAP];
    char *const argv[] = {
        KIRA_RUN_BIN,
        "--inspect",
        KIRA_AI_BIN,
        "--json",
        NULL
    };
    int rc = -1;
    int run_ok = run_cmd_capture(argv, out, sizeof(out), &rc);

    CHECK(run_ok == 0 && rc == 0,
          "Test 1: ./build/kira-run --inspect ./build/kira-ai --json exited 0");
    CHECK(is_valid_json_object(out),
          "Test 1: --inspect ./build/kira-ai --json output is a valid JSON object");
    CHECK(strstr(out, "\"ELF64\"") != NULL,
          "Test 1: --inspect ./build/kira-ai --json contains \"ELF64\"");
    CHECK(strstr(out, "\"e_entry\"") != NULL,
          "Test 1: --inspect ./build/kira-ai --json contains \"e_entry\"");
}

/* --------------------------------------------------------------------------
 * Test 2: ./build/kira-run --inspect <tmp>/stub_pe64.exe --json
 * -------------------------------------------------------------------------- */
static void test_inspect_pe64_stub(const char *tmp_dir) {
    static char out[OUT_BUF_CAP];
    char pe_path[PATH_MAX];
    int n = snprintf(pe_path, sizeof(pe_path), "%s/stub_pe64.exe", tmp_dir);
    CHECK(n > 0 && (size_t)n < sizeof(pe_path),
          "Test 2: formatted temp PE64 stub path");

    bool wrote = write_pe64_stub(pe_path);
    CHECK(wrote, "Test 2: wrote minimal valid 256-byte PE64 stub");

    char *const argv[] = {
        KIRA_RUN_BIN,
        "--inspect",
        pe_path,
        "--json",
        NULL
    };
    int rc = -1;
    int run_ok = run_cmd_capture(argv, out, sizeof(out), &rc);

    CHECK(run_ok == 0 && rc == 0,
          "Test 2: ./build/kira-run --inspect <pe_file> --json exited 0");
    CHECK(is_valid_json_object(out),
          "Test 2: --inspect <pe_file> --json output is a valid JSON object");
    CHECK(strstr(out, "\"PE64\"") != NULL,
          "Test 2: --inspect <pe_file> --json contains \"PE64\"");
}

/* --------------------------------------------------------------------------
 * Test 3: scripts/kira-build-iso.sh --stage-rootfs & --verify-rootfs
 * -------------------------------------------------------------------------- */
static void test_iso_stage_and_verify_rootfs(const char *tmp_dir) {
    static char out[OUT_BUF_CAP];
    char rootfs_dir[PATH_MAX];
    char sha_path[PATH_MAX];

    int n1 = snprintf(rootfs_dir, sizeof(rootfs_dir), "%s/rootfs", tmp_dir);
    int n2 = snprintf(sha_path, sizeof(sha_path), "%s/rootfs/etc/kira/SHA256SUMS", tmp_dir);
    CHECK(n1 > 0 && (size_t)n1 < sizeof(rootfs_dir) &&
          n2 > 0 && (size_t)n2 < sizeof(sha_path),
          "Test 3: formatted rootfs and SHA256SUMS paths");

    char *const argv_stage[] = {
        "/bin/bash", "--norc", "--noprofile",
        "scripts/kira-build-iso.sh", "--stage-rootfs", rootfs_dir, NULL
    };
    int rc = -1;
    int ok = run_cmd_capture(argv_stage, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 3: scripts/kira-build-iso.sh --stage-rootfs exited 0");

    struct stat st;
    CHECK(stat(sha_path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0,
          "Test 3: staged rootfs contains non-empty etc/kira/SHA256SUMS");

    char *const argv_verify[] = {
        "/bin/bash", "--norc", "--noprofile",
        "scripts/kira-build-iso.sh", "--verify-rootfs", rootfs_dir, NULL
    };
    rc = -1;
    ok = run_cmd_capture(argv_verify, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 3: scripts/kira-build-iso.sh --verify-rootfs exited 0");
}

/* --------------------------------------------------------------------------
 * Test 4: scripts/kira-initramfs-stage.sh --stage <tmp>/initramfs --pack
 * -------------------------------------------------------------------------- */
static void test_initramfs_stage_and_pack(const char *tmp_dir) {
    static char out[OUT_BUF_CAP];
    char initramfs_dir[PATH_MAX];
    char cpio_gz_path[PATH_MAX];

    int n1 = snprintf(initramfs_dir, sizeof(initramfs_dir), "%s/initramfs", tmp_dir);
    int n2 = snprintf(cpio_gz_path, sizeof(cpio_gz_path), "%s/initramfs.cpio.gz", tmp_dir);
    CHECK(n1 > 0 && (size_t)n1 < sizeof(initramfs_dir) &&
          n2 > 0 && (size_t)n2 < sizeof(cpio_gz_path),
          "Test 4: formatted initramfs paths");

    char *const argv_pack[] = {
        "/bin/bash", "--norc", "--noprofile",
        "scripts/kira-initramfs-stage.sh", "--stage", initramfs_dir, "--pack", NULL
    };
    int rc = -1;
    int ok = run_cmd_capture(argv_pack, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 4: scripts/kira-initramfs-stage.sh --stage <tmp>/initramfs --pack exited 0");

    struct stat st;
    bool exists = (stat(cpio_gz_path, &st) == 0 && S_ISREG(st.st_mode));
    CHECK(exists, "Test 4: <tmp>/initramfs.cpio.gz exists");
    CHECK(exists && st.st_size > 100000L,
          "Test 4: <tmp>/initramfs.cpio.gz size > 100000 bytes");

    uint8_t magic[2] = { 0, 0 };
    bool read_magic = false;
    FILE *fp = fopen(cpio_gz_path, "rb");
    if (fp) {
        read_magic = (fread(magic, 1U, sizeof(magic), fp) == sizeof(magic));
        fclose(fp);
    }
    CHECK(read_magic && magic[0] == 0x1FU && magic[1] == 0x8BU,
          "Test 4: <tmp>/initramfs.cpio.gz starts with gzip magic 0x1f 0x8b");
}

/* --------------------------------------------------------------------------
 * Test 5: Team 3 JSON and PWA manifest scripts
 * -------------------------------------------------------------------------- */
static void test_team3_json_and_manifest_scripts(const char *tmp_dir) {
    static char out[OUT_BUF_CAP];
    static char manifest_buf[8192];
    char pwa_dir[PATH_MAX];
    char manifest_path[PATH_MAX];

    int n1 = snprintf(pwa_dir, sizeof(pwa_dir), "%s/pwa", tmp_dir);
    int n2 = snprintf(manifest_path, sizeof(manifest_path),
                      "%s/pwa/gemini.kira-pwa.json", tmp_dir);
    CHECK(n1 > 0 && (size_t)n1 < sizeof(pwa_dir) &&
          n2 > 0 && (size_t)n2 < sizeof(manifest_path),
          "Test 5: formatted PWA output paths");

    char *const argv_proton[] = {
        "/bin/bash", "--norc", "--noprofile",
        "scripts/kira-proton-launch.sh", "--json", "Cyberpunk2077.exe", NULL
    };
    int rc = -1;
    int ok = run_cmd_capture(argv_proton, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 5: scripts/kira-proton-launch.sh --json Cyberpunk2077.exe exited 0");
    CHECK(is_valid_json_object(out),
          "Test 5: kira-proton-launch.sh --json output is valid JSON");

    char *const argv_waydroid[] = {
        "/bin/bash", "--norc", "--noprofile",
        "scripts/kira-waydroid-bridge.sh", "--check", "--json", NULL
    };
    rc = -1;
    ok = run_cmd_capture(argv_waydroid, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 5: scripts/kira-waydroid-bridge.sh --check --json exited 0");
    CHECK(is_valid_json_object(out),
          "Test 5: kira-waydroid-bridge.sh --check --json output is valid JSON");

    char *const argv_pwa[] = {
        "/bin/bash", "--norc", "--noprofile",
        "scripts/kira-pwa-launch.sh", "--install-manifest",
        "Gemini", "https://gemini.google.com", pwa_dir, NULL
    };
    rc = -1;
    ok = run_cmd_capture(argv_pwa, out, sizeof(out), &rc);
    CHECK(ok == 0 && rc == 0,
          "Test 5: scripts/kira-pwa-launch.sh --install-manifest exited 0");

    struct stat st;
    bool manifest_exists = (stat(manifest_path, &st) == 0 &&
                            S_ISREG(st.st_mode) && st.st_size > 0);
    CHECK(manifest_exists,
          "Test 5: <tmp>/pwa/gemini.kira-pwa.json exists and is non-empty");
    CHECK(manifest_exists &&
          read_text_file(manifest_path, manifest_buf, sizeof(manifest_buf)) &&
          is_valid_json_object(manifest_buf),
          "Test 5: <tmp>/pwa/gemini.kira-pwa.json contains valid JSON");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    char tmp_tmpl[] = "/tmp/kira_t3w2_XXXXXX";
    char *tmp_dir = mkdtemp(tmp_tmpl);
    if (!tmp_dir) {
        fprintf(stderr, "FAIL: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    test_inspect_elf64();
    test_inspect_pe64_stub(tmp_dir);
    test_iso_stage_and_verify_rootfs(tmp_dir);
    test_initramfs_stage_and_pack(tmp_dir);
    test_team3_json_and_manifest_scripts(tmp_dir);

    int cleanup_rc = remove_tree(tmp_dir);
    CHECK(cleanup_rc == 0, "Cleanup: removed temporary directory completely");

    if (g_checks_failed != 0) {
        fprintf(stderr, "FAIL: test_team3_wave2_inspect_iso (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_team3_wave2_inspect_iso (5/5 tests, %d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
