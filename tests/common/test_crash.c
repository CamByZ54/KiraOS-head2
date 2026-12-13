#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "kira_crash.h"

#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static void test_signal_mapping(void) {
    CHECK(strcmp(kira_crash_signal_name(SIGSEGV), "SIGSEGV") == 0,
          "SIGSEGV maps to SIGSEGV");
    CHECK(strcmp(kira_crash_signal_name(SIGABRT), "SIGABRT") == 0,
          "SIGABRT maps to SIGABRT");
    CHECK(strcmp(kira_crash_signal_name(SIGFPE), "SIGFPE") == 0,
          "SIGFPE maps to SIGFPE");
    CHECK(strcmp(kira_crash_signal_name(SIGBUS), "SIGBUS") == 0,
          "SIGBUS maps to SIGBUS");
    CHECK(strcmp(kira_crash_signal_name(SIGILL), "SIGILL") == 0,
          "SIGILL maps to SIGILL");
    CHECK(strcmp(kira_crash_signal_name(9999), "UNKNOWN") == 0,
          "unrecognized signal maps to UNKNOWN");

    CHECK(strstr(kira_crash_signal_desc(SIGSEGV), "Segmentation") != NULL,
          "SIGSEGV description mentions Segmentation");
    CHECK(strstr(kira_crash_signal_desc(SIGABRT), "Aborted") != NULL,
          "SIGABRT description mentions Aborted");
    CHECK(strstr(kira_crash_signal_desc(SIGFPE), "Floating-point") != NULL,
          "SIGFPE description mentions Floating-point");
    CHECK(strstr(kira_crash_signal_desc(SIGBUS), "Bus error") != NULL,
          "SIGBUS description mentions Bus error");
    CHECK(strstr(kira_crash_signal_desc(SIGILL), "Illegal instruction") != NULL,
          "SIGILL description mentions Illegal instruction");
    CHECK(strcmp(kira_crash_signal_desc(-42), "Unknown signal") == 0,
          "invalid signal description is Unknown signal");

    CHECK(kira_crash_signal_is_fatal(SIGSEGV), "SIGSEGV is fatal");
    CHECK(kira_crash_signal_is_fatal(SIGABRT), "SIGABRT is fatal");
    CHECK(kira_crash_signal_is_fatal(SIGFPE),  "SIGFPE is fatal");
    CHECK(kira_crash_signal_is_fatal(SIGBUS),  "SIGBUS is fatal");
    CHECK(kira_crash_signal_is_fatal(SIGILL),  "SIGILL is fatal");
    CHECK(!kira_crash_signal_is_fatal(SIGTERM), "SIGTERM is not crash-fatal");
    CHECK(!kira_crash_signal_is_fatal(0),       "0 is not crash-fatal");

    CHECK(kira_crash_signal_from_name("SIGSEGV") == SIGSEGV, "from_name SIGSEGV");
    CHECK(kira_crash_signal_from_name("SIGABRT") == SIGABRT, "from_name SIGABRT");
    CHECK(kira_crash_signal_from_name("SIGFPE")  == SIGFPE,  "from_name SIGFPE");
    CHECK(kira_crash_signal_from_name("SIGBUS")  == SIGBUS,  "from_name SIGBUS");
    CHECK(kira_crash_signal_from_name("SIGILL")  == SIGILL,  "from_name SIGILL");
    CHECK(kira_crash_signal_from_name("NOPE")    == -1,      "from_name invalid");
    CHECK(kira_crash_signal_from_name(NULL)      == -1,      "from_name NULL");
}

static void test_utc_formatting(void) {
    char buf[KIRA_CRASH_TIMESTAMP_MAX];

    /* 2026-12-06T12:30:05Z = 1796560205 */
    CHECK(kira_crash_format_utc(0, buf, sizeof(buf)) == KIRA_CRASH_OK,
          "epoch 0 format ok");
    CHECK(strcmp(buf, "1970-01-01T00:00:00Z") == 0,
          "epoch 0 ISO-8601 string exact");

    CHECK(kira_crash_format_utc(1796560205LL, buf, sizeof(buf)) == KIRA_CRASH_OK,
          "2026-12-06 format ok");
    CHECK(strcmp(buf, "2026-12-06T12:30:05Z") == 0,
          "2026-12-06 ISO-8601 string exact");

    CHECK(kira_crash_format_utc(0, NULL, sizeof(buf)) == KIRA_CRASH_ERR_ARGS,
          "NULL buffer rejected");
    CHECK(kira_crash_format_utc(0, buf, 10U) == KIRA_CRASH_ERR_ARGS,
          "too-small buffer rejected");
}

static volatile int g_sink = 0;

__attribute__((noinline))
static int capture_leaf(kira_crash_report_t *report) {
    g_sink++;
    return kira_crash_collect(report,
                              SIGSEGV,
                              (uintptr_t)0xdeadbeefULL,
                              "kira-compositor",
                              "Null pointer dereference\nin surface commit",
                              0U);
}

__attribute__((noinline))
static int capture_mid(kira_crash_report_t *report) {
    g_sink += 2;
    int rc = capture_leaf(report);
    g_sink += 3;
    return rc;
}

static void test_collect_and_stack_capture(void) {
    kira_crash_report_t report;
    int rc = capture_mid(&report);
    CHECK(rc == KIRA_CRASH_OK, "kira_crash_collect succeeds");

    CHECK(report.format_version == KIRA_CRASH_REPORT_FORMAT, "format_version == 1");
    CHECK(strcmp(KIRA_CRASH_OS_VERSION, "KiraOS v0.1.0-alpha") == 0,
          "KIRA_CRASH_OS_VERSION macro is KiraOS v0.1.0-alpha");
    CHECK(strcmp(report.os_version, "KiraOS v0.1.0-alpha") == 0,
          "os_version is KiraOS v0.1.0-alpha");
    CHECK(strcmp(report.component, "kira-compositor") == 0,
          "component preserved");
    CHECK(strchr(report.reason, '\n') == NULL,
          "newline in reason sanitized");
    CHECK(strstr(report.reason, "Null pointer dereference") != NULL,
          "reason text preserved");

    CHECK(report.signal_num == SIGSEGV, "signal_num is SIGSEGV");
    CHECK(strcmp(report.signal_name, "SIGSEGV") == 0, "signal_name is SIGSEGV");
    CHECK(report.fault_addr == (uintptr_t)0xdeadbeefULL, "fault_addr matches");

    CHECK(report.pid == (int32_t)getpid(), "pid matches getpid()");
    CHECK(report.ppid == (int32_t)getppid(), "ppid matches getppid()");
    CHECK(report.uid == (uint32_t)getuid(), "uid matches getuid()");

    struct utsname uts;
    CHECK(uname(&uts) == 0, "uname() succeeds");
    CHECK(strcmp(report.kernel_release, uts.release) == 0,
          "kernel_release matches uname().release");
    CHECK(strcmp(report.machine, uts.machine) == 0,
          "machine matches uname().machine");
    CHECK(report.timestamp_epoch > 1700000000LL, "timestamp_epoch is recent");
    CHECK(strlen(report.timestamp_utc) == 20U && report.timestamp_utc[19] == 'Z',
          "timestamp_utc is valid ISO-8601 Z string");

    CHECK(report.frame_count >= 2U, "captured at least 2 stack frames");
    CHECK(report.frames[0].address != 0U, "frame 0 address non-zero");
    CHECK(report.frames[0].symbol[0] != '\0', "frame 0 symbol non-empty");

    /* Direct stack capture edge cases */
    size_t count = 99U;
    CHECK(kira_crash_capture_stack(NULL, 8U, 0U, &count) == KIRA_CRASH_ERR_ARGS,
          "capture_stack NULL frames rejected");
    CHECK(kira_crash_capture_stack(report.frames, 0U, 0U, &count) == KIRA_CRASH_ERR_ARGS,
          "capture_stack 0 max_frames rejected");
    CHECK(kira_crash_capture_stack(report.frames, 8U, 0U, NULL) == KIRA_CRASH_ERR_ARGS,
          "capture_stack NULL out_count rejected");
}

static void test_format_and_parse_roundtrip(void) {
    kira_crash_report_t orig;
    CHECK(capture_mid(&orig) == KIRA_CRASH_OK, "collect report for format test");

    char text[KIRA_CRASH_REPORT_BUF_MAX];
    size_t written = 0U;
    CHECK(kira_crash_format_report(&orig, text, sizeof(text), &written) == KIRA_CRASH_OK,
          "format_report succeeds");
    CHECK(written > 100U && written == strlen(text),
          "written length matches strlen");
    CHECK(strstr(text, "KIRA_CRASH_REPORT_V1") != NULL, "header present");
    CHECK(strstr(text, "END_KIRA_CRASH_REPORT") != NULL, "footer present");

    /* Buffer too small */
    char tiny[32];
    CHECK(kira_crash_format_report(&orig, tiny, sizeof(tiny), NULL) ==
              KIRA_CRASH_ERR_BUF_SMALL,
          "format_report rejects tiny buffer");

    kira_crash_report_t parsed;
    CHECK(kira_crash_parse_report(text, written, &parsed) == KIRA_CRASH_OK,
          "parse_report succeeds");
    CHECK(parsed.format_version == orig.format_version, "roundtrip format_version");
    CHECK(strcmp(parsed.os_version, orig.os_version) == 0, "roundtrip os_version");
    CHECK(strcmp(parsed.component, orig.component) == 0, "roundtrip component");
    CHECK(strcmp(parsed.reason, orig.reason) == 0, "roundtrip reason");
    CHECK(parsed.signal_num == orig.signal_num, "roundtrip signal_num");
    CHECK(strcmp(parsed.signal_name, orig.signal_name) == 0, "roundtrip signal_name");
    CHECK(strcmp(parsed.signal_desc, orig.signal_desc) == 0, "roundtrip signal_desc");
    CHECK(parsed.fault_addr == orig.fault_addr, "roundtrip fault_addr");
    CHECK(parsed.pid == orig.pid, "roundtrip pid");
    CHECK(parsed.ppid == orig.ppid, "roundtrip ppid");
    CHECK(parsed.uid == orig.uid, "roundtrip uid");
    CHECK(strcmp(parsed.sysname, orig.sysname) == 0, "roundtrip sysname");
    CHECK(strcmp(parsed.kernel_release, orig.kernel_release) == 0,
          "roundtrip kernel_release");
    CHECK(strcmp(parsed.machine, orig.machine) == 0, "roundtrip machine");
    CHECK(parsed.timestamp_epoch == orig.timestamp_epoch, "roundtrip timestamp_epoch");
    CHECK(strcmp(parsed.timestamp_utc, orig.timestamp_utc) == 0,
          "roundtrip timestamp_utc");
    CHECK(parsed.frame_count == orig.frame_count, "roundtrip frame_count");

    bool frames_match = true;
    for (size_t i = 0U; i < orig.frame_count; ++i) {
        if (parsed.frames[i].address != orig.frames[i].address ||
            strcmp(parsed.frames[i].symbol, orig.frames[i].symbol) != 0) {
            frames_match = false;
            break;
        }
    }
    CHECK(frames_match, "all stack frames match after format/parse roundtrip");

    /* Malformed report rejection */
    const char *bad_hdr = "NOT_A_REPORT\npid=1\nEND_KIRA_CRASH_REPORT\n";
    CHECK(kira_crash_parse_report(bad_hdr, strlen(bad_hdr), &parsed) ==
              KIRA_CRASH_ERR_PARSE,
          "bad header rejected");
    const char *no_ftr = "KIRA_CRASH_REPORT_V1\npid=1\n";
    CHECK(kira_crash_parse_report(no_ftr, strlen(no_ftr), &parsed) ==
              KIRA_CRASH_ERR_PARSE,
          "missing footer rejected");
}

static void test_atomic_file_roundtrip_in_tmp(void) {
    char tmp_dir[] = "/tmp/kira_crash_test_XXXXXX";
    char *created = mkdtemp(tmp_dir);
    CHECK(created != NULL, "created temp directory in /tmp");
    if (created == NULL) {
        return;
    }

    /* Test 1: explicit atomic write & read round-trip */
    kira_crash_report_t orig;
    CHECK(kira_crash_collect(&orig, SIGABRT, (uintptr_t)0x12345678ULL,
                             "kira-vaultd", "Assertion failed: nonce != 0",
                             0U) == KIRA_CRASH_OK,
          "collect SIGABRT report");

    char report_path[KIRA_CRASH_PATH_MAX];
    snprintf(report_path, sizeof(report_path), "%s/report_manual.log", tmp_dir);

    CHECK(kira_crash_write_report_atomic(&orig, report_path) == KIRA_CRASH_OK,
          "atomic write to /tmp report_manual.log succeeds");

    struct stat st;
    CHECK(stat(report_path, &st) == 0 && st.st_size > 0,
          "written report file exists and is non-empty");
    CHECK((st.st_mode & 0777) == 0600,
          "written report file has strict mode 0600");

    kira_crash_report_t loaded;
    CHECK(kira_crash_read_report_file(report_path, &loaded) == KIRA_CRASH_OK,
          "read_report_file succeeds");
    CHECK(loaded.signal_num == SIGABRT, "file roundtrip signal_num == SIGABRT");
    CHECK(strcmp(loaded.signal_name, "SIGABRT") == 0, "file roundtrip signal_name");
    CHECK(strcmp(loaded.component, "kira-vaultd") == 0, "file roundtrip component");
    CHECK(loaded.fault_addr == (uintptr_t)0x12345678ULL, "file roundtrip fault_addr");
    CHECK(loaded.pid == orig.pid, "file roundtrip pid");
    CHECK(strcmp(loaded.kernel_release, orig.kernel_release) == 0,
          "file roundtrip kernel_release");
    CHECK(loaded.frame_count == orig.frame_count && loaded.frame_count >= 1U,
          "file roundtrip frame_count");

    /* Test 2: overwrite atomically with a second signal report (SIGFPE) */
    kira_crash_report_t second;
    CHECK(kira_crash_collect(&second, SIGFPE, 0U, "kira-audio",
                             "Integer divide by zero", 0U) == KIRA_CRASH_OK,
          "collect SIGFPE report");
    CHECK(kira_crash_write_report_atomic(&second, report_path) == KIRA_CRASH_OK,
          "atomic overwrite succeeds");
    CHECK(kira_crash_read_report_file(report_path, &loaded) == KIRA_CRASH_OK,
          "read overwritten report succeeds");
    CHECK(loaded.signal_num == SIGFPE && strcmp(loaded.component, "kira-audio") == 0,
          "overwritten report contains SIGFPE and kira-audio");

    /* Test 3: auto-named directory writer */
    char auto_path[KIRA_CRASH_PATH_MAX];
    CHECK(kira_crash_write_report_dir(&second, tmp_dir,
                                      auto_path, sizeof(auto_path)) == KIRA_CRASH_OK,
          "write_report_dir succeeds");
    CHECK(strstr(auto_path, "kira-crash-") != NULL &&
          strstr(auto_path, "SIGFPE.log") != NULL,
          "auto-generated filename contains expected pattern");
    CHECK(kira_crash_read_report_file(auto_path, &loaded) == KIRA_CRASH_OK,
          "read auto-named report succeeds");
    CHECK(loaded.signal_num == SIGFPE, "auto-named report roundtrip signal_num");

    /* Test 4: nonexistent directory returns I/O error cleanly */
    CHECK(kira_crash_write_report_atomic(&second,
                                         "/tmp/kira_nonexistent_dir_999999/x.log") ==
              KIRA_CRASH_ERR_IO,
          "write to nonexistent directory returns ERR_IO");

    /* Cleanup all temporary files and directory in /tmp */
    CHECK(unlink(report_path) == 0, "cleaned up report_manual.log");
    CHECK(unlink(auto_path) == 0, "cleaned up auto-named report");
    CHECK(rmdir(tmp_dir) == 0, "cleaned up temp directory in /tmp");
}

static void test_handler_install_uninstall(void) {
    CHECK(!kira_crash_handlers_installed(), "handlers initially not installed");

    kira_crash_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.output_dir, sizeof(cfg.output_dir), "/tmp");
    snprintf(cfg.component, sizeof(cfg.component), "kira-test-suite");
    cfg.skip_frames = 0U;

    CHECK(kira_crash_install_handlers(&cfg) == KIRA_CRASH_OK,
          "install_handlers succeeds");
    CHECK(kira_crash_handlers_installed(), "handlers marked installed");

    struct sigaction cur_sa;
    memset(&cur_sa, 0, sizeof(cur_sa));
    CHECK(sigaction(SIGSEGV, NULL, &cur_sa) == 0 &&
              (cur_sa.sa_flags & SA_ONSTACK) != 0,
          "SIGSEGV handler installed with SA_ONSTACK");

    stack_t cur_ss;
    memset(&cur_ss, 0, sizeof(cur_ss));
    CHECK(sigaltstack(NULL, &cur_ss) == 0 &&
              (cur_ss.ss_flags & SS_DISABLE) == 0 &&
              cur_ss.ss_size >= 32768U,
          "sigaltstack active with >= 32768 bytes");

    CHECK(kira_crash_uninstall_handlers() == KIRA_CRASH_OK,
          "uninstall_handlers succeeds");
    CHECK(!kira_crash_handlers_installed(), "handlers marked uninstalled");

    CHECK(kira_crash_install_handlers(NULL) == KIRA_CRASH_ERR_ARGS,
          "NULL config rejected");
}

static void test_env_line_redaction(void) {
    char out[256];

    CHECK(kira_crash_redact_env_line("KIRA_AUTH_TOKEN=supersecret", out, sizeof(out)) ==
              KIRA_CRASH_OK,
          "redact KIRA_AUTH_TOKEN succeeds");
    CHECK(strcmp(out, "KIRA_AUTH_TOKEN=[REDACTED]") == 0,
          "KIRA_AUTH_TOKEN value redacted");

    CHECK(kira_crash_redact_env_line("DB_PASSWORD=123", out, sizeof(out)) ==
              KIRA_CRASH_OK,
          "redact DB_PASSWORD succeeds");
    CHECK(strcmp(out, "DB_PASSWORD=[REDACTED]") == 0,
          "DB_PASSWORD value redacted");

    CHECK(kira_crash_redact_env_line("PATH=/usr/bin", out, sizeof(out)) ==
              KIRA_CRASH_OK,
          "benign PATH succeeds");
    CHECK(strcmp(out, "PATH=/usr/bin") == 0,
          "PATH value preserved intact");

    CHECK(kira_crash_redact_env_line("HOME=/home/kira", out, sizeof(out)) ==
              KIRA_CRASH_OK && strcmp(out, "HOME=/home/kira") == 0,
          "HOME preserved intact");
    CHECK(kira_crash_redact_env_line("TERM=xterm-256color", out, sizeof(out)) ==
              KIRA_CRASH_OK && strcmp(out, "TERM=xterm-256color") == 0,
          "TERM preserved intact");

    /* Case-insensitive coverage for all sensitive keywords */
    CHECK(kira_crash_redact_env_line("app_secret=topsecret", out, sizeof(out)) ==
              KIRA_CRASH_OK && strcmp(out, "app_secret=[REDACTED]") == 0,
          "lowercase secret redacted");
    CHECK(kira_crash_redact_env_line("Api_Key_Prod=abcdef", out, sizeof(out)) ==
              KIRA_CRASH_OK && strcmp(out, "Api_Key_Prod=[REDACTED]") == 0,
          "mixed-case key redacted");
    CHECK(kira_crash_redact_env_line("session_cookie=sid999", out, sizeof(out)) ==
              KIRA_CRASH_OK && strcmp(out, "session_cookie=[REDACTED]") == 0,
          "lowercase cookie redacted");
    CHECK(kira_crash_redact_env_line("oauth_header=bearer123", out, sizeof(out)) ==
              KIRA_CRASH_OK && strcmp(out, "oauth_header=[REDACTED]") == 0,
          "lowercase auth redacted");

    /* Argument & buffer boundary checks */
    CHECK(kira_crash_redact_env_line(NULL, out, sizeof(out)) == KIRA_CRASH_ERR_ARGS,
          "NULL env_line rejected");
    CHECK(kira_crash_redact_env_line("PATH=/usr/bin", NULL, sizeof(out)) ==
              KIRA_CRASH_ERR_ARGS,
          "NULL out buffer rejected");
    CHECK(kira_crash_redact_env_line("PATH=/usr/bin", out, 0U) == KIRA_CRASH_ERR_ARGS,
          "zero out_cap rejected");
    CHECK(kira_crash_redact_env_line("KIRA_AUTH_TOKEN=supersecret", out, 8U) ==
              KIRA_CRASH_ERR_BUF_SMALL,
          "too-small buffer for redacted line rejected");
    CHECK(kira_crash_redact_env_line("PATH=/usr/bin", out, 5U) ==
              KIRA_CRASH_ERR_BUF_SMALL,
          "too-small buffer for benign line rejected");
}

static void test_signal_handler_report_roundtrip(void) {
    /* 1. Direct parse check of signal-handler-style frame_count + hex frames */
    const char *sig_fmt =
        "KIRA_CRASH_REPORT_V1\n"
        "os_version=KiraOS v0.1.0-alpha\n"
        "component=kira-sig-unit\n"
        "signal_num=6\n"
        "signal_name=SIGABRT\n"
        "signal_desc=Aborted (abnormal process termination)\n"
        "fault_addr=0x0\n"
        "pid=4242\n"
        "sysname=Linux\n"
        "kernel_release=6.8.0\n"
        "machine=x86_64\n"
        "frame_count=2\n"
        "frame[0]=0x401234\n"
        "frame[1]=0x7f0000123456\n"
        "END_KIRA_CRASH_REPORT\n";

    kira_crash_report_t parsed;
    CHECK(kira_crash_parse_report(sig_fmt, strlen(sig_fmt), &parsed) == KIRA_CRASH_OK,
          "signal-handler format parses cleanly");
    CHECK(strcmp(parsed.os_version, "KiraOS v0.1.0-alpha") == 0,
          "signal-handler parsed os_version is KiraOS v0.1.0-alpha");
    CHECK(parsed.frame_count == 2U,
          "signal-handler parsed frame_count == 2");
    CHECK(parsed.frames[0].address == (uintptr_t)0x401234ULL &&
              parsed.frames[1].address == (uintptr_t)0x7f0000123456ULL,
          "signal-handler parsed frame hex addresses match");

    /* 2. Real forked child raising SIGABRT under installed crash handler */
    char tmp_dir[] = "/tmp/kira_crash_sig_XXXXXX";
    char *created = mkdtemp(tmp_dir);
    CHECK(created != NULL, "created temp directory for signal handler test");
    if (created == NULL) {
        return;
    }

    pid_t child = fork();
    CHECK(child >= 0, "fork() for signal handler test succeeds");
    if (child == 0) {
        kira_crash_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        snprintf(cfg.output_dir, sizeof(cfg.output_dir), "%s", tmp_dir);
        snprintf(cfg.component, sizeof(cfg.component), "kira-sig-child");
        cfg.skip_frames = 0U;
        if (kira_crash_install_handlers(&cfg) != KIRA_CRASH_OK) {
            _exit(99);
        }
        (void)raise(SIGABRT);
        _exit(98);
    }

    if (child > 0) {
        int status = 0;
        pid_t w = waitpid(child, &status, 0);
        CHECK(w == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT,
              "child terminated by re-raised SIGABRT");

        char prefix[64];
        snprintf(prefix, sizeof(prefix), "kira-crash-pid%ld-", (long)child);

        char found_path[KIRA_CRASH_PATH_MAX];
        found_path[0] = '\0';

        DIR *dir = opendir(tmp_dir);
        CHECK(dir != NULL, "opened temp directory for signal handler output");
        if (dir != NULL) {
            struct dirent *ent;
            while ((ent = readdir(dir)) != NULL) {
                if (strncmp(ent->d_name, prefix, strlen(prefix)) == 0 &&
                    strstr(ent->d_name, "-SIGABRT.log") != NULL) {
                    snprintf(found_path, sizeof(found_path), "%s/%s",
                             tmp_dir, ent->d_name);
                    break;
                }
            }
            closedir(dir);
        }

        CHECK(found_path[0] != '\0',
              "signal handler wrote unique pid+seq SIGABRT crash report");
        if (found_path[0] != '\0') {
            struct stat st;
            CHECK(stat(found_path, &st) == 0 && (st.st_mode & 0777) == 0600,
                  "signal handler crash file has strict mode 0600");

            kira_crash_report_t child_report;
            CHECK(kira_crash_read_report_file(found_path, &child_report) == KIRA_CRASH_OK,
                  "signal handler crash file parses via kira_crash_read_report_file");
            CHECK(strcmp(child_report.os_version, "KiraOS v0.1.0-alpha") == 0,
                  "signal handler report os_version is KiraOS v0.1.0-alpha");
            CHECK(strcmp(child_report.component, "kira-sig-child") == 0,
                  "signal handler report component matches");
            CHECK(child_report.signal_num == SIGABRT &&
                      strcmp(child_report.signal_name, "SIGABRT") == 0,
                  "signal handler report signal is SIGABRT");
            CHECK(child_report.pid == (int32_t)child,
                  "signal handler report pid matches child");
            CHECK(child_report.frame_count > 0U,
                  "signal handler report parses back with frame_count > 0");
            CHECK(child_report.frames[0].address != 0U,
                  "signal handler report frame[0] address is non-zero");

            CHECK(unlink(found_path) == 0, "cleaned up signal handler crash report");
        }
    }

    CHECK(rmdir(tmp_dir) == 0, "cleaned up signal handler temp directory");
}

static void test_flight_recorder_ring(void) {
    CHECK(sizeof(kira_frec_slot_t) == 32U,
          "kira_frec_slot_t is exactly 32 bytes");
    CHECK(KIRA_FREC_SLOTS == 8192U,
          "KIRA_FREC_SLOTS is 8192");
    CHECK(sizeof(kira_frec_slot_t) * KIRA_FREC_SLOTS == 262144U,
          "KiraFlightRec ring slots total 256 KiB");

    /* NULL safety */
    kira_frec_init(NULL);
    kira_frec_wipe(NULL);
    CHECK(kira_frec_emit(NULL, 1U, 1U, 100ULL, 0ULL, 0ULL) == KIRA_CRASH_ERR_ARGS,
          "frec_emit rejects NULL ring");

    kira_frec_ring_t *ring = (kira_frec_ring_t *)malloc(sizeof(*ring));
    CHECK(ring != NULL, "allocated 256 KiB kira_frec_ring_t");
    if (ring == NULL) {
        return;
    }

    /* Dirty memory before init to verify full initialization */
    memset(ring, 0xA5, sizeof(*ring));
    kira_frec_init(ring);
    CHECK(ring->write_idx == 0U && ring->dropped == 0U,
          "frec_init resets write_idx and dropped to 0");
    CHECK(ring->slots[0].seq == 0U && ring->slots[KIRA_FREC_SLOTS - 1U].seq == 0U,
          "frec_init zeroes first and last slots");

    /* Typed-ID guardrail: reject event_id == 0 or subsys_id == 0 */
    CHECK(kira_frec_emit(ring, 0U, 1U, 1000ULL, 11ULL, 22ULL) == KIRA_CRASH_ERR_ARGS,
          "frec_emit rejects event_id == 0");
    CHECK(kira_frec_emit(ring, 1U, 0U, 1000ULL, 11ULL, 22ULL) == KIRA_CRASH_ERR_ARGS,
          "frec_emit rejects subsys_id == 0");
    CHECK(kira_frec_emit(ring, 0U, 0U, 1000ULL, 11ULL, 22ULL) == KIRA_CRASH_ERR_ARGS,
          "frec_emit rejects both event_id == 0 and subsys_id == 0");
    CHECK(ring->write_idx == 0U && ring->dropped == 0U && ring->slots[0].seq == 0U,
          "rejected typed-ID emits do not advance ring or write slot 0");

    /* Basic monotonic emit */
    CHECK(kira_frec_emit(ring, 0x101U, 0x0002U, 123456789ULL, 0xCAFEULL, 0xBEEFULL) ==
              KIRA_CRASH_OK,
          "frec_emit accepts valid typed IDs (slot 0)");
    CHECK(kira_frec_emit(ring, 0x102U, 0x0003U, 123456999ULL, 0x1111ULL, 0x2222ULL) ==
              KIRA_CRASH_OK,
          "frec_emit accepts valid typed IDs (slot 1)");
    CHECK(ring->write_idx == 2U && ring->dropped == 0U,
          "write_idx == 2 and dropped == 0 after 2 emits");
    CHECK(ring->slots[0].seq == 1U &&
              ring->slots[0].event_id == 0x101U &&
              ring->slots[0].subsys_id == 0x0002U &&
              ring->slots[0].ts_ns == 123456789ULL &&
              ring->slots[0].arg0 == 0xCAFEULL &&
              ring->slots[0].arg1 == 0xBEEFULL,
          "slot 0 fields and seq == 1 exact");
    CHECK(ring->slots[1].seq == 2U &&
              ring->slots[1].event_id == 0x102U &&
              ring->slots[1].subsys_id == 0x0003U &&
              ring->slots[1].ts_ns == 123456999ULL &&
              ring->slots[1].arg0 == 0x1111ULL &&
              ring->slots[1].arg1 == 0x2222ULL,
          "slot 1 fields and seq == 2 exact");

    /* Power-of-two wraparound test */
    kira_frec_init(ring);
    const uint32_t overflow_count = 17U;
    const uint32_t total_emits = KIRA_FREC_SLOTS + overflow_count;
    bool all_ok = true;
    for (uint32_t i = 0U; i < total_emits; ++i) {
        uint16_t ev = (uint16_t)((i % 60000U) + 1U);
        uint16_t sub = (uint16_t)((i % 250U) + 1U);
        if (kira_frec_emit(ring, ev, sub,
                           (uint64_t)i * 1000ULL,
                           (uint64_t)i + 0x10000ULL,
                           (uint64_t)i ^ 0x5A5A5A5AULL) != KIRA_CRASH_OK) {
            all_ok = false;
            break;
        }
    }
    CHECK(all_ok, "frec_emit succeeds across 8192 + 17 wraparound events");
    CHECK(ring->write_idx == total_emits, "write_idx equals total_emits after wraparound");
    CHECK(ring->dropped == overflow_count, "dropped tracks 17 overwritten wraparound slots");

    /* Slots 0..16 should hold wrapped events 8192..8208 (seq 8193..8209) */
    bool wrapped_ok = true;
    for (uint32_t k = 0U; k < overflow_count; ++k) {
        uint32_t orig_i = KIRA_FREC_SLOTS + k;
        uint16_t exp_ev = (uint16_t)((orig_i % 60000U) + 1U);
        uint16_t exp_sub = (uint16_t)((orig_i % 250U) + 1U);
        const kira_frec_slot_t *s = &ring->slots[k];
        if (s->seq != orig_i + 1U ||
            s->event_id != exp_ev ||
            s->subsys_id != exp_sub ||
            s->ts_ns != (uint64_t)orig_i * 1000ULL ||
            s->arg0 != (uint64_t)orig_i + 0x10000ULL ||
            s->arg1 != ((uint64_t)orig_i ^ 0x5A5A5A5AULL)) {
            wrapped_ok = false;
            break;
        }
    }
    CHECK(wrapped_ok, "wrapped slots [0..16] contain latest overwritten events");

    /* Slots 17..8191 should retain events 17..8191 (seq 18..8192) */
    CHECK(ring->slots[overflow_count].seq == overflow_count + 1U,
          "oldest surviving slot [17] has seq == 18");
    CHECK(ring->slots[KIRA_FREC_SLOTS - 1U].seq == KIRA_FREC_SLOTS,
          "tail slot [8191] has seq == 8192");

    /* Verify strict monotonicity across logical ring order */
    bool mono_ok = true;
    uint32_t prev_seq = 0U;
    for (uint32_t step = 0U; step < KIRA_FREC_SLOTS; ++step) {
        uint32_t pos = (overflow_count + step) & (KIRA_FREC_SLOTS - 1U);
        uint32_t cur_seq = ring->slots[pos].seq;
        if (step > 0U && cur_seq != prev_seq + 1U) {
            mono_ok = false;
            break;
        }
        prev_seq = cur_seq;
    }
    CHECK(mono_ok && prev_seq == total_emits,
          "logical ring order has strictly monotonic seq ending at total_emits");

    /* Post-wipe all-zero hygiene check (pmsg0 post-read wipe) */
    kira_frec_wipe(ring);
    const unsigned char *raw = (const unsigned char *)ring;
    bool all_zero = true;
    for (size_t i = 0U; i < sizeof(*ring); ++i) {
        if (raw[i] != 0U) {
            all_zero = false;
            break;
        }
    }
    CHECK(all_zero, "kira_frec_wipe zeroes every byte of kira_frec_ring_t");

    free(ring);
}

int main(void) {
    test_signal_mapping();
    test_utc_formatting();
    test_collect_and_stack_capture();
    test_format_and_parse_roundtrip();
    test_atomic_file_roundtrip_in_tmp();
    test_handler_install_uninstall();
    test_signal_handler_report_roundtrip();
    test_env_line_redaction();
    test_flight_recorder_ring();

    printf("test_crash: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
