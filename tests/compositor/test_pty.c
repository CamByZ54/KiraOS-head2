/*
 * test_pty.c — Unit & integration test for KiraOS v0.1.0-alpha live Linux PTY backend.
 */
#define _POSIX_C_SOURCE 200809L
#include "kira_pty.h"

#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <termios.h>
#include <time.h>

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static bool scrollback_has_exact_line(const kira_pty_t *pty, const char *target) {
    size_t n = kira_pty_line_count(pty);
    for (size_t i = 0; i < n; i++) {
        const char *line = kira_pty_get_line(pty, i);
        if (line && strcmp(line, target) == 0) {
            return true;
        }
    }
    return false;
}

static void test_echo_capture(void) {
    kira_pty_t pty;
    char *argv[] = {"/bin/sh", "-c", "echo KIRA_PTY_OK", NULL};

    int rc = kira_pty_spawn(&pty, argv, 80, 24);
    assert(rc == 0);
    assert(pty.master_fd >= 0);
    assert(pty.child_pid > 0);
    assert(pty.slave_path[0] != '\0');

    for (int i = 0; i < 100; i++) {
        (void)kira_pty_pump(&pty);
        if (kira_pty_scrollback_contains(&pty, "KIRA_PTY_OK")) {
            break;
        }
        if (kira_pty_is_alive(&pty) == 0 && pty.eof) {
            break;
        }
        sleep_ms(10);
    }

    assert(kira_pty_scrollback_contains(&pty, "KIRA_PTY_OK"));
    assert(scrollback_has_exact_line(&pty, "KIRA_PTY_OK"));
    assert(kira_pty_line_count(&pty) >= 1);

    printf("[PASS] test_echo_capture (slave=%s, lines=%zu)\n",
           pty.slave_path, kira_pty_line_count(&pty));
    for (size_t i = 0; i < kira_pty_line_count(&pty); i++) {
        const char *line = kira_pty_get_line(&pty, i);
        if (line && line[0] != '\0') {
            printf("       scrollback[%zu]: %s\n", i, line);
        }
    }

    assert(kira_pty_close(&pty) == 0);
    assert(pty.master_fd == -1);
    assert(pty.child_pid == -1);
    assert(!pty.active);
}

static void test_interactive_write_and_teardown(void) {
    kira_pty_t pty;
    char *argv[] = {"/bin/sh", NULL};

    int rc = kira_pty_spawn(&pty, argv, 100, 30);
    assert(rc == 0);
    assert(kira_pty_resize(&pty, 120, 40) == 0);
    assert(pty.cols == 120 && pty.rows == 40);

    ssize_t w = kira_pty_write_str(&pty, "echo KIRA_INTERACTIVE_42\n");
    assert(w > 0);

    for (int i = 0; i < 100; i++) {
        (void)kira_pty_pump(&pty);
        if (kira_pty_scrollback_contains(&pty, "KIRA_INTERACTIVE_42")) {
            break;
        }
        sleep_ms(10);
    }

    assert(kira_pty_scrollback_contains(&pty, "KIRA_INTERACTIVE_42"));
    assert(kira_pty_is_alive(&pty) == 1);

    /* Cleanly terminate the running interactive shell */
    assert(kira_pty_close(&pty) == 0);
    assert(pty.exited);
    assert(kira_pty_is_alive(&pty) == 0);

    printf("[PASS] test_interactive_write_and_teardown\n");
}

static void test_scrollback_ring_wrap(void) {
    kira_pty_t pty;
    char *argv[] = {
        "/bin/sh", "-c",
        "i=1; while [ $i -le 80 ]; do echo LINE_$i; i=$((i+1)); done",
        NULL
    };

    int rc = kira_pty_spawn(&pty, argv, 80, 24);
    assert(rc == 0);

    for (int i = 0; i < 200; i++) {
        (void)kira_pty_pump(&pty);
        if (scrollback_has_exact_line(&pty, "LINE_80")) {
            break;
        }
        if (kira_pty_is_alive(&pty) == 0 && pty.eof) {
            break;
        }
        sleep_ms(10);
    }

    assert(kira_pty_line_count(&pty) == KIRA_PTY_SCROLLBACK_LINES);
    assert(scrollback_has_exact_line(&pty, "LINE_80"));
    assert(!scrollback_has_exact_line(&pty, "LINE_1"));
    const char *oldest = kira_pty_get_line(&pty, 0);
    assert(oldest != NULL && strcmp(oldest, "LINE_1") != 0);

    printf("[PASS] test_scrollback_ring_wrap (lines=%zu, total_lines=%llu, oldest=%s)\n",
           kira_pty_line_count(&pty),
           (unsigned long long)pty.total_lines,
           oldest);

    assert(kira_pty_close(&pty) == 0);
}

static void test_winsize_clamping_and_iutf8(void) {
    kira_pty_t pty;
    char *argv[] = {"/bin/sh", NULL};

    /* Spawn with oversized dimensions; must clamp to 512x256 */
    int rc = kira_pty_spawn(&pty, argv, 2000, 1000);
    assert(rc == 0);
    assert(pty.cols == KIRA_PTY_MAX_COLS);
    assert(pty.rows == KIRA_PTY_MAX_ROWS);

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    assert(ioctl(pty.master_fd, TIOCGWINSZ, &ws) == 0);
    assert(ws.ws_col == KIRA_PTY_MAX_COLS);
    assert(ws.ws_row == KIRA_PTY_MAX_ROWS);

    /* Resize above upper bounds -> clamped to 512x256 */
    assert(kira_pty_resize(&pty, 9999, 8888) == 0);
    assert(pty.cols == KIRA_PTY_MAX_COLS);
    assert(pty.rows == KIRA_PTY_MAX_ROWS);
    memset(&ws, 0, sizeof(ws));
    assert(ioctl(pty.master_fd, TIOCGWINSZ, &ws) == 0);
    assert(ws.ws_col == KIRA_PTY_MAX_COLS);
    assert(ws.ws_row == KIRA_PTY_MAX_ROWS);

    /* Resize below lower bounds (0, 0) -> clamped to 1x1 */
    assert(kira_pty_resize(&pty, 0, 0) == 0);
    assert(pty.cols == KIRA_PTY_MIN_COLS);
    assert(pty.rows == KIRA_PTY_MIN_ROWS);
    memset(&ws, 0, sizeof(ws));
    assert(ioctl(pty.master_fd, TIOCGWINSZ, &ws) == 0);
    assert(ws.ws_col == KIRA_PTY_MIN_COLS);
    assert(ws.ws_row == KIRA_PTY_MIN_ROWS);

    /* Invalid NULL pty still fails */
    assert(kira_pty_resize(NULL, 80, 24) == -1);

    /* Wait briefly for child to finish slave setup, then verify IUTF8 flag */
    assert(kira_pty_write_str(&pty, "echo IUTF8_READY\n") > 0);
    for (int i = 0; i < 100; i++) {
        (void)kira_pty_pump(&pty);
        if (kira_pty_scrollback_contains(&pty, "IUTF8_READY")) {
            break;
        }
        sleep_ms(10);
    }
    assert(kira_pty_scrollback_contains(&pty, "IUTF8_READY"));

#ifdef IUTF8
    struct termios tio;
    assert(tcgetattr(pty.master_fd, &tio) == 0);
    assert((tio.c_iflag & IUTF8) != 0);
#endif

    assert(kira_pty_close(&pty) == 0);
    printf("[PASS] test_winsize_clamping_and_iutf8\n");
}

static void test_legacy_tiocsti_probe(void) {
    assert(kira_pty_check_legacy_tiocsti(NULL) == -EINVAL);

    int val = -1;
    int rc = kira_pty_check_legacy_tiocsti(&val);
    if (rc == 0) {
        assert(val == 0 || val == 1);
        printf("[PASS] test_legacy_tiocsti_probe (legacy_tiocsti=%d)\n", val);
    } else {
        /* Acceptable on kernels < 6.2 or restricted /proc */
        assert(rc == -ENOENT || rc == -EACCES || rc == -EPERM);
        printf("[PASS] test_legacy_tiocsti_probe (unavailable rc=%d)\n", rc);
    }
}

static void test_pgid_teardown(void) {
    /*
     * Act as subreaper so reparented grandchildren in the child PGID are
     * reaped directly by kira_pty_close() even inside containers where PID 1
     * does not immediately reap orphaned zombies.
     */
    (void)prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);

    kira_pty_t pty;
    char *argv[] = {
        "/bin/sh", "-c",
        "sleep 60 & echo BG_PID=$!; wait",
        NULL
    };

    int rc = kira_pty_spawn(&pty, argv, 80, 24);
    assert(rc == 0);
    pid_t pgid = pty.child_pid;
    assert(pgid > 1);

    pid_t bg_pid = -1;
    for (int i = 0; i < 100; i++) {
        (void)kira_pty_pump(&pty);
        size_t n = kira_pty_line_count(&pty);
        for (size_t j = 0; j < n; j++) {
            const char *line = kira_pty_get_line(&pty, j);
            if (line) {
                const char *p = strstr(line, "BG_PID=");
                if (p) {
                    long parsed = strtol(p + 7, NULL, 10);
                    if (parsed > 1) {
                        bg_pid = (pid_t)parsed;
                        break;
                    }
                }
            }
        }
        if (bg_pid > 1) {
            break;
        }
        sleep_ms(10);
    }

    assert(bg_pid > 1);
    assert(kill(-pgid, 0) == 0);
    assert(kill(bg_pid, 0) == 0);

    assert(kira_pty_close(&pty) == 0);
    assert(pty.exited);
    assert(pty.child_pid == -1);

    /* Both the PGID and the background child must be gone (ESRCH) */
    errno = 0;
    assert(kill(-pgid, 0) == -1 && errno == ESRCH);
    errno = 0;
    assert(kill(bg_pid, 0) == -1 && errno == ESRCH);

    (void)prctl(PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0);

    printf("[PASS] test_pgid_teardown (pgid=%ld, bg_pid=%ld reaped -> ESRCH)\n",
           (long)pgid, (long)bg_pid);
}

static void test_osc_csi_hardening(void) {
    kira_pty_t pty;
    char *argv[] = {
        "/bin/sh", "-c",
        "printf '\\033]0;SECRET_OSC_TITLE\\007OSC_BEL_OK\\n';"
        "printf '\\033]52;c;QUJD\\033\\\\OSC_ST_OK\\n';"
        "printf '\\033['; i=0; while [ $i -lt 80 ]; do printf '1'; i=$((i+1)); done; printf '\\nCSI_RECOVER_OK\\n';"
        "printf '\\033]'; i=0; while [ $i -lt 540 ]; do printf 'X'; i=$((i+1)); done; printf '\\nOSC_RECOVER_OK\\n';"
        "printf '\\033[31\\030CAN_RECOVER_OK\\n'",
        NULL
    };

    int rc = kira_pty_spawn(&pty, argv, 80, 24);
    assert(rc == 0);

    for (int i = 0; i < 200; i++) {
        (void)kira_pty_pump(&pty);
        if (kira_pty_scrollback_contains(&pty, "CAN_RECOVER_OK")) {
            break;
        }
        if (kira_pty_is_alive(&pty) == 0 && pty.eof) {
            break;
        }
        sleep_ms(10);
    }

    assert(kira_pty_scrollback_contains(&pty, "OSC_BEL_OK"));
    assert(!kira_pty_scrollback_contains(&pty, "SECRET_OSC_TITLE"));
    assert(kira_pty_scrollback_contains(&pty, "OSC_ST_OK"));
    assert(!kira_pty_scrollback_contains(&pty, "QUJD"));
    assert(kira_pty_scrollback_contains(&pty, "CSI_RECOVER_OK"));
    assert(kira_pty_scrollback_contains(&pty, "OSC_RECOVER_OK"));
    assert(kira_pty_scrollback_contains(&pty, "CAN_RECOVER_OK"));

    assert(kira_pty_close(&pty) == 0);
    printf("[PASS] test_osc_csi_hardening\n");
}

int main(void) {
    test_echo_capture();
    test_interactive_write_and_teardown();
    test_scrollback_ring_wrap();
    test_winsize_clamping_and_iutf8();
    test_legacy_tiocsti_probe();
    test_pgid_teardown();
    test_osc_csi_hardening();
    printf("ALL KIRA_PTY TESTS PASSED\n");
    return 0;
}
