/*
 * kira_pty.c — KiraOS v0.1.0-alpha Live Linux PTY Terminal Backend
 * Pure C11 + POSIX/Linux PTY (posix_openpt, grantpt, unlockpt, ptsname_r,
 * fork, setsid, TIOCSCTTY, execvp) with zero -lutil dependency.
 */
#define _GNU_SOURCE
#include "kira_pty.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

enum {
    KIRA_ESC_NONE    = 0,
    KIRA_ESC_SEEN    = 1,
    KIRA_ESC_CSI     = 2,
    KIRA_ESC_OSC     = 3,
    KIRA_ESC_OSC_ESC = 4,
    KIRA_ESC_STR     = 5,
    KIRA_ESC_STR_ESC = 6,
    KIRA_ESC_CHARSET = 7
};

static uint16_t pty_clamp_u16(uint16_t val, uint16_t min_v, uint16_t max_v) {
    if (val < min_v) return min_v;
    if (val > max_v) return max_v;
    return val;
}

static size_t pty_active_slot(const kira_pty_t *pty) {
    if (pty->count == 0) {
        return pty->head;
    }
    return (pty->head + pty->count - 1) % KIRA_PTY_SCROLLBACK_LINES;
}

static void pty_ensure_active_line(kira_pty_t *pty) {
    if (pty->count == 0) {
        pty->head = 0;
        pty->count = 1;
        pty->cur_col = 0;
        pty->cur_len = 0;
        pty->lines[0][0] = '\0';
        pty->total_lines++;
    }
}

static void pty_advance_line(kira_pty_t *pty) {
    if (pty->count == 0) {
        pty_ensure_active_line(pty);
    }
    if (pty->count < KIRA_PTY_SCROLLBACK_LINES) {
        pty->count++;
    } else {
        pty->head = (pty->head + 1) % KIRA_PTY_SCROLLBACK_LINES;
    }
    size_t slot = pty_active_slot(pty);
    pty->lines[slot][0] = '\0';
    pty->cur_col = 0;
    pty->cur_len = 0;
    pty->total_lines++;
}

static void pty_put_char(kira_pty_t *pty, char ch) {
    pty_ensure_active_line(pty);
    if (pty->cur_col >= KIRA_PTY_LINE_MAX - 1) {
        pty_advance_line(pty);
    }
    size_t slot = pty_active_slot(pty);
    pty->lines[slot][pty->cur_col] = ch;
    pty->cur_col++;
    if (pty->cur_col > pty->cur_len) {
        pty->cur_len = pty->cur_col;
        pty->lines[slot][pty->cur_len] = '\0';
    }
}

static void pty_esc_reset(kira_pty_t *pty) {
    pty->esc_state = KIRA_ESC_NONE;
    pty->esc_len = 0;
}

static void pty_ingest_bytes(kira_pty_t *pty, const char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];

        /* CAN (0x18) and SUB (0x1A) abort any in-progress escape sequence. */
        if (pty->esc_state != KIRA_ESC_NONE && (c == 0x18 || c == 0x1A)) {
            pty_esc_reset(pty);
            continue;
        }

        if (pty->esc_state == KIRA_ESC_SEEN) {
            if (c == '[') {
                pty->esc_state = KIRA_ESC_CSI;
                pty->esc_len = 0;
            } else if (c == ']') {
                pty->esc_state = KIRA_ESC_OSC;
                pty->esc_len = 0;
            } else if (c == 'P' || c == 'X' || c == '^' || c == '_') {
                pty->esc_state = KIRA_ESC_STR;
                pty->esc_len = 0;
            } else if (c == '(' || c == ')' || c == '*' || c == '+') {
                pty->esc_state = KIRA_ESC_CHARSET;
                pty->esc_len = 0;
            } else if (c == 0x1B) {
                pty->esc_state = KIRA_ESC_SEEN;
                pty->esc_len = 0;
            } else {
                pty_esc_reset(pty);
            }
            continue;
        }

        if (pty->esc_state == KIRA_ESC_CHARSET) {
            pty_esc_reset(pty);
            continue;
        }

        if (pty->esc_state == KIRA_ESC_CSI) {
            if (c == 0x1B) {
                pty->esc_state = KIRA_ESC_SEEN;
                pty->esc_len = 0;
                continue;
            }
            /* CSI final byte is in 0x40..0x7E */
            if (c >= 0x40 && c <= 0x7E) {
                pty_esc_reset(pty);
                continue;
            }
            /* Valid CSI parameter/intermediate bytes are 0x20..0x3F */
            if (c >= 0x20 && c <= 0x3F) {
                pty->esc_len++;
                if (pty->esc_len >= KIRA_PTY_ESC_CSI_MAX_LEN) {
                    pty_esc_reset(pty);
                }
                continue;
            }
            /* Unexpected control or high byte aborts malformed CSI */
            pty_esc_reset(pty);
            continue;
        }

        if (pty->esc_state == KIRA_ESC_OSC) {
            if (c == 0x07) { /* BEL terminates OSC */
                pty_esc_reset(pty);
                continue;
            }
            if (c == 0x1B) {
                pty->esc_state = KIRA_ESC_OSC_ESC;
                continue;
            }
            pty->esc_len++;
            if (pty->esc_len >= KIRA_PTY_ESC_OSC_MAX_LEN) {
                pty_esc_reset(pty);
            }
            continue;
        }

        if (pty->esc_state == KIRA_ESC_OSC_ESC) {
            if (c == '\\') { /* ST (ESC \) terminates OSC */
                pty_esc_reset(pty);
            } else if (c == '[') {
                pty->esc_state = KIRA_ESC_CSI;
                pty->esc_len = 0;
            } else if (c == ']') {
                pty->esc_state = KIRA_ESC_OSC;
                pty->esc_len = 0;
            } else {
                pty_esc_reset(pty);
            }
            continue;
        }

        if (pty->esc_state == KIRA_ESC_STR) {
            if (c == 0x1B) {
                pty->esc_state = KIRA_ESC_STR_ESC;
                continue;
            }
            pty->esc_len++;
            if (pty->esc_len >= KIRA_PTY_ESC_OSC_MAX_LEN) {
                pty_esc_reset(pty);
            }
            continue;
        }

        if (pty->esc_state == KIRA_ESC_STR_ESC) {
            if (c == '\\') { /* ST (ESC \) terminates DCS/SOS/PM/APC */
                pty_esc_reset(pty);
            } else if (c == '[') {
                pty->esc_state = KIRA_ESC_CSI;
                pty->esc_len = 0;
            } else if (c == ']') {
                pty->esc_state = KIRA_ESC_OSC;
                pty->esc_len = 0;
            } else {
                pty_esc_reset(pty);
            }
            continue;
        }

        if (c == 0x1B) {
            pty->esc_state = KIRA_ESC_SEEN;
            pty->esc_len = 0;
            continue;
        }
        if (c == '\r') {
            pty->cur_col = 0;
            continue;
        }
        if (c == '\n') {
            pty_advance_line(pty);
            continue;
        }
        if (c == '\b' || c == 0x7F) {
            if (pty->cur_col > 0) {
                pty->cur_col--;
            }
            continue;
        }
        if (c == '\t') {
            size_t spaces = 4 - (pty->cur_col % 4);
            for (size_t s = 0; s < spaces; s++) {
                pty_put_char(pty, ' ');
            }
            continue;
        }
        if (c >= 0x20) {
            pty_put_char(pty, (char)c);
        }
    }
}

static int pty_set_nonblock_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;

    int fd_flags = fcntl(fd, F_GETFD, 0);
    if (fd_flags < 0) return -1;
    if (fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) return -1;

    return 0;
}

static void pty_close_inherited_fds(void) {
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096) {
        max_fd = 4096;
    }
    for (int fd = STDERR_FILENO + 1; fd < (int)max_fd; fd++) {
        (void)close(fd);
    }
}

static void pty_signal_group(pid_t pid, int sig) {
    if (pid > 1) {
        (void)kill(-pid, sig);
    }
    if (pid > 0) {
        (void)kill(pid, sig);
    }
}

static void pty_reap_pgid_nonblock(pid_t pgid) {
    if (pgid <= 1) {
        return;
    }
    while (waitpid(-pgid, NULL, WNOHANG) > 0) {
        /* Drain any reparented PGID children if caller is a subreaper. */
    }
}

int kira_pty_spawn(kira_pty_t *pty, char *const argv[], uint16_t cols, uint16_t rows) {
    if (!pty || !argv || !argv[0] || !argv[0][0]) {
        return -EINVAL;
    }

    memset(pty, 0, sizeof(*pty));
    pty->master_fd = -1;
    pty->child_pid = -1;
    uint16_t eff_cols = (cols > 0) ? cols : 80U;
    uint16_t eff_rows = (rows > 0) ? rows : 24U;
    pty->cols = pty_clamp_u16(eff_cols, KIRA_PTY_MIN_COLS, KIRA_PTY_MAX_COLS);
    pty->rows = pty_clamp_u16(eff_rows, KIRA_PTY_MIN_ROWS, KIRA_PTY_MAX_ROWS);

    int master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master_fd < 0 && errno == EINVAL) {
        master_fd = posix_openpt(O_RDWR | O_NOCTTY);
    }
    if (master_fd < 0) {
        return -errno;
    }
    {
        int fd_flags = fcntl(master_fd, F_GETFD, 0);
        if (fd_flags >= 0) {
            (void)fcntl(master_fd, F_SETFD, fd_flags | FD_CLOEXEC);
        }
    }

    if (grantpt(master_fd) != 0) {
        int err = errno;
        close(master_fd);
        return -err;
    }

    if (unlockpt(master_fd) != 0) {
        int err = errno;
        close(master_fd);
        return -err;
    }

    char slave_name[KIRA_PTY_SLAVE_PATH_MAX];
    memset(slave_name, 0, sizeof(slave_name));
    if (ptsname_r(master_fd, slave_name, sizeof(slave_name)) != 0) {
        int err = errno;
        close(master_fd);
        return -err;
    }

#ifdef IUTF8
    {
        struct termios tio;
        if (tcgetattr(master_fd, &tio) == 0) {
            tio.c_iflag |= IUTF8;
            (void)tcsetattr(master_fd, TCSANOW, &tio);
        }
    }
#endif

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = pty->cols;
    ws.ws_row = pty->rows;
    (void)ioctl(master_fd, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        close(master_fd);
        return -err;
    }

    if (pid == 0) {
        /* Child process: establish new session and controlling terminal */
        close(master_fd);

        if (setsid() < 0) {
            _exit(126);
        }

        int slave_fd = open(slave_name, O_RDWR);
        if (slave_fd < 0) {
            _exit(126);
        }

        if (ioctl(slave_fd, TIOCSCTTY, 0) < 0) {
            close(slave_fd);
            _exit(126);
        }

#ifdef IUTF8
        {
            struct termios tio;
            if (tcgetattr(slave_fd, &tio) == 0) {
                tio.c_iflag |= IUTF8;
                (void)tcsetattr(slave_fd, TCSANOW, &tio);
            }
        }
#endif

        (void)ioctl(slave_fd, TIOCSWINSZ, &ws);

        if (dup2(slave_fd, STDIN_FILENO) < 0 ||
            dup2(slave_fd, STDOUT_FILENO) < 0 ||
            dup2(slave_fd, STDERR_FILENO) < 0) {
            close(slave_fd);
            _exit(126);
        }

        if (slave_fd > STDERR_FILENO) {
            close(slave_fd);
        }

        /* Close all remaining inherited file descriptors >= 3 before execvp */
        pty_close_inherited_fds();

        (void)setenv("TERM", "xterm-256color", 0);
        execvp(argv[0], argv);
        _exit(127);
    }

    /* Parent process */
    if (pty_set_nonblock_cloexec(master_fd) != 0) {
        int err = errno;
        close(master_fd);
        pty_signal_group(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return -err;
    }

    pty->master_fd = master_fd;
    pty->child_pid = pid;
    pty->active = true;
    pty->eof = false;
    pty->exited = false;
    pty->exit_status = 0;
    memcpy(pty->slave_path, slave_name, sizeof(pty->slave_path));
    pty->slave_path[sizeof(pty->slave_path) - 1] = '\0';

    return 0;
}

ssize_t kira_pty_read(kira_pty_t *pty, char *out_buf, size_t out_cap) {
    if (!pty || pty->master_fd < 0) {
        return -1;
    }

    char scratch[512];
    char *dst = (out_buf && out_cap > 0) ? out_buf : scratch;
    size_t cap = (out_buf && out_cap > 0) ? out_cap : sizeof(scratch);

    ssize_t n = read(pty->master_fd, dst, cap);
    if (n > 0) {
        pty_ingest_bytes(pty, dst, (size_t)n);
        return n;
    }
    if (n == 0) {
        pty->eof = true;
        return -1;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return 0;
    }
    /* On Linux, reading a PTY master after the slave closes yields EIO. */
    if (errno == EIO) {
        pty->eof = true;
    }
    return -1;
}

ssize_t kira_pty_pump(kira_pty_t *pty) {
    if (!pty || pty->master_fd < 0) {
        return -1;
    }

    ssize_t total = 0;
    for (;;) {
        ssize_t n = kira_pty_read(pty, NULL, 0);
        if (n > 0) {
            total += n;
            continue;
        }
        if (n == 0) {
            return total;
        }
        return (total > 0) ? total : -1;
    }
}

ssize_t kira_pty_write(kira_pty_t *pty, const void *data, size_t len) {
    if (!pty || pty->master_fd < 0 || (!data && len > 0)) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    ssize_t n = write(pty->master_fd, data, len);
    if (n >= 0) {
        return n;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return 0;
    }
    return -1;
}

ssize_t kira_pty_write_str(kira_pty_t *pty, const char *str) {
    if (!str) return -1;
    return kira_pty_write(pty, str, strlen(str));
}

int kira_pty_resize(kira_pty_t *pty, uint16_t cols, uint16_t rows) {
    if (!pty || pty->master_fd < 0) {
        return -1;
    }
    cols = pty_clamp_u16(cols, KIRA_PTY_MIN_COLS, KIRA_PTY_MAX_COLS);
    rows = pty_clamp_u16(rows, KIRA_PTY_MIN_ROWS, KIRA_PTY_MAX_ROWS);

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = cols;
    ws.ws_row = rows;
    if (ioctl(pty->master_fd, TIOCSWINSZ, &ws) != 0) {
        return -1;
    }
    pty->cols = cols;
    pty->rows = rows;
    return 0;
}

int kira_pty_is_alive(kira_pty_t *pty) {
    if (!pty) return -1;
    if (pty->child_pid <= 0 || pty->exited) {
        return 0;
    }

    int status = 0;
    pid_t r = waitpid(pty->child_pid, &status, WNOHANG);
    if (r == 0) {
        return 1;
    }
    if (r == pty->child_pid) {
        pty->exited = true;
        pty->exit_status = status;
        pty->active = false;
        return 0;
    }
    if (errno == ECHILD) {
        pty->exited = true;
        pty->active = false;
        return 0;
    }
    return -1;
}

size_t kira_pty_line_count(const kira_pty_t *pty) {
    if (!pty) return 0;
    return pty->count;
}

const char *kira_pty_get_line(const kira_pty_t *pty, size_t index) {
    if (!pty || index >= pty->count) {
        return NULL;
    }
    size_t slot = (pty->head + index) % KIRA_PTY_SCROLLBACK_LINES;
    return pty->lines[slot];
}

bool kira_pty_scrollback_contains(const kira_pty_t *pty, const char *needle) {
    if (!pty || !needle || !*needle) {
        return false;
    }
    for (size_t i = 0; i < pty->count; i++) {
        const char *line = kira_pty_get_line(pty, i);
        if (line && strstr(line, needle) != NULL) {
            return true;
        }
    }
    return false;
}

void kira_pty_clear_scrollback(kira_pty_t *pty) {
    if (!pty) return;
    memset(pty->lines, 0, sizeof(pty->lines));
    pty->head = 0;
    pty->count = 0;
    pty->cur_col = 0;
    pty->cur_len = 0;
    pty_esc_reset(pty);
}

int kira_pty_check_legacy_tiocsti(int *out_value) {
    if (!out_value) {
        return -EINVAL;
    }
    *out_value = -1;

    int fd = open("/proc/sys/dev/tty/legacy_tiocsti", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    char buf[32];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1);
    } while (n < 0 && errno == EINTR);
    int saved_err = errno;
    close(fd);

    if (n < 0) {
        return -saved_err;
    }
    if (n == 0) {
        return -EIO;
    }
    buf[n] = '\0';

    char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (*p == '\0') {
        return -EINVAL;
    }

    errno = 0;
    char *end = NULL;
    long val = strtol(p, &end, 10);
    if (errno != 0 || end == p || val < 0 || val > 1) {
        return -EINVAL;
    }
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') {
        end++;
    }
    if (*end != '\0') {
        return -EINVAL;
    }

    *out_value = (int)val;
    return 0;
}

int kira_pty_close(kira_pty_t *pty) {
    if (!pty) return -1;

    if (pty->master_fd >= 0) {
        close(pty->master_fd);
        pty->master_fd = -1;
    }

    if (pty->child_pid > 0) {
        pid_t pgid = pty->child_pid;
        int status = 0;
        pid_t r = pty->exited ? pgid : waitpid(pgid, &status, WNOHANG);

        if (r == 0) {
            pty_signal_group(pgid, SIGHUP);
            pty_signal_group(pgid, SIGTERM);

            struct timespec ts = {0, 10 * 1000 * 1000}; /* 10 ms */
            for (int attempt = 0; attempt < 20; attempt++) {
                nanosleep(&ts, NULL);
                r = waitpid(pgid, &status, WNOHANG);
                if (r != 0) break;
            }
            if (r == 0) {
                pty_signal_group(pgid, SIGKILL);
                r = waitpid(pgid, &status, 0);
            }
        }
        if (!pty->exited && r == pgid) {
            pty->exit_status = status;
        }
        pty->exited = true;

        /* Ensure any remaining background processes in the child PGID are terminated. */
        if (pgid > 1) {
            pty_reap_pgid_nonblock(pgid);
            if (kill(-pgid, 0) == 0) {
                (void)kill(-pgid, SIGHUP);
                (void)kill(-pgid, SIGTERM);

                struct timespec ts = {0, 10 * 1000 * 1000}; /* 10 ms */
                for (int attempt = 0; attempt < 10; attempt++) {
                    nanosleep(&ts, NULL);
                    pty_reap_pgid_nonblock(pgid);
                    if (kill(-pgid, 0) < 0 && errno == ESRCH) {
                        break;
                    }
                }
                if (kill(-pgid, 0) == 0) {
                    (void)kill(-pgid, SIGKILL);
                    for (int attempt = 0; attempt < 10; attempt++) {
                        nanosleep(&ts, NULL);
                        pty_reap_pgid_nonblock(pgid);
                        if (kill(-pgid, 0) < 0 && errno == ESRCH) {
                            break;
                        }
                    }
                }
            }
        }
    }

    pty->child_pid = -1;
    pty->active = false;
    return 0;
}
