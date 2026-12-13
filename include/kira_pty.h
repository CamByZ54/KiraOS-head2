#ifndef KIRA_PTY_H
#define KIRA_PTY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define KIRA_PTY_SCROLLBACK_LINES 64
#define KIRA_PTY_LINE_MAX         128
#define KIRA_PTY_SLAVE_PATH_MAX   128

#define KIRA_PTY_MIN_COLS         1U
#define KIRA_PTY_MAX_COLS         512U
#define KIRA_PTY_MIN_ROWS         1U
#define KIRA_PTY_MAX_ROWS         256U

#define KIRA_PTY_ESC_CSI_MAX_LEN  64U
#define KIRA_PTY_ESC_OSC_MAX_LEN  512U

typedef struct {
    int      master_fd;
    pid_t    child_pid;
    uint16_t cols;
    uint16_t rows;
    bool     active;
    bool     eof;
    bool     exited;
    int      exit_status;
    char     slave_path[KIRA_PTY_SLAVE_PATH_MAX];

    /* Scrollback line ring buffer (64 lines x 128 chars) */
    char     lines[KIRA_PTY_SCROLLBACK_LINES][KIRA_PTY_LINE_MAX];
    size_t   head;
    size_t   count;
    size_t   cur_col;
    size_t   cur_len;
    uint64_t total_lines;

    /* Hardened ANSI/VT escape sequence parser state */
    uint8_t  esc_state;
    uint16_t esc_len;
} kira_pty_t;

/*
 * Spawns a child process attached to a fresh POSIX/Linux pseudo-terminal.
 * argv must be a NULL-terminated argument vector (e.g. {"/bin/sh", "-c", "...", NULL}).
 * cols/rows default to 80x24 if passed as 0, and are clamped to
 * [KIRA_PTY_MIN_COLS, KIRA_PTY_MAX_COLS] x [KIRA_PTY_MIN_ROWS, KIRA_PTY_MAX_ROWS].
 * Returns 0 on success, negative errno-style error code on failure.
 */
int kira_pty_spawn(kira_pty_t *pty, char *const argv[], uint16_t cols, uint16_t rows);

/*
 * Non-blocking read from the PTY master fd.
 * Feeds all received bytes into the scrollback ring buffer and optionally copies
 * raw bytes into out_buf (if out_buf != NULL && out_cap > 0).
 * Returns >0 (bytes read), 0 (EAGAIN/EWOULDBLOCK - no data available yet),
 * or -1 on EOF/EIO/error.
 */
ssize_t kira_pty_read(kira_pty_t *pty, char *out_buf, size_t out_cap);

/*
 * Drains all currently available non-blocking bytes from the PTY master fd into
 * the scrollback ring buffer.
 * Returns total bytes consumed (>= 0), or -1 if 0 bytes were read and EOF/error occurred.
 */
ssize_t kira_pty_pump(kira_pty_t *pty);

/*
 * Non-blocking write to the PTY master fd.
 * Returns >0 (bytes written), 0 (EAGAIN/EWOULDBLOCK), or -1 on error.
 */
ssize_t kira_pty_write(kira_pty_t *pty, const void *data, size_t len);

/* Convenience helper to write a NUL-terminated string to the PTY. */
ssize_t kira_pty_write_str(kira_pty_t *pty, const char *str);

/*
 * Updates the PTY window size via TIOCSWINSZ.
 * Dimensions are clamped to [KIRA_PTY_MIN_COLS, KIRA_PTY_MAX_COLS] x
 * [KIRA_PTY_MIN_ROWS, KIRA_PTY_MAX_ROWS].
 * Returns 0 on success, -1 on error.
 */
int kira_pty_resize(kira_pty_t *pty, uint16_t cols, uint16_t rows);

/*
 * Non-blocking check of child process liveness via waitpid(..., WNOHANG).
 * Returns 1 if child is still running, 0 if exited/not running, -1 on error.
 */
int kira_pty_is_alive(kira_pty_t *pty);

/* Returns the number of lines currently stored in the scrollback ring buffer. */
size_t kira_pty_line_count(const kira_pty_t *pty);

/*
 * Returns a pointer to line `index` (0 = oldest, count-1 = newest) in the
 * scrollback ring buffer, or NULL if out of range.
 */
const char *kira_pty_get_line(const kira_pty_t *pty, size_t index);

/* Returns true if any line in the scrollback ring buffer contains `needle`. */
bool kira_pty_scrollback_contains(const kira_pty_t *pty, const char *needle);

/* Clears the scrollback ring buffer without affecting the running process. */
void kira_pty_clear_scrollback(kira_pty_t *pty);

/*
 * Probes /proc/sys/dev/tty/legacy_tiocsti via O_RDONLY | O_NOFOLLOW | O_CLOEXEC.
 * On success, writes the parsed sysctl value (0 = disabled/hardened, 1 = enabled)
 * to *out_value and returns 0.
 * Returns a negative errno-style error code on failure (e.g., -EINVAL, -ENOENT,
 * -EACCES, -ELOOP).
 */
int kira_pty_check_legacy_tiocsti(int *out_value);

/*
 * Cleanly tears down the PTY: closes master_fd, terminates the child process
 * group (-child_pid with pid > 1 guard via SIGHUP/SIGTERM with bounded wait,
 * escalating to SIGKILL if needed), and reaps the child via waitpid.
 * Safe to call multiple times.
 */
int kira_pty_close(kira_pty_t *pty);

#endif /* KIRA_PTY_H */
