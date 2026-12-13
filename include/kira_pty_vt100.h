/*
 * KiraOS v0.1.0-alpha — KiraTerminal Pure-C11 ANSI/VT100/VT500 Terminal Emulator
 *
 * Streaming byte-by-byte VT100/VT500 CSI/OSC/DCS state machine and bounded cell
 * grid. All public symbols are prefixed with kira_vt100_ / KIRA_VT100_ to avoid
 * collisions with kira_pty, kira_vt, or kira_term_ui.
 */

#ifndef KIRA_PTY_VT100_H
#define KIRA_PTY_VT100_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Grid & parser bounds */
#define KIRA_VT100_MAX_ROWS    64U
#define KIRA_VT100_MAX_COLS    160U
#define KIRA_VT100_MAX_PARAMS  16U
#define KIRA_VT100_MAX_OSC_LEN 512U
#define KIRA_VT100_MAX_TITLE   256U

/* Cell attribute bitmask */
#define KIRA_VT100_ATTR_NONE      0x00U
#define KIRA_VT100_ATTR_BOLD      0x01U
#define KIRA_VT100_ATTR_UNDERLINE 0x02U
#define KIRA_VT100_ATTR_REVERSE   0x04U

/* Standard 16 ANSI colors + default sentinel */
#define KIRA_VT100_COLOR_BLACK          0U
#define KIRA_VT100_COLOR_RED            1U
#define KIRA_VT100_COLOR_GREEN          2U
#define KIRA_VT100_COLOR_YELLOW         3U
#define KIRA_VT100_COLOR_BLUE           4U
#define KIRA_VT100_COLOR_MAGENTA        5U
#define KIRA_VT100_COLOR_CYAN           6U
#define KIRA_VT100_COLOR_WHITE          7U
#define KIRA_VT100_COLOR_BRIGHT_BLACK   8U
#define KIRA_VT100_COLOR_BRIGHT_RED     9U
#define KIRA_VT100_COLOR_BRIGHT_GREEN   10U
#define KIRA_VT100_COLOR_BRIGHT_YELLOW  11U
#define KIRA_VT100_COLOR_BRIGHT_BLUE    12U
#define KIRA_VT100_COLOR_BRIGHT_MAGENTA 13U
#define KIRA_VT100_COLOR_BRIGHT_CYAN    14U
#define KIRA_VT100_COLOR_BRIGHT_WHITE   15U
#define KIRA_VT100_COLOR_DEFAULT        255U

/* VT100/VT500/ANSI parser states */
typedef enum {
    KIRA_VT100_STATE_GROUND     = 0,
    KIRA_VT100_STATE_ESC        = 1,
    KIRA_VT100_STATE_CSI_PARAM  = 2,
    KIRA_VT100_STATE_CSI_IGNORE = 3,
    KIRA_VT100_STATE_OSC_STRING = 4,
    KIRA_VT100_STATE_OSC_ESC    = 5,
    KIRA_VT100_STATE_DCS_IGNORE = 6,
    KIRA_VT100_STATE_DCS_ESC    = 7
} kira_vt100_state_t;

/* VT500/OSC security policy */
typedef struct {
    bool allow_title_change;   /* Allow OSC 0 / OSC 2 window title updates (default: true) */
    bool allow_osc52_write;    /* Allow OSC 52 clipboard writes (default: false); reads (?) ALWAYS denied */
    bool allow_osc8_hyperlink; /* Allow OSC 8 hyperlink metadata (default: false) */
} kira_vt100_security_policy_t;

/* Single terminal character cell */
typedef struct {
    uint32_t ch;    /* Unicode codepoint (space ' ' when empty) */
    uint8_t  fg;    /* Foreground color (0..15 or KIRA_VT100_COLOR_DEFAULT) */
    uint8_t  bg;    /* Background color (0..15 or KIRA_VT100_COLOR_DEFAULT) */
    uint8_t  attr;  /* Attribute bitmask (bold/underline/reverse) */
} kira_vt100_cell_t;

/* Terminal emulator instance */
typedef struct {
    uint16_t rows;
    uint16_t cols;

    uint16_t cursor_row;
    uint16_t cursor_col;
    uint16_t saved_row;
    uint16_t saved_col;
    bool     wrap_pending;

    /* Current SGR pen state */
    uint8_t cur_fg;
    uint8_t cur_bg;
    uint8_t cur_attr;

    /* Streaming parser state */
    kira_vt100_state_t state;
    uint16_t           params[KIRA_VT100_MAX_PARAMS];
    uint8_t            param_count;
    uint16_t           cur_param;
    bool               has_param_digit;
    uint8_t            csi_private;
    bool               csi_has_intermediate;
    bool               esc_has_intermediate;

    /* OSC payload accumulator & sanitized window title */
    char   osc_buf[KIRA_VT100_MAX_OSC_LEN];
    size_t osc_len;
    bool   osc_overflow;
    char   title[KIRA_VT100_MAX_TITLE];
    size_t title_len;

    /* Security policy & telemetry */
    kira_vt100_security_policy_t security_policy;
    uint64_t                     osc52_blocked_count;

    /* Streaming UTF-8 decoder state */
    uint32_t utf8_cp;
    uint8_t  utf8_remaining;

    /* Telemetry */
    uint64_t scroll_count;

    /* Bounded cell grid */
    kira_vt100_cell_t cells[KIRA_VT100_MAX_ROWS][KIRA_VT100_MAX_COLS];
} kira_vt100_t;

/*
 * Initialize a terminal emulator instance with the given grid dimensions.
 * Valid bounds: 1 <= rows <= KIRA_VT100_MAX_ROWS, 1 <= cols <= KIRA_VT100_MAX_COLS.
 * Returns 0 on success, -1 on invalid arguments.
 */
int kira_vt100_init(kira_vt100_t *vt, uint16_t rows, uint16_t cols);

/*
 * Reset terminal grid, cursor position, SGR attributes, and parser state
 * while preserving the configured rows, cols, and security policy.
 */
void kira_vt100_reset(kira_vt100_t *vt);

/*
 * Feed raw bytes into the streaming VT100/VT500 state machine.
 * Returns the number of bytes consumed.
 */
size_t kira_vt100_feed(kira_vt100_t *vt, const char *data, size_t len);

/*
 * Extract a row's visible text as a NUL-terminated UTF-8 string with trailing
 * spaces trimmed. Returns the number of bytes written (excluding NUL).
 */
size_t kira_vt100_get_line(const kira_vt100_t *vt, uint16_t row, char *out_buf, size_t buf_sz);

/*
 * Read-only pointer to a cell at (row, col), or NULL if out of bounds.
 */
const kira_vt100_cell_t *kira_vt100_get_cell(const kira_vt100_t *vt, uint16_t row, uint16_t col);

/*
 * Retrieve current 0-based cursor coordinates.
 */
void kira_vt100_get_cursor(const kira_vt100_t *vt, uint16_t *out_row, uint16_t *out_col);

/*
 * Retrieve total number of lines scrolled off the top of the grid.
 */
uint64_t kira_vt100_get_scroll_count(const kira_vt100_t *vt);

/*
 * Configure VT500/OSC security policy (passing NULL restores safe defaults).
 * OSC 52 clipboard-read queries ("52;...;?") are ALWAYS denied regardless of policy.
 */
void kira_vt100_set_security_policy(kira_vt100_t *vt, const kira_vt100_security_policy_t *policy);

/*
 * Retrieve the sanitized terminal window title (C0/C1 control bytes stripped)
 * as a NUL-terminated string. Returns the number of bytes written (excluding NUL).
 */
size_t kira_vt100_get_title(const kira_vt100_t *vt, char *out_buf, size_t buf_sz);

/*
 * Retrieve the total number of blocked OSC 52 clipboard requests.
 */
uint64_t kira_vt100_get_osc52_blocked_count(const kira_vt100_t *vt);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PTY_VT100_H */
