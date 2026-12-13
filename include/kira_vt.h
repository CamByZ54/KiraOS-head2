#ifndef KIRA_VT_H
#define KIRA_VT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_VT_VERSION       "0.7.0"
#define KIRA_VT_MAX_ROWS      40U
#define KIRA_VT_MAX_COLS      100U
#define KIRA_VT_DEFAULT_ROWS  24U
#define KIRA_VT_DEFAULT_COLS  80U
#define KIRA_VT_TAB_WIDTH     8U
#define KIRA_VT_MAX_PARAMS    16U

/* 16-color ANSI palette indices */
#define KIRA_VT_COLOR_BLACK           0U
#define KIRA_VT_COLOR_RED             1U
#define KIRA_VT_COLOR_GREEN           2U
#define KIRA_VT_COLOR_YELLOW          3U
#define KIRA_VT_COLOR_BLUE            4U
#define KIRA_VT_COLOR_MAGENTA         5U
#define KIRA_VT_COLOR_CYAN            6U
#define KIRA_VT_COLOR_WHITE           7U
#define KIRA_VT_COLOR_BRIGHT_BLACK    8U
#define KIRA_VT_COLOR_BRIGHT_RED      9U
#define KIRA_VT_COLOR_BRIGHT_GREEN    10U
#define KIRA_VT_COLOR_BRIGHT_YELLOW   11U
#define KIRA_VT_COLOR_BRIGHT_BLUE     12U
#define KIRA_VT_COLOR_BRIGHT_MAGENTA  13U
#define KIRA_VT_COLOR_BRIGHT_CYAN     14U
#define KIRA_VT_COLOR_BRIGHT_WHITE    15U
#define KIRA_VT_COLOR_DEFAULT         0xFFU

/* SGR cell attribute bitmask */
#define KIRA_VT_ATTR_NONE       0x00U
#define KIRA_VT_ATTR_BOLD       (1U << 0)
#define KIRA_VT_ATTR_DIM        (1U << 1)
#define KIRA_VT_ATTR_UNDERLINE  (1U << 2)
#define KIRA_VT_ATTR_REVERSE    (1U << 3)

/* Default KiraOS Aurora terminal ARGB colors (0xAARRGGBB) */
#define KIRA_VT_DEFAULT_FG_ARGB  0xFFE6EDF3U
#define KIRA_VT_DEFAULT_BG_ARGB  0xFF0D1117U

typedef struct {
    char    ch;
    uint8_t fg;
    uint8_t bg;
    uint8_t attr;
} kira_vt_cell_t;

typedef enum {
    KIRA_VT_STATE_GROUND = 0,
    KIRA_VT_STATE_ESC,
    KIRA_VT_STATE_CSI,
    KIRA_VT_STATE_OSC,
    KIRA_VT_STATE_OSC_ESC,
    KIRA_VT_STATE_CHARSET
} kira_vt_state_t;

typedef struct {
    uint16_t rows;
    uint16_t cols;
    uint16_t cur_row;
    uint16_t cur_col;
    bool     pending_wrap;
    bool     cursor_visible;
    bool     auto_cr_on_lf;
    bool     dirty;

    /* Current SGR state */
    uint8_t  cur_fg;
    uint8_t  cur_bg;
    uint8_t  cur_attr;

    /* Saved cursor state (ESC 7/8 and CSI s/u) */
    uint16_t saved_row;
    uint16_t saved_col;
    uint8_t  saved_fg;
    uint8_t  saved_bg;
    uint8_t  saved_attr;
    bool     has_saved;

    /* Escape sequence parser state */
    kira_vt_state_t state;
    int      params[KIRA_VT_MAX_PARAMS];
    size_t   param_count;
    bool     param_has_digit;
    bool     csi_private;

    /* Telemetry */
    uint64_t scroll_count;

    /* Fixed cell grid */
    kira_vt_cell_t cells[KIRA_VT_MAX_ROWS][KIRA_VT_MAX_COLS];
} kira_vt_t;

/*
 * Initializes the VT100/ANSI terminal grid.
 * cols/rows of 0 default to 80x24 and are clamped to [1..100] x [1..40].
 */
void kira_vt_init(kira_vt_t *vt, uint16_t cols, uint16_t rows);

/* Resets grid contents, cursor, SGR attributes, and parser state (preserving dimensions). */
void kira_vt_reset(kira_vt_t *vt);

/* Resizes the active viewport (clamped to [1..100] x [1..40]), preserving existing cells. */
void kira_vt_resize(kira_vt_t *vt, uint16_t cols, uint16_t rows);

/* Controls whether '\n' also resets cur_col to 0 (default: true). */
void kira_vt_set_auto_cr(kira_vt_t *vt, bool enable);

/* Feeds a byte stream (e.g. raw kira_pty output) through the ANSI/VT100 parser. */
void kira_vt_feed(kira_vt_t *vt, const char *data, size_t len);

/* Convenience helper to feed a NUL-terminated string. */
void kira_vt_feed_str(kira_vt_t *vt, const char *str);

/* Feeds a single byte into the terminal parser. */
void kira_vt_put_char(kira_vt_t *vt, char ch);

/* Clears the entire active grid using the current background color and resets dirty flag. */
void kira_vt_clear(kira_vt_t *vt);

/* Scrolls the active viewport up or down by `lines` rows, filling vacated rows with blanks. */
void kira_vt_scroll_up(kira_vt_t *vt, uint16_t lines);
void kira_vt_scroll_down(kira_vt_t *vt, uint16_t lines);

/* Returns a read-only pointer to cell (row, col), or NULL if out of bounds. */
const kira_vt_cell_t *kira_vt_cell(const kira_vt_t *vt, uint16_t row, uint16_t col);

/*
 * Extracts row `row` as a NUL-terminated string with trailing spaces trimmed.
 * Returns the length written (excluding NUL), or 0 on invalid arguments.
 */
size_t kira_vt_row_text(const kira_vt_t *vt, uint16_t row, char *out_buf, size_t out_cap);

/* Resolves an ANSI 16-color index (0..15) or KIRA_VT_COLOR_DEFAULT to 0xAARRGGBB. */
uint32_t kira_vt_palette_argb(uint8_t color_idx, uint32_t default_argb);

/* Resolves effective foreground/background ARGB colors for a cell (honoring REVERSE & BOLD). */
uint32_t kira_vt_cell_fg_argb(const kira_vt_cell_t *cell, uint32_t default_fg, uint32_t default_bg);
uint32_t kira_vt_cell_bg_argb(const kira_vt_cell_t *cell, uint32_t default_fg, uint32_t default_bg);

#endif /* KIRA_VT_H */
