#ifndef KIRA_TERM_UI_H
#define KIRA_TERM_UI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_TERM_UI_VERSION        "1.1.0"

/* Fixed-capacity widget bounds (zero dynamic allocation) */
#define KIRA_TERM_UI_MAX_INPUT      128U
#define KIRA_TERM_UI_MAX_PROMPT     32U
#define KIRA_TERM_UI_MAX_LINE       160U
#define KIRA_TERM_UI_MAX_SCROLLBACK 256U
#define KIRA_TERM_UI_MAX_HISTORY    64U
#define KIRA_TERM_UI_MAX_COMMANDS   64U
#define KIRA_TERM_UI_MAX_CMD_NAME   32U
#define KIRA_TERM_UI_MIN_COLS       16U
#define KIRA_TERM_UI_MAX_COLS       160U
#define KIRA_TERM_UI_MIN_ROWS       2U
#define KIRA_TERM_UI_MAX_ROWS       64U
#define KIRA_TERM_UI_DEFAULT_COLS   80U
#define KIRA_TERM_UI_DEFAULT_ROWS   20U

/* KiraOS v1.1.0 Aurora Terminal ARGB palette (0xAARRGGBB) */
#define KIRA_TERM_COLOR_BG          0xE60B1020U
#define KIRA_TERM_COLOR_INPUT_BG    0xF0121A30U
#define KIRA_TERM_COLOR_FG_NORMAL   0xFFE6EDF3U
#define KIRA_TERM_COLOR_FG_PROMPT   0xFF7DD3FCU
#define KIRA_TERM_COLOR_FG_INFO     0xFF94A3B8U
#define KIRA_TERM_COLOR_FG_SUCCESS  0xFF4ADE80U
#define KIRA_TERM_COLOR_FG_WARN     0xFFFBBF24U
#define KIRA_TERM_COLOR_FG_ERROR    0xFFF87171U
#define KIRA_TERM_COLOR_FG_SYSTEM   0xFFC084FCU

typedef enum {
    KIRA_TERM_LINE_NORMAL = 0,
    KIRA_TERM_LINE_PROMPT,
    KIRA_TERM_LINE_INFO,
    KIRA_TERM_LINE_SUCCESS,
    KIRA_TERM_LINE_WARN,
    KIRA_TERM_LINE_ERROR,
    KIRA_TERM_LINE_SYSTEM
} kira_term_line_kind_t;

typedef enum {
    KIRA_TERM_KEY_NONE = 0,
    KIRA_TERM_KEY_CHAR,
    KIRA_TERM_KEY_ENTER,
    KIRA_TERM_KEY_BACKSPACE,
    KIRA_TERM_KEY_DELETE,
    KIRA_TERM_KEY_LEFT,
    KIRA_TERM_KEY_RIGHT,
    KIRA_TERM_KEY_UP,
    KIRA_TERM_KEY_DOWN,
    KIRA_TERM_KEY_HOME,
    KIRA_TERM_KEY_END,
    KIRA_TERM_KEY_TAB,
    KIRA_TERM_KEY_PAGE_UP,
    KIRA_TERM_KEY_PAGE_DOWN,
    KIRA_TERM_KEY_CTRL_C,
    KIRA_TERM_KEY_CTRL_L,
    KIRA_TERM_KEY_CTRL_U,
    KIRA_TERM_KEY_CTRL_K,
    KIRA_TERM_KEY_CTRL_W
} kira_term_key_t;

typedef struct {
    char                  text[KIRA_TERM_UI_MAX_LINE];
    uint32_t              fg_argb;
    kira_term_line_kind_t kind;
} kira_term_scroll_line_t;

typedef struct {
    char                  text[KIRA_TERM_UI_MAX_LINE];
    uint32_t              fg_argb;
    uint32_t              bg_argb;
    kira_term_line_kind_t kind;
    bool                  is_input_row;
    bool                  has_cursor;
    uint16_t              cursor_col;
} kira_term_ui_render_row_t;

typedef struct {
    /* Viewport dimensions */
    uint16_t viewport_cols;
    uint16_t viewport_rows;

    /* Prompt string (e.g. "kira@os:~$ ") */
    char     prompt[KIRA_TERM_UI_MAX_PROMPT];
    size_t   prompt_len;

    /* Command-line editing buffer */
    char     input[KIRA_TERM_UI_MAX_INPUT];
    size_t   input_len;
    size_t   cursor;
    bool     cursor_visible;

    /* History ring buffer (oldest -> newest) */
    char     history[KIRA_TERM_UI_MAX_HISTORY][KIRA_TERM_UI_MAX_INPUT];
    size_t   history_head;      /* Index of oldest entry */
    size_t   history_count;     /* Number of valid entries [0..MAX_HISTORY] */
    int32_t  history_nav;       /* -1 = live input, else offset [0..history_count-1] from oldest */
    char     draft[KIRA_TERM_UI_MAX_INPUT];
    bool     has_draft;

    /* Scrollback ring buffer */
    kira_term_scroll_line_t scrollback[KIRA_TERM_UI_MAX_SCROLLBACK];
    size_t   scroll_head;       /* Index of oldest line */
    size_t   scroll_count;      /* Number of valid lines [0..MAX_SCROLLBACK] */
    size_t   scroll_offset;     /* Lines scrolled up from bottom (0 = live bottom) */
    uint64_t total_lines_appended;

    /* Built-in + registered commands for tab completion */
    char     commands[KIRA_TERM_UI_MAX_COMMANDS][KIRA_TERM_UI_MAX_CMD_NAME];
    size_t   command_count;

    /* Compositor dirty flag */
    bool     dirty;
} kira_term_ui_t;

/* Lifecycle & configuration */
void kira_term_ui_init(kira_term_ui_t *ui, uint16_t cols, uint16_t rows);
void kira_term_ui_reset(kira_term_ui_t *ui);
void kira_term_ui_resize(kira_term_ui_t *ui, uint16_t cols, uint16_t rows);
void kira_term_ui_set_prompt(kira_term_ui_t *ui, const char *prompt);
bool kira_term_ui_register_command(kira_term_ui_t *ui, const char *cmd);

/* Command-line editing buffer operations */
bool kira_term_ui_insert_char(kira_term_ui_t *ui, char ch);
bool kira_term_ui_insert_str(kira_term_ui_t *ui, const char *str);
bool kira_term_ui_backspace(kira_term_ui_t *ui);
bool kira_term_ui_delete_char(kira_term_ui_t *ui);
bool kira_term_ui_cursor_left(kira_term_ui_t *ui);
bool kira_term_ui_cursor_right(kira_term_ui_t *ui);
void kira_term_ui_cursor_home(kira_term_ui_t *ui);
void kira_term_ui_cursor_end(kira_term_ui_t *ui);
bool kira_term_ui_cursor_word_left(kira_term_ui_t *ui);
bool kira_term_ui_cursor_word_right(kira_term_ui_t *ui);
void kira_term_ui_kill_to_end(kira_term_ui_t *ui);
void kira_term_ui_kill_to_start(kira_term_ui_t *ui);
bool kira_term_ui_delete_prev_word(kira_term_ui_t *ui);
void kira_term_ui_clear_input(kira_term_ui_t *ui);
void kira_term_ui_set_input(kira_term_ui_t *ui, const char *text);
const char *kira_term_ui_get_input(const kira_term_ui_t *ui);

/*
 * Submits the current input buffer:
 * - Echoes "<prompt><input>" to scrollback as KIRA_TERM_LINE_PROMPT
 * - Pushes non-empty, non-consecutive-duplicate commands to the history ring
 * - Copies submitted command into out_cmd (if non-NULL and out_cap > 0)
 * - Resets input buffer, cursor, history navigation, and snaps scroll to bottom
 * Returns true if a non-empty command was submitted, false for empty input.
 */
bool kira_term_ui_submit(kira_term_ui_t *ui, char *out_cmd, size_t out_cap);

/*
 * Executes built-in KiraTerminal commands (help, clear, history, version, echo,
 * uname, pwd, whoami, status) and appends formatted output to scrollback.
 * Returns true if the command was handled as a built-in, false otherwise.
 */
bool kira_term_ui_exec_builtin(kira_term_ui_t *ui, const char *cmd);

/* Command history ring (Up/Down recall) */
bool kira_term_ui_history_push(kira_term_ui_t *ui, const char *cmd);
bool kira_term_ui_history_up(kira_term_ui_t *ui);
bool kira_term_ui_history_down(kira_term_ui_t *ui);
size_t kira_term_ui_history_count(const kira_term_ui_t *ui);
const char *kira_term_ui_history_get(const kira_term_ui_t *ui, size_t index);

/* Scrollback line viewport */
void kira_term_ui_append_line(kira_term_ui_t *ui, const char *text);
void kira_term_ui_append_styled_line(kira_term_ui_t *ui, const char *text,
                                     kira_term_line_kind_t kind);
void kira_term_ui_clear_scrollback(kira_term_ui_t *ui);
size_t kira_term_ui_scroll_up(kira_term_ui_t *ui, size_t lines);
size_t kira_term_ui_scroll_down(kira_term_ui_t *ui, size_t lines);
void kira_term_ui_scroll_to_top(kira_term_ui_t *ui);
void kira_term_ui_scroll_to_bottom(kira_term_ui_t *ui);
size_t kira_term_ui_scroll_offset(const kira_term_ui_t *ui);
size_t kira_term_ui_scroll_max_offset(const kira_term_ui_t *ui);
size_t kira_term_ui_scrollback_count(const kira_term_ui_t *ui);

/*
 * Built-in command tab-completion:
 * Completes the leading command token up to the cursor.
 * - 1 match: expands to full command + trailing space
 * - >1 matches: expands to longest common prefix (LCP) if longer than current prefix
 * - Optionally fills out_matches[0..max_matches-1] with matching command names.
 * Returns total number of matching commands.
 */
size_t kira_term_ui_tab_complete(kira_term_ui_t *ui,
                                 const char **out_matches,
                                 size_t max_matches);

/* High-level key event dispatcher for compositor integration */
bool kira_term_ui_handle_key(kira_term_ui_t *ui, kira_term_key_t key, char ch,
                             char *out_submitted, size_t out_cap);

/* Formatted visible-rows accessor for compositor rendering */
size_t kira_term_ui_get_visible_rows(const kira_term_ui_t *ui,
                                     kira_term_ui_render_row_t *out_rows,
                                     size_t max_rows);
size_t kira_term_ui_get_visible_row_text(const kira_term_ui_t *ui,
                                         size_t row_idx,
                                         char *out_buf,
                                         size_t out_cap);
size_t kira_term_ui_format_status_bar(const kira_term_ui_t *ui,
                                      char *out_buf,
                                      size_t out_cap);
uint32_t kira_term_ui_kind_color(kira_term_line_kind_t kind);
bool kira_term_ui_consume_dirty(kira_term_ui_t *ui);

#endif /* KIRA_TERM_UI_H */
