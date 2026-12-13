#include "kira_term_ui.h"

#include <stdio.h>
#include <string.h>

static const char *const k_builtin_commands[] = {
    "cat",     "cd",      "clear",   "date",    "echo",
    "exit",    "grep",    "help",    "history", "kill",
    "ls",      "mkdir",   "netstat", "pkg",     "ps",
    "pwd",     "reboot",  "status",  "sysinfo", "theme",
    "touch",   "uname",   "uptime",  "version", "whoami"
};

static uint16_t clamp_u16(uint16_t v, uint16_t def_v, uint16_t lo, uint16_t hi) {
    if (v == 0U) v = def_v;
    if (v < lo)  v = lo;
    if (v > hi)  v = hi;
    return v;
}

static size_t copy_str_bounded(char *dst, size_t dst_cap, const char *src, size_t max_len) {
    if (!dst || dst_cap == 0U) return 0U;
    if (!src) {
        dst[0] = '\0';
        return 0U;
    }
    size_t n = 0U;
    while (n < max_len && n + 1U < dst_cap && src[n] != '\0') {
        dst[n] = src[n];
        n++;
    }
    dst[n] = '\0';
    return n;
}

static size_t sanitize_display_text(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (!dst || dst_cap == 0U) return 0U;
    if (!src || src_len == 0U) {
        dst[0] = '\0';
        return 0U;
    }
    size_t out = 0U;
    for (size_t i = 0U; i < src_len && out + 1U < dst_cap; i++) {
        unsigned char uc = (unsigned char)src[i];
        if (uc == 0x00U) {
            break;
        }
        /* Strip C0 controls (0x01..0x1F, including ESC 0x1B) and DEL (0x7F) */
        if (uc < 0x20U || uc == 0x7FU) {
            continue;
        }
        dst[out++] = (char)uc;
    }
    dst[out] = '\0';
    return out;
}

static bool is_blank_str(const char *s) {
    if (!s) return true;
    while (*s != '\0') {
        if (*s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') return false;
        s++;
    }
    return true;
}

static void reset_history_nav(kira_term_ui_t *ui) {
    ui->history_nav = -1;
    ui->has_draft   = false;
    ui->draft[0]    = '\0';
}

static size_t output_row_count(const kira_term_ui_t *ui) {
    if (!ui || ui->viewport_rows <= 1U) return 1U;
    return (size_t)(ui->viewport_rows - 1U);
}

static void clamp_scroll_offset(kira_term_ui_t *ui) {
    size_t max_off = kira_term_ui_scroll_max_offset(ui);
    if (ui->scroll_offset > max_off) {
        ui->scroll_offset = max_off;
    }
}

static void append_single_line(kira_term_ui_t *ui, const char *text, size_t len,
                               kira_term_line_kind_t kind) {
    size_t slot;
    if (ui->scroll_count < KIRA_TERM_UI_MAX_SCROLLBACK) {
        slot = (ui->scroll_head + ui->scroll_count) % KIRA_TERM_UI_MAX_SCROLLBACK;
        ui->scroll_count++;
    } else {
        slot = ui->scroll_head;
        ui->scroll_head = (ui->scroll_head + 1U) % KIRA_TERM_UI_MAX_SCROLLBACK;
    }

    kira_term_scroll_line_t *line = &ui->scrollback[slot];
    (void)sanitize_display_text(line->text, sizeof(line->text), text, len);
    line->kind           = kind;
    line->fg_argb        = kira_term_ui_kind_color(kind);

    ui->total_lines_appended++;
    if (ui->scroll_offset > 0U) {
        ui->scroll_offset++;
        clamp_scroll_offset(ui);
    }
    ui->dirty = true;
}

uint32_t kira_term_ui_kind_color(kira_term_line_kind_t kind) {
    switch (kind) {
        case KIRA_TERM_LINE_PROMPT:  return KIRA_TERM_COLOR_FG_PROMPT;
        case KIRA_TERM_LINE_INFO:    return KIRA_TERM_COLOR_FG_INFO;
        case KIRA_TERM_LINE_SUCCESS: return KIRA_TERM_COLOR_FG_SUCCESS;
        case KIRA_TERM_LINE_WARN:    return KIRA_TERM_COLOR_FG_WARN;
        case KIRA_TERM_LINE_ERROR:   return KIRA_TERM_COLOR_FG_ERROR;
        case KIRA_TERM_LINE_SYSTEM:  return KIRA_TERM_COLOR_FG_SYSTEM;
        case KIRA_TERM_LINE_NORMAL:
        default:                     return KIRA_TERM_COLOR_FG_NORMAL;
    }
}

void kira_term_ui_init(kira_term_ui_t *ui, uint16_t cols, uint16_t rows) {
    if (!ui) return;
    memset(ui, 0, sizeof(*ui));
    ui->viewport_cols  = clamp_u16(cols, KIRA_TERM_UI_DEFAULT_COLS,
                                   KIRA_TERM_UI_MIN_COLS, KIRA_TERM_UI_MAX_COLS);
    ui->viewport_rows  = clamp_u16(rows, KIRA_TERM_UI_DEFAULT_ROWS,
                                   KIRA_TERM_UI_MIN_ROWS, KIRA_TERM_UI_MAX_ROWS);
    ui->cursor_visible = true;
    ui->history_nav    = -1;
    kira_term_ui_set_prompt(ui, "kira@os:~$ ");

    size_t n_builtins = sizeof(k_builtin_commands) / sizeof(k_builtin_commands[0]);
    for (size_t i = 0U; i < n_builtins; i++) {
        (void)kira_term_ui_register_command(ui, k_builtin_commands[i]);
    }
    ui->dirty = true;
}

void kira_term_ui_reset(kira_term_ui_t *ui) {
    if (!ui) return;
    ui->input[0]             = '\0';
    ui->input_len            = 0U;
    ui->cursor               = 0U;
    ui->history_head         = 0U;
    ui->history_count        = 0U;
    reset_history_nav(ui);
    ui->scroll_head          = 0U;
    ui->scroll_count         = 0U;
    ui->scroll_offset        = 0U;
    ui->total_lines_appended = 0U;
    ui->dirty                = true;
}

void kira_term_ui_resize(kira_term_ui_t *ui, uint16_t cols, uint16_t rows) {
    if (!ui) return;
    ui->viewport_cols = clamp_u16(cols, KIRA_TERM_UI_DEFAULT_COLS,
                                  KIRA_TERM_UI_MIN_COLS, KIRA_TERM_UI_MAX_COLS);
    ui->viewport_rows = clamp_u16(rows, KIRA_TERM_UI_DEFAULT_ROWS,
                                  KIRA_TERM_UI_MIN_ROWS, KIRA_TERM_UI_MAX_ROWS);
    clamp_scroll_offset(ui);
    ui->dirty = true;
}

void kira_term_ui_set_prompt(kira_term_ui_t *ui, const char *prompt) {
    if (!ui) return;
    if (!prompt) prompt = "";
    ui->prompt_len = sanitize_display_text(ui->prompt, sizeof(ui->prompt),
                                           prompt, strlen(prompt));
    ui->dirty = true;
}

bool kira_term_ui_register_command(kira_term_ui_t *ui, const char *cmd) {
    if (!ui || !cmd || cmd[0] == '\0') return false;
    if (ui->command_count >= KIRA_TERM_UI_MAX_COMMANDS) return false;

    size_t len = strlen(cmd);
    if (len >= KIRA_TERM_UI_MAX_CMD_NAME) return false;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)cmd[i];
        if (c <= 0x20U || c > 0x7EU) return false;
    }

    /* Keep registry sorted and duplicate-free */
    size_t pos = 0U;
    while (pos < ui->command_count) {
        int cmp = strcmp(ui->commands[pos], cmd);
        if (cmp == 0) return false;
        if (cmp > 0)  break;
        pos++;
    }
    if (pos < ui->command_count) {
        memmove(ui->commands[pos + 1U], ui->commands[pos],
                (ui->command_count - pos) * sizeof(ui->commands[0]));
    }
    memcpy(ui->commands[pos], cmd, len + 1U);
    ui->command_count++;
    return true;
}

/* --- Command-line editing buffer --- */

bool kira_term_ui_insert_char(kira_term_ui_t *ui, char ch) {
    if (!ui) return false;
    unsigned char uc = (unsigned char)ch;
    if (uc < 0x20U || uc > 0x7EU) return false;
    if (ui->input_len + 1U >= KIRA_TERM_UI_MAX_INPUT) return false;

    reset_history_nav(ui);
    if (ui->cursor < ui->input_len) {
        memmove(&ui->input[ui->cursor + 1U], &ui->input[ui->cursor],
                ui->input_len - ui->cursor + 1U);
    } else {
        ui->input[ui->cursor + 1U] = '\0';
    }
    ui->input[ui->cursor] = ch;
    ui->cursor++;
    ui->input_len++;
    ui->dirty = true;
    return true;
}

bool kira_term_ui_insert_str(kira_term_ui_t *ui, const char *str) {
    if (!ui || !str) return false;
    bool all_ok = true;
    for (size_t i = 0U; str[i] != '\0'; i++) {
        if (!kira_term_ui_insert_char(ui, str[i])) {
            all_ok = false;
            break;
        }
    }
    return all_ok;
}

bool kira_term_ui_backspace(kira_term_ui_t *ui) {
    if (!ui || ui->cursor == 0U) return false;
    reset_history_nav(ui);
    memmove(&ui->input[ui->cursor - 1U], &ui->input[ui->cursor],
            ui->input_len - ui->cursor + 1U);
    ui->cursor--;
    ui->input_len--;
    ui->dirty = true;
    return true;
}

bool kira_term_ui_delete_char(kira_term_ui_t *ui) {
    if (!ui || ui->cursor >= ui->input_len) return false;
    reset_history_nav(ui);
    memmove(&ui->input[ui->cursor], &ui->input[ui->cursor + 1U],
            ui->input_len - ui->cursor);
    ui->input_len--;
    ui->dirty = true;
    return true;
}

bool kira_term_ui_cursor_left(kira_term_ui_t *ui) {
    if (!ui || ui->cursor == 0U) return false;
    ui->cursor--;
    ui->dirty = true;
    return true;
}

bool kira_term_ui_cursor_right(kira_term_ui_t *ui) {
    if (!ui || ui->cursor >= ui->input_len) return false;
    ui->cursor++;
    ui->dirty = true;
    return true;
}

void kira_term_ui_cursor_home(kira_term_ui_t *ui) {
    if (!ui) return;
    if (ui->cursor != 0U) {
        ui->cursor = 0U;
        ui->dirty  = true;
    }
}

void kira_term_ui_cursor_end(kira_term_ui_t *ui) {
    if (!ui) return;
    if (ui->cursor != ui->input_len) {
        ui->cursor = ui->input_len;
        ui->dirty  = true;
    }
}

bool kira_term_ui_cursor_word_left(kira_term_ui_t *ui) {
    if (!ui || ui->cursor == 0U) return false;
    size_t pos = ui->cursor;
    while (pos > 0U && ui->input[pos - 1U] == ' ') pos--;
    while (pos > 0U && ui->input[pos - 1U] != ' ') pos--;
    ui->cursor = pos;
    ui->dirty  = true;
    return true;
}

bool kira_term_ui_cursor_word_right(kira_term_ui_t *ui) {
    if (!ui || ui->cursor >= ui->input_len) return false;
    size_t pos = ui->cursor;
    while (pos < ui->input_len && ui->input[pos] != ' ') pos++;
    while (pos < ui->input_len && ui->input[pos] == ' ') pos++;
    ui->cursor = pos;
    ui->dirty  = true;
    return true;
}

void kira_term_ui_kill_to_end(kira_term_ui_t *ui) {
    if (!ui || ui->cursor >= ui->input_len) return;
    reset_history_nav(ui);
    ui->input[ui->cursor] = '\0';
    ui->input_len         = ui->cursor;
    ui->dirty             = true;
}

void kira_term_ui_kill_to_start(kira_term_ui_t *ui) {
    if (!ui || ui->cursor == 0U) return;
    reset_history_nav(ui);
    size_t rem = ui->input_len - ui->cursor;
    memmove(ui->input, &ui->input[ui->cursor], rem + 1U);
    ui->input_len = rem;
    ui->cursor    = 0U;
    ui->dirty     = true;
}

bool kira_term_ui_delete_prev_word(kira_term_ui_t *ui) {
    if (!ui || ui->cursor == 0U) return false;
    size_t old_cur = ui->cursor;
    size_t new_cur = old_cur;
    while (new_cur > 0U && ui->input[new_cur - 1U] == ' ') new_cur--;
    while (new_cur > 0U && ui->input[new_cur - 1U] != ' ') new_cur--;

    reset_history_nav(ui);
    size_t rem = ui->input_len - old_cur;
    memmove(&ui->input[new_cur], &ui->input[old_cur], rem + 1U);
    ui->input_len -= (old_cur - new_cur);
    ui->cursor     = new_cur;
    ui->dirty      = true;
    return true;
}

void kira_term_ui_clear_input(kira_term_ui_t *ui) {
    if (!ui) return;
    reset_history_nav(ui);
    ui->input[0]  = '\0';
    ui->input_len = 0U;
    ui->cursor    = 0U;
    ui->dirty     = true;
}

void kira_term_ui_set_input(kira_term_ui_t *ui, const char *text) {
    if (!ui) return;
    reset_history_nav(ui);
    const char *safe_text = text ? text : "";
    ui->input_len = sanitize_display_text(ui->input, sizeof(ui->input),
                                          safe_text, strlen(safe_text));
    ui->cursor    = ui->input_len;
    ui->dirty     = true;
}

const char *kira_term_ui_get_input(const kira_term_ui_t *ui) {
    if (!ui) return "";
    return ui->input;
}

/* --- Command history ring --- */

bool kira_term_ui_history_push(kira_term_ui_t *ui, const char *cmd) {
    if (!ui || is_blank_str(cmd)) return false;

    /* Avoid consecutive duplicate entries */
    if (ui->history_count > 0U) {
        size_t newest_slot =
            (ui->history_head + ui->history_count - 1U) % KIRA_TERM_UI_MAX_HISTORY;
        if (strcmp(ui->history[newest_slot], cmd) == 0) {
            return false;
        }
    }

    size_t slot;
    if (ui->history_count < KIRA_TERM_UI_MAX_HISTORY) {
        slot = (ui->history_head + ui->history_count) % KIRA_TERM_UI_MAX_HISTORY;
        ui->history_count++;
    } else {
        slot = ui->history_head;
        ui->history_head = (ui->history_head + 1U) % KIRA_TERM_UI_MAX_HISTORY;
    }

    (void)copy_str_bounded(ui->history[slot], sizeof(ui->history[slot]),
                           cmd, KIRA_TERM_UI_MAX_INPUT - 1U);
    return true;
}

bool kira_term_ui_history_up(kira_term_ui_t *ui) {
    if (!ui || ui->history_count == 0U) return false;

    if (ui->history_nav < 0) {
        (void)copy_str_bounded(ui->draft, sizeof(ui->draft),
                               ui->input, KIRA_TERM_UI_MAX_INPUT - 1U);
        ui->has_draft   = true;
        ui->history_nav = (int32_t)(ui->history_count - 1U);
    } else if (ui->history_nav > 0) {
        ui->history_nav--;
    } else {
        return false;
    }

    size_t slot =
        (ui->history_head + (size_t)ui->history_nav) % KIRA_TERM_UI_MAX_HISTORY;
    ui->input_len = copy_str_bounded(ui->input, sizeof(ui->input),
                                     ui->history[slot], KIRA_TERM_UI_MAX_INPUT - 1U);
    ui->cursor    = ui->input_len;
    ui->dirty     = true;
    return true;
}

bool kira_term_ui_history_down(kira_term_ui_t *ui) {
    if (!ui || ui->history_nav < 0) return false;

    if ((size_t)(ui->history_nav + 1) < ui->history_count) {
        ui->history_nav++;
        size_t slot =
            (ui->history_head + (size_t)ui->history_nav) % KIRA_TERM_UI_MAX_HISTORY;
        ui->input_len = copy_str_bounded(ui->input, sizeof(ui->input),
                                         ui->history[slot], KIRA_TERM_UI_MAX_INPUT - 1U);
    } else {
        ui->history_nav = -1;
        if (ui->has_draft) {
            ui->input_len = copy_str_bounded(ui->input, sizeof(ui->input),
                                             ui->draft, KIRA_TERM_UI_MAX_INPUT - 1U);
        } else {
            ui->input[0]  = '\0';
            ui->input_len = 0U;
        }
        ui->has_draft = false;
        ui->draft[0]  = '\0';
    }
    ui->cursor = ui->input_len;
    ui->dirty  = true;
    return true;
}

size_t kira_term_ui_history_count(const kira_term_ui_t *ui) {
    return ui ? ui->history_count : 0U;
}

const char *kira_term_ui_history_get(const kira_term_ui_t *ui, size_t index) {
    if (!ui || index >= ui->history_count) return NULL;
    size_t slot = (ui->history_head + index) % KIRA_TERM_UI_MAX_HISTORY;
    return ui->history[slot];
}

/* --- Submit & built-in command execution --- */

bool kira_term_ui_submit(kira_term_ui_t *ui, char *out_cmd, size_t out_cap) {
    if (!ui) return false;

    /* Format echoed prompt + input safely without format-truncation warnings */
    char echoed[KIRA_TERM_UI_MAX_LINE];
    size_t p_len = ui->prompt_len;
    if (p_len >= sizeof(echoed)) p_len = sizeof(echoed) - 1U;
    memcpy(echoed, ui->prompt, p_len);
    size_t rem = sizeof(echoed) - 1U - p_len;
    size_t i_len = ui->input_len < rem ? ui->input_len : rem;
    memcpy(echoed + p_len, ui->input, i_len);
    echoed[p_len + i_len] = '\0';

    ui->scroll_offset = 0U;
    append_single_line(ui, echoed, p_len + i_len, KIRA_TERM_LINE_PROMPT);

    bool non_empty = !is_blank_str(ui->input);
    if (out_cmd && out_cap > 0U) {
        (void)copy_str_bounded(out_cmd, out_cap, ui->input, ui->input_len);
    }
    if (non_empty) {
        (void)kira_term_ui_history_push(ui, ui->input);
    }

    kira_term_ui_clear_input(ui);
    return non_empty;
}

bool kira_term_ui_exec_builtin(kira_term_ui_t *ui, const char *cmd) {
    if (!ui || is_blank_str(cmd)) return false;

    while (*cmd == ' ' || *cmd == '\t') cmd++;

    if (strcmp(cmd, "clear") == 0) {
        kira_term_ui_clear_scrollback(ui);
        return true;
    }
    if (strcmp(cmd, "version") == 0) {
        kira_term_ui_append_styled_line(
            ui, "KiraTerminal " KIRA_TERM_UI_VERSION " (KiraOS v0.1.0-alpha)",
            KIRA_TERM_LINE_SYSTEM);
        return true;
    }
    if (strcmp(cmd, "help") == 0) {
        kira_term_ui_append_styled_line(
            ui, "Built-in commands: help, clear, history, version, echo, uname, pwd, whoami, status",
            KIRA_TERM_LINE_INFO);
        return true;
    }
    if (strcmp(cmd, "uname") == 0 || strncmp(cmd, "uname ", 6U) == 0) {
        kira_term_ui_append_styled_line(
            ui, "KiraOS v0.1.0-alpha x86_64 KiraTerminal",
            KIRA_TERM_LINE_NORMAL);
        return true;
    }
    if (strcmp(cmd, "pwd") == 0) {
        kira_term_ui_append_styled_line(ui, "/home/kira", KIRA_TERM_LINE_NORMAL);
        return true;
    }
    if (strcmp(cmd, "whoami") == 0) {
        kira_term_ui_append_styled_line(ui, "kira", KIRA_TERM_LINE_NORMAL);
        return true;
    }
    if (strcmp(cmd, "status") == 0) {
        char buf[KIRA_TERM_UI_MAX_LINE];
        (void)kira_term_ui_format_status_bar(ui, buf, sizeof(buf));
        kira_term_ui_append_styled_line(ui, buf, KIRA_TERM_LINE_SUCCESS);
        return true;
    }
    if (strcmp(cmd, "history") == 0) {
        size_t n = kira_term_ui_history_count(ui);
        for (size_t i = 0U; i < n; i++) {
            char line[KIRA_TERM_UI_MAX_LINE];
            const char *entry = kira_term_ui_history_get(ui, i);
            int w = snprintf(line, sizeof(line), "%3zu  %s",
                             i + 1U, entry ? entry : "");
            if (w > 0) {
                size_t len = (size_t)w < sizeof(line) ? (size_t)w : sizeof(line) - 1U;
                append_single_line(ui, line, len, KIRA_TERM_LINE_INFO);
            }
        }
        return true;
    }
    if (strcmp(cmd, "echo") == 0) {
        kira_term_ui_append_styled_line(ui, "", KIRA_TERM_LINE_NORMAL);
        return true;
    }
    if (strncmp(cmd, "echo ", 5U) == 0) {
        kira_term_ui_append_styled_line(ui, cmd + 5U, KIRA_TERM_LINE_NORMAL);
        return true;
    }
    return false;
}

/* --- Scrollback line viewport --- */

void kira_term_ui_append_line(kira_term_ui_t *ui, const char *text) {
    kira_term_ui_append_styled_line(ui, text, KIRA_TERM_LINE_NORMAL);
}

void kira_term_ui_append_styled_line(kira_term_ui_t *ui, const char *text,
                                     kira_term_line_kind_t kind) {
    if (!ui) return;
    if (!text) {
        append_single_line(ui, "", 0U, kind);
        return;
    }

    const char *p = text;
    for (;;) {
        const char *nl = strchr(p, '\n');
        size_t seg_len = nl ? (size_t)(nl - p) : strlen(p);
        while (seg_len > 0U && p[seg_len - 1U] == '\r') {
            seg_len--;
        }
        append_single_line(ui, p, seg_len, kind);
        if (!nl) break;
        p = nl + 1;
    }
}

void kira_term_ui_clear_scrollback(kira_term_ui_t *ui) {
    if (!ui) return;
    ui->scroll_head   = 0U;
    ui->scroll_count  = 0U;
    ui->scroll_offset = 0U;
    ui->dirty         = true;
}

size_t kira_term_ui_scroll_max_offset(const kira_term_ui_t *ui) {
    if (!ui) return 0U;
    size_t out_rows = output_row_count(ui);
    if (ui->scroll_count <= out_rows) return 0U;
    return ui->scroll_count - out_rows;
}

size_t kira_term_ui_scroll_up(kira_term_ui_t *ui, size_t lines) {
    if (!ui) return 0U;
    size_t max_off = kira_term_ui_scroll_max_offset(ui);
    size_t prev    = ui->scroll_offset;
    if (lines >= max_off || ui->scroll_offset + lines > max_off) {
        ui->scroll_offset = max_off;
    } else {
        ui->scroll_offset += lines;
    }
    if (ui->scroll_offset != prev) ui->dirty = true;
    return ui->scroll_offset;
}

size_t kira_term_ui_scroll_down(kira_term_ui_t *ui, size_t lines) {
    if (!ui) return 0U;
    size_t prev = ui->scroll_offset;
    if (lines >= ui->scroll_offset) {
        ui->scroll_offset = 0U;
    } else {
        ui->scroll_offset -= lines;
    }
    if (ui->scroll_offset != prev) ui->dirty = true;
    return ui->scroll_offset;
}

void kira_term_ui_scroll_to_top(kira_term_ui_t *ui) {
    if (!ui) return;
    size_t max_off = kira_term_ui_scroll_max_offset(ui);
    if (ui->scroll_offset != max_off) {
        ui->scroll_offset = max_off;
        ui->dirty         = true;
    }
}

void kira_term_ui_scroll_to_bottom(kira_term_ui_t *ui) {
    if (!ui) return;
    if (ui->scroll_offset != 0U) {
        ui->scroll_offset = 0U;
        ui->dirty         = true;
    }
}

size_t kira_term_ui_scroll_offset(const kira_term_ui_t *ui) {
    return ui ? ui->scroll_offset : 0U;
}

size_t kira_term_ui_scrollback_count(const kira_term_ui_t *ui) {
    return ui ? ui->scroll_count : 0U;
}

/* --- Built-in command tab-completion --- */

size_t kira_term_ui_tab_complete(kira_term_ui_t *ui,
                                 const char **out_matches,
                                 size_t max_matches) {
    if (!ui) return 0U;

    size_t start = 0U;
    while (start < ui->cursor && ui->input[start] == ' ') start++;

    /* Only complete when cursor is inside/at the end of the leading command token */
    for (size_t i = start; i < ui->cursor; i++) {
        if (ui->input[i] == ' ') return 0U;
    }

    const char *prefix     = ui->input + start;
    size_t      prefix_len = ui->cursor - start;

    size_t      match_count = 0U;
    const char *first_match = NULL;
    size_t      lcp_len     = 0U;

    for (size_t i = 0U; i < ui->command_count; i++) {
        const char *cand = ui->commands[i];
        if (strncmp(cand, prefix, prefix_len) == 0) {
            if (out_matches && match_count < max_matches) {
                out_matches[match_count] = cand;
            }
            if (match_count == 0U) {
                first_match = cand;
                lcp_len     = strlen(cand);
            } else {
                size_t k = prefix_len;
                while (k < lcp_len && cand[k] != '\0' && cand[k] == first_match[k]) {
                    k++;
                }
                lcp_len = k;
            }
            match_count++;
        }
    }

    if (match_count == 0U || !first_match) return 0U;

    if (match_count == 1U) {
        size_t tok_end = ui->cursor;
        while (tok_end < ui->input_len && ui->input[tok_end] != ' ') tok_end++;

        size_t match_len  = strlen(first_match);
        bool   add_space  = (tok_end >= ui->input_len || ui->input[tok_end] != ' ');
        size_t repl_len   = match_len + (add_space ? 1U : 0U);
        size_t tail_len   = ui->input_len - tok_end;
        size_t new_len    = start + repl_len + tail_len;

        if (new_len < KIRA_TERM_UI_MAX_INPUT) {
            reset_history_nav(ui);
            memmove(&ui->input[start + repl_len], &ui->input[tok_end], tail_len + 1U);
            memcpy(&ui->input[start], first_match, match_len);
            if (add_space) {
                ui->input[start + match_len] = ' ';
            }
            ui->input_len = new_len;
            ui->cursor    = start + repl_len;
            ui->dirty     = true;
        }
    } else if (lcp_len > prefix_len) {
        size_t add_len  = lcp_len - prefix_len;
        size_t tail_len = ui->input_len - ui->cursor;
        size_t new_len  = ui->input_len + add_len;

        if (new_len < KIRA_TERM_UI_MAX_INPUT) {
            reset_history_nav(ui);
            memmove(&ui->input[ui->cursor + add_len], &ui->input[ui->cursor],
                    tail_len + 1U);
            memcpy(&ui->input[start], first_match, lcp_len);
            ui->input_len = new_len;
            ui->cursor    = start + lcp_len;
            ui->dirty     = true;
        }
    }

    return match_count;
}

/* --- High-level key event dispatcher --- */

bool kira_term_ui_handle_key(kira_term_ui_t *ui, kira_term_key_t key, char ch,
                             char *out_submitted, size_t out_cap) {
    if (!ui) return false;
    if (out_submitted && out_cap > 0U) out_submitted[0] = '\0';

    switch (key) {
        case KIRA_TERM_KEY_CHAR:
            (void)kira_term_ui_insert_char(ui, ch);
            return false;
        case KIRA_TERM_KEY_BACKSPACE:
            (void)kira_term_ui_backspace(ui);
            return false;
        case KIRA_TERM_KEY_DELETE:
            (void)kira_term_ui_delete_char(ui);
            return false;
        case KIRA_TERM_KEY_LEFT:
            (void)kira_term_ui_cursor_left(ui);
            return false;
        case KIRA_TERM_KEY_RIGHT:
            (void)kira_term_ui_cursor_right(ui);
            return false;
        case KIRA_TERM_KEY_HOME:
            kira_term_ui_cursor_home(ui);
            return false;
        case KIRA_TERM_KEY_END:
            kira_term_ui_cursor_end(ui);
            return false;
        case KIRA_TERM_KEY_UP:
            (void)kira_term_ui_history_up(ui);
            return false;
        case KIRA_TERM_KEY_DOWN:
            (void)kira_term_ui_history_down(ui);
            return false;
        case KIRA_TERM_KEY_TAB:
            (void)kira_term_ui_tab_complete(ui, NULL, 0U);
            return false;
        case KIRA_TERM_KEY_PAGE_UP: {
            size_t page = output_row_count(ui);
            (void)kira_term_ui_scroll_up(ui, page > 1U ? page - 1U : 1U);
            return false;
        }
        case KIRA_TERM_KEY_PAGE_DOWN: {
            size_t page = output_row_count(ui);
            (void)kira_term_ui_scroll_down(ui, page > 1U ? page - 1U : 1U);
            return false;
        }
        case KIRA_TERM_KEY_CTRL_C: {
            char canceled[KIRA_TERM_UI_MAX_LINE];
            size_t p_len = ui->prompt_len < (sizeof(canceled) - 3U)
                               ? ui->prompt_len
                               : (sizeof(canceled) - 3U);
            memcpy(canceled, ui->prompt, p_len);
            size_t rem   = sizeof(canceled) - 3U - p_len;
            size_t i_len = ui->input_len < rem ? ui->input_len : rem;
            memcpy(canceled + p_len, ui->input, i_len);
            canceled[p_len + i_len]     = '^';
            canceled[p_len + i_len + 1] = 'C';
            canceled[p_len + i_len + 2] = '\0';
            ui->scroll_offset = 0U;
            append_single_line(ui, canceled, p_len + i_len + 2U, KIRA_TERM_LINE_WARN);
            kira_term_ui_clear_input(ui);
            return false;
        }
        case KIRA_TERM_KEY_CTRL_L:
            kira_term_ui_clear_scrollback(ui);
            return false;
        case KIRA_TERM_KEY_CTRL_U:
            kira_term_ui_kill_to_start(ui);
            return false;
        case KIRA_TERM_KEY_CTRL_K:
            kira_term_ui_kill_to_end(ui);
            return false;
        case KIRA_TERM_KEY_CTRL_W:
            (void)kira_term_ui_delete_prev_word(ui);
            return false;
        case KIRA_TERM_KEY_ENTER:
            return kira_term_ui_submit(ui, out_submitted, out_cap);
        case KIRA_TERM_KEY_NONE:
        default:
            return false;
    }
}

/* --- Formatted visible-rows accessor for compositor rendering --- */

size_t kira_term_ui_get_visible_rows(const kira_term_ui_t *ui,
                                     kira_term_ui_render_row_t *out_rows,
                                     size_t max_rows) {
    if (!ui || !out_rows || max_rows == 0U) return 0U;

    size_t total_rows = (size_t)ui->viewport_rows;
    size_t out_rows_n = output_row_count(ui);
    size_t cols       = (size_t)ui->viewport_cols;
    if (cols >= KIRA_TERM_UI_MAX_LINE) cols = KIRA_TERM_UI_MAX_LINE - 1U;

    size_t emit = max_rows < total_rows ? max_rows : total_rows;

    size_t max_off = kira_term_ui_scroll_max_offset(ui);
    size_t eff_off = ui->scroll_offset <= max_off ? ui->scroll_offset : max_off;
    size_t end_idx = ui->scroll_count - eff_off;
    size_t start_idx = (end_idx > out_rows_n) ? (end_idx - out_rows_n) : 0U;
    size_t avail     = end_idx - start_idx;

    for (size_t r = 0U; r < emit; r++) {
        kira_term_ui_render_row_t *dst = &out_rows[r];
        memset(dst, 0, sizeof(*dst));

        if (r < out_rows_n) {
            dst->bg_argb      = KIRA_TERM_COLOR_BG;
            dst->is_input_row = false;
            dst->has_cursor   = false;
            dst->cursor_col   = 0U;

            if (r < avail) {
                size_t logical = start_idx + r;
                size_t slot    = (ui->scroll_head + logical) % KIRA_TERM_UI_MAX_SCROLLBACK;
                const kira_term_scroll_line_t *src = &ui->scrollback[slot];
                size_t cap = cols + 1U < sizeof(dst->text) ? cols + 1U : sizeof(dst->text);
                (void)sanitize_display_text(dst->text, cap, src->text, strlen(src->text));
                dst->fg_argb = src->fg_argb;
                dst->kind    = src->kind;
            } else {
                dst->text[0] = '\0';
                dst->fg_argb = KIRA_TERM_COLOR_FG_NORMAL;
                dst->kind    = KIRA_TERM_LINE_NORMAL;
            }
        } else {
            /* Active command-line input row with horizontal cursor panning */
            char combined[KIRA_TERM_UI_MAX_PROMPT + KIRA_TERM_UI_MAX_INPUT];
            size_t full_len = ui->prompt_len + ui->input_len;
            memcpy(combined, ui->prompt, ui->prompt_len);
            memcpy(combined + ui->prompt_len, ui->input, ui->input_len);
            combined[full_len] = '\0';

            size_t full_cur = ui->prompt_len + ui->cursor;
            size_t pan      = 0U;
            if (cols > 0U && full_cur >= cols) {
                pan = full_cur - cols + 1U;
            }

            size_t slice_len = (pan < full_len) ? (full_len - pan) : 0U;
            if (slice_len > cols) slice_len = cols;
            if (slice_len > 0U) {
                memcpy(dst->text, combined + pan, slice_len);
            }
            dst->text[slice_len] = '\0';
            dst->fg_argb         = KIRA_TERM_COLOR_FG_PROMPT;
            dst->bg_argb         = KIRA_TERM_COLOR_INPUT_BG;
            dst->kind            = KIRA_TERM_LINE_PROMPT;
            dst->is_input_row    = true;
            dst->has_cursor      = ui->cursor_visible;
            dst->cursor_col      = (uint16_t)(full_cur - pan);
        }
    }

    return emit;
}

size_t kira_term_ui_get_visible_row_text(const kira_term_ui_t *ui,
                                         size_t row_idx,
                                         char *out_buf,
                                         size_t out_cap) {
    if (!ui || !out_buf || out_cap == 0U || row_idx >= (size_t)ui->viewport_rows) {
        if (out_buf && out_cap > 0U) out_buf[0] = '\0';
        return 0U;
    }

    kira_term_ui_render_row_t rows[KIRA_TERM_UI_MAX_ROWS];
    size_t n = kira_term_ui_get_visible_rows(ui, rows, (size_t)ui->viewport_rows);
    if (row_idx >= n) {
        out_buf[0] = '\0';
        return 0U;
    }
    return copy_str_bounded(out_buf, out_cap, rows[row_idx].text,
                            KIRA_TERM_UI_MAX_LINE - 1U);
}

size_t kira_term_ui_format_status_bar(const kira_term_ui_t *ui,
                                      char *out_buf,
                                      size_t out_cap) {
    if (!ui || !out_buf || out_cap == 0U) return 0U;
    int w;
    if (ui->scroll_offset > 0U) {
        w = snprintf(out_buf, out_cap,
                     "KiraTerminal v%s | %ux%u | %zu lines | SCROLL +%zu",
                     KIRA_TERM_UI_VERSION,
                     (unsigned)ui->viewport_cols,
                     (unsigned)ui->viewport_rows,
                     ui->scroll_count,
                     ui->scroll_offset);
    } else {
        w = snprintf(out_buf, out_cap,
                     "KiraTerminal v%s | %ux%u | %zu lines | LIVE",
                     KIRA_TERM_UI_VERSION,
                     (unsigned)ui->viewport_cols,
                     (unsigned)ui->viewport_rows,
                     ui->scroll_count);
    }
    if (w < 0) {
        out_buf[0] = '\0';
        return 0U;
    }
    return (size_t)w < out_cap ? (size_t)w : (out_cap - 1U);
}

bool kira_term_ui_consume_dirty(kira_term_ui_t *ui) {
    if (!ui) return false;
    bool was = ui->dirty;
    ui->dirty = false;
    return was;
}
