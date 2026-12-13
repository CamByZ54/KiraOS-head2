#include "kira_term_ui.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define ASSERT_TRUE(cond)                                                          \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, #cond);      \
            return 0;                                                              \
        }                                                                          \
    } while (0)

#define ASSERT_EQ_INT(a, b)                                                        \
    do {                                                                           \
        long long _va = (long long)(a);                                            \
        long long _vb = (long long)(b);                                            \
        if (_va != _vb) {                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s (%lld) != %s (%lld)\n",              \
                    __func__, __LINE__, #a, _va, #b, _vb);                         \
            return 0;                                                              \
        }                                                                          \
    } while (0)

#define ASSERT_STREQ(a, b)                                                         \
    do {                                                                           \
        const char *_sa = (a);                                                     \
        const char *_sb = (b);                                                     \
        if (!_sa || !_sb || strcmp(_sa, _sb) != 0) {                               \
            fprintf(stderr, "FAIL [%s:%d]: \"%s\" != \"%s\"\n",                    \
                    __func__, __LINE__, _sa ? _sa : "(null)", _sb ? _sb : "(null)");\
            return 0;                                                              \
        }                                                                          \
    } while (0)

#define RUN_TEST(fn)                                                               \
    do {                                                                           \
        g_tests_run++;                                                             \
        if (fn()) {                                                                \
            g_tests_passed++;                                                      \
            printf("  [PASS] %s\n", #fn);                                          \
        } else {                                                                   \
            printf("  [FAIL] %s\n", #fn);                                          \
        }                                                                          \
    } while (0)

static int test_init_resize_and_bounds(void) {
    kira_term_ui_t ui;
    kira_term_ui_init(&ui, 0U, 0U);
    ASSERT_EQ_INT(ui.viewport_cols, KIRA_TERM_UI_DEFAULT_COLS);
    ASSERT_EQ_INT(ui.viewport_rows, KIRA_TERM_UI_DEFAULT_ROWS);
    ASSERT_STREQ(ui.prompt, "kira@os:~$ ");
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "");
    ASSERT_TRUE(ui.cursor_visible);
    ASSERT_TRUE(ui.command_count >= 20U);
    ASSERT_TRUE(kira_term_ui_consume_dirty(&ui));
    ASSERT_TRUE(!kira_term_ui_consume_dirty(&ui));

    /* Clamp min and max dimensions */
    kira_term_ui_resize(&ui, 4U, 1U);
    ASSERT_EQ_INT(ui.viewport_cols, KIRA_TERM_UI_MIN_COLS);
    ASSERT_EQ_INT(ui.viewport_rows, KIRA_TERM_UI_MIN_ROWS);

    kira_term_ui_resize(&ui, 500U, 200U);
    ASSERT_EQ_INT(ui.viewport_cols, KIRA_TERM_UI_MAX_COLS);
    ASSERT_EQ_INT(ui.viewport_rows, KIRA_TERM_UI_MAX_ROWS);

    /* Custom prompt & NULL safety */
    kira_term_ui_set_prompt(&ui, "root# ");
    ASSERT_STREQ(ui.prompt, "root# ");
    ASSERT_EQ_INT(kira_term_ui_scrollback_count(NULL), 0);
    ASSERT_EQ_INT(kira_term_ui_history_count(NULL), 0);
    ASSERT_TRUE(kira_term_ui_history_get(NULL, 0U) == NULL);
    ASSERT_EQ_INT(kira_term_ui_get_visible_rows(NULL, NULL, 0U), 0);
    return 1;
}

static int test_command_line_editing(void) {
    kira_term_ui_t ui;
    kira_term_ui_init(&ui, 80U, 20U);

    ASSERT_TRUE(kira_term_ui_insert_str(&ui, "echo world"));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "echo world");
    ASSERT_EQ_INT(ui.cursor, 10);

    /* Reject control characters */
    ASSERT_TRUE(!kira_term_ui_insert_char(&ui, '\n'));
    ASSERT_TRUE(!kira_term_ui_insert_char(&ui, '\x1B'));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "echo world");

    /* Word-left and mid-line insertion */
    ASSERT_TRUE(kira_term_ui_cursor_word_left(&ui));
    ASSERT_EQ_INT(ui.cursor, 5);
    ASSERT_TRUE(kira_term_ui_insert_str(&ui, "hello "));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "echo hello world");
    ASSERT_EQ_INT(ui.cursor, 11);

    /* Backspace and Delete */
    ASSERT_TRUE(kira_term_ui_backspace(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "echo helloworld");
    ASSERT_TRUE(kira_term_ui_insert_char(&ui, ' '));
    ASSERT_TRUE(kira_term_ui_delete_char(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "echo hello orld");
    ASSERT_TRUE(kira_term_ui_insert_char(&ui, 'w'));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "echo hello world");

    /* Home, End, Right, Left */
    kira_term_ui_cursor_home(&ui);
    ASSERT_EQ_INT(ui.cursor, 0);
    ASSERT_TRUE(!kira_term_ui_cursor_left(&ui));
    ASSERT_TRUE(kira_term_ui_cursor_word_right(&ui));
    ASSERT_EQ_INT(ui.cursor, 5);

    /* Kill to start (Ctrl+U) */
    kira_term_ui_kill_to_start(&ui);
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "hello world");
    ASSERT_EQ_INT(ui.cursor, 0);

    /* Move to end, delete previous word (Ctrl+W) */
    kira_term_ui_cursor_end(&ui);
    ASSERT_EQ_INT(ui.cursor, 11);
    ASSERT_TRUE(!kira_term_ui_cursor_right(&ui));
    ASSERT_TRUE(kira_term_ui_delete_prev_word(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "hello ");

    /* Kill to end (Ctrl+K) */
    kira_term_ui_set_input(&ui, "alpha beta gamma");
    kira_term_ui_cursor_home(&ui);
    ASSERT_TRUE(kira_term_ui_cursor_word_right(&ui));
    kira_term_ui_kill_to_end(&ui);
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "alpha ");

    /* Capacity limit enforcement */
    kira_term_ui_clear_input(&ui);
    for (size_t i = 0U; i < KIRA_TERM_UI_MAX_INPUT - 1U; i++) {
        ASSERT_TRUE(kira_term_ui_insert_char(&ui, 'a'));
    }
    ASSERT_EQ_INT(ui.input_len, KIRA_TERM_UI_MAX_INPUT - 1U);
    ASSERT_TRUE(!kira_term_ui_insert_char(&ui, 'b'));
    return 1;
}

static int test_history_ring_and_recall(void) {
    kira_term_ui_t ui;
    kira_term_ui_init(&ui, 80U, 20U);

    /* Empty history navigation returns false */
    ASSERT_TRUE(!kira_term_ui_history_up(&ui));
    ASSERT_TRUE(!kira_term_ui_history_down(&ui));

    /* Blank and consecutive duplicates are skipped */
    ASSERT_TRUE(!kira_term_ui_history_push(&ui, ""));
    ASSERT_TRUE(!kira_term_ui_history_push(&ui, "   \t  "));
    ASSERT_TRUE(kira_term_ui_history_push(&ui, "ls -la"));
    ASSERT_TRUE(!kira_term_ui_history_push(&ui, "ls -la"));
    ASSERT_TRUE(kira_term_ui_history_push(&ui, "uname -a"));
    ASSERT_TRUE(kira_term_ui_history_push(&ui, "status"));
    ASSERT_EQ_INT(kira_term_ui_history_count(&ui), 3);

    /* Save unsent draft on Up, walk to oldest, clamp, walk Down to restore draft */
    kira_term_ui_set_input(&ui, "partial cmd");
    ASSERT_TRUE(kira_term_ui_history_up(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "status");
    ASSERT_TRUE(kira_term_ui_history_up(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "uname -a");
    ASSERT_TRUE(kira_term_ui_history_up(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "ls -la");
    ASSERT_TRUE(!kira_term_ui_history_up(&ui)); /* Clamped at oldest */

    ASSERT_TRUE(kira_term_ui_history_down(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "uname -a");
    ASSERT_TRUE(kira_term_ui_history_down(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "status");
    ASSERT_TRUE(kira_term_ui_history_down(&ui));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "partial cmd");
    ASSERT_TRUE(!kira_term_ui_history_down(&ui));

    /* Ring wrap-around past KIRA_TERM_UI_MAX_HISTORY (64) */
    kira_term_ui_reset(&ui);
    for (unsigned i = 0U; i < 80U; i++) {
        char cmd[32];
        snprintf(cmd, sizeof(cmd), "cmd_%u", i);
        ASSERT_TRUE(kira_term_ui_history_push(&ui, cmd));
    }
    ASSERT_EQ_INT(kira_term_ui_history_count(&ui), KIRA_TERM_UI_MAX_HISTORY);
    ASSERT_STREQ(kira_term_ui_history_get(&ui, 0U), "cmd_16");
    ASSERT_STREQ(kira_term_ui_history_get(&ui, KIRA_TERM_UI_MAX_HISTORY - 1U), "cmd_79");
    ASSERT_TRUE(kira_term_ui_history_get(&ui, KIRA_TERM_UI_MAX_HISTORY) == NULL);
    return 1;
}

static int test_scrollback_viewport_and_scrolling(void) {
    kira_term_ui_t ui;
    kira_term_ui_init(&ui, 40U, 6U); /* 5 output rows + 1 input row */

    /* Multi-line append with CRLF */
    kira_term_ui_append_line(&ui, "line0\r\nline1\nline2");
    ASSERT_EQ_INT(kira_term_ui_scrollback_count(&ui), 3);
    ASSERT_EQ_INT(kira_term_ui_scroll_max_offset(&ui), 0);

    for (unsigned i = 3U; i < 12U; i++) {
        char buf[32];
        snprintf(buf, sizeof(buf), "line%u", i);
        kira_term_ui_append_line(&ui, buf);
    }
    ASSERT_EQ_INT(kira_term_ui_scrollback_count(&ui), 12);
    ASSERT_EQ_INT(kira_term_ui_scroll_max_offset(&ui), 7); /* 12 - 5 */
    ASSERT_EQ_INT(kira_term_ui_scroll_offset(&ui), 0);

    /* Scroll up and down with clamping */
    ASSERT_EQ_INT(kira_term_ui_scroll_up(&ui, 3U), 3);
    char row_text[64];
    kira_term_ui_get_visible_row_text(&ui, 0U, row_text, sizeof(row_text));
    ASSERT_STREQ(row_text, "line4");
    kira_term_ui_get_visible_row_text(&ui, 4U, row_text, sizeof(row_text));
    ASSERT_STREQ(row_text, "line8");

    /* Appending while scrolled up preserves viewport position */
    kira_term_ui_append_line(&ui, "line12");
    ASSERT_EQ_INT(kira_term_ui_scroll_offset(&ui), 4);
    kira_term_ui_get_visible_row_text(&ui, 0U, row_text, sizeof(row_text));
    ASSERT_STREQ(row_text, "line4");

    /* Scroll to top and bottom */
    kira_term_ui_scroll_to_top(&ui);
    ASSERT_EQ_INT(kira_term_ui_scroll_offset(&ui), 8);
    kira_term_ui_get_visible_row_text(&ui, 0U, row_text, sizeof(row_text));
    ASSERT_STREQ(row_text, "line0");

    ASSERT_EQ_INT(kira_term_ui_scroll_down(&ui, 100U), 0);
    kira_term_ui_get_visible_row_text(&ui, 4U, row_text, sizeof(row_text));
    ASSERT_STREQ(row_text, "line12");

    /* Scrollback ring wrap-around past KIRA_TERM_UI_MAX_SCROLLBACK (256) */
    kira_term_ui_clear_scrollback(&ui);
    for (unsigned i = 0U; i < 300U; i++) {
        char buf[32];
        snprintf(buf, sizeof(buf), "row_%u", i);
        kira_term_ui_append_line(&ui, buf);
    }
    ASSERT_EQ_INT(kira_term_ui_scrollback_count(&ui), KIRA_TERM_UI_MAX_SCROLLBACK);
    kira_term_ui_scroll_to_top(&ui);
    kira_term_ui_get_visible_row_text(&ui, 0U, row_text, sizeof(row_text));
    ASSERT_STREQ(row_text, "row_44");
    kira_term_ui_scroll_to_bottom(&ui);
    kira_term_ui_get_visible_row_text(&ui, 4U, row_text, sizeof(row_text));
    ASSERT_STREQ(row_text, "row_299");
    return 1;
}

static int test_tab_completion(void) {
    kira_term_ui_t ui;
    const char *matches[16];
    kira_term_ui_init(&ui, 80U, 20U);

    /* Unique match expands + trailing space */
    kira_term_ui_set_input(&ui, "ver");
    size_t n = kira_term_ui_tab_complete(&ui, matches, 16U);
    ASSERT_EQ_INT(n, 1);
    ASSERT_STREQ(matches[0], "version");
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "version ");
    ASSERT_EQ_INT(ui.cursor, 8);

    /* Register custom commands sharing a longer common prefix */
    ASSERT_TRUE(kira_term_ui_register_command(&ui, "kira-compositor"));
    ASSERT_TRUE(kira_term_ui_register_command(&ui, "kira-control"));
    ASSERT_TRUE(!kira_term_ui_register_command(&ui, "kira-control")); /* Duplicate */
    ASSERT_TRUE(!kira_term_ui_register_command(&ui, "bad cmd"));      /* Space invalid */

    /* Multi-match expands to longest common prefix "kira-co" */
    kira_term_ui_set_input(&ui, "ki");
    n = kira_term_ui_tab_complete(&ui, matches, 16U);
    ASSERT_EQ_INT(n, 3); /* kill, kira-compositor, kira-control */
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "ki");

    kira_term_ui_set_input(&ui, "kir");
    n = kira_term_ui_tab_complete(&ui, matches, 16U);
    ASSERT_EQ_INT(n, 2);
    ASSERT_STREQ(matches[0], "kira-compositor");
    ASSERT_STREQ(matches[1], "kira-control");
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "kira-co");
    ASSERT_EQ_INT(ui.cursor, 7);

    /* Disambiguate and finish */
    ASSERT_TRUE(kira_term_ui_insert_char(&ui, 'n'));
    n = kira_term_ui_tab_complete(&ui, matches, 16U);
    ASSERT_EQ_INT(n, 1);
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "kira-control ");

    /* No match leaves input untouched */
    kira_term_ui_set_input(&ui, "zzz");
    ASSERT_EQ_INT(kira_term_ui_tab_complete(&ui, matches, 16U), 0);
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "zzz");

    /* Cursor in argument position does not alter command */
    kira_term_ui_set_input(&ui, "echo ver");
    ASSERT_EQ_INT(kira_term_ui_tab_complete(&ui, matches, 16U), 0);
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "echo ver");
    return 1;
}

static int test_visible_rows_and_compositor_rendering(void) {
    kira_term_ui_t ui;
    kira_term_ui_render_row_t rows[8];
    char status[128];

    kira_term_ui_init(&ui, 20U, 5U); /* 20 cols, 4 output rows + 1 input row */
    kira_term_ui_set_prompt(&ui, "$ ");

    kira_term_ui_append_styled_line(&ui, "System booted cleanly with long text",
                                    KIRA_TERM_LINE_SUCCESS);
    kira_term_ui_append_styled_line(&ui, "Warning: low battery",
                                    KIRA_TERM_LINE_WARN);
    kira_term_ui_set_input(&ui, "echo 12345");

    size_t n = kira_term_ui_get_visible_rows(&ui, rows, 8U);
    ASSERT_EQ_INT(n, 5);

    /* Row 0 clipped to 20 cols, preserves semantic color */
    ASSERT_STREQ(rows[0].text, "System booted cleanl");
    ASSERT_EQ_INT(rows[0].fg_argb, KIRA_TERM_COLOR_FG_SUCCESS);
    ASSERT_TRUE(!rows[0].is_input_row);

    /* Row 1 styled warning */
    ASSERT_STREQ(rows[1].text, "Warning: low battery");
    ASSERT_EQ_INT(rows[1].fg_argb, KIRA_TERM_COLOR_FG_WARN);

    /* Rows 2..3 empty */
    ASSERT_STREQ(rows[2].text, "");
    ASSERT_STREQ(rows[3].text, "");

    /* Row 4 active input row */
    ASSERT_TRUE(rows[4].is_input_row);
    ASSERT_TRUE(rows[4].has_cursor);
    ASSERT_STREQ(rows[4].text, "$ echo 12345");
    ASSERT_EQ_INT(rows[4].cursor_col, 12);
    ASSERT_EQ_INT(rows[4].bg_argb, KIRA_TERM_COLOR_INPUT_BG);

    /* Horizontal panning when input exceeds 20 cols */
    kira_term_ui_set_input(&ui, "0123456789abcdefghijklmno");
    n = kira_term_ui_get_visible_rows(&ui, rows, 8U);
    ASSERT_EQ_INT(n, 5);
    ASSERT_EQ_INT(rows[4].cursor_col, 19);
    ASSERT_EQ_INT(strlen(rows[4].text), 19);

    /* Status bar LIVE vs SCROLL */
    kira_term_ui_format_status_bar(&ui, status, sizeof(status));
    ASSERT_TRUE(strstr(status, "LIVE") != NULL);
    for (int i = 0; i < 6; i++) kira_term_ui_append_line(&ui, "extra");
    kira_term_ui_scroll_up(&ui, 2U);
    kira_term_ui_format_status_bar(&ui, status, sizeof(status));
    ASSERT_TRUE(strstr(status, "SCROLL +2") != NULL);
    return 1;
}

static int test_submit_builtins_and_key_dispatch(void) {
    kira_term_ui_t ui;
    char submitted[KIRA_TERM_UI_MAX_INPUT];
    char row_text[KIRA_TERM_UI_MAX_LINE];

    kira_term_ui_init(&ui, 80U, 10U);

    /* Type "ver", hit Tab -> "version ", hit Backspace -> "version", hit Enter */
    const char *keys = "ver";
    for (size_t i = 0U; keys[i] != '\0'; i++) {
        ASSERT_TRUE(!kira_term_ui_handle_key(&ui, KIRA_TERM_KEY_CHAR, keys[i],
                                             submitted, sizeof(submitted)));
    }
    ASSERT_TRUE(!kira_term_ui_handle_key(&ui, KIRA_TERM_KEY_TAB, 0,
                                         submitted, sizeof(submitted)));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "version ");
    ASSERT_TRUE(!kira_term_ui_handle_key(&ui, KIRA_TERM_KEY_BACKSPACE, 0,
                                         submitted, sizeof(submitted)));
    ASSERT_TRUE(kira_term_ui_handle_key(&ui, KIRA_TERM_KEY_ENTER, 0,
                                        submitted, sizeof(submitted)));
    ASSERT_STREQ(submitted, "version");
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "");
    ASSERT_EQ_INT(kira_term_ui_history_count(&ui), 1);

    /* Execute built-ins */
    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, submitted));
    ASSERT_EQ_INT(kira_term_ui_scrollback_count(&ui), 2);
    kira_term_ui_get_visible_row_text(&ui, 1U, row_text, sizeof(row_text));
    ASSERT_TRUE(strstr(row_text, "v0.1.0-alpha") != NULL);
    ASSERT_TRUE(strstr(row_text, "Aurora") == NULL);

    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "echo Hello KiraOS"));
    kira_term_ui_get_visible_row_text(&ui, 2U, row_text, sizeof(row_text));
    ASSERT_STREQ(row_text, "Hello KiraOS");

    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "pwd"));
    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "whoami"));
    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "uname"));
    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "help"));
    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "status"));
    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "history"));
    ASSERT_TRUE(!kira_term_ui_exec_builtin(&ui, "nonexistent_cmd"));

    /* Ctrl+C appends canceled prompt and clears input */
    kira_term_ui_set_input(&ui, "sleep 999");
    ASSERT_TRUE(!kira_term_ui_handle_key(&ui, KIRA_TERM_KEY_CTRL_C, 0,
                                         submitted, sizeof(submitted)));
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "");

    /* Ctrl+L clears scrollback */
    ASSERT_TRUE(!kira_term_ui_handle_key(&ui, KIRA_TERM_KEY_CTRL_L, 0,
                                         submitted, sizeof(submitted)));
    ASSERT_EQ_INT(kira_term_ui_scrollback_count(&ui), 0);

    /* PageUp / PageDown via handle_key */
    for (int i = 0; i < 20; i++) kira_term_ui_append_line(&ui, "log entry");
    ASSERT_TRUE(!kira_term_ui_handle_key(&ui, KIRA_TERM_KEY_PAGE_UP, 0, NULL, 0U));
    ASSERT_TRUE(kira_term_ui_scroll_offset(&ui) > 0U);
    ASSERT_TRUE(!kira_term_ui_handle_key(&ui, KIRA_TERM_KEY_PAGE_DOWN, 0, NULL, 0U));
    ASSERT_EQ_INT(kira_term_ui_scroll_offset(&ui), 0);

    /* Reset clears history and scrollback while keeping prompt & commands */
    kira_term_ui_reset(&ui);
    ASSERT_EQ_INT(kira_term_ui_scrollback_count(&ui), 0);
    ASSERT_EQ_INT(kira_term_ui_history_count(&ui), 0);
    ASSERT_TRUE(ui.command_count >= 20U);
    return 1;
}

static int test_version_hygiene_and_control_stripping(void) {
    kira_term_ui_t ui;
    kira_term_ui_render_row_t rows[8];
    char row_text[KIRA_TERM_UI_MAX_LINE];

    kira_term_ui_init(&ui, 80U, 8U);

    /* Version and uname built-ins must report v0.1.0-alpha and never stale Aurora strings */
    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "version"));
    kira_term_ui_get_visible_row_text(&ui, 0U, row_text, sizeof(row_text));
    ASSERT_TRUE(strstr(row_text, "v0.1.0-alpha") != NULL);
    ASSERT_TRUE(strstr(row_text, "Aurora") == NULL);

    ASSERT_TRUE(kira_term_ui_exec_builtin(&ui, "uname"));
    kira_term_ui_get_visible_row_text(&ui, 1U, row_text, sizeof(row_text));
    ASSERT_TRUE(strstr(row_text, "v0.1.0-alpha") != NULL);
    ASSERT_TRUE(strstr(row_text, "aurora") == NULL);

    /* C0/ESC/DEL control bytes must be stripped on displayed scrollback, prompt, and input paths */
    kira_term_ui_append_line(&ui, "SAFE\x1B[31m\x07\x01\x7F" "DATA");
    kira_term_ui_set_prompt(&ui, "\x1B$ \x07");
    kira_term_ui_set_input(&ui, "echo\x1B\x07 ok\x7F");

    ASSERT_STREQ(ui.prompt, "$ ");
    ASSERT_STREQ(kira_term_ui_get_input(&ui), "echo ok");

    size_t n = kira_term_ui_get_visible_rows(&ui, rows, 8U);
    ASSERT_EQ_INT(n, 8);
    ASSERT_STREQ(rows[2].text, "SAFE[31mDATA");
    ASSERT_STREQ(rows[7].text, "$ echo ok");

    for (size_t r = 0U; r < n; r++) {
        for (size_t i = 0U; rows[r].text[i] != '\0'; i++) {
            unsigned char uc = (unsigned char)rows[r].text[i];
            ASSERT_TRUE(uc >= 0x20U && uc != 0x7FU);
        }
    }
    return 1;
}

int main(void) {
    printf("=== KiraOS v0.1.0-alpha KiraTerminal Session & History Widget Tests ===\n");
    RUN_TEST(test_init_resize_and_bounds);
    RUN_TEST(test_command_line_editing);
    RUN_TEST(test_history_ring_and_recall);
    RUN_TEST(test_scrollback_viewport_and_scrolling);
    RUN_TEST(test_tab_completion);
    RUN_TEST(test_visible_rows_and_compositor_rendering);
    RUN_TEST(test_submit_builtins_and_key_dispatch);
    RUN_TEST(test_version_hygiene_and_control_stripping);

    printf("Result: %d/%d tests passed.\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
