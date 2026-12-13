#include "kira_vt.h"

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

static int test_init_and_bounds(void) {
    kira_vt_t vt;
    kira_vt_init(&vt, 0U, 0U);
    ASSERT_EQ_INT(vt.cols, KIRA_VT_DEFAULT_COLS);
    ASSERT_EQ_INT(vt.rows, KIRA_VT_DEFAULT_ROWS);
    ASSERT_EQ_INT(vt.cur_row, 0);
    ASSERT_EQ_INT(vt.cur_col, 0);
    ASSERT_TRUE(vt.cursor_visible);
    ASSERT_TRUE(kira_vt_cell(&vt, 0U, 0U) != NULL);
    ASSERT_EQ_INT(kira_vt_cell(&vt, 0U, 0U)->ch, ' ');
    ASSERT_TRUE(kira_vt_cell(&vt, vt.rows, 0U) == NULL);
    ASSERT_TRUE(kira_vt_cell(&vt, 0U, vt.cols) == NULL);

    /* Oversized dimensions clamp to 100x40 */
    kira_vt_init(&vt, 250U, 99U);
    ASSERT_EQ_INT(vt.cols, KIRA_VT_MAX_COLS);
    ASSERT_EQ_INT(vt.rows, KIRA_VT_MAX_ROWS);
    return 1;
}

static int test_plain_text_and_controls(void) {
    kira_vt_t vt;
    char line[128];

    kira_vt_init(&vt, 40U, 10U);
    kira_vt_feed_str(&vt, "KiraOS v0.7.0\r\nShell Ready");

    kira_vt_row_text(&vt, 0U, line, sizeof(line));
    ASSERT_STREQ(line, "KiraOS v0.7.0");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "Shell Ready");
    ASSERT_EQ_INT(vt.cur_row, 1);
    ASSERT_EQ_INT(vt.cur_col, 11);

    /* Carriage return overwrites current line */
    kira_vt_feed_str(&vt, "\rPrompt>");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "Prompt>eady");

    /* Backspace + overwrite */
    kira_vt_feed_str(&vt, "\b!");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "Prompt!eady");

    /* Tab stops at multiples of 8 */
    kira_vt_clear(&vt);
    kira_vt_feed_str(&vt, "A\tB\tC");
    ASSERT_EQ_INT(kira_vt_cell(&vt, 0U, 0U)->ch, 'A');
    ASSERT_EQ_INT(kira_vt_cell(&vt, 0U, 8U)->ch, 'B');
    ASSERT_EQ_INT(kira_vt_cell(&vt, 0U, 16U)->ch, 'C');
    ASSERT_EQ_INT(vt.cur_col, 17);

    /* Strict LF-only mode (auto_cr_on_lf = false) */
    kira_vt_clear(&vt);
    kira_vt_set_auto_cr(&vt, false);
    kira_vt_feed_str(&vt, "Hi\nX");
    ASSERT_EQ_INT(kira_vt_cell(&vt, 0U, 0U)->ch, 'H');
    ASSERT_EQ_INT(kira_vt_cell(&vt, 1U, 2U)->ch, 'X');
    return 1;
}

static int test_line_wrapping(void) {
    kira_vt_t vt;
    char line[64];

    kira_vt_init(&vt, 10U, 4U);
    kira_vt_feed_str(&vt, "0123456789");
    /* Writing exact column width sets pending_wrap without advancing row yet */
    ASSERT_EQ_INT(vt.cur_row, 0);
    ASSERT_EQ_INT(vt.cur_col, 9);
    ASSERT_TRUE(vt.pending_wrap);

    /* Next printable char wraps cleanly onto row 1 */
    kira_vt_feed_str(&vt, "ABCDE");
    ASSERT_EQ_INT(vt.cur_row, 1);
    ASSERT_EQ_INT(vt.cur_col, 5);
    ASSERT_TRUE(!vt.pending_wrap);

    kira_vt_row_text(&vt, 0U, line, sizeof(line));
    ASSERT_STREQ(line, "0123456789");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "ABCDE");
    return 1;
}

static int test_scrolling(void) {
    kira_vt_t vt;
    char line[64];

    kira_vt_init(&vt, 20U, 4U);
    kira_vt_feed_str(&vt, "Line1\nLine2\nLine3\nLine4\nLine5\nLine6");

    ASSERT_EQ_INT(vt.scroll_count, 2);
    ASSERT_EQ_INT(vt.cur_row, 3);

    kira_vt_row_text(&vt, 0U, line, sizeof(line));
    ASSERT_STREQ(line, "Line3");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "Line4");
    kira_vt_row_text(&vt, 2U, line, sizeof(line));
    ASSERT_STREQ(line, "Line5");
    kira_vt_row_text(&vt, 3U, line, sizeof(line));
    ASSERT_STREQ(line, "Line6");

    /* CSI S (Scroll Up) and CSI T (Scroll Down) */
    kira_vt_feed_str(&vt, "\x1b[1S");
    kira_vt_row_text(&vt, 0U, line, sizeof(line));
    ASSERT_STREQ(line, "Line4");
    kira_vt_row_text(&vt, 3U, line, sizeof(line));
    ASSERT_STREQ(line, "");

    kira_vt_feed_str(&vt, "\x1b[1T");
    kira_vt_row_text(&vt, 0U, line, sizeof(line));
    ASSERT_STREQ(line, "");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "Line4");
    return 1;
}

static int test_csi_cursor_and_erase(void) {
    kira_vt_t vt;
    char line[64];

    kira_vt_init(&vt, 20U, 6U);
    kira_vt_feed_str(&vt, "AAAAAAAAAAAAAAAAAAAA");
    kira_vt_feed_str(&vt, "\x1b[2;5HHELLO");
    ASSERT_EQ_INT(vt.cur_row, 1);
    ASSERT_EQ_INT(vt.cur_col, 9);

    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "    HELLO");

    /* Cursor relative moves: D (left 2), A (up 1), C (right 1), B (down 1) */
    kira_vt_feed_str(&vt, "\x1b[2D\x1b[1A\x1b[1C\x1b[1B!");
    ASSERT_EQ_INT(kira_vt_cell(&vt, 1U, 8U)->ch, '!');

    /* Erase to end of line: [K */
    kira_vt_feed_str(&vt, "\x1b[2;7H\x1b[K");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "    HE");

    /* Clear entire screen [2J and home [H */
    kira_vt_feed_str(&vt, "\x1b[2J\x1b[HTopLeft");
    ASSERT_EQ_INT(vt.cur_row, 0);
    ASSERT_EQ_INT(vt.cur_col, 7);
    kira_vt_row_text(&vt, 0U, line, sizeof(line));
    ASSERT_STREQ(line, "TopLeft");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "");

    /* Cursor visibility ?25l / ?25h and save/restore cursor */
    kira_vt_feed_str(&vt, "\x1b[?25l\x1b[s\x1b[4;10HX\x1b[uY\x1b[?25h");
    ASSERT_TRUE(vt.cursor_visible);
    ASSERT_EQ_INT(kira_vt_cell(&vt, 3U, 9U)->ch, 'X');
    ASSERT_EQ_INT(kira_vt_cell(&vt, 0U, 7U)->ch, 'Y');
    return 1;
}

static int test_sgr_colors_and_attributes(void) {
    kira_vt_t vt;
    kira_vt_init(&vt, 40U, 8U);

    /* Bold bright-red on blue, then reset, then bright cyan (96) on bright black (100) */
    kira_vt_feed_str(&vt,
        "\x1b[1;31;44mERR\x1b[0m \x1b[96;100;4mINFO\x1b[7mREV\x1b[mEND");

    const kira_vt_cell_t *c_err = kira_vt_cell(&vt, 0U, 0U);
    ASSERT_TRUE(c_err != NULL);
    ASSERT_EQ_INT(c_err->ch, 'E');
    ASSERT_EQ_INT(c_err->fg, KIRA_VT_COLOR_RED);
    ASSERT_EQ_INT(c_err->bg, KIRA_VT_COLOR_BLUE);
    ASSERT_TRUE((c_err->attr & KIRA_VT_ATTR_BOLD) != 0U);
    /* Bold promotes standard red (1) to bright red (9) when resolved to ARGB */
    ASSERT_EQ_INT(
        kira_vt_cell_fg_argb(c_err, KIRA_VT_DEFAULT_FG_ARGB, KIRA_VT_DEFAULT_BG_ARGB),
        kira_vt_palette_argb(KIRA_VT_COLOR_BRIGHT_RED, KIRA_VT_DEFAULT_FG_ARGB));
    ASSERT_EQ_INT(
        kira_vt_cell_bg_argb(c_err, KIRA_VT_DEFAULT_FG_ARGB, KIRA_VT_DEFAULT_BG_ARGB),
        kira_vt_palette_argb(KIRA_VT_COLOR_BLUE, KIRA_VT_DEFAULT_BG_ARGB));

    const kira_vt_cell_t *c_sp = kira_vt_cell(&vt, 0U, 3U);
    ASSERT_EQ_INT(c_sp->ch, ' ');
    ASSERT_EQ_INT(c_sp->fg, KIRA_VT_COLOR_DEFAULT);
    ASSERT_EQ_INT(c_sp->bg, KIRA_VT_COLOR_DEFAULT);
    ASSERT_EQ_INT(c_sp->attr, KIRA_VT_ATTR_NONE);

    const kira_vt_cell_t *c_info = kira_vt_cell(&vt, 0U, 4U);
    ASSERT_EQ_INT(c_info->ch, 'I');
    ASSERT_EQ_INT(c_info->fg, KIRA_VT_COLOR_BRIGHT_CYAN);
    ASSERT_EQ_INT(c_info->bg, KIRA_VT_COLOR_BRIGHT_BLACK);
    ASSERT_TRUE((c_info->attr & KIRA_VT_ATTR_UNDERLINE) != 0U);

    const kira_vt_cell_t *c_rev = kira_vt_cell(&vt, 0U, 8U);
    ASSERT_EQ_INT(c_rev->ch, 'R');
    ASSERT_TRUE((c_rev->attr & KIRA_VT_ATTR_REVERSE) != 0U);
    ASSERT_EQ_INT(
        kira_vt_cell_fg_argb(c_rev, KIRA_VT_DEFAULT_FG_ARGB, KIRA_VT_DEFAULT_BG_ARGB),
        kira_vt_palette_argb(KIRA_VT_COLOR_BRIGHT_BLACK, KIRA_VT_DEFAULT_BG_ARGB));
    ASSERT_EQ_INT(
        kira_vt_cell_bg_argb(c_rev, KIRA_VT_DEFAULT_FG_ARGB, KIRA_VT_DEFAULT_BG_ARGB),
        kira_vt_palette_argb(KIRA_VT_COLOR_BRIGHT_CYAN, KIRA_VT_DEFAULT_FG_ARGB));

    /* Empty CSI m (\x1b[m) acts as reset */
    const kira_vt_cell_t *c_end = kira_vt_cell(&vt, 0U, 11U);
    ASSERT_EQ_INT(c_end->ch, 'E');
    ASSERT_EQ_INT(c_end->fg, KIRA_VT_COLOR_DEFAULT);
    ASSERT_EQ_INT(c_end->bg, KIRA_VT_COLOR_DEFAULT);
    ASSERT_EQ_INT(c_end->attr, KIRA_VT_ATTR_NONE);
    return 1;
}

static int test_split_sequences_and_osc(void) {
    kira_vt_t vt;
    char line[64];

    kira_vt_init(&vt, 40U, 6U);
    /* Feed OSC title (BEL-terminated) and split CSI color sequence byte-by-byte */
    const char *stream = "\x1b]0;kira@kiraos:~\x07\x1b[32mkira@os\x1b[0m$ ls\r\n";
    for (size_t i = 0U; stream[i] != '\0'; ++i) {
        kira_vt_put_char(&vt, stream[i]);
    }

    kira_vt_row_text(&vt, 0U, line, sizeof(line));
    ASSERT_STREQ(line, "kira@os$ ls");
    ASSERT_EQ_INT(kira_vt_cell(&vt, 0U, 0U)->fg, KIRA_VT_COLOR_GREEN);
    ASSERT_EQ_INT(kira_vt_cell(&vt, 0U, 7U)->fg, KIRA_VT_COLOR_DEFAULT);
    ASSERT_EQ_INT(vt.cur_row, 1);
    ASSERT_EQ_INT(vt.cur_col, 0);
    return 1;
}

static int test_resize_preserves_content(void) {
    kira_vt_t vt;
    char line[64];

    kira_vt_init(&vt, 20U, 5U);
    kira_vt_feed_str(&vt, "RowZero\nRowOne\nRowTwo");
    kira_vt_resize(&vt, 30U, 8U);
    ASSERT_EQ_INT(vt.cols, 30);
    ASSERT_EQ_INT(vt.rows, 8);

    kira_vt_row_text(&vt, 0U, line, sizeof(line));
    ASSERT_STREQ(line, "RowZero");
    kira_vt_row_text(&vt, 1U, line, sizeof(line));
    ASSERT_STREQ(line, "RowOne");
    kira_vt_row_text(&vt, 2U, line, sizeof(line));
    ASSERT_STREQ(line, "RowTwo");
    kira_vt_row_text(&vt, 7U, line, sizeof(line));
    ASSERT_STREQ(line, "");
    return 1;
}

int main(void) {
    printf("KiraOS v%s VT100/ANSI Terminal Parser Test Suite\n", KIRA_VT_VERSION);
    RUN_TEST(test_init_and_bounds);
    RUN_TEST(test_plain_text_and_controls);
    RUN_TEST(test_line_wrapping);
    RUN_TEST(test_scrolling);
    RUN_TEST(test_csi_cursor_and_erase);
    RUN_TEST(test_sgr_colors_and_attributes);
    RUN_TEST(test_split_sequences_and_osc);
    RUN_TEST(test_resize_preserves_content);

    printf("Result: %d/%d tests passed.\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
