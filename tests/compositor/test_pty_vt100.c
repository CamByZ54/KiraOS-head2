/*
 * KiraOS v0.1.0-alpha — KiraTerminal ANSI/VT100/VT500 Emulator Unit Tests
 */

#include "kira_pty_vt100.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void feed_byte_by_byte(kira_vt100_t *vt, const char *data, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        assert(kira_vt100_feed(vt, &data[i], 1U) == 1U);
    }
}

static void test_init_bounds(void) {
    kira_vt100_t vt;
    assert(kira_vt100_init(NULL, 24, 80) == -1);
    assert(kira_vt100_init(&vt, 0, 80) == -1);
    assert(kira_vt100_init(&vt, 24, 0) == -1);
    assert(kira_vt100_init(&vt, KIRA_VT100_MAX_ROWS + 1U, 80) == -1);
    assert(kira_vt100_init(&vt, 24, KIRA_VT100_MAX_COLS + 1U) == -1);
    assert(kira_vt100_init(&vt, 64, 160) == 0);
    assert(kira_vt100_get_cell(&vt, 63, 159) != NULL);
    assert(kira_vt100_get_cell(&vt, 64, 0) == NULL);
    assert(kira_vt100_get_cell(&vt, 0, 160) == NULL);
}

static void test_multichunk_sgr_colors(void) {
    kira_vt100_t vt;
    assert(kira_vt100_init(&vt, 10, 40) == 0);

    /* Feed "\033[1;32mHEALTHY\033[0m" split across arbitrary chunk boundaries */
    const char *chunks[] = {
        "STATUS: ",
        "\033",
        "[1;",
        "32",
        "mHEA",
        "LTHY\033[",
        "0m OK",
        "\033[4;7;91;44mALERT\033[0m"
    };
    for (size_t i = 0; i < sizeof(chunks) / sizeof(chunks[0]); ++i) {
        size_t len = strlen(chunks[i]);
        assert(kira_vt100_feed(&vt, chunks[i], len) == len);
    }

    char line[128];
    kira_vt100_get_line(&vt, 0, line, sizeof(line));
    assert(strcmp(line, "STATUS: HEALTHY OKALERT") == 0);

    /* Verify "STATUS: " has default attributes */
    const kira_vt100_cell_t *c0 = kira_vt100_get_cell(&vt, 0, 0);
    assert(c0 != NULL);
    assert(c0->ch == 'S');
    assert(c0->fg == KIRA_VT100_COLOR_DEFAULT);
    assert(c0->bg == KIRA_VT100_COLOR_DEFAULT);
    assert(c0->attr == KIRA_VT100_ATTR_NONE);

    /* Verify "HEALTHY" at cols 8..14 has bold + green fg */
    const char *word = "HEALTHY";
    for (uint16_t i = 0; i < 7; ++i) {
        const kira_vt100_cell_t *cell = kira_vt100_get_cell(&vt, 0, (uint16_t)(8U + i));
        assert(cell != NULL);
        assert(cell->ch == (uint32_t)word[i]);
        assert(cell->fg == KIRA_VT100_COLOR_GREEN);
        assert(cell->bg == KIRA_VT100_COLOR_DEFAULT);
        assert((cell->attr & KIRA_VT100_ATTR_BOLD) != 0U);
    }

    /* Verify " OK" after reset has default fg/bg and no attributes */
    const kira_vt100_cell_t *c_ok = kira_vt100_get_cell(&vt, 0, 16);
    assert(c_ok != NULL);
    assert(c_ok->ch == 'O');
    assert(c_ok->fg == KIRA_VT100_COLOR_DEFAULT);
    assert(c_ok->bg == KIRA_VT100_COLOR_DEFAULT);
    assert(c_ok->attr == KIRA_VT100_ATTR_NONE);

    /* Verify "ALERT" at cols 18..22 has underline + reverse + bright red fg + blue bg */
    const kira_vt100_cell_t *c_alert = kira_vt100_get_cell(&vt, 0, 18);
    assert(c_alert != NULL);
    assert(c_alert->ch == 'A');
    assert(c_alert->fg == KIRA_VT100_COLOR_BRIGHT_RED);
    assert(c_alert->bg == KIRA_VT100_COLOR_BLUE);
    assert(c_alert->attr == (KIRA_VT100_ATTR_UNDERLINE | KIRA_VT100_ATTR_REVERSE));

    uint16_t row = 0, col = 0;
    kira_vt100_get_cursor(&vt, &row, &col);
    assert(row == 0 && col == 23);
}

static void test_controls_tabs_backspace_cr(void) {
    kira_vt100_t vt;
    assert(kira_vt100_init(&vt, 8, 40) == 0);

    const char *seq = "AB\tC\bD\rZ";
    kira_vt100_feed(&vt, seq, strlen(seq));

    char line[64];
    kira_vt100_get_line(&vt, 0, line, sizeof(line));
    /* Col 0: 'Z' (overwrote 'A'), Col 1: 'B', Col 2..7: spaces, Col 8: 'D' (overwrote 'C') */
    assert(strcmp(line, "ZB      D") == 0);

    uint16_t row = 0, col = 0;
    kira_vt100_get_cursor(&vt, &row, &col);
    assert(row == 0 && col == 1);
}

static void test_cursor_movement_and_erase(void) {
    kira_vt100_t vt;
    assert(kira_vt100_init(&vt, 6, 30) == 0);

    /* Position at row 3, col 5 (1-based) -> 0-based (2, 4) */
    const char *s1 = "\033[3;5HABCDEFGHIJ";
    kira_vt100_feed(&vt, s1, strlen(s1));

    uint16_t row = 0, col = 0;
    kira_vt100_get_cursor(&vt, &row, &col);
    assert(row == 2 && col == 14);

    /* Move left 6 (col 8), erase to end of line */
    const char *s2 = "\033[6D\033[K";
    kira_vt100_feed(&vt, s2, strlen(s2));

    char line[64];
    kira_vt100_get_line(&vt, 2, line, sizeof(line));
    assert(strcmp(line, "    ABCD") == 0);

    /* Move up 2 (row 0), right 2 (col 10), down 1 (row 1), write "XY" */
    const char *s3 = "\033[2A\033[2C\033[1BXY";
    kira_vt100_feed(&vt, s3, strlen(s3));
    kira_vt100_get_cursor(&vt, &row, &col);
    assert(row == 1 && col == 12);
    assert(kira_vt100_get_cell(&vt, 1, 10)->ch == 'X');
    assert(kira_vt100_get_cell(&vt, 1, 11)->ch == 'Y');

    /* Clear screen (ESC[2J) and home cursor (ESC[H) */
    const char *s4 = "\033[2J\033[HREADY";
    kira_vt100_feed(&vt, s4, strlen(s4));
    kira_vt100_get_cursor(&vt, &row, &col);
    assert(row == 0 && col == 5);
    kira_vt100_get_line(&vt, 0, line, sizeof(line));
    assert(strcmp(line, "READY") == 0);
    kira_vt100_get_line(&vt, 1, line, sizeof(line));
    assert(strcmp(line, "") == 0);
    kira_vt100_get_line(&vt, 2, line, sizeof(line));
    assert(strcmp(line, "") == 0);
}

static void test_bottom_row_scrolling(void) {
    kira_vt100_t vt;
    assert(kira_vt100_init(&vt, 4, 24) == 0);

    /* Feed 6 lines into a 4-row terminal -> 2 lines must scroll off the top */
    const char *lines =
        "LINE-1\r\n"
        "LINE-2\r\n"
        "LINE-3\r\n"
        "LINE-4\r\n"
        "LINE-5\r\n"
        "LINE-6";
    kira_vt100_feed(&vt, lines, strlen(lines));

    assert(kira_vt100_get_scroll_count(&vt) == 2U);

    char buf[64];
    kira_vt100_get_line(&vt, 0, buf, sizeof(buf));
    assert(strcmp(buf, "LINE-3") == 0);
    kira_vt100_get_line(&vt, 1, buf, sizeof(buf));
    assert(strcmp(buf, "LINE-4") == 0);
    kira_vt100_get_line(&vt, 2, buf, sizeof(buf));
    assert(strcmp(buf, "LINE-5") == 0);
    kira_vt100_get_line(&vt, 3, buf, sizeof(buf));
    assert(strcmp(buf, "LINE-6") == 0);

    uint16_t row = 0, col = 0;
    kira_vt100_get_cursor(&vt, &row, &col);
    assert(row == 3 && col == 6);
}

static void test_split_byte_osc_dcs_apc_zero_leak(void) {
    kira_vt100_t vt;
    assert(kira_vt100_init(&vt, 8, 60) == 0);

    /* Split-byte OSC 2 (BEL), OSC 0 (ST with C0/C1 control bytes), OSC 8, DCS, APC, PM, SOS */
    const char payload[] =
        "BEFORE"
        "\033]2;Initial Title\007"
        "\033]0;Kira\x01\x1F\x7F\x85\xC2\x9BOS v0.1.0-alpha\033\\"
        "\033]8;;https://example.invalid\033\\"
        "\033Pq#0;2;0;0;0#1;2;100;100;0!5~sixel_payload\033\\"
        "\033_Gi=1,a=T;kitty_apc_payload\033\\"
        "\033^pm_payload\033\\"
        "\033Xsos_payload\033\\"
        "AFTER";

    feed_byte_by_byte(&vt, payload, sizeof(payload) - 1U);

    char line[128];
    kira_vt100_get_line(&vt, 0, line, sizeof(line));
    assert(strcmp(line, "BEFOREAFTER") == 0);
    assert(vt.state == KIRA_VT100_STATE_GROUND);

    /* Sanitized title must strip C0 (0x01, 0x1F), DEL (0x7F), raw C1 (0x85), and UTF-8 C1 (0xC2 0x9B) */
    char title[128];
    size_t tlen = kira_vt100_get_title(&vt, title, sizeof(title));
    assert(strcmp(title, "KiraOS v0.1.0-alpha") == 0);
    assert(tlen == strlen("KiraOS v0.1.0-alpha"));

    /* Oversized OSC payload (> KIRA_VT100_MAX_OSC_LEN) must also leak zero bytes */
    char big_osc[700];
    big_osc[0] = '\033';
    big_osc[1] = ']';
    big_osc[2] = '9';
    big_osc[3] = ';';
    memset(big_osc + 4, 'X', 650);
    big_osc[654] = '\033';
    big_osc[655] = '\\';
    big_osc[656] = '!';
    feed_byte_by_byte(&vt, big_osc, 657U);

    kira_vt100_get_line(&vt, 0, line, sizeof(line));
    assert(strcmp(line, "BEFOREAFTER!") == 0);
}

static void test_can_sub_abort_and_csi_ignore(void) {
    kira_vt100_t vt;
    assert(kira_vt100_init(&vt, 6, 40) == 0);

    /* Set a baseline title first */
    const char *init_title = "\033]2;SafeTitle\007";
    kira_vt100_feed(&vt, init_title, strlen(init_title));

    /* Abort active CSI with CAN (0x18): color must NOT apply and nothing leaks */
    const char abort_csi[] = "\033[1;31\x18PLAIN";
    feed_byte_by_byte(&vt, abort_csi, sizeof(abort_csi) - 1U);

    /* Abort active OSC with SUB (0x1A): title must NOT change and nothing leaks */
    const char abort_osc[] = "\033]2;Hijacked\x1A-OK";
    feed_byte_by_byte(&vt, abort_osc, sizeof(abort_osc) - 1U);

    /* Abort active DCS with CAN (0x18): payload must NOT leak */
    const char abort_dcs[] = "\033Psecret_dcs_data\x18-END";
    feed_byte_by_byte(&vt, abort_dcs, sizeof(abort_dcs) - 1U);

    /* Malformed CSI entering CSI_IGNORE must be consumed cleanly without applying SGR */
    const char bad_csi[] = "\033[1?31m!";
    feed_byte_by_byte(&vt, bad_csi, sizeof(bad_csi) - 1U);

    char line[64];
    kira_vt100_get_line(&vt, 0, line, sizeof(line));
    assert(strcmp(line, "PLAIN-OK-END!") == 0);

    const kira_vt100_cell_t *c_plain = kira_vt100_get_cell(&vt, 0, 0);
    assert(c_plain != NULL);
    assert(c_plain->fg == KIRA_VT100_COLOR_DEFAULT);
    assert(c_plain->attr == KIRA_VT100_ATTR_NONE);

    const kira_vt100_cell_t *c_bang = kira_vt100_get_cell(&vt, 0, 12);
    assert(c_bang != NULL && c_bang->ch == '!');
    assert(c_bang->fg == KIRA_VT100_COLOR_DEFAULT);

    char title[64];
    kira_vt100_get_title(&vt, title, sizeof(title));
    assert(strcmp(title, "SafeTitle") == 0);
}

static void test_osc52_security_policy_and_read_denial(void) {
    kira_vt100_t vt;
    assert(kira_vt100_init(&vt, 6, 40) == 0);
    assert(kira_vt100_get_osc52_blocked_count(&vt) == 0U);

    /* Default policy: OSC 52 reads AND writes are blocked; zero grid leak */
    const char seq1[] =
        "A"
        "\033]52;c;?\007"
        "\033]52;p;?\033\\"
        "\033]52;c;SGVsbG8=\007"
        "B";
    feed_byte_by_byte(&vt, seq1, sizeof(seq1) - 1U);
    assert(kira_vt100_get_osc52_blocked_count(&vt) == 3U);

    char line[64];
    kira_vt100_get_line(&vt, 0, line, sizeof(line));
    assert(strcmp(line, "AB") == 0);

    /* Even with allow_osc52_write = true, OSC 52;c;? read queries MUST STILL BE DENIED */
    kira_vt100_security_policy_t pol;
    pol.allow_title_change   = false;
    pol.allow_osc52_write    = true;
    pol.allow_osc8_hyperlink = false;
    kira_vt100_set_security_policy(&vt, &pol);

    const char seq2[] =
        "\033]52;c;SGVsbG8=\007"   /* write allowed -> count stays 3 */
        "\033]52;c;?\033\\"        /* read query ALWAYS denied -> count becomes 4 */
        "\033]2;DeniedTitle\007";  /* title change blocked by policy */
    feed_byte_by_byte(&vt, seq2, sizeof(seq2) - 1U);
    assert(kira_vt100_get_osc52_blocked_count(&vt) == 4U);

    char title[64];
    assert(kira_vt100_get_title(&vt, title, sizeof(title)) == 0U);
    assert(strcmp(title, "") == 0);

    /* Passing NULL restores safe defaults (writes blocked again, title allowed) */
    kira_vt100_set_security_policy(&vt, NULL);
    const char seq3[] =
        "\033]52;c;SGVsbG8=\007"   /* write blocked again -> count becomes 5 */
        "\033]2;RestoredTitle\007";
    feed_byte_by_byte(&vt, seq3, sizeof(seq3) - 1U);
    assert(kira_vt100_get_osc52_blocked_count(&vt) == 5U);
    kira_vt100_get_title(&vt, title, sizeof(title));
    assert(strcmp(title, "RestoredTitle") == 0);
}

int main(void) {
    test_init_bounds();
    test_multichunk_sgr_colors();
    test_controls_tabs_backspace_cr();
    test_cursor_movement_and_erase();
    test_bottom_row_scrolling();
    test_split_byte_osc_dcs_apc_zero_leak();
    test_can_sub_abort_and_csi_ignore();
    test_osc52_security_policy_and_read_denial();

    printf("PASS: test_pty_vt100 (8/8 test suites: bounds, multi-chunk SGR, controls, CSI cursor/erase, scrolling, split-byte OSC/DCS/APC zero leak, CAN/SUB abort & CSI_IGNORE, OSC 52 policy/read denial)\n");
    return 0;
}
