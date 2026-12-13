#define _GNU_SOURCE

#include "kira_spatial_strip.h"
#if defined(__has_include)
#if __has_include("kira_sdf_gfx.h")
#include "kira_sdf_gfx.h"
#else
#include "novaos/kira_sdf_gfx.h"
#endif
#else
#include "novaos/kira_sdf_gfx.h"
#endif
#include "kira_md.h"
#include "kira_wm.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

/* Compile-time contract checks against RFC-W30-T2 headers */
_Static_assert(KIRA_STRIP_MAX_COLS == 32U,
               "KIRA_STRIP_MAX_COLS must be 32");
_Static_assert(KIRA_STRIP_MAX_MONITORS == 2U,
               "KIRA_STRIP_MAX_MONITORS must be 2");
_Static_assert(KIRA_MD_STREAM_TAIL_CAP == 65536U,
               "KIRA_MD_STREAM_TAIL_CAP must be 65536");
_Static_assert(KIRA_MD_ANSI_DISCARD_CAP == 64U,
               "KIRA_MD_ANSI_DISCARD_CAP must be 64");

typedef void (*ksdf_stroke_aa_sig_t)(u32, u32, u32, u32, u32, u32, u32);
_Static_assert(sizeof(&ksdf_draw_rrect_stroke_aa) == sizeof(ksdf_stroke_aa_sig_t),
               "ksdf_draw_rrect_stroke_aa declaration must be present");

/* =========================================================================
 * Helpers for Suite 2 (kira_md_layout_t inspection)
 * ========================================================================= */
static bool layout_has_style(const kira_md_layout_t *lay, uint8_t style_flag) {
    if (!lay) {
        return false;
    }
    for (size_t i = 0U; i < lay->line_count; ++i) {
        const kira_md_line_t *ln = &lay->lines[i];
        for (size_t j = 0U; j < ln->span_count; ++j) {
            if ((ln->spans[j].style & style_flag) != 0U) {
                return true;
            }
        }
    }
    return false;
}

static bool layout_contains_text(const kira_md_layout_t *lay, const char *needle) {
    if (!lay || !needle) {
        return false;
    }
    char buf[8192];
    size_t written = 0U;
    if (kira_md_render_plain(lay, buf, sizeof(buf), &written) == KIRA_MD_OK) {
        return strstr(buf, needle) != NULL;
    }
    for (size_t i = 0U; i < lay->line_count; ++i) {
        if (lay->lines[i].text && strstr(lay->lines[i].text, needle) != NULL) {
            return true;
        }
    }
    return false;
}

static bool layout_has_ctrl_escape(const kira_md_layout_t *lay) {
    if (!lay) {
        return false;
    }
    for (size_t i = 0U; i < lay->line_count; ++i) {
        const kira_md_line_t *ln = &lay->lines[i];
        if (!ln->text) {
            continue;
        }
        for (size_t k = 0U; k < ln->text_len; ++k) {
            unsigned char c = (unsigned char)ln->text[k];
            if (c == 0x1BU || c == 0x07U) {
                return true;
            }
        }
    }
    return false;
}

static bool buffer_contains_byte(const char *buf, size_t len, unsigned char target) {
    if (!buf) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        if ((unsigned char)buf[i] == target) {
            return true;
        }
    }
    return false;
}

/* =========================================================================
 * Suite 1: P7 Spatial Strip & WCAG 2.2 C40 Dual-Ring Focus
 * ========================================================================= */
static void test_p7_monitor_isolation(void) {
    int fails_before = g_fail;
    kira_strip_state_t mon[KIRA_STRIP_MAX_MONITORS];
    kira_strip_state_t mon1_snapshot;
    kira_window_t wins[6];

    memset(wins, 0, sizeof(wins));
    for (size_t i = 0U; i < 6U; ++i) {
        wins[i].id     = (uint32_t)(1U + i);
        wins[i].active = true;
    }

    kira_strip_init(&mon[0], KIRA_STRIP_HYBRID, 12);
    kira_strip_init(&mon[1], KIRA_STRIP_HYBRID, 16);

    CHECK(kira_strip_attach(&mon[0], 1U, KIRA_COL_HALF, 1920) == 0,
          "mon0 attach win 1 succeeds");
    CHECK(kira_strip_attach(&mon[0], 2U, KIRA_COL_HALF, 1920) == 0,
          "mon0 attach win 2 succeeds");
    CHECK(kira_strip_attach(&mon[0], 3U, KIRA_COL_HALF, 1920) == 0,
          "mon0 attach win 3 succeeds");

    CHECK(kira_strip_attach(&mon[1], 4U, KIRA_COL_TWOTHIRD, 2560) == 0,
          "mon1 attach win 4 succeeds");
    CHECK(kira_strip_attach(&mon[1], 5U, KIRA_COL_THIRD, 2560) == 0,
          "mon1 attach win 5 succeeds");

    /* Snapshot monitor 1 before mutating monitor 0 */
    memcpy(&mon1_snapshot, &mon[1], sizeof(mon1_snapshot));

    /* Mutate monitor 0: duplicate attach reject, attach win 6, focus col 3, detach win 2 */
    CHECK(kira_strip_attach(&mon[0], 1U, KIRA_COL_HALF, 1920) != 0,
          "mon0 duplicate win attach rejected");
    CHECK(kira_strip_attach(&mon[0], KIRA_WM_INVALID_ID, KIRA_COL_HALF, 1920) != 0,
          "mon0 invalid win_id 0 rejected");
    CHECK(kira_strip_attach(&mon[0], 6U, KIRA_COL_THIRD, 1920) == 0,
          "mon0 attach win 6 succeeds");
    CHECK(kira_strip_focus(&mon[0], 3U, 1920) == 0,
          "mon0 focus col 3 succeeds");
    CHECK(kira_strip_detach(&mon[0], 2U) == 0,
          "mon0 detach win 2 succeeds");

    /* Monitor 1 struct must be bit-for-bit identical */
    CHECK(memcmp(&mon[1], &mon1_snapshot, sizeof(mon1_snapshot)) == 0,
          "mon0 attach/focus/detach did not mutate mon1 strip state");

    /* Lay out both monitors and verify window coordinate isolation */
    CHECK(kira_strip_layout(&mon[0], 0, 0, 1920, 1080, wins, 6U) == 0,
          "mon0 layout succeeds");
    CHECK(kira_strip_layout(&mon[1], 1920, 0, 2560, 1440, wins, 6U) == 0,
          "mon1 layout succeeds");

    int32_t mon1_w4_x = wins[3].x;
    int32_t mon1_w5_x = wins[4].x;
    CHECK(!wins[3].minimized && wins[3].x >= 1920 && wins[3].x < 4480,
          "mon1 win 4 laid out inside mon1 work area [1920, 4480)");
    CHECK(!wins[4].minimized && wins[4].x >= 1920 && wins[4].x < 4480,
          "mon1 win 5 laid out inside mon1 work area [1920, 4480)");

    /* Re-focus and re-layout monitor 0; monitor 1 windows must remain untouched */
    CHECK(kira_strip_focus(&mon[0], 0U, 1920) == 0,
          "mon0 refocus col 0 succeeds");
    CHECK(kira_strip_layout(&mon[0], 0, 0, 1920, 1080, wins, 6U) == 0,
          "mon0 second layout succeeds");
    CHECK(wins[3].x == mon1_w4_x && wins[4].x == mon1_w5_x,
          "mon0 re-layout leaves mon1 window positions unchanged");

    if (g_fail == fails_before) {
        printf("[PASS] P7 2-monitor independent strip state isolation\n");
    }
}

static void test_p7_presets_and_culling(void) {
    int fails_before = g_fail;
    kira_strip_state_t st;
    kira_window_t wins[4];

    memset(wins, 0, sizeof(wins));
    for (size_t i = 0U; i < 4U; ++i) {
        wins[i].id     = (uint32_t)(10U + i);
        wins[i].active = true;
    }

    /* Verify all 4 column presets produce strictly increasing pixel widths */
    kira_strip_init(&st, KIRA_STRIP_HYBRID, 12);
    CHECK(kira_strip_attach(&st, 10U, KIRA_COL_THIRD, 1920) == 0,
          "attach KIRA_COL_THIRD succeeds");
    CHECK(kira_strip_attach(&st, 11U, KIRA_COL_HALF, 1920) == 0,
          "attach KIRA_COL_HALF succeeds");
    CHECK(kira_strip_attach(&st, 12U, KIRA_COL_TWOTHIRD, 1920) == 0,
          "attach KIRA_COL_TWOTHIRD succeeds");
    CHECK(kira_strip_attach(&st, 13U, KIRA_COL_FULL, 1920) == 0,
          "attach KIRA_COL_FULL succeeds");

    CHECK(st.cols[0].width_milli == (uint16_t)KIRA_COL_THIRD, "col 0 preset is THIRD");
    CHECK(st.cols[1].width_milli == (uint16_t)KIRA_COL_HALF, "col 1 preset is HALF");
    CHECK(st.cols[2].width_milli == (uint16_t)KIRA_COL_TWOTHIRD, "col 2 preset is TWOTHIRD");
    CHECK(st.cols[3].width_milli == (uint16_t)KIRA_COL_FULL, "col 3 preset is FULL");

    CHECK(st.cols[0].pixel_w < st.cols[1].pixel_w &&
          st.cols[1].pixel_w < st.cols[2].pixel_w &&
          st.cols[2].pixel_w < st.cols[3].pixel_w,
          "preset pixel widths strictly ordered THIRD < HALF < TWOTHIRD < FULL");
    CHECK(st.cols[0].strip_x < st.cols[1].strip_x &&
          st.cols[1].strip_x < st.cols[2].strip_x &&
          st.cols[2].strip_x < st.cols[3].strip_x,
          "strip_x positions strictly increase along horizontal strip");

    /* Off-screen column culling with 4 HALF columns on a 1920x1080 viewport */
    kira_strip_init(&st, KIRA_STRIP_HYBRID, 12);
    for (uint32_t i = 0U; i < 4U; ++i) {
        CHECK(kira_strip_attach(&st, 10U + i, KIRA_COL_HALF, 1920) == 0,
              "attach HALF column for culling test");
    }

    CHECK(kira_strip_focus(&st, 0U, 1920) == 0, "focus col 0");
    CHECK(kira_strip_layout(&st, 0, 0, 1920, 1080, wins, 4U) == 0,
          "layout with col 0 focused succeeds");
    CHECK(!wins[0].minimized && wins[0].focused, "col 0 visible and focused");
    CHECK(!wins[1].minimized && !wins[1].focused, "col 1 visible and unfocused");
    CHECK(wins[2].minimized && !wins[2].focused, "col 2 culled off-screen");
    CHECK(wins[3].minimized && !wins[3].focused, "col 3 culled off-screen");

    /* Scroll strip to col 3 -> col 3 visible & focused, col 0 culled off-screen */
    CHECK(kira_strip_focus(&st, 3U, 1920) == 0, "focus col 3");
    CHECK(kira_strip_layout(&st, 0, 0, 1920, 1080, wins, 4U) == 0,
          "layout with col 3 focused succeeds");
    CHECK(wins[0].minimized && !wins[0].focused, "col 0 culled after scrolling right");
    CHECK(!wins[3].minimized && wins[3].focused, "col 3 visible and focused");

    /* Floating mode must leave window coordinates untouched */
    kira_strip_state_t fl;
    kira_strip_init(&fl, KIRA_STRIP_FLOATING, 12);
    CHECK(kira_strip_attach(&fl, 10U, KIRA_COL_FULL, 1920) == 0,
          "attach in floating mode succeeds");
    wins[0].x = 77;
    wins[0].y = 88;
    CHECK(kira_strip_layout(&fl, 0, 0, 1920, 1080, wins, 4U) == 0,
          "layout in floating mode succeeds");
    CHECK(wins[0].x == 77 && wins[0].y == 88,
          "floating mode preserves manual window geometry");

    if (g_fail == fails_before) {
        printf("[PASS] P7 column presets (THIRD/HALF/TWOTHIRD/FULL) & off-screen culling\n");
    }
}

static void test_p7_focus_ring_wcag_c40(void) {
    int fails_before = g_fail;
    kira_focus_ring_t r120, r180, r120_hc, r180_hc, r_off, r_off_hc;

    CHECK(kira_focus_ring_resolve(120U, false, true, &r120) == 0,
          "resolve scale=120 std kb_nav=true");
    CHECK(r120.outer_px >= 2U, "scale=120 outer_px >= 2 px");
    CHECK(r120.inner_px >= 1U, "scale=120 inner_px >= 1 px");
    CHECK(!r120.high_contrast, "scale=120 std high_contrast=false");
    CHECK(r120.outer_argb != r120.inner_argb, "dual-ring outer/inner colors distinct");
    CHECK((r120.outer_argb >> 24) == 0xFFU && (r120.inner_argb >> 24) == 0xFFU,
          "dual-ring colors fully opaque");

    CHECK(kira_focus_ring_resolve(180U, false, true, &r180) == 0,
          "resolve scale=180 std kb_nav=true");
    CHECK(r180.outer_px >= 3U, "scale=180 outer_px >= 3 px");
    CHECK(r180.outer_px > r120.outer_px, "scale=180 outer_px scales above scale=120");
    CHECK(r180.inner_px >= 1U, "scale=180 inner_px >= 1 px");

    CHECK(kira_focus_ring_resolve(120U, true, true, &r120_hc) == 0,
          "resolve scale=120 high_contrast=true kb_nav=true");
    CHECK(r120_hc.high_contrast, "scale=120 high_contrast flag preserved");
    CHECK(r120_hc.outer_px >= 2U, "scale=120 HC outer_px >= 2 px");
    CHECK(r120_hc.outer_argb != r120_hc.inner_argb, "HC dual-ring colors distinct");

    CHECK(kira_focus_ring_resolve(180U, true, true, &r180_hc) == 0,
          "resolve scale=180 high_contrast=true kb_nav=true");
    CHECK(r180_hc.high_contrast && r180_hc.outer_px >= 3U,
          "scale=180 HC outer_px >= 3 px");

    CHECK(kira_focus_ring_resolve(120U, false, false, &r_off) == 0,
          "resolve kb_nav=false std succeeds");
    CHECK(r_off.outer_px == 0U && r_off.inner_px == 0U,
          "kb_nav=false suppresses dual-ring (outer_px=0, inner_px=0)");

    CHECK(kira_focus_ring_resolve(180U, true, false, &r_off_hc) == 0,
          "resolve kb_nav=false HC succeeds");
    CHECK(r_off_hc.outer_px == 0U && r_off_hc.inner_px == 0U,
          "kb_nav=false HC suppresses dual-ring");

    CHECK(kira_focus_ring_resolve(120U, false, true, NULL) != 0,
          "NULL out parameter rejected");

    if (g_fail == fails_before) {
        printf("[PASS] P7 WCAG 2.2 C40 kira_focus_ring_resolve (120/180, HC, kb_nav=false)\n");
    }
}

static void test_p7_selftest(void) {
    int fails_before = g_fail;
    CHECK(kira_spatial_strip_w30_selftest() == 0,
          "kira_spatial_strip_w30_selftest() returns 0");
    if (g_fail == fails_before) {
        printf("[PASS] P7 kira_spatial_strip_w30_selftest() == 0\n");
    }
}

/* =========================================================================
 * Suite 2: J13 kira_md_stream Zero-Flicker SSE Markdown Adversarial Suite
 * ========================================================================= */
static void test_j13_split_osc52_strip(void) {
    int fails_before = g_fail;
    kira_md_stream_t s;
    kira_md_layout_t lay;

    CHECK(kira_md_stream_init(&s, 80U) == KIRA_MD_OK, "stream init for OSC-52 test");
    CHECK(kira_md_stream_feed(&s, "\x1b]", 2U) == KIRA_MD_OK,
          "feed chunk 1: ESC ]");
    CHECK(s.ansi_state == KIRA_ANSI_OSC,
          "stream enters KIRA_ANSI_OSC after split ESC ]");

    const char *c2 = "52;c;YWJj\x07hello";
    CHECK(kira_md_stream_feed(&s, c2, strlen(c2)) == KIRA_MD_OK,
          "feed chunk 2: OSC-52 payload + BEL + hello");
    CHECK(s.ansi_state == KIRA_ANSI_NONE,
          "stream returns to KIRA_ANSI_NONE after BEL terminator");
    CHECK(s.tail != NULL && s.tail_len == 5U && memcmp(s.tail, "hello", 5U) == 0,
          "split-chunk OSC-52 completely stripped, only \"hello\" survives");
    CHECK(!buffer_contains_byte(s.tail, s.tail_len, 0x1BU) &&
          !buffer_contains_byte(s.tail, s.tail_len, 0x07U),
          "no raw ESC or BEL bytes remain in tail");

    memset(&lay, 0, sizeof(lay));
    CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK, "render after OSC-52 strip");
    CHECK(layout_contains_text(&lay, "hello"), "rendered output contains \"hello\"");
    CHECK(!layout_contains_text(&lay, "YWJj") && !layout_contains_text(&lay, "52;c;"),
          "rendered output contains zero OSC-52 payload");
    CHECK(!layout_has_ctrl_escape(&lay), "rendered output contains zero ESC/BEL");

    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    if (g_fail == fails_before) {
        printf("[PASS] J13 split-chunk OSC-52 clipboard hijack stripped\n");
    }
}

static void test_j13_unterminated_ansi_discard_cap(void) {
    int fails_before = g_fail;
    kira_md_stream_t s;
    char payload[128];

    /* Unterminated >64B CSI sequence: ESC [ + 80 digits (0x30 is param byte, not final) */
    CHECK(kira_md_stream_init(&s, 80U) == KIRA_MD_OK, "stream init for unterminated CSI");
    payload[0] = '\x1b';
    payload[1] = '[';
    memset(payload + 2, '0', 80U);
    memcpy(payload + 82, "csi_ok", 6U);
    CHECK(kira_md_stream_feed(&s, payload, 88U) == KIRA_MD_OK,
          "feed unterminated >64B CSI sequence without stalling");
    CHECK(s.ansi_state == KIRA_ANSI_NONE,
          "bounded discard cap exits CSI state");
    CHECK(s.ansi_discard_n <= KIRA_MD_ANSI_DISCARD_CAP,
          "ansi_discard_n respects <=64B cap");
    CHECK(!buffer_contains_byte(s.tail, s.tail_len, 0x1BU),
          "unterminated CSI ESC byte stripped");
    CHECK(s.tail != NULL && strstr(s.tail, "csi_ok") != NULL,
          "trailing text after bounded CSI discard survives");
    kira_md_stream_free(&s);

    /* Unterminated >64B OSC sequence: ESC ] + 80 'A' bytes without BEL/ST */
    CHECK(kira_md_stream_init(&s, 80U) == KIRA_MD_OK, "stream init for unterminated OSC");
    payload[0] = '\x1b';
    payload[1] = ']';
    memset(payload + 2, 'A', 80U);
    memcpy(payload + 82, "osc_ok", 6U);
    CHECK(kira_md_stream_feed(&s, payload, 88U) == KIRA_MD_OK,
          "feed unterminated >64B OSC sequence without stalling");
    CHECK(s.ansi_state == KIRA_ANSI_NONE,
          "bounded discard cap exits OSC state");
    CHECK(s.ansi_discard_n <= KIRA_MD_ANSI_DISCARD_CAP,
          "OSC ansi_discard_n respects <=64B cap");
    CHECK(!buffer_contains_byte(s.tail, s.tail_len, 0x1BU),
          "unterminated OSC ESC byte stripped");
    CHECK(s.tail != NULL && strstr(s.tail, "osc_ok") != NULL,
          "trailing text after bounded OSC discard survives");
    kira_md_stream_free(&s);

    if (g_fail == fails_before) {
        printf("[PASS] J13 unterminated >64B CSI/OSC bounded discard cap\n");
    }
}

static void test_j13_link_allowlist(void) {
    int fails_before = g_fail;
    kira_md_stream_t s;
    kira_md_layout_t lay;

    /* 1. Allowed https:// link */
    CHECK(kira_md_stream_init(&s, 80U) == KIRA_MD_OK, "stream init for https link");
    const char *good = "[ok](https://kiraos.dev)";
    CHECK(kira_md_stream_feed(&s, good, strlen(good)) == KIRA_MD_OK,
          "feed https:// link");
    memset(&lay, 0, sizeof(lay));
    CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK, "render https:// link");
    CHECK(layout_has_style(&lay, KIRA_MD_STYLE_LINK),
          "https://kiraos.dev emitted with KIRA_MD_STYLE_LINK");
    CHECK(layout_contains_text(&lay, "ok"), "https:// link label preserved");
    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    /* 2. Rejected single-chunk schemes: javascript:, file:, data: */
    const char *bad_links[3] = {
        "[x](javascript:alert(1))",
        "[x](file:///etc/passwd)",
        "[x](data:text/html,hi)"
    };
    for (size_t i = 0U; i < 3U; ++i) {
        CHECK(kira_md_stream_init(&s, 80U) == KIRA_MD_OK, "stream init for bad link");
        CHECK(kira_md_stream_feed(&s, bad_links[i], strlen(bad_links[i])) == KIRA_MD_OK,
              "feed disallowed link");
        memset(&lay, 0, sizeof(lay));
        CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK, "render disallowed link");
        CHECK(!layout_has_style(&lay, KIRA_MD_STYLE_LINK),
              "disallowed scheme rejected to plain text (no KIRA_MD_STYLE_LINK)");
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
    }

    /* 3. Rejected split-chunk javascript: smuggling */
    CHECK(kira_md_stream_init(&s, 80U) == KIRA_MD_OK, "stream init for split javascript:");
    CHECK(kira_md_stream_feed(&s, "[x](java", 8U) == KIRA_MD_OK,
          "feed chunk 1: [x](java");
    CHECK(kira_md_stream_feed(&s, "script:alert(1))", 16U) == KIRA_MD_OK,
          "feed chunk 2: script:alert(1))");
    memset(&lay, 0, sizeof(lay));
    CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK, "render split javascript: link");
    CHECK(!layout_has_style(&lay, KIRA_MD_STYLE_LINK),
          "split-chunk javascript: link rejected to plain text");
    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    if (g_fail == fails_before) {
        printf("[PASS] J13 link allowlist (https allowed; javascript/file/data/split rejected)\n");
    }
}

static void test_j13_synthetic_closing_4_constructs(void) {
    int fails_before = g_fail;
    struct {
        const char *input;
        const char *expected_substr;
        uint8_t     expected_style;
        bool        check_style;
    } cases[4] = {
        { "```c\nint k = 7;",       "int k = 7;",      KIRA_MD_STYLE_NONE,   false },
        { "Hello **unclosed bold",  "unclosed bold",   KIRA_MD_STYLE_BOLD,   true  },
        { "Hello *unclosed italic", "unclosed italic", KIRA_MD_STYLE_ITALIC, true  },
        { "Run `kira-ctl status",   "kira-ctl status", KIRA_MD_STYLE_CODE,   true  }
    };

    for (size_t i = 0U; i < 4U; ++i) {
        kira_md_stream_t s;
        kira_md_layout_t lay;

        CHECK(kira_md_stream_init(&s, 80U) == KIRA_MD_OK, "init for synthetic close case");
        CHECK(kira_md_stream_feed(&s, cases[i].input, strlen(cases[i].input)) == KIRA_MD_OK,
              "feed unclosed markdown construct");
        memset(&lay, 0, sizeof(lay));
        CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK,
              "render unclosed markdown construct cleanly");
        CHECK(lay.line_count > 0U, "synthetic close produces non-empty layout");
        CHECK(layout_contains_text(&lay, cases[i].expected_substr),
              "synthetic close preserves text without dropping content");
        if (cases[i].check_style) {
            CHECK(layout_has_style(&lay, cases[i].expected_style),
                  "synthetic close applies expected inline style");
        }
        kira_md_layout_free(&lay);
        kira_md_stream_free(&s);
    }

    if (g_fail == fails_before) {
        printf("[PASS] J13 4-construct synthetic closing (```, **, *, `)\n");
    }
}

static void test_j13_hard_64k_tail_cap(void) {
    int fails_before = g_fail;
    kira_md_stream_t s;
    kira_md_layout_t lay;
    char block[1024];

    /* Fill 1 KiB chunks with plain ASCII words (no \n\n so nothing freezes) */
    for (size_t i = 0U; i < sizeof(block); ++i) {
        block[i] = ((i % 16U) == 15U) ? ' ' : 'x';
    }

    CHECK(kira_md_stream_init(&s, 80U) == KIRA_MD_OK, "init for 96 KiB tail cap test");
    for (size_t k = 0U; k < 96U; ++k) {
        CHECK(kira_md_stream_feed(&s, block, sizeof(block)) == KIRA_MD_OK,
              "feed 1 KiB chunk within 96 KiB flood");
        CHECK(s.tail_len <= KIRA_MD_STREAM_TAIL_CAP,
              "tail_len stays <= 65536 B during 96 KiB flood");
    }

    CHECK(s.tail_len <= 65536U, "final tail_len <= 65536 B after 96 KiB input");
    memset(&lay, 0, sizeof(lay));
    CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK,
          "render succeeds cleanly at 64 KiB tail cap");
    CHECK(lay.line_count > 0U, "rendered layout non-empty at tail cap");

    kira_md_layout_free(&lay);
    kira_md_stream_free(&s);

    if (g_fail == fails_before) {
        printf("[PASS] J13 hard 64 KiB tail cap under 96 KiB non-breaking feed\n");
    }
}

static void test_j13_tail_height_floor_and_rewrap(void) {
    int fails_before = g_fail;
    kira_md_stream_t s;
    kira_md_layout_t lay;

    CHECK(kira_md_stream_init(&s, 20U) == KIRA_MD_OK, "init stream at max_cols=20");
    CHECK(s.max_cols == 20U && s.tail_height_floor == 0U,
          "initial max_cols=20 and tail_height_floor=0");

    const char *p1 = "alpha beta gamma delta epsilon";
    const char *p2 = " zeta eta theta iota kappa lambda mu nu";
    const char *p3 = " xi omicron pi rho sigma tau upsilon phi";

    CHECK(kira_md_stream_feed(&s, p1, strlen(p1)) == KIRA_MD_OK, "feed p1");
    memset(&lay, 0, sizeof(lay));
    CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK, "render p1");
    size_t floor1 = s.tail_height_floor;
    size_t lines1 = lay.line_count;
    kira_md_layout_free(&lay);

    CHECK(kira_md_stream_feed(&s, p2, strlen(p2)) == KIRA_MD_OK, "feed p2");
    memset(&lay, 0, sizeof(lay));
    CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK, "render p2");
    size_t floor2 = s.tail_height_floor;
    size_t lines2 = lay.line_count;
    kira_md_layout_free(&lay);

    CHECK(kira_md_stream_feed(&s, p3, strlen(p3)) == KIRA_MD_OK, "feed p3");
    memset(&lay, 0, sizeof(lay));
    CHECK(kira_md_stream_render(&s, &lay) == KIRA_MD_OK, "render p3");
    size_t floor3 = s.tail_height_floor;
    size_t lines3 = lay.line_count;
    kira_md_layout_free(&lay);

    CHECK(floor2 >= floor1 && floor3 >= floor2,
          "tail_height_floor is monotonically non-decreasing across stream feeds");
    CHECK(lines2 >= lines1 && lines3 >= lines2 && lines3 >= 3U,
          "rendered line count grows monotonically");
    CHECK(floor3 > 0U, "tail_height_floor becomes > 0 for multi-line streaming tail");

    /* Rewrap to wider column width must reset tail_height_floor to 0 */
    CHECK(kira_md_stream_rewrap(&s, 80U) == KIRA_MD_OK,
          "kira_md_stream_rewrap(80) succeeds");
    CHECK(s.max_cols == 80U, "max_cols updated to 80 on rewrap");
    CHECK(s.tail_height_floor == 0U, "tail_height_floor reset to 0 on rewrap");

    CHECK(kira_md_stream_finish(&s) == KIRA_MD_OK, "kira_md_stream_finish succeeds");
    kira_md_stream_free(&s);

    if (g_fail == fails_before) {
        printf("[PASS] J13 tail_height_floor monotonicity & reset on kira_md_stream_rewrap()\n");
    }
}

static void test_j13_selftest(void) {
    int fails_before = g_fail;
    CHECK(kira_md_stream_w30_selftest() == 0,
          "kira_md_stream_w30_selftest() returns 0");
    if (g_fail == fails_before) {
        printf("[PASS] J13 kira_md_stream_w30_selftest() == 0\n");
    }
}

int main(void) {
    /* Suite 1: P7 Spatial Strip & WCAG 2.2 C40 Dual-Ring Focus */
    test_p7_monitor_isolation();
    test_p7_presets_and_culling();
    test_p7_focus_ring_wcag_c40();
    test_p7_selftest();

    /* Suite 2: J13 kira_md_stream Adversarial */
    test_j13_split_osc52_strip();
    test_j13_unterminated_ansi_discard_cap();
    test_j13_link_allowlist();
    test_j13_synthetic_closing_4_constructs();
    test_j13_hard_64k_tail_cap();
    test_j13_tail_height_floor_and_rewrap();
    test_j13_selftest();

    printf("test_w30_t2: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
