#include "kira_wayland_input_method.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_tests_passed = 0;

typedef struct {
    size_t count;
    kira_ime_event_type_t last_type;
    uint32_t last_serial;
} test_cb_state_t;

static void on_ime_event(const kira_ime_event_t *ev, void *user_data) {
    test_cb_state_t *st = (test_cb_state_t *)user_data;
    st->count++;
    st->last_type = ev->type;
    st->last_serial = ev->serial;
}

static void test_utf8_validation_and_boundaries(void) {
    const char *namaste = "नमस्ते"; /* 6 codepoints, 18 UTF-8 bytes */
    assert(strlen(namaste) == 18U);
    assert(kira_ime_utf8_validate(namaste, 18U));
    assert(kira_ime_utf8_char_count(namaste, 18U) == 6U);

    /* Valid boundaries are multiples of 3 */
    assert(kira_ime_utf8_is_boundary(namaste, 18U, 0U));
    assert(kira_ime_utf8_is_boundary(namaste, 18U, 3U));
    assert(kira_ime_utf8_is_boundary(namaste, 18U, 18U));
    /* Mid-codepoint offsets must be rejected */
    assert(!kira_ime_utf8_is_boundary(namaste, 18U, 1U));
    assert(!kira_ime_utf8_is_boundary(namaste, 18U, 2U));
    assert(!kira_ime_utf8_is_boundary(namaste, 18U, 19U));

    /* Invalid UTF-8 sequences: overlong, surrogate, > U+10FFFF */
    const unsigned char overlong[2] = { 0xC0U, 0xAFU };
    const unsigned char surrogate[3] = { 0xEDU, 0xA0U, 0x80U };
    const unsigned char out_of_range[4] = { 0xF4U, 0x90U, 0x80U, 0x80U };
    assert(!kira_ime_utf8_validate((const char *)overlong, sizeof(overlong)));
    assert(!kira_ime_utf8_validate((const char *)surrogate, sizeof(surrogate)));
    assert(!kira_ime_utf8_validate((const char *)out_of_range, sizeof(out_of_range)));

    g_tests_passed++;
}

static void test_double_buffered_state_machine(void) {
    kira_ime_context_t ctx;
    assert(kira_ime_init(&ctx, KIRA_IME_MODE_HINDI_PHONETIC) == KIRA_IME_OK);

    /* Requests before enter must fail with NOT_FOCUSED */
    assert(kira_ime_enable(&ctx) == KIRA_IME_ERR_NOT_FOCUSED);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_ERR_NOT_FOCUSED);

    /* Focus surface 42 */
    assert(kira_ime_enter(&ctx, 42U) == KIRA_IME_OK);
    assert(ctx.focused && ctx.focused_surface_id == 42U);

    kira_ime_event_t ev;
    assert(kira_ime_poll_event(&ctx, &ev));
    assert(ev.type == KIRA_IME_EVENT_ENTER && ev.surface_id == 42U);

    /* Queue pending state — committed state MUST remain untouched until commit() */
    assert(kira_ime_enable(&ctx) == KIRA_IME_OK);
    assert(kira_ime_set_surrounding_text(&ctx, "नमस्ते", 18U, 18U) == KIRA_IME_OK);
    assert(kira_ime_set_text_change_cause(&ctx, KIRA_IME_CHANGE_CAUSE_OTHER) == KIRA_IME_OK);
    assert(kira_ime_set_content_type(&ctx,
                                     KIRA_IME_HINT_COMPLETION | KIRA_IME_HINT_MULTILINE,
                                     KIRA_IME_PURPOSE_NORMAL) == KIRA_IME_OK);
    assert(kira_ime_set_cursor_rectangle(&ctx, 120, 240, 2, 22) == KIRA_IME_OK);

    /* Verify committed state is still default/disabled */
    assert(!ctx.committed.enabled);
    assert(ctx.committed.surrounding_text[0] == '\0');
    assert(ctx.committed.cursor_rect.x == 0);
    assert(ctx.pending.enabled);
    assert(ctx.pending.dirty_flags != KIRA_IME_PENDING_NONE);

    /* Reject invalid mid-codepoint cursor and negative rect */
    assert(kira_ime_set_surrounding_text(&ctx, "नमस्ते", 1U, 1U) == KIRA_IME_ERR_INVALID_CURSOR);
    assert(kira_ime_set_cursor_rectangle(&ctx, 0, 0, -5, 10) == KIRA_IME_ERR_INVALID_RECT);

    /* Commit #1 promotes pending -> committed and emits DONE(1) */
    uint32_t serial1 = 0U;
    assert(kira_ime_commit(&ctx, &serial1) == KIRA_IME_OK);
    assert(serial1 == 1U);
    assert(ctx.committed.enabled);
    assert(strcmp(ctx.committed.surrounding_text, "नमस्ते") == 0);
    assert(ctx.committed.surrounding_cursor == 18U);
    assert(ctx.committed.text_change_cause == KIRA_IME_CHANGE_CAUSE_OTHER);
    assert(ctx.committed.content_hint == (KIRA_IME_HINT_COMPLETION | KIRA_IME_HINT_MULTILINE));
    assert(ctx.committed.content_purpose == KIRA_IME_PURPOSE_NORMAL);
    assert(ctx.committed.cursor_rect.x == 120 && ctx.committed.cursor_rect.height == 22);
    assert(ctx.pending.dirty_flags == KIRA_IME_PENDING_NONE);

    assert(kira_ime_poll_event(&ctx, &ev));
    assert(ev.type == KIRA_IME_EVENT_DONE && ev.serial == 1U);

    /* Re-enabling resets pending surrounding/content/cursor per zwp_text_input_v3 */
    assert(kira_ime_enable(&ctx) == KIRA_IME_OK);
    assert(ctx.pending.surrounding_text[0] == '\0');
    assert(ctx.pending.cursor_rect.width == 0);
    /* Committed still holds previous snapshot until next commit */
    assert(strcmp(ctx.committed.surrounding_text, "नमस्ते") == 0);

    uint32_t serial2 = 0U;
    assert(kira_ime_commit(&ctx, &serial2) == KIRA_IME_OK);
    assert(serial2 == 2U);
    assert(ctx.committed.surrounding_text[0] == '\0');
    assert(kira_ime_poll_event(&ctx, &ev) && ev.type == KIRA_IME_EVENT_DONE && ev.serial == 2U);

    /* Disable + commit clears active preedit and emits PREEDIT("") + DONE(3) */
    assert(kira_ime_feed_text(&ctx, "kira") == KIRA_IME_OK);
    assert(ctx.comp.active);
    kira_ime_clear_events(&ctx);

    assert(kira_ime_disable(&ctx) == KIRA_IME_OK);
    assert(ctx.committed.enabled); /* still enabled until commit */
    uint32_t serial3 = 0U;
    assert(kira_ime_commit(&ctx, &serial3) == KIRA_IME_OK);
    assert(serial3 == 3U);
    assert(!ctx.committed.enabled);
    assert(!ctx.comp.active);

    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_PREEDIT_STRING &&
           ev.text[0] == '\0');
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_DONE &&
           ev.serial == 3U);

    /* Leave surface */
    assert(kira_ime_leave(&ctx, 42U) == KIRA_IME_OK);
    assert(!ctx.focused);
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_LEAVE &&
           ev.surface_id == 42U);

    g_tests_passed++;
}

static void test_hindi_transliteration_lexicon_and_rules(void) {
    char out[KIRA_IME_PREEDIT_MAX];
    size_t len = 0U;

    /* Required lexicon mappings */
    assert(kira_ime_transliterate_hindi("namaste", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "नमस्ते") == 0 && len == 18U);

    assert(kira_ime_transliterate_hindi("bharat", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "भारत") == 0 && len == 12U);

    assert(kira_ime_transliterate_hindi("kira", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "कीरा") == 0 && len == 12U);

    assert(kira_ime_transliterate_hindi("shukriya", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "शुक्रिया") == 0 && len == 24U);

    /* Case-insensitive lexicon matching */
    assert(kira_ime_transliterate_hindi("NAMASTE", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "नमस्ते") == 0);
    assert(kira_ime_transliterate_hindi("Bharat", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "भारत") == 0);

    /* Rule-based transliteration for non-lexicon words */
    assert(kira_ime_transliterate_hindi("raam", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "राम") == 0);
    assert(kira_ime_utf8_validate(out, len));

    assert(kira_ime_transliterate_hindi("seetaa", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "सीता") == 0);

    assert(kira_ime_transliterate_hindi("prabhaat", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "प्रभात") == 0);

    assert(kira_ime_transliterate_hindi("kiran", out, sizeof(out), &len) == KIRA_IME_OK);
    assert(strcmp(out, "किरन") == 0);

    g_tests_passed++;
}

static void test_preedit_cursor_candidates_and_commit(void) {
    kira_ime_context_t ctx;
    test_cb_state_t cb_state = { 0U, KIRA_IME_EVENT_NONE, 0U };

    assert(kira_ime_init(&ctx, KIRA_IME_MODE_HINDI_PHONETIC) == KIRA_IME_OK);
    kira_ime_set_event_callback(&ctx, on_ime_event, &cb_state);

    assert(kira_ime_enter(&ctx, 7U) == KIRA_IME_OK);
    assert(kira_ime_enable(&ctx) == KIRA_IME_OK);
    uint32_t serial = 0U;
    assert(kira_ime_commit(&ctx, &serial) == KIRA_IME_OK);
    assert(serial == 1U);
    kira_ime_clear_events(&ctx);

    /* Prefix typing "nam" -> candidate list includes "नमस्ते" and "नमस्कार" */
    assert(kira_ime_feed_text(&ctx, "nam") == KIRA_IME_OK);
    assert(ctx.comp.active);
    assert(ctx.comp.candidate_count >= 3U && ctx.comp.candidate_count <= KIRA_IME_CANDIDATE_MAX);

    bool found_namaste = false;
    bool found_namaskar = false;
    for (size_t i = 0U; i < ctx.comp.candidate_count; ++i) {
        if (strcmp(ctx.comp.candidates[i].text, "नमस्ते") == 0) {
            found_namaste = true;
        }
        if (strcmp(ctx.comp.candidates[i].text, "नमस्कार") == 0) {
            found_namaskar = true;
        }
    }
    assert(found_namaste && found_namaskar);

    /* Finish typing "aste" -> "namaste" -> top candidate is "नमस्ते" */
    assert(kira_ime_feed_text(&ctx, "aste") == KIRA_IME_OK);
    assert(strcmp(ctx.comp.preedit, "नमस्ते") == 0);
    assert(ctx.comp.preedit_len == 18U);
    assert(ctx.comp.cursor_begin == 0 && ctx.comp.cursor_end == 18);

    /* Preedit UTF-8 byte highlight cursor adjustment */
    assert(kira_ime_set_preedit_cursor(&ctx, 3, 9) == KIRA_IME_OK);
    assert(ctx.comp.cursor_begin == 3 && ctx.comp.cursor_end == 9);
    /* Mid-codepoint highlight must fail */
    assert(kira_ime_set_preedit_cursor(&ctx, 1, 4) == KIRA_IME_ERR_INVALID_CURSOR);
    /* Hidden cursor (-1, -1) is valid per zwp_text_input_v3 */
    assert(kira_ime_set_preedit_cursor(&ctx, -1, -1) == KIRA_IME_OK);
    assert(ctx.comp.cursor_begin == -1 && ctx.comp.cursor_end == -1);

    /* Commit preedit -> emits PREEDIT("") + COMMIT_STRING("नमस्ते") + DONE(1) */
    kira_ime_clear_events(&ctx);
    assert(kira_ime_commit_preedit(&ctx) == KIRA_IME_OK);
    assert(!ctx.comp.active);
    assert(strcmp(ctx.last_commit_string, "नमस्ते") == 0);
    assert(ctx.total_commits == 1U);

    kira_ime_event_t ev;
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_PREEDIT_STRING && ev.text[0] == '\0');
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_COMMIT_STRING &&
           strcmp(ev.text, "नमस्ते") == 0 &&
           kira_ime_utf8_validate(ev.text, strlen(ev.text)));
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_DONE && ev.serial == serial);

    /* Candidate cycling on "kira": candidate[0]="कीरा", candidate[1]="किरा" */
    assert(kira_ime_feed_text(&ctx, "kira") == KIRA_IME_OK);
    assert(strcmp(ctx.comp.candidates[0].text, "कीरा") == 0);
    assert(strcmp(ctx.comp.candidates[1].text, "किरा") == 0);
    assert(kira_ime_next_candidate(&ctx) == KIRA_IME_OK);
    assert(strcmp(ctx.comp.preedit, "किरा") == 0);
    assert(kira_ime_prev_candidate(&ctx) == KIRA_IME_OK);
    assert(strcmp(ctx.comp.preedit, "कीरा") == 0);
    assert(kira_ime_commit_candidate(&ctx, 0U) == KIRA_IME_OK);
    assert(strcmp(ctx.last_commit_string, "कीरा") == 0);

    /* Backspace during composition & cancel_preedit */
    assert(kira_ime_feed_text(&ctx, "bharatx") == KIRA_IME_OK);
    assert(kira_ime_backspace(&ctx) == KIRA_IME_OK);
    assert(strcmp(ctx.comp.preedit, "भारत") == 0);
    assert(kira_ime_commit_preedit(&ctx) == KIRA_IME_OK);
    assert(strcmp(ctx.last_commit_string, "भारत") == 0);

    assert(kira_ime_feed_text(&ctx, "shukriya") == KIRA_IME_OK);
    assert(strcmp(ctx.comp.preedit, "शुक्रिया") == 0);
    assert(kira_ime_commit_preedit(&ctx) == KIRA_IME_OK);
    assert(strcmp(ctx.last_commit_string, "शुक्रिया") == 0);

    /* Cancel preedit without committing */
    uint64_t commits_before = ctx.total_commits;
    assert(kira_ime_feed_text(&ctx, "swagat") == KIRA_IME_OK);
    assert(kira_ime_cancel_preedit(&ctx) == KIRA_IME_OK);
    assert(!ctx.comp.active);
    assert(ctx.total_commits == commits_before);

    /* Backspace when preedit is empty emits DELETE_SURROUNDING_TEXT for 3-byte Hindi char */
    assert(kira_ime_set_surrounding_text(&ctx, "भारत", 12U, 12U) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, &serial) == KIRA_IME_OK);
    kira_ime_clear_events(&ctx);
    assert(kira_ime_backspace(&ctx) == KIRA_IME_OK);
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_DELETE_SURROUNDING_TEXT &&
           ev.delete_before_bytes == 3U &&
           ev.delete_after_bytes == 0U);
    assert(kira_ime_poll_event(&ctx, &ev) && ev.type == KIRA_IME_EVENT_DONE);

    assert(cb_state.count > 0U);
    g_tests_passed++;
}

static void test_password_inhibit_and_direct_mode(void) {
    kira_ime_context_t ctx;
    assert(kira_ime_init(&ctx, KIRA_IME_MODE_HINDI_PHONETIC) == KIRA_IME_OK);
    assert(kira_ime_enter(&ctx, 99U) == KIRA_IME_OK);
    assert(kira_ime_enable(&ctx) == KIRA_IME_OK);
    assert(kira_ime_set_content_type(&ctx,
                                     KIRA_IME_HINT_SENSITIVE_DATA,
                                     KIRA_IME_PURPOSE_PASSWORD) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(kira_ime_is_composition_inhibited(&ctx));

    kira_ime_clear_events(&ctx);
    assert(kira_ime_feed_ascii(&ctx, 'k') == KIRA_IME_OK);
    assert(!ctx.comp.active);
    /* P1 fix: sensitive PASSWORD keystrokes must NEVER be retained in ctx.last_commit_string */
    assert(ctx.last_commit_string[0] == '\0');

    /* Switch back to normal purpose, test direct mode */
    assert(kira_ime_set_content_type(&ctx, KIRA_IME_HINT_NONE, KIRA_IME_PURPOSE_NORMAL) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(!kira_ime_is_composition_inhibited(&ctx));

    assert(kira_ime_set_mode(&ctx, KIRA_IME_MODE_DIRECT) == KIRA_IME_OK);
    assert(kira_ime_get_mode(&ctx) == KIRA_IME_MODE_DIRECT);
    assert(kira_ime_feed_ascii(&ctx, 'A') == KIRA_IME_OK);
    assert(!ctx.comp.active);
    assert(strcmp(ctx.last_commit_string, "A") == 0);

    g_tests_passed++;
}

static void test_popup_anchor_export_and_clamping(void) {
    kira_ime_context_t ctx;
    kira_ime_anchor_t anchor;
    assert(kira_ime_init(&ctx, KIRA_IME_MODE_HINDI_PHONETIC) == KIRA_IME_OK);

    /* NULL and invalid surface bounds must return -1 */
    assert(kira_ime_get_popup_anchor(NULL, 1920, 1080, &anchor) == -1);
    assert(kira_ime_get_popup_anchor(&ctx, 1920, 1080, NULL) == -1);
    assert(kira_ime_get_popup_anchor(&ctx, 0, 1080, &anchor) == -1);
    assert(kira_ime_get_popup_anchor(&ctx, 1920, 0, &anchor) == -1);
    assert(kira_ime_get_popup_anchor(&ctx, -100, 1080, &anchor) == -1);
    assert(kira_ime_get_popup_anchor(&ctx, 1920, -50, &anchor) == -1);

    /* Focus, enable, set interior cursor rect */
    assert(kira_ime_enter(&ctx, 11U) == KIRA_IME_OK);
    assert(kira_ime_enable(&ctx) == KIRA_IME_OK);
    assert(kira_ime_set_cursor_rectangle(&ctx, 120, 240, 4, 22) == KIRA_IME_OK);

    /* Pending rect must NOT appear before commit */
    assert(kira_ime_get_popup_anchor(&ctx, 800, 600, &anchor) == 0);
    assert(anchor.x == 0 && anchor.y == 0 && anchor.w == 0 && anchor.h == 0);

    /* After commit, interior rect is exported verbatim */
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(kira_ime_get_popup_anchor(&ctx, 800, 600, &anchor) == 0);
    assert(anchor.x == 120 && anchor.y == 240 && anchor.w == 4 && anchor.h == 22);

    /* Partially off top-left edge clamps origin to 0 and trims width/height */
    assert(kira_ime_set_cursor_rectangle(&ctx, -15, -10, 40, 25) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(kira_ime_get_popup_anchor(&ctx, 800, 600, &anchor) == 0);
    assert(anchor.x == 0 && anchor.y == 0 && anchor.w == 25 && anchor.h == 15);

    /* Partially off bottom-right edge clamps width/height inside [0, surf_w] x [0, surf_h] */
    assert(kira_ime_set_cursor_rectangle(&ctx, 790, 585, 30, 40) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(kira_ime_get_popup_anchor(&ctx, 800, 600, &anchor) == 0);
    assert(anchor.x == 790 && anchor.y == 585 && anchor.w == 10 && anchor.h == 15);

    /* Completely off-screen negative clamps to (0, 0, 0, 0) */
    assert(kira_ime_set_cursor_rectangle(&ctx, -100, -80, 20, 20) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(kira_ime_get_popup_anchor(&ctx, 800, 600, &anchor) == 0);
    assert(anchor.x == 0 && anchor.y == 0 && anchor.w == 0 && anchor.h == 0);

    /* Completely off-screen positive clamps to (surf_w, surf_h, 0, 0) */
    assert(kira_ime_set_cursor_rectangle(&ctx, 1000, 900, 30, 30) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(kira_ime_get_popup_anchor(&ctx, 800, 600, &anchor) == 0);
    assert(anchor.x == 800 && anchor.y == 600 && anchor.w == 0 && anchor.h == 0);

    /* Rect spanning beyond all 4 edges clamps to full surface */
    assert(kira_ime_set_cursor_rectangle(&ctx, -50, -50, 2000, 2000) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(kira_ime_get_popup_anchor(&ctx, 800, 600, &anchor) == 0);
    assert(anchor.x == 0 && anchor.y == 0 && anchor.w == 800 && anchor.h == 600);

    /* Extreme INT32_MAX coordinates must not overflow */
    assert(kira_ime_set_cursor_rectangle(&ctx, INT32_MAX, INT32_MAX, INT32_MAX, INT32_MAX) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);
    assert(kira_ime_get_popup_anchor(&ctx, 800, 600, &anchor) == 0);
    assert(anchor.x == 800 && anchor.y == 600 && anchor.w == 0 && anchor.h == 0);

    g_tests_passed++;
}

static bool is_all_zero(const void *ptr, size_t len) {
    const unsigned char *p = (const unsigned char *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        if (p[i] != 0U) {
            return false;
        }
    }
    return true;
}

static void test_secure_zero_api(void) {
    /* NULL and zero-length calls must be safe no-ops */
    kira_ime_secure_zero(NULL, 32U);

    char secret[64];
    memset(secret, 0x5A, sizeof(secret));
    const char *hindi_secret = "नमस्ते_pass_1234";
    memcpy(secret, hindi_secret, strlen(hindi_secret) + 1U);

    kira_ime_secure_zero(secret, 0U);
    assert(secret[0] != '\0');

    kira_ime_secure_zero(secret, sizeof(secret));
    assert(is_all_zero(secret, sizeof(secret)));

    g_tests_passed++;
}

static void test_password_and_pin_hard_cut_blocks_preedit(void) {
    kira_ime_context_t ctx;
    kira_ime_event_t ev;
    uint32_t serial = 0U;

    assert(kira_ime_init(&ctx, KIRA_IME_MODE_HINDI_PHONETIC) == KIRA_IME_OK);
    assert(kira_ime_enter(&ctx, 101U) == KIRA_IME_OK);
    assert(kira_ime_enable(&ctx) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, &serial) == KIRA_IME_OK);

    /* Commit a Hindi word so last_commit_string is non-zero, then start active Hindi preedit */
    assert(kira_ime_feed_text(&ctx, "bharat") == KIRA_IME_OK);
    assert(kira_ime_commit_preedit(&ctx) == KIRA_IME_OK);
    assert(strcmp(ctx.last_commit_string, "भारत") == 0);

    assert(kira_ime_feed_text(&ctx, "namaste") == KIRA_IME_OK);
    assert(ctx.comp.active);
    assert(strcmp(ctx.comp.preedit, "नमस्ते") == 0);
    assert(!is_all_zero(&ctx.comp, sizeof(ctx.comp)));

    /* (a1) Transition to PASSWORD must hard-cut active preedit, last_commit_string, and prior events[] */
    assert(kira_ime_set_content_type(&ctx, KIRA_IME_HINT_NONE, KIRA_IME_PURPOSE_PASSWORD) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, &serial) == KIRA_IME_OK);

    assert(!ctx.comp.active);
    assert(is_all_zero(&ctx.comp, sizeof(ctx.comp)));
    assert(is_all_zero(ctx.last_commit_string, sizeof(ctx.last_commit_string)));

    /* Only PREEDIT("") and DONE(serial) should be queued; all event text buffers must be all-zero */
    for (size_t i = 0U; i < KIRA_IME_EVENT_QUEUE_CAP; ++i) {
        assert(is_all_zero(ctx.events[i].text, sizeof(ctx.events[i].text)));
    }
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_PREEDIT_STRING &&
           ev.text[0] == '\0');
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_DONE &&
           ev.serial == serial);
    assert(is_all_zero(ctx.events, sizeof(ctx.events)));

    /* Preedit insertion must be blocked while in PASSWORD purpose */
    assert(kira_ime_feed_text(&ctx, "namaste") == KIRA_IME_OK);
    assert(!ctx.comp.active);
    assert(is_all_zero(&ctx.comp, sizeof(ctx.comp)));
    assert(kira_ime_commit_preedit(&ctx) == KIRA_IME_ERR_NO_PREEDIT);
    assert(kira_ime_select_candidate(&ctx, 0U) == KIRA_IME_ERR_NO_PREEDIT);
    assert(kira_ime_set_preedit_cursor(&ctx, 0, 0) == KIRA_IME_ERR_NO_PREEDIT);

    /* (a2) Return to NORMAL, compose active Hindi preedit, then switch to PIN */
    assert(kira_ime_set_content_type(&ctx, KIRA_IME_HINT_NONE, KIRA_IME_PURPOSE_NORMAL) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, &serial) == KIRA_IME_OK);
    assert(!kira_ime_is_composition_inhibited(&ctx));

    assert(kira_ime_feed_text(&ctx, "kira") == KIRA_IME_OK);
    assert(kira_ime_commit_preedit(&ctx) == KIRA_IME_OK);
    assert(strcmp(ctx.last_commit_string, "कीरा") == 0);

    assert(kira_ime_feed_text(&ctx, "shukriya") == KIRA_IME_OK);
    assert(ctx.comp.active);
    assert(strcmp(ctx.comp.preedit, "शुक्रिया") == 0);

    assert(kira_ime_set_content_type(&ctx, KIRA_IME_HINT_NONE, KIRA_IME_PURPOSE_PIN) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, &serial) == KIRA_IME_OK);

    assert(!ctx.comp.active);
    assert(is_all_zero(&ctx.comp, sizeof(ctx.comp)));
    assert(is_all_zero(ctx.last_commit_string, sizeof(ctx.last_commit_string)));
    for (size_t i = 0U; i < KIRA_IME_EVENT_QUEUE_CAP; ++i) {
        assert(is_all_zero(ctx.events[i].text, sizeof(ctx.events[i].text)));
    }
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_PREEDIT_STRING &&
           ev.text[0] == '\0');
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_DONE &&
           ev.serial == serial);
    assert(is_all_zero(ctx.events, sizeof(ctx.events)));

    /* Preedit insertion must be blocked while in PIN purpose */
    assert(kira_ime_feed_text(&ctx, "1234") == KIRA_IME_OK);
    assert(!ctx.comp.active);
    assert(is_all_zero(&ctx.comp, sizeof(ctx.comp)));
    assert(kira_ime_commit_preedit(&ctx) == KIRA_IME_ERR_NO_PREEDIT);

    /* (a3) Direct kira_ime_hard_cut_sensitive() call scrubs active preedit, commit, and events */
    assert(kira_ime_set_content_type(&ctx, KIRA_IME_HINT_NONE, KIRA_IME_PURPOSE_NORMAL) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, &serial) == KIRA_IME_OK);
    assert(kira_ime_feed_text(&ctx, "namaste") == KIRA_IME_OK);
    assert(ctx.comp.active);
    kira_ime_hard_cut_sensitive(&ctx);
    assert(!ctx.comp.active);
    assert(is_all_zero(&ctx.comp, sizeof(ctx.comp)));
    assert(is_all_zero(ctx.last_commit_string, sizeof(ctx.last_commit_string)));
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_PREEDIT_STRING &&
           ev.text[0] == '\0');
    assert(is_all_zero(ctx.events, sizeof(ctx.events)));

    g_tests_passed++;
}

static void test_leave_scrubs_commit_and_events(void) {
    kira_ime_context_t ctx;
    kira_ime_event_t ev;

    assert(kira_ime_init(&ctx, KIRA_IME_MODE_HINDI_PHONETIC) == KIRA_IME_OK);
    assert(kira_ime_enter(&ctx, 202U) == KIRA_IME_OK);
    assert(kira_ime_enable(&ctx) == KIRA_IME_OK);
    assert(kira_ime_set_surrounding_text(&ctx, "नमस्ते भारत", 18U, 18U) == KIRA_IME_OK);
    assert(kira_ime_commit(&ctx, NULL) == KIRA_IME_OK);

    /* Populate last_commit_string, active comp, and multiple events[] slots with Hindi UTF-8 */
    assert(kira_ime_feed_text(&ctx, "namaste") == KIRA_IME_OK);
    assert(kira_ime_commit_preedit(&ctx) == KIRA_IME_OK);
    assert(strcmp(ctx.last_commit_string, "नमस्ते") == 0);
    assert(kira_ime_feed_text(&ctx, "shukriya") == KIRA_IME_OK);
    assert(ctx.comp.active);
    assert(ctx.event_count > 2U);

    /* (b) kira_ime_leave() must scrub comp, last_commit_string, surrounding_text, and events[] */
    assert(kira_ime_leave(&ctx, 202U) == KIRA_IME_OK);
    assert(!ctx.focused);
    assert(is_all_zero(&ctx.comp, sizeof(ctx.comp)));
    assert(is_all_zero(ctx.last_commit_string, sizeof(ctx.last_commit_string)));
    assert(is_all_zero(ctx.pending.surrounding_text, sizeof(ctx.pending.surrounding_text)));
    assert(is_all_zero(ctx.committed.surrounding_text, sizeof(ctx.committed.surrounding_text)));

    /* Every event slot text buffer must be all-zero; slots 1..CAP-1 must be completely zero */
    for (size_t i = 0U; i < KIRA_IME_EVENT_QUEUE_CAP; ++i) {
        assert(is_all_zero(ctx.events[i].text, sizeof(ctx.events[i].text)));
    }
    assert(is_all_zero(&ctx.events[1], sizeof(ctx.events) - sizeof(ctx.events[0])));

    /* Polling the final LEAVE event leaves the entire events[] array 100% zeroed */
    assert(kira_ime_pending_event_count(&ctx) == 1U);
    assert(kira_ime_poll_event(&ctx, &ev) &&
           ev.type == KIRA_IME_EVENT_LEAVE &&
           ev.surface_id == 202U);
    assert(is_all_zero(ctx.events, sizeof(ctx.events)));

    g_tests_passed++;
}

int main(void) {
    test_utf8_validation_and_boundaries();
    test_double_buffered_state_machine();
    test_hindi_transliteration_lexicon_and_rules();
    test_preedit_cursor_candidates_and_commit();
    test_password_inhibit_and_direct_mode();
    test_popup_anchor_export_and_clamping();
    test_secure_zero_api();
    test_password_and_pin_hard_cut_blocks_preedit();
    test_leave_scrubs_commit_and_events();

    printf("PASS: test_wayland_input_method (%d suites passed: zwp_text_input_v3 state machine, UTF-8 preedit/cursor, 8-candidate Hindi/Devanagari IME, N42 KiraSecureIME zeroization + PASSWORD/PIN hard-cut)\n",
           g_tests_passed);
    return 0;
}
