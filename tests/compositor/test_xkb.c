/*
 * test_xkb.c — Unit tests for KiraOS v2.1.0 evdev-to-UTF-8 Keymap & Modifier
 * State Machine (US QWERTY + Hindi InScript Devanagari UTF-8).
 */
#include "kira_xkb.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_us_basic_and_shift_capslock(void) {
    kira_xkb_ctx_t ctx;
    kira_xkb_event_t ev;

    kira_xkb_init(&ctx, KIRA_XKB_LAYOUT_US);
    assert(kira_xkb_get_layout(&ctx) == KIRA_XKB_LAYOUT_US);
    assert(strcmp(kira_xkb_layout_name(KIRA_XKB_LAYOUT_US), "us") == 0);
    assert(kira_xkb_get_mods(&ctx) == KIRA_XKB_MOD_NONE);

    /* Lowercase 'a' */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_A, true, &ev));
    assert(ev.pressed && !ev.is_modifier && ev.repeatable);
    assert(ev.codepoint == 'a' && ev.keysym == 'a');
    assert(ev.utf8_len == 1U && strcmp(ev.utf8, "a") == 0);

    /* Key release emits no UTF-8 text */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_A, false, &ev));
    assert(!ev.pressed && ev.utf8_len == 0U && ev.utf8[0] == '\0');
    assert(ev.keysym == 'a');

    /* Left Shift + 'a' -> 'A' */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTSHIFT, true, &ev));
    assert(ev.is_modifier && !ev.repeatable);
    assert((ev.mods & KIRA_XKB_MOD_SHIFT) != 0U);
    assert(ev.utf8_len == 0U);

    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_A, true, &ev));
    assert(ev.codepoint == 'A' && strcmp(ev.utf8, "A") == 0);

    /* Shifted symbols: Shift + '1' -> '!', Shift + '2' -> '@', Shift + '/' -> '?' */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_1, true, &ev));
    assert(strcmp(ev.utf8, "!") == 0);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_2, true, &ev));
    assert(strcmp(ev.utf8, "@") == 0);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_SLASH, true, &ev));
    assert(strcmp(ev.utf8, "?") == 0);

    /* Overlapping Right Shift keeps SHIFT active when Left Shift is released */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_RIGHTSHIFT, true, &ev));
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTSHIFT, false, &ev));
    assert((kira_xkb_get_mods(&ctx) & KIRA_XKB_MOD_SHIFT) != 0U);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_RIGHTSHIFT, false, &ev));
    assert((kira_xkb_get_mods(&ctx) & KIRA_XKB_MOD_SHIFT) == 0U);

    /* CapsLock toggle ON */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_CAPSLOCK, true, &ev));
    assert((kira_xkb_get_mods(&ctx) & KIRA_XKB_MOD_CAPSLOCK) != 0U);
    /* Repeated press while held should NOT double-toggle */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_CAPSLOCK, true, &ev));
    assert((kira_xkb_get_mods(&ctx) & KIRA_XKB_MOD_CAPSLOCK) != 0U);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_CAPSLOCK, false, &ev));
    assert((kira_xkb_get_mods(&ctx) & KIRA_XKB_MOD_CAPSLOCK) != 0U);

    /* CapsLock ON: letter 'z' -> 'Z', but digit '1' stays '1' */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_Z, true, &ev));
    assert(strcmp(ev.utf8, "Z") == 0);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_1, true, &ev));
    assert(strcmp(ev.utf8, "1") == 0);

    /* CapsLock ON + Shift -> lowercase 'z' (XOR) and shifted symbol '!' */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTSHIFT, true, &ev));
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_Z, true, &ev));
    assert(strcmp(ev.utf8, "z") == 0);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_1, true, &ev));
    assert(strcmp(ev.utf8, "!") == 0);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTSHIFT, false, &ev));

    /* CapsLock toggle OFF */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_CAPSLOCK, true, &ev));
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_CAPSLOCK, false, &ev));
    assert((kira_xkb_get_mods(&ctx) & KIRA_XKB_MOD_CAPSLOCK) == 0U);
}

static void test_control_keys_and_ctrl_c(void) {
    kira_xkb_ctx_t ctx;
    kira_xkb_event_t ev;

    kira_xkb_init(&ctx, KIRA_XKB_LAYOUT_US);

    /* Enter, Tab, Backspace, Esc, Arrows */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_ENTER, true, &ev));
    assert(ev.keysym == KIRA_XKB_SYM_RETURN && ev.utf8_len == 1U && ev.utf8[0] == '\n');

    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_TAB, true, &ev));
    assert(ev.keysym == KIRA_XKB_SYM_TAB && ev.utf8_len == 1U && ev.utf8[0] == '\t');

    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_BACKSPACE, true, &ev));
    assert(ev.keysym == KIRA_XKB_SYM_BACKSPACE && ev.utf8_len == 0U);

    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_ESC, true, &ev));
    assert(ev.keysym == KIRA_XKB_SYM_ESCAPE && ev.utf8_len == 0U);

    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_UP, true, &ev));
    assert(ev.keysym == KIRA_XKB_SYM_UP && ev.utf8_len == 0U);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_DOWN, true, &ev));
    assert(ev.keysym == KIRA_XKB_SYM_DOWN);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFT, true, &ev));
    assert(ev.keysym == KIRA_XKB_SYM_LEFT);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_RIGHT, true, &ev));
    assert(ev.keysym == KIRA_XKB_SYM_RIGHT);

    /* Ctrl+C modifier state: CTRL flag set, keysym 'c', text suppressed */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTCTRL, true, &ev));
    assert((ev.mods & KIRA_XKB_MOD_CTRL) != 0U);

    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_C, true, &ev));
    assert(ev.pressed);
    assert((ev.mods & KIRA_XKB_MOD_CTRL) != 0U);
    assert(ev.keysym == 'c');
    assert(ev.utf8_len == 0U && ev.utf8[0] == '\0');

    /* Release C and LeftCtrl */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_C, false, &ev));
    assert(!ev.pressed && ev.utf8_len == 0U);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTCTRL, false, &ev));
    assert(kira_xkb_get_mods(&ctx) == KIRA_XKB_MOD_NONE);

    /* Alt + Super tracking */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTALT, true, &ev));
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTMETA, true, &ev));
    assert(kira_xkb_get_mods(&ctx) == (KIRA_XKB_MOD_ALT | KIRA_XKB_MOD_SUPER));
    kira_xkb_reset(&ctx);
    assert(kira_xkb_get_mods(&ctx) == KIRA_XKB_MOD_NONE);
}

static void test_hindi_inscript_devanagari(void) {
    kira_xkb_ctx_t ctx;
    kira_xkb_event_t ev;

    kira_xkb_init(&ctx, KIRA_XKB_LAYOUT_US);
    assert(kira_xkb_set_layout(&ctx, KIRA_XKB_LAYOUT_HI_INSCRIPT));
    assert(kira_xkb_get_layout(&ctx) == KIRA_XKB_LAYOUT_HI_INSCRIPT);
    assert(strcmp(kira_xkb_layout_name(KIRA_XKB_LAYOUT_HI_INSCRIPT), "hi-inscript") == 0);

    /* क (U+0915) = E0 A4 95 on key K */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_K, true, &ev));
    assert(ev.layout == KIRA_XKB_LAYOUT_HI_INSCRIPT);
    assert(ev.codepoint == 0x0915U);
    assert(ev.utf8_len == 3U && strcmp(ev.utf8, "\xE0\xA4\x95") == 0);

    /* ख (U+0916) = E0 A4 96 on Shift+K */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTSHIFT, true, &ev));
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_K, true, &ev));
    assert(ev.codepoint == 0x0916U);
    assert(ev.utf8_len == 3U && strcmp(ev.utf8, "\xE0\xA4\x96") == 0);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_LEFTSHIFT, false, &ev));

    /* ग (U+0917) = E0 A4 97 on key I */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_I, true, &ev));
    assert(ev.codepoint == 0x0917U);
    assert(ev.utf8_len == 3U && strcmp(ev.utf8, "\xE0\xA4\x97") == 0);

    /* अ (U+0905) = E0 A4 85 on Shift+D */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_RIGHTSHIFT, true, &ev));
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_D, true, &ev));
    assert(ev.codepoint == 0x0905U);
    assert(ev.utf8_len == 3U && strcmp(ev.utf8, "\xE0\xA4\x85") == 0);

    /* आ (U+0906) = E0 A4 86 on Shift+E */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_E, true, &ev));
    assert(ev.codepoint == 0x0906U);
    assert(ev.utf8_len == 3U && strcmp(ev.utf8, "\xE0\xA4\x86") == 0);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_RIGHTSHIFT, false, &ev));

    /* ा (U+093E) = E0 A4 BE on key E */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_E, true, &ev));
    assert(ev.codepoint == 0x093EU);
    assert(ev.utf8_len == 3U && strcmp(ev.utf8, "\xE0\xA4\xBE") == 0);

    /* े (U+0947) = E0 A5 87 on key S */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_S, true, &ev));
    assert(ev.codepoint == 0x0947U);
    assert(ev.utf8_len == 3U && strcmp(ev.utf8, "\xE0\xA5\x87") == 0);

    /* AltGr + 1 -> Devanagari digit १ (U+0967 = E0 A5 A7) */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_RIGHTALT, true, &ev));
    assert((ev.mods & KIRA_XKB_MOD_ALTGR) != 0U);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_1, true, &ev));
    assert(ev.codepoint == 0x0967U);
    assert(ev.utf8_len == 3U && strcmp(ev.utf8, "\xE0\xA5\xA7") == 0);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_RIGHTALT, false, &ev));

    /* Key release in Hindi layout emits no UTF-8 */
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_K, false, &ev));
    assert(!ev.pressed && ev.utf8_len == 0U && ev.utf8[0] == '\0');

    /* Cycle layout back to US */
    assert(kira_xkb_cycle_layout(&ctx) == KIRA_XKB_LAYOUT_US);
    assert(kira_xkb_process_key(&ctx, KIRA_XKB_KEY_K, true, &ev));
    assert(strcmp(ev.utf8, "k") == 0);
}

static void test_repeat_and_utf8_edge_cases(void) {
    kira_xkb_ctx_t ctx;
    kira_xkb_repeat_t rep;

    kira_xkb_init(&ctx, KIRA_XKB_LAYOUT_US);
    assert(kira_xkb_get_repeat(&ctx, &rep));
    assert(rep.delay_ms == KIRA_XKB_DEFAULT_REPEAT_DELAY_MS);
    assert(rep.rate_hz == KIRA_XKB_DEFAULT_REPEAT_RATE_HZ);

    assert(kira_xkb_set_repeat(&ctx, 250U, 40U));
    assert(kira_xkb_get_repeat(&ctx, &rep));
    assert(rep.delay_ms == 250U && rep.rate_hz == 40U);

    assert(!kira_xkb_key_repeats(KIRA_XKB_KEY_LEFTSHIFT));
    assert(!kira_xkb_key_repeats(KIRA_XKB_KEY_CAPSLOCK));
    assert(kira_xkb_key_repeats(KIRA_XKB_KEY_A));
    assert(kira_xkb_key_repeats(KIRA_XKB_KEY_BACKSPACE));

    /* UTF-8 encoder validation: 1, 2, 3, 4-byte scalar values and surrogate rejection */
    char buf[KIRA_XKB_UTF8_MAX];
    assert(kira_xkb_encode_utf8('A', buf) == 1U && strcmp(buf, "A") == 0);
    assert(kira_xkb_encode_utf8(0x00E9U, buf) == 2U && strcmp(buf, "\xC3\xA9") == 0);
    assert(kira_xkb_encode_utf8(0x20B9U, buf) == 3U && strcmp(buf, "\xE2\x82\xB9") == 0);
    assert(kira_xkb_encode_utf8(0x1F600U, buf) == 4U && strcmp(buf, "\xF0\x9F\x98\x80") == 0);
    assert(kira_xkb_encode_utf8(0xD800U, buf) == 0U);
    assert(kira_xkb_encode_utf8(0x110000U, buf) == 0U);

    /* Invalid args safety */
    assert(!kira_xkb_set_layout(&ctx, KIRA_XKB_LAYOUT_COUNT));
    assert(!kira_xkb_process_key(NULL, KIRA_XKB_KEY_A, true, NULL));
}

int main(void) {
    test_us_basic_and_shift_capslock();
    test_control_keys_and_ctrl_c();
    test_hindi_inscript_devanagari();
    test_repeat_and_utf8_edge_cases();
    printf("PASS: test_xkb (US QWERTY + Hindi InScript Devanagari UTF-8 + modifiers + repeat)\n");
    return 0;
}
