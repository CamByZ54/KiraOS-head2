/*
 * test_keymap.c — Unit test suite for KiraOS v0.6.0 Linux evdev Keymap & Shortcut Engine.
 */
#include "kira_keymap.h"

#include <assert.h>
#include <linux/input-event-codes.h>
#include <stdio.h>
#include <string.h>

static void test_basic_ascii_and_shift(void) {
    kira_keymap_t km;
    kira_keymap_init(&km);

    /* Unshifted letters and digits */
    kira_key_event_t ev = kira_keymap_process(&km, KEY_A, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 'a');
    assert(ev.shortcut == KIRA_SHORTCUT_NONE);
    assert(!ev.is_modifier_key);

    /* Release emits no character */
    ev = kira_keymap_process(&km, KEY_A, KIRA_KEY_RELEASE);
    assert(!ev.has_ascii && ev.ascii == 0);

    ev = kira_keymap_process(&km, KEY_5, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == '5');
    kira_keymap_process(&km, KEY_5, KIRA_KEY_RELEASE);

    /* Hold Left Shift -> uppercase and shifted symbols */
    ev = kira_keymap_process(&km, KEY_LEFTSHIFT, KIRA_KEY_PRESS);
    assert(ev.is_modifier_key);
    assert((ev.modifiers & KIRA_MOD_SHIFT) != 0U);

    ev = kira_keymap_process(&km, KEY_A, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 'A');
    kira_keymap_process(&km, KEY_A, KIRA_KEY_RELEASE);

    ev = kira_keymap_process(&km, KEY_1, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == '!');
    kira_keymap_process(&km, KEY_1, KIRA_KEY_RELEASE);

    ev = kira_keymap_process(&km, KEY_SLASH, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == '?');
    kira_keymap_process(&km, KEY_SLASH, KIRA_KEY_RELEASE);

    /* Press Right Shift while Left Shift is held, then release Left Shift */
    kira_keymap_process(&km, KEY_RIGHTSHIFT, KIRA_KEY_PRESS);
    kira_keymap_process(&km, KEY_LEFTSHIFT, KIRA_KEY_RELEASE);
    assert((kira_keymap_modifiers(&km) & KIRA_MOD_SHIFT) != 0U);

    ev = kira_keymap_process(&km, KEY_Z, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 'Z');
    kira_keymap_process(&km, KEY_Z, KIRA_KEY_RELEASE);

    /* Release Right Shift -> Shift clears */
    kira_keymap_process(&km, KEY_RIGHTSHIFT, KIRA_KEY_RELEASE);
    assert((kira_keymap_modifiers(&km) & KIRA_MOD_SHIFT) == 0U);

    ev = kira_keymap_process(&km, KEY_Z, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 'z');
    kira_keymap_process(&km, KEY_Z, KIRA_KEY_RELEASE);

    printf("[PASS] test_basic_ascii_and_shift\n");
}

static void test_capslock_xor_shift(void) {
    kira_keymap_t km;
    kira_keymap_init(&km);

    /* Toggle CapsLock ON (press toggles, repeat and release do NOT toggle) */
    kira_key_event_t ev = kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_PRESS);
    assert(ev.is_modifier_key);
    assert((ev.modifiers & KIRA_MOD_CAPSLOCK) != 0U);

    ev = kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_REPEAT);
    assert((ev.modifiers & KIRA_MOD_CAPSLOCK) != 0U);

    ev = kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_RELEASE);
    assert((ev.modifiers & KIRA_MOD_CAPSLOCK) != 0U);

    /* Letters become uppercase, digits stay digits */
    ev = kira_keymap_process(&km, KEY_K, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 'K');
    ev = kira_keymap_process(&km, KEY_2, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == '2');

    /* Shift + CapsLock XOR -> letters become lowercase, digits still shift */
    kira_keymap_process(&km, KEY_LEFTSHIFT, KIRA_KEY_PRESS);
    ev = kira_keymap_process(&km, KEY_K, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 'k');
    ev = kira_keymap_process(&km, KEY_2, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == '@');
    kira_keymap_process(&km, KEY_LEFTSHIFT, KIRA_KEY_RELEASE);

    /* Toggle CapsLock OFF */
    kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_PRESS);
    kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_RELEASE);
    assert((kira_keymap_modifiers(&km) & KIRA_MOD_CAPSLOCK) == 0U);

    ev = kira_keymap_process(&km, KEY_K, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 'k');

    printf("[PASS] test_capslock_xor_shift\n");
}

static void test_ctrl_control_chars(void) {
    kira_keymap_t km;
    kira_keymap_init(&km);

    kira_keymap_process(&km, KEY_LEFTCTRL, KIRA_KEY_PRESS);
    assert((kira_keymap_modifiers(&km) & KIRA_MOD_CTRL) != 0U);

    /* Ctrl+C -> 0x03 (ETX / SIGINT) */
    kira_key_event_t ev = kira_keymap_process(&km, KEY_C, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 0x03);
    assert(ev.shortcut == KIRA_SHORTCUT_NONE);

    /* Ctrl+D -> 0x04 (EOT / EOF) */
    ev = kira_keymap_process(&km, KEY_D, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 0x04);
    assert(ev.shortcut == KIRA_SHORTCUT_NONE);

    /* Ctrl+A -> 0x01, Ctrl+Z -> 0x1A, Ctrl+[ -> 0x1B */
    ev = kira_keymap_process(&km, KEY_A, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 0x01);

    ev = kira_keymap_process(&km, KEY_Z, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 0x1A);

    ev = kira_keymap_process(&km, KEY_LEFTBRACE, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 0x1B);

    /* Ctrl+C still produces 0x03 even when Shift or CapsLock is active */
    kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_PRESS);
    kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_RELEASE);
    ev = kira_keymap_process(&km, KEY_C, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == 0x03);

    kira_keymap_process(&km, KEY_LEFTCTRL, KIRA_KEY_RELEASE);
    assert((kira_keymap_modifiers(&km) & KIRA_MOD_CTRL) == 0U);

    printf("[PASS] test_ctrl_control_chars (Ctrl+C=0x03, Ctrl+D=0x04)\n");
}

static void test_os_shortcuts(void) {
    kira_keymap_t km;
    kira_keymap_init(&km);

    /* 1. Super + Space -> Spotlight */
    kira_keymap_process(&km, KEY_LEFTMETA, KIRA_KEY_PRESS);
    kira_key_event_t ev = kira_keymap_process(&km, KEY_SPACE, KIRA_KEY_PRESS);
    assert(ev.shortcut == KIRA_SHORTCUT_SPOTLIGHT);
    assert(!ev.has_ascii);
    assert(strcmp(kira_shortcut_name(ev.shortcut), "SPOTLIGHT") == 0);
    /* Release does not re-trigger shortcut */
    ev = kira_keymap_process(&km, KEY_SPACE, KIRA_KEY_RELEASE);
    assert(ev.shortcut == KIRA_SHORTCUT_NONE);
    kira_keymap_process(&km, KEY_LEFTMETA, KIRA_KEY_RELEASE);

    /* 2. Alt + Tab -> Window Switch (including Right Alt & repeat cycling) */
    kira_keymap_process(&km, KEY_LEFTALT, KIRA_KEY_PRESS);
    ev = kira_keymap_process(&km, KEY_TAB, KIRA_KEY_PRESS);
    assert(ev.shortcut == KIRA_SHORTCUT_WINDOW_SWITCH);
    assert(!ev.has_ascii);
    ev = kira_keymap_process(&km, KEY_TAB, KIRA_KEY_REPEAT);
    assert(ev.shortcut == KIRA_SHORTCUT_WINDOW_SWITCH);
    /* Alt + Shift + Tab -> Previous Window Switch */
    kira_keymap_process(&km, KEY_LEFTSHIFT, KIRA_KEY_PRESS);
    ev = kira_keymap_process(&km, KEY_TAB, KIRA_KEY_PRESS);
    assert(ev.shortcut == KIRA_SHORTCUT_WINDOW_SWITCH_PREV);
    kira_keymap_process(&km, KEY_LEFTSHIFT, KIRA_KEY_RELEASE);
    kira_keymap_process(&km, KEY_LEFTALT, KIRA_KEY_RELEASE);

    /* 3. Ctrl + Alt + T -> Terminal */
    kira_keymap_process(&km, KEY_LEFTCTRL, KIRA_KEY_PRESS);
    kira_keymap_process(&km, KEY_LEFTALT, KIRA_KEY_PRESS);
    ev = kira_keymap_process(&km, KEY_T, KIRA_KEY_PRESS);
    assert(ev.shortcut == KIRA_SHORTCUT_TERMINAL);
    assert(!ev.has_ascii);
    assert(strcmp(kira_shortcut_name(ev.shortcut), "TERMINAL") == 0);
    kira_keymap_process(&km, KEY_T, KIRA_KEY_RELEASE);
    kira_keymap_process(&km, KEY_LEFTALT, KIRA_KEY_RELEASE);
    kira_keymap_process(&km, KEY_LEFTCTRL, KIRA_KEY_RELEASE);

    /* 4. Alt + F4 -> Close Window */
    kira_keymap_process(&km, KEY_RIGHTALT, KIRA_KEY_PRESS);
    ev = kira_keymap_process(&km, KEY_F4, KIRA_KEY_PRESS);
    assert(ev.shortcut == KIRA_SHORTCUT_CLOSE_WINDOW);
    assert(!ev.has_ascii);
    assert(strcmp(kira_shortcut_name(ev.shortcut), "CLOSE_WINDOW") == 0);
    kira_keymap_process(&km, KEY_F4, KIRA_KEY_RELEASE);
    kira_keymap_process(&km, KEY_RIGHTALT, KIRA_KEY_RELEASE);

    /* 5. CapsLock active should NOT break Super+Space or Ctrl+Alt+T */
    kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_PRESS);
    kira_keymap_process(&km, KEY_CAPSLOCK, KIRA_KEY_RELEASE);
    kira_keymap_process(&km, KEY_RIGHTMETA, KIRA_KEY_PRESS);
    ev = kira_keymap_process(&km, KEY_SPACE, KIRA_KEY_PRESS);
    assert(ev.shortcut == KIRA_SHORTCUT_SPOTLIGHT);
    kira_keymap_process(&km, KEY_RIGHTMETA, KIRA_KEY_RELEASE);

    printf("[PASS] test_os_shortcuts (Super+Space, Alt+Tab, Ctrl+Alt+T, Alt+F4)\n");
}

static void test_vt_sequences_and_keypad(void) {
    kira_keymap_t km;
    kira_keymap_init(&km);
    char buf[8];

    /* Arrow key -> ANSI escape sequence */
    kira_key_event_t ev = kira_keymap_process(&km, KEY_UP, KIRA_KEY_PRESS);
    assert(!ev.has_ascii);
    size_t n = kira_keymap_to_vt_seq(&ev, buf, sizeof(buf));
    assert(n == 3 && memcmp(buf, "\x1b[A", 3) == 0);

    /* Enter -> '\n' */
    ev = kira_keymap_process(&km, KEY_ENTER, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == '\n');
    n = kira_keymap_to_vt_seq(&ev, buf, sizeof(buf));
    assert(n == 1 && buf[0] == '\n');

    /* Keypad digits respect NumLock */
    ev = kira_keymap_process(&km, KEY_KP7, KIRA_KEY_PRESS);
    assert(ev.has_ascii && ev.ascii == '7');

    /* Toggle NumLock OFF -> keypad digit stops emitting ASCII */
    kira_keymap_process(&km, KEY_NUMLOCK, KIRA_KEY_PRESS);
    kira_keymap_process(&km, KEY_NUMLOCK, KIRA_KEY_RELEASE);
    ev = kira_keymap_process(&km, KEY_KP7, KIRA_KEY_PRESS);
    assert(!ev.has_ascii);

    printf("[PASS] test_vt_sequences_and_keypad\n");
}

int main(void) {
    test_basic_ascii_and_shift();
    test_capslock_xor_shift();
    test_ctrl_control_chars();
    test_os_shortcuts();
    test_vt_sequences_and_keypad();

    printf("ALL KEYMAP TESTS PASSED (5/5)\n");
    return 0;
}
