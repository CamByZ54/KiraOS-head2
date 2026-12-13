/*
 * kira_keymap.h — Linux evdev Keymap & OS Shortcut Engine for KiraOS v0.6.0
 *
 * Pure C11, zero external libraries. Translates Linux <linux/input-event-codes.h>
 * keycodes with live Shift/CapsLock/Ctrl/Alt/Super/NumLock/ScrollLock tracking
 * into ASCII / control characters and detects global KiraOS desktop shortcuts.
 */
#ifndef KIRA_KEYMAP_H
#define KIRA_KEYMAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Evdev key event values (matches Linux input_event.value) */
typedef enum {
    KIRA_KEY_RELEASE = 0,
    KIRA_KEY_PRESS   = 1,
    KIRA_KEY_REPEAT  = 2
} kira_key_action_t;

/* Live modifier bitmask flags */
typedef enum {
    KIRA_MOD_NONE       = 0U,
    KIRA_MOD_SHIFT      = (1U << 0),
    KIRA_MOD_CTRL       = (1U << 1),
    KIRA_MOD_ALT        = (1U << 2),
    KIRA_MOD_SUPER      = (1U << 3),
    KIRA_MOD_CAPSLOCK   = (1U << 4),
    KIRA_MOD_NUMLOCK    = (1U << 5),
    KIRA_MOD_SCROLLLOCK = (1U << 6)
} kira_mod_mask_t;

/* Global KiraOS desktop shortcuts */
typedef enum {
    KIRA_SHORTCUT_NONE = 0,
    KIRA_SHORTCUT_SPOTLIGHT,          /* Super + Space       */
    KIRA_SHORTCUT_WINDOW_SWITCH,      /* Alt + Tab           */
    KIRA_SHORTCUT_WINDOW_SWITCH_PREV, /* Alt + Shift + Tab   */
    KIRA_SHORTCUT_TERMINAL,           /* Ctrl + Alt + T      */
    KIRA_SHORTCUT_CLOSE_WINDOW,       /* Alt + F4            */
    KIRA_SHORTCUT_LOCK_SCREEN,        /* Super + L           */
    KIRA_SHORTCUT_SHOW_DESKTOP,       /* Super + D           */
    KIRA_SHORTCUT_MAXIMIZE_WINDOW,    /* Super + Up          */
    KIRA_SHORTCUT_MINIMIZE_WINDOW,    /* Super + Down        */
    KIRA_SHORTCUT_SCREENSHOT          /* SysRq / PrintScreen */
} kira_shortcut_t;

/* Result of processing a single evdev key event */
typedef struct {
    uint16_t          keycode;              /* Linux KEY_* code                  */
    kira_key_action_t action;               /* Release (0), Press (1), Repeat (2)*/
    uint32_t          modifiers;            /* Active kira_mod_mask_t bitmask    */
    uint8_t           ascii;                /* Translated ASCII/ctrl byte, or 0  */
    bool              has_ascii;            /* True if ascii holds a valid byte  */
    bool              is_modifier_key;      /* True if keycode is a mod/lock key */
    kira_shortcut_t   shortcut;             /* Detected OS shortcut, or NONE     */
} kira_key_event_t;

/* Stateful evdev keymap engine */
typedef struct {
    /* Individual physical modifier states so releasing one side preserves the other */
    bool left_shift;
    bool right_shift;
    bool left_ctrl;
    bool right_ctrl;
    bool left_alt;
    bool right_alt;
    bool left_super;
    bool right_super;

    /* Toggled lock states */
    bool caps_lock;
    bool num_lock;
    bool scroll_lock;
} kira_keymap_t;

/* Lifecycle */
void kira_keymap_init(kira_keymap_t *km);
void kira_keymap_reset(kira_keymap_t *km);

/* Query live modifier bitmask */
uint32_t kira_keymap_modifiers(const kira_keymap_t *km);

/* Process an evdev key event (keycode from <linux/input-event-codes.h>, value 0/1/2) */
kira_key_event_t kira_keymap_process(kira_keymap_t *km, uint16_t keycode, int32_t value);

/* Human-readable name for a shortcut enum */
const char *kira_shortcut_name(kira_shortcut_t shortcut);

/*
 * Format a translated key event into a VT100/ANSI byte sequence suitable for
 * writing to a Linux PTY (handles ASCII/ctrl bytes plus arrows/Home/End/etc.).
 * Returns the number of bytes written to buf (0 if nothing to emit).
 */
size_t kira_keymap_to_vt_seq(const kira_key_event_t *ev, char *buf, size_t buf_size);

#endif /* KIRA_KEYMAP_H */
