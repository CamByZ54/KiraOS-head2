/*
 * kira_keymap.c — Linux evdev Keymap & OS Shortcut Engine for KiraOS v0.6.0
 */
#include "kira_keymap.h"

#include <linux/input-event-codes.h>
#include <string.h>

/* Mask of active non-lock chord modifiers (Shift, Ctrl, Alt, Super) */
#define KIRA_MOD_CHORD_MASK \
    (KIRA_MOD_SHIFT | KIRA_MOD_CTRL | KIRA_MOD_ALT | KIRA_MOD_SUPER)

typedef struct {
    uint16_t keycode;
    char     normal;
    char     shifted;
    bool     is_letter;
} key_map_entry_t;

/* Standard US QWERTY Linux evdev keycode translation table */
static const key_map_entry_t k_us_keymap[] = {
    /* Number row */
    { KEY_GRAVE,      '`',  '~',  false },
    { KEY_1,          '1',  '!',  false },
    { KEY_2,          '2',  '@',  false },
    { KEY_3,          '3',  '#',  false },
    { KEY_4,          '4',  '$',  false },
    { KEY_5,          '5',  '%',  false },
    { KEY_6,          '6',  '^',  false },
    { KEY_7,          '7',  '&',  false },
    { KEY_8,          '8',  '*',  false },
    { KEY_9,          '9',  '(',  false },
    { KEY_0,          '0',  ')',  false },
    { KEY_MINUS,      '-',  '_',  false },
    { KEY_EQUAL,      '=',  '+',  false },

    /* Top letter row */
    { KEY_Q,          'q',  'Q',  true  },
    { KEY_W,          'w',  'W',  true  },
    { KEY_E,          'e',  'E',  true  },
    { KEY_R,          'r',  'R',  true  },
    { KEY_T,          't',  'T',  true  },
    { KEY_Y,          'y',  'Y',  true  },
    { KEY_U,          'u',  'U',  true  },
    { KEY_I,          'i',  'I',  true  },
    { KEY_O,          'o',  'O',  true  },
    { KEY_P,          'p',  'P',  true  },
    { KEY_LEFTBRACE,  '[',  '{',  false },
    { KEY_RIGHTBRACE, ']',  '}',  false },
    { KEY_BACKSLASH,  '\\', '|',  false },

    /* Home letter row */
    { KEY_A,          'a',  'A',  true  },
    { KEY_S,          's',  'S',  true  },
    { KEY_D,          'd',  'D',  true  },
    { KEY_F,          'f',  'F',  true  },
    { KEY_G,          'g',  'G',  true  },
    { KEY_H,          'h',  'H',  true  },
    { KEY_J,          'j',  'J',  true  },
    { KEY_K,          'k',  'K',  true  },
    { KEY_L,          'l',  'L',  true  },
    { KEY_SEMICOLON,  ';',  ':',  false },
    { KEY_APOSTROPHE, '\'', '"',  false },

    /* Bottom letter row */
    { KEY_Z,          'z',  'Z',  true  },
    { KEY_X,          'x',  'X',  true  },
    { KEY_C,          'c',  'C',  true  },
    { KEY_V,          'v',  'V',  true  },
    { KEY_B,          'b',  'B',  true  },
    { KEY_N,          'n',  'N',  true  },
    { KEY_M,          'm',  'M',  true  },
    { KEY_COMMA,      ',',  '<',  false },
    { KEY_DOT,        '.',  '>',  false },
    { KEY_SLASH,      '/',  '?',  false },

    /* Whitespace & basic control keys */
    { KEY_SPACE,      ' ',  ' ',  false },
    { KEY_TAB,        '\t', '\t', false },
    { KEY_ENTER,      '\n', '\n', false },
    { KEY_KPENTER,    '\n', '\n', false },
    { KEY_BACKSPACE,  '\b', '\b', false },
    { KEY_ESC,        0x1B, 0x1B, false },
    { KEY_DELETE,     0x7F, 0x7F, false },

    /* Keypad operators (always produce ASCII) */
    { KEY_KPSLASH,    '/',  '/',  false },
    { KEY_KPASTERISK, '*',  '*',  false },
    { KEY_KPMINUS,    '-',  '-',  false },
    { KEY_KPPLUS,     '+',  '+',  false }
};

void kira_keymap_init(kira_keymap_t *km) {
    if (!km) {
        return;
    }
    memset(km, 0, sizeof(*km));
    /* Default NumLock to enabled on desktop boot */
    km->num_lock = true;
}

void kira_keymap_reset(kira_keymap_t *km) {
    kira_keymap_init(km);
}

uint32_t kira_keymap_modifiers(const kira_keymap_t *km) {
    if (!km) {
        return KIRA_MOD_NONE;
    }
    uint32_t mods = KIRA_MOD_NONE;
    if (km->left_shift || km->right_shift) {
        mods |= KIRA_MOD_SHIFT;
    }
    if (km->left_ctrl || km->right_ctrl) {
        mods |= KIRA_MOD_CTRL;
    }
    if (km->left_alt || km->right_alt) {
        mods |= KIRA_MOD_ALT;
    }
    if (km->left_super || km->right_super) {
        mods |= KIRA_MOD_SUPER;
    }
    if (km->caps_lock) {
        mods |= KIRA_MOD_CAPSLOCK;
    }
    if (km->num_lock) {
        mods |= KIRA_MOD_NUMLOCK;
    }
    if (km->scroll_lock) {
        mods |= KIRA_MOD_SCROLLLOCK;
    }
    return mods;
}

static bool update_modifier_state(kira_keymap_t *km, uint16_t keycode,
                                  kira_key_action_t action) {
    bool down = (action != KIRA_KEY_RELEASE);

    switch (keycode) {
        case KEY_LEFTSHIFT:
            km->left_shift = down;
            return true;
        case KEY_RIGHTSHIFT:
            km->right_shift = down;
            return true;
        case KEY_LEFTCTRL:
            km->left_ctrl = down;
            return true;
        case KEY_RIGHTCTRL:
            km->right_ctrl = down;
            return true;
        case KEY_LEFTALT:
            km->left_alt = down;
            return true;
        case KEY_RIGHTALT:
            km->right_alt = down;
            return true;
        case KEY_LEFTMETA:
            km->left_super = down;
            return true;
        case KEY_RIGHTMETA:
            km->right_super = down;
            return true;
        case KEY_CAPSLOCK:
            if (action == KIRA_KEY_PRESS) {
                km->caps_lock = !km->caps_lock;
            }
            return true;
        case KEY_NUMLOCK:
            if (action == KIRA_KEY_PRESS) {
                km->num_lock = !km->num_lock;
            }
            return true;
        case KEY_SCROLLLOCK:
            if (action == KIRA_KEY_PRESS) {
                km->scroll_lock = !km->scroll_lock;
            }
            return true;
        default:
            return false;
    }
}

static kira_shortcut_t detect_shortcut(uint16_t keycode, uint32_t mods) {
    uint32_t chord = mods & KIRA_MOD_CHORD_MASK;

    /* Super + Space -> Spotlight */
    if (chord == KIRA_MOD_SUPER && keycode == KEY_SPACE) {
        return KIRA_SHORTCUT_SPOTLIGHT;
    }

    /* Alt + Tab -> Window Switch */
    if (chord == KIRA_MOD_ALT && keycode == KEY_TAB) {
        return KIRA_SHORTCUT_WINDOW_SWITCH;
    }

    /* Alt + Shift + Tab -> Previous Window Switch */
    if (chord == (KIRA_MOD_ALT | KIRA_MOD_SHIFT) && keycode == KEY_TAB) {
        return KIRA_SHORTCUT_WINDOW_SWITCH_PREV;
    }

    /* Ctrl + Alt + T -> Terminal */
    if (chord == (KIRA_MOD_CTRL | KIRA_MOD_ALT) && keycode == KEY_T) {
        return KIRA_SHORTCUT_TERMINAL;
    }

    /* Alt + F4 -> Close Window */
    if (chord == KIRA_MOD_ALT && keycode == KEY_F4) {
        return KIRA_SHORTCUT_CLOSE_WINDOW;
    }

    /* Additional KiraOS desktop shortcuts */
    if (chord == KIRA_MOD_SUPER && keycode == KEY_L) {
        return KIRA_SHORTCUT_LOCK_SCREEN;
    }
    if (chord == KIRA_MOD_SUPER && keycode == KEY_D) {
        return KIRA_SHORTCUT_SHOW_DESKTOP;
    }
    if (chord == KIRA_MOD_SUPER && keycode == KEY_UP) {
        return KIRA_SHORTCUT_MAXIMIZE_WINDOW;
    }
    if (chord == KIRA_MOD_SUPER && keycode == KEY_DOWN) {
        return KIRA_SHORTCUT_MINIMIZE_WINDOW;
    }
    if (chord == KIRA_MOD_NONE && keycode == KEY_SYSRQ) {
        return KIRA_SHORTCUT_SCREENSHOT;
    }

    return KIRA_SHORTCUT_NONE;
}

static const key_map_entry_t *lookup_us_key(uint16_t keycode) {
    size_t count = sizeof(k_us_keymap) / sizeof(k_us_keymap[0]);
    for (size_t i = 0; i < count; i++) {
        if (k_us_keymap[i].keycode == keycode) {
            return &k_us_keymap[i];
        }
    }
    return NULL;
}

static bool translate_keypad_digit(uint16_t keycode, uint32_t mods, uint8_t *out) {
    if ((mods & KIRA_MOD_NUMLOCK) == 0U) {
        return false;
    }
    if ((mods & (KIRA_MOD_CTRL | KIRA_MOD_ALT | KIRA_MOD_SUPER)) != 0U) {
        return false;
    }
    switch (keycode) {
        case KEY_KP0:   *out = '0'; return true;
        case KEY_KP1:   *out = '1'; return true;
        case KEY_KP2:   *out = '2'; return true;
        case KEY_KP3:   *out = '3'; return true;
        case KEY_KP4:   *out = '4'; return true;
        case KEY_KP5:   *out = '5'; return true;
        case KEY_KP6:   *out = '6'; return true;
        case KEY_KP7:   *out = '7'; return true;
        case KEY_KP8:   *out = '8'; return true;
        case KEY_KP9:   *out = '9'; return true;
        case KEY_KPDOT: *out = '.'; return true;
        default:        return false;
    }
}

static bool translate_ascii(uint16_t keycode, uint32_t mods, uint8_t *out) {
    if (!out) {
        return false;
    }

    /* Alt or Super chords do not produce plain ASCII characters */
    if ((mods & (KIRA_MOD_ALT | KIRA_MOD_SUPER)) != 0U) {
        return false;
    }

    /* Keypad digits when NumLock is active */
    if (translate_keypad_digit(keycode, mods, out)) {
        return true;
    }

    const key_map_entry_t *entry = lookup_us_key(keycode);
    if (!entry) {
        return false;
    }

    bool shift = (mods & KIRA_MOD_SHIFT) != 0U;
    bool caps  = (mods & KIRA_MOD_CAPSLOCK) != 0U;
    bool ctrl  = (mods & KIRA_MOD_CTRL) != 0U;

    if (ctrl) {
        /* Ctrl + A..Z -> 0x01..0x1A (e.g. Ctrl+C = 0x03, Ctrl+D = 0x04) */
        if (entry->is_letter) {
            *out = (uint8_t)((entry->normal - 'a') + 1);
            return true;
        }
        /* Standard ASCII control punctuation chords */
        switch (keycode) {
            case KEY_2:          *out = 0x00; return true; /* Ctrl+@ (NUL) */
            case KEY_SPACE:      *out = 0x00; return true; /* Ctrl+Space (NUL) */
            case KEY_LEFTBRACE:  *out = 0x1B; return true; /* Ctrl+[ (ESC) */
            case KEY_BACKSLASH:  *out = 0x1C; return true; /* Ctrl+\ (FS)  */
            case KEY_RIGHTBRACE: *out = 0x1D; return true; /* Ctrl+] (GS)  */
            case KEY_6:          *out = 0x1E; return true; /* Ctrl+^ (RS)  */
            case KEY_MINUS:      *out = 0x1F; return true; /* Ctrl+_ (US)  */
            case KEY_BACKSPACE:  *out = 0x7F; return true; /* Ctrl+BS (DEL)*/
            default:             return false;
        }
    }

    if (entry->is_letter) {
        bool upper = (shift != caps); /* Shift XOR CapsLock */
        *out = (uint8_t)(upper ? entry->shifted : entry->normal);
    } else {
        *out = (uint8_t)(shift ? entry->shifted : entry->normal);
    }
    return true;
}

kira_key_event_t kira_keymap_process(kira_keymap_t *km, uint16_t keycode, int32_t value) {
    kira_key_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.keycode = keycode;

    if (value <= 0) {
        ev.action = KIRA_KEY_RELEASE;
    } else if (value == 1) {
        ev.action = KIRA_KEY_PRESS;
    } else {
        ev.action = KIRA_KEY_REPEAT;
    }

    if (!km) {
        return ev;
    }

    /* Update physical modifier / lock state first */
    if (update_modifier_state(km, keycode, ev.action)) {
        ev.is_modifier_key = true;
        ev.modifiers = kira_keymap_modifiers(km);
        return ev;
    }

    ev.modifiers = kira_keymap_modifiers(km);

    /* Releases never emit characters or trigger shortcuts */
    if (ev.action == KIRA_KEY_RELEASE) {
        return ev;
    }

    /* Check OS shortcuts on press (and allow repeat for Alt+Tab cycling) */
    kira_shortcut_t sc = detect_shortcut(keycode, ev.modifiers);
    if (sc != KIRA_SHORTCUT_NONE) {
        if (ev.action == KIRA_KEY_PRESS ||
            sc == KIRA_SHORTCUT_WINDOW_SWITCH ||
            sc == KIRA_SHORTCUT_WINDOW_SWITCH_PREV) {
            ev.shortcut = sc;
        }
        /* Shortcut-bound chords do not leak characters to focused clients */
        return ev;
    }

    /* Translate into ASCII / control byte */
    uint8_t ch = 0;
    if (translate_ascii(keycode, ev.modifiers, &ch)) {
        ev.ascii = ch;
        ev.has_ascii = true;
    }

    return ev;
}

const char *kira_shortcut_name(kira_shortcut_t shortcut) {
    switch (shortcut) {
        case KIRA_SHORTCUT_NONE:               return "NONE";
        case KIRA_SHORTCUT_SPOTLIGHT:          return "SPOTLIGHT";
        case KIRA_SHORTCUT_WINDOW_SWITCH:      return "WINDOW_SWITCH";
        case KIRA_SHORTCUT_WINDOW_SWITCH_PREV: return "WINDOW_SWITCH_PREV";
        case KIRA_SHORTCUT_TERMINAL:           return "TERMINAL";
        case KIRA_SHORTCUT_CLOSE_WINDOW:       return "CLOSE_WINDOW";
        case KIRA_SHORTCUT_LOCK_SCREEN:        return "LOCK_SCREEN";
        case KIRA_SHORTCUT_SHOW_DESKTOP:       return "SHOW_DESKTOP";
        case KIRA_SHORTCUT_MAXIMIZE_WINDOW:    return "MAXIMIZE_WINDOW";
        case KIRA_SHORTCUT_MINIMIZE_WINDOW:    return "MINIMIZE_WINDOW";
        case KIRA_SHORTCUT_SCREENSHOT:         return "SCREENSHOT";
        default:                               return "UNKNOWN";
    }
}

size_t kira_keymap_to_vt_seq(const kira_key_event_t *ev, char *buf, size_t buf_size) {
    if (!ev || !buf || buf_size == 0U) {
        return 0U;
    }
    if (ev->action == KIRA_KEY_RELEASE || ev->shortcut != KIRA_SHORTCUT_NONE) {
        return 0U;
    }
    if (ev->has_ascii) {
        buf[0] = (char)ev->ascii;
        return 1U;
    }

    const char *seq = NULL;
    switch (ev->keycode) {
        case KEY_UP:       seq = "\x1b[A";  break;
        case KEY_DOWN:     seq = "\x1b[B";  break;
        case KEY_RIGHT:    seq = "\x1b[C";  break;
        case KEY_LEFT:     seq = "\x1b[D";  break;
        case KEY_HOME:     seq = "\x1b[H";  break;
        case KEY_END:      seq = "\x1b[F";  break;
        case KEY_INSERT:   seq = "\x1b[2~"; break;
        case KEY_PAGEUP:   seq = "\x1b[5~"; break;
        case KEY_PAGEDOWN: seq = "\x1b[6~"; break;
        default:           return 0U;
    }

    size_t len = strlen(seq);
    if (len > buf_size) {
        return 0U;
    }
    memcpy(buf, seq, len);
    return len;
}
