/*
 * kira_xkb.c — Linux evdev Scancode-to-UTF-8 Keymap & Modifier State Machine
 * for KiraOS v2.1.0 (US QWERTY + Hindi InScript Devanagari UTF-8 layer).
 *
 * Pure C11, zero external libraries.
 */
#include "kira_xkb.h"

#include <string.h>

typedef struct {
    uint16_t evdev_code;
    uint32_t normal;   /* Unshifted Unicode codepoint */
    uint32_t shifted;  /* Shifted Unicode codepoint */
    uint32_t altgr;    /* AltGr (Level 3) Unicode codepoint (0 if unused) */
    bool     is_alpha; /* Affected by CapsLock XOR Shift */
} kira_xkb_map_entry_t;

/* Full US QWERTY printable keymap */
static const kira_xkb_map_entry_t kira_xkb_us_table[] = {
    /* Number row */
    { KIRA_XKB_KEY_GRAVE,      '`',  '~',  0U, false },
    { KIRA_XKB_KEY_1,          '1',  '!',  0U, false },
    { KIRA_XKB_KEY_2,          '2',  '@',  0U, false },
    { KIRA_XKB_KEY_3,          '3',  '#',  0U, false },
    { KIRA_XKB_KEY_4,          '4',  '$',  0U, false },
    { KIRA_XKB_KEY_5,          '5',  '%',  0U, false },
    { KIRA_XKB_KEY_6,          '6',  '^',  0U, false },
    { KIRA_XKB_KEY_7,          '7',  '&',  0U, false },
    { KIRA_XKB_KEY_8,          '8',  '*',  0U, false },
    { KIRA_XKB_KEY_9,          '9',  '(',  0U, false },
    { KIRA_XKB_KEY_0,          '0',  ')',  0U, false },
    { KIRA_XKB_KEY_MINUS,      '-',  '_',  0U, false },
    { KIRA_XKB_KEY_EQUAL,      '=',  '+',  0U, false },

    /* Top alpha row */
    { KIRA_XKB_KEY_Q,          'q',  'Q',  0U, true  },
    { KIRA_XKB_KEY_W,          'w',  'W',  0U, true  },
    { KIRA_XKB_KEY_E,          'e',  'E',  0U, true  },
    { KIRA_XKB_KEY_R,          'r',  'R',  0U, true  },
    { KIRA_XKB_KEY_T,          't',  'T',  0U, true  },
    { KIRA_XKB_KEY_Y,          'y',  'Y',  0U, true  },
    { KIRA_XKB_KEY_U,          'u',  'U',  0U, true  },
    { KIRA_XKB_KEY_I,          'i',  'I',  0U, true  },
    { KIRA_XKB_KEY_O,          'o',  'O',  0U, true  },
    { KIRA_XKB_KEY_P,          'p',  'P',  0U, true  },
    { KIRA_XKB_KEY_LEFTBRACE,  '[',  '{',  0U, false },
    { KIRA_XKB_KEY_RIGHTBRACE, ']',  '}',  0U, false },
    { KIRA_XKB_KEY_BACKSLASH,  '\\', '|',  0U, false },

    /* Home alpha row */
    { KIRA_XKB_KEY_A,          'a',  'A',  0U, true  },
    { KIRA_XKB_KEY_S,          's',  'S',  0U, true  },
    { KIRA_XKB_KEY_D,          'd',  'D',  0U, true  },
    { KIRA_XKB_KEY_F,          'f',  'F',  0U, true  },
    { KIRA_XKB_KEY_G,          'g',  'G',  0U, true  },
    { KIRA_XKB_KEY_H,          'h',  'H',  0U, true  },
    { KIRA_XKB_KEY_J,          'j',  'J',  0U, true  },
    { KIRA_XKB_KEY_K,          'k',  'K',  0U, true  },
    { KIRA_XKB_KEY_L,          'l',  'L',  0U, true  },
    { KIRA_XKB_KEY_SEMICOLON,  ';',  ':',  0U, false },
    { KIRA_XKB_KEY_APOSTROPHE, '\'', '"',  0U, false },

    /* Bottom alpha row */
    { KIRA_XKB_KEY_Z,          'z',  'Z',  0U, true  },
    { KIRA_XKB_KEY_X,          'x',  'X',  0U, true  },
    { KIRA_XKB_KEY_C,          'c',  'C',  0U, true  },
    { KIRA_XKB_KEY_V,          'v',  'V',  0U, true  },
    { KIRA_XKB_KEY_B,          'b',  'B',  0U, true  },
    { KIRA_XKB_KEY_N,          'n',  'N',  0U, true  },
    { KIRA_XKB_KEY_M,          'm',  'M',  0U, true  },
    { KIRA_XKB_KEY_COMMA,      ',',  '<',  0U, false },
    { KIRA_XKB_KEY_DOT,        '.',  '>',  0U, false },
    { KIRA_XKB_KEY_SLASH,      '/',  '?',  0U, false },
    { KIRA_XKB_KEY_SPACE,      ' ',  ' ',  0U, false }
};

/*
 * Standard Indian BIS InScript (IS 13194) Hindi Devanagari keymap.
 * Devanagari has no letter case, so `is_alpha` is false (CapsLock does not shift).
 */
static const kira_xkb_map_entry_t kira_xkb_hi_inscript_table[] = {
    /* Number row: ASCII digits unshifted, Devanagari digits on AltGr */
    { KIRA_XKB_KEY_GRAVE,      0x094AU, 0x0912U, 0x0000U, false }, /* ॊ / ऒ */
    { KIRA_XKB_KEY_1,          '1',     0x090DU, 0x0967U, false }, /* 1 / ऍ / १ */
    { KIRA_XKB_KEY_2,          '2',     0x0945U, 0x0968U, false }, /* 2 / ॅ / २ */
    { KIRA_XKB_KEY_3,          '3',     '#',     0x0969U, false }, /* 3 / # / ३ */
    { KIRA_XKB_KEY_4,          '4',     0x20B9U, 0x096AU, false }, /* 4 / ₹ / ४ */
    { KIRA_XKB_KEY_5,          '5',     '%',     0x096BU, false }, /* 5 / % / ५ */
    { KIRA_XKB_KEY_6,          '6',     '^',     0x096CU, false }, /* 6 / ^ / ६ */
    { KIRA_XKB_KEY_7,          '7',     '&',     0x096DU, false }, /* 7 / & / ७ */
    { KIRA_XKB_KEY_8,          '8',     '*',     0x096EU, false }, /* 8 / * / ८ */
    { KIRA_XKB_KEY_9,          '9',     '(',     0x096FU, false }, /* 9 / ( / ९ */
    { KIRA_XKB_KEY_0,          '0',     ')',     0x0966U, false }, /* 0 / ) / ० */
    { KIRA_XKB_KEY_MINUS,      '-',     0x0903U, 0x0000U, false }, /* - / ः */
    { KIRA_XKB_KEY_EQUAL,      0x0943U, 0x090BU, 0x0000U, false }, /* ृ / ऋ */

    /* Top row: matras/vowels (left) + consonants (right) */
    { KIRA_XKB_KEY_Q,          0x094CU, 0x0914U, 0x0000U, false }, /* ौ / औ */
    { KIRA_XKB_KEY_W,          0x0948U, 0x0910U, 0x0000U, false }, /* ै / ऐ */
    { KIRA_XKB_KEY_E,          0x093EU, 0x0906U, 0x0000U, false }, /* ा / आ */
    { KIRA_XKB_KEY_R,          0x0940U, 0x0908U, 0x0000U, false }, /* ी / ई */
    { KIRA_XKB_KEY_T,          0x0942U, 0x090AU, 0x0000U, false }, /* ू / ऊ */
    { KIRA_XKB_KEY_Y,          0x092CU, 0x092DU, 0x0000U, false }, /* ब / भ */
    { KIRA_XKB_KEY_U,          0x0939U, 0x0919U, 0x0000U, false }, /* ह / ङ */
    { KIRA_XKB_KEY_I,          0x0917U, 0x0918U, 0x0000U, false }, /* ग / घ */
    { KIRA_XKB_KEY_O,          0x0926U, 0x0927U, 0x0000U, false }, /* द / ध */
    { KIRA_XKB_KEY_P,          0x091CU, 0x091DU, 0x0000U, false }, /* ज / झ */
    { KIRA_XKB_KEY_LEFTBRACE,  0x0921U, 0x0922U, 0x0000U, false }, /* ड / ढ */
    { KIRA_XKB_KEY_RIGHTBRACE, 0x093CU, 0x091EU, 0x0000U, false }, /* ़ / ञ */
    { KIRA_XKB_KEY_BACKSLASH,  0x0949U, 0x0911U, 0x0000U, false }, /* ॉ / ऑ */

    /* Home row */
    { KIRA_XKB_KEY_A,          0x094BU, 0x0913U, 0x0000U, false }, /* ो / ओ */
    { KIRA_XKB_KEY_S,          0x0947U, 0x090FU, 0x0000U, false }, /* े / ए */
    { KIRA_XKB_KEY_D,          0x094DU, 0x0905U, 0x0000U, false }, /* ् / अ */
    { KIRA_XKB_KEY_F,          0x093FU, 0x0907U, 0x0000U, false }, /* ि / इ */
    { KIRA_XKB_KEY_G,          0x0941U, 0x0909U, 0x0000U, false }, /* ु / उ */
    { KIRA_XKB_KEY_H,          0x092AU, 0x092BU, 0x0000U, false }, /* प / फ */
    { KIRA_XKB_KEY_J,          0x0930U, 0x0931U, 0x0000U, false }, /* र / ऱ */
    { KIRA_XKB_KEY_K,          0x0915U, 0x0916U, 0x0000U, false }, /* क / ख */
    { KIRA_XKB_KEY_L,          0x0924U, 0x0925U, 0x0000U, false }, /* त / थ */
    { KIRA_XKB_KEY_SEMICOLON,  0x091AU, 0x091BU, 0x0000U, false }, /* च / छ */
    { KIRA_XKB_KEY_APOSTROPHE, 0x091FU, 0x0920U, 0x0000U, false }, /* ट / ठ */

    /* Bottom row */
    { KIRA_XKB_KEY_Z,          0x0946U, 0x090EU, 0x0000U, false }, /* ॆ / ऎ */
    { KIRA_XKB_KEY_X,          0x0902U, 0x0901U, 0x0950U, false }, /* ं / ँ / ॐ */
    { KIRA_XKB_KEY_C,          0x092EU, 0x0923U, 0x0000U, false }, /* म / ण */
    { KIRA_XKB_KEY_V,          0x0928U, 0x0929U, 0x0000U, false }, /* न / ऩ */
    { KIRA_XKB_KEY_B,          0x0935U, 0x0934U, 0x0000U, false }, /* व / ऴ */
    { KIRA_XKB_KEY_N,          0x0932U, 0x0933U, 0x0000U, false }, /* ल / ळ */
    { KIRA_XKB_KEY_M,          0x0938U, 0x0936U, 0x0000U, false }, /* स / श */
    { KIRA_XKB_KEY_COMMA,      ',',     0x0937U, 0x0000U, false }, /* , / ष */
    { KIRA_XKB_KEY_DOT,        '.',     0x0964U, 0x0965U, false }, /* . / । / ॥ */
    { KIRA_XKB_KEY_SLASH,      0x092FU, 0x095FU, 0x0000U, false }, /* य / य़ */
    { KIRA_XKB_KEY_SPACE,      ' ',     ' ',     0x0000U, false }
};

static void kira_xkb_recompute_mods(kira_xkb_ctx_t *ctx) {
    uint32_t mods = KIRA_XKB_MOD_NONE;
    if (ctx->lshift_down || ctx->rshift_down) {
        mods |= KIRA_XKB_MOD_SHIFT;
    }
    if (ctx->lctrl_down || ctx->rctrl_down) {
        mods |= KIRA_XKB_MOD_CTRL;
    }
    if (ctx->lalt_down) {
        mods |= KIRA_XKB_MOD_ALT;
    }
    if (ctx->ralt_down) {
        mods |= KIRA_XKB_MOD_ALTGR;
    }
    if (ctx->lsuper_down || ctx->rsuper_down) {
        mods |= KIRA_XKB_MOD_SUPER;
    }
    if (ctx->capslock_latched) {
        mods |= KIRA_XKB_MOD_CAPSLOCK;
    }
    ctx->mods = mods;
}

static bool kira_xkb_update_modifier(kira_xkb_ctx_t *ctx,
                                     uint16_t evdev_code,
                                     bool pressed,
                                     uint32_t *out_sym) {
    switch (evdev_code) {
        case KIRA_XKB_KEY_LEFTSHIFT:
            ctx->lshift_down = pressed;
            *out_sym = KIRA_XKB_SYM_SHIFT_L;
            break;
        case KIRA_XKB_KEY_RIGHTSHIFT:
            ctx->rshift_down = pressed;
            *out_sym = KIRA_XKB_SYM_SHIFT_R;
            break;
        case KIRA_XKB_KEY_LEFTCTRL:
            ctx->lctrl_down = pressed;
            *out_sym = KIRA_XKB_SYM_CTRL_L;
            break;
        case KIRA_XKB_KEY_RIGHTCTRL:
            ctx->rctrl_down = pressed;
            *out_sym = KIRA_XKB_SYM_CTRL_R;
            break;
        case KIRA_XKB_KEY_LEFTALT:
            ctx->lalt_down = pressed;
            *out_sym = KIRA_XKB_SYM_ALT_L;
            break;
        case KIRA_XKB_KEY_RIGHTALT:
            ctx->ralt_down = pressed;
            *out_sym = KIRA_XKB_SYM_ALTGR;
            break;
        case KIRA_XKB_KEY_LEFTMETA:
            ctx->lsuper_down = pressed;
            *out_sym = KIRA_XKB_SYM_SUPER_L;
            break;
        case KIRA_XKB_KEY_RIGHTMETA:
            ctx->rsuper_down = pressed;
            *out_sym = KIRA_XKB_SYM_SUPER_R;
            break;
        case KIRA_XKB_KEY_CAPSLOCK:
            if (pressed && !ctx->capslock_down) {
                ctx->capslock_latched = !ctx->capslock_latched;
            }
            ctx->capslock_down = pressed;
            *out_sym = KIRA_XKB_SYM_CAPSLOCK;
            break;
        default:
            return false;
    }
    kira_xkb_recompute_mods(ctx);
    return true;
}

static uint32_t kira_xkb_lookup_control_sym(uint16_t evdev_code, uint32_t *out_cp) {
    *out_cp = 0U;
    switch (evdev_code) {
        case KIRA_XKB_KEY_ENTER:
            *out_cp = '\n';
            return KIRA_XKB_SYM_RETURN;
        case KIRA_XKB_KEY_BACKSPACE:
            return KIRA_XKB_SYM_BACKSPACE;
        case KIRA_XKB_KEY_TAB:
            *out_cp = '\t';
            return KIRA_XKB_SYM_TAB;
        case KIRA_XKB_KEY_ESC:
            return KIRA_XKB_SYM_ESCAPE;
        case KIRA_XKB_KEY_LEFT:
            return KIRA_XKB_SYM_LEFT;
        case KIRA_XKB_KEY_UP:
            return KIRA_XKB_SYM_UP;
        case KIRA_XKB_KEY_RIGHT:
            return KIRA_XKB_SYM_RIGHT;
        case KIRA_XKB_KEY_DOWN:
            return KIRA_XKB_SYM_DOWN;
        case KIRA_XKB_KEY_HOME:
            return KIRA_XKB_SYM_HOME;
        case KIRA_XKB_KEY_END:
            return KIRA_XKB_SYM_END;
        case KIRA_XKB_KEY_PAGEUP:
            return KIRA_XKB_SYM_PAGEUP;
        case KIRA_XKB_KEY_PAGEDOWN:
            return KIRA_XKB_SYM_PAGEDOWN;
        case KIRA_XKB_KEY_INSERT:
            return KIRA_XKB_SYM_INSERT;
        case KIRA_XKB_KEY_DELETE:
            return KIRA_XKB_SYM_DELETE;
        case KIRA_XKB_KEY_F1:  return KIRA_XKB_SYM_F1;
        case KIRA_XKB_KEY_F2:  return KIRA_XKB_SYM_F2;
        case KIRA_XKB_KEY_F3:  return KIRA_XKB_SYM_F3;
        case KIRA_XKB_KEY_F4:  return KIRA_XKB_SYM_F4;
        case KIRA_XKB_KEY_F5:  return KIRA_XKB_SYM_F5;
        case KIRA_XKB_KEY_F6:  return KIRA_XKB_SYM_F6;
        case KIRA_XKB_KEY_F7:  return KIRA_XKB_SYM_F7;
        case KIRA_XKB_KEY_F8:  return KIRA_XKB_SYM_F8;
        case KIRA_XKB_KEY_F9:  return KIRA_XKB_SYM_F9;
        case KIRA_XKB_KEY_F10: return KIRA_XKB_SYM_F10;
        case KIRA_XKB_KEY_F11: return KIRA_XKB_SYM_F11;
        case KIRA_XKB_KEY_F12: return KIRA_XKB_SYM_F12;
        default:
            return KIRA_XKB_SYM_NONE;
    }
}

static const kira_xkb_map_entry_t *kira_xkb_find_entry(kira_xkb_layout_t layout,
                                                       uint16_t evdev_code) {
    const kira_xkb_map_entry_t *table = NULL;
    size_t count = 0U;

    if (layout == KIRA_XKB_LAYOUT_HI_INSCRIPT) {
        table = kira_xkb_hi_inscript_table;
        count = sizeof(kira_xkb_hi_inscript_table) / sizeof(kira_xkb_hi_inscript_table[0]);
    } else {
        table = kira_xkb_us_table;
        count = sizeof(kira_xkb_us_table) / sizeof(kira_xkb_us_table[0]);
    }

    for (size_t i = 0U; i < count; ++i) {
        if (table[i].evdev_code == evdev_code) {
            return &table[i];
        }
    }
    return NULL;
}

void kira_xkb_init(kira_xkb_ctx_t *ctx, kira_xkb_layout_t layout) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->layout = (layout < KIRA_XKB_LAYOUT_COUNT) ? layout : KIRA_XKB_LAYOUT_US;
    ctx->repeat.delay_ms = KIRA_XKB_DEFAULT_REPEAT_DELAY_MS;
    ctx->repeat.rate_hz  = KIRA_XKB_DEFAULT_REPEAT_RATE_HZ;
}

void kira_xkb_reset(kira_xkb_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->mods             = KIRA_XKB_MOD_NONE;
    ctx->lshift_down      = false;
    ctx->rshift_down      = false;
    ctx->lctrl_down       = false;
    ctx->rctrl_down       = false;
    ctx->lalt_down        = false;
    ctx->ralt_down        = false;
    ctx->lsuper_down      = false;
    ctx->rsuper_down      = false;
    ctx->capslock_down    = false;
    ctx->capslock_latched = false;
}

bool kira_xkb_set_layout(kira_xkb_ctx_t *ctx, kira_xkb_layout_t layout) {
    if (ctx == NULL || layout >= KIRA_XKB_LAYOUT_COUNT) {
        return false;
    }
    ctx->layout = layout;
    return true;
}

kira_xkb_layout_t kira_xkb_get_layout(const kira_xkb_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_XKB_LAYOUT_US;
    }
    return ctx->layout;
}

kira_xkb_layout_t kira_xkb_cycle_layout(kira_xkb_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_XKB_LAYOUT_US;
    }
    ctx->layout = (kira_xkb_layout_t)(((unsigned int)ctx->layout + 1U) %
                                      (unsigned int)KIRA_XKB_LAYOUT_COUNT);
    return ctx->layout;
}

const char *kira_xkb_layout_name(kira_xkb_layout_t layout) {
    switch (layout) {
        case KIRA_XKB_LAYOUT_US:
            return "us";
        case KIRA_XKB_LAYOUT_HI_INSCRIPT:
            return "hi-inscript";
        default:
            return "unknown";
    }
}

bool kira_xkb_set_repeat(kira_xkb_ctx_t *ctx, uint32_t delay_ms, uint32_t rate_hz) {
    if (ctx == NULL) {
        return false;
    }
    ctx->repeat.delay_ms = delay_ms;
    ctx->repeat.rate_hz  = rate_hz;
    return true;
}

bool kira_xkb_get_repeat(const kira_xkb_ctx_t *ctx, kira_xkb_repeat_t *out_repeat) {
    if (ctx == NULL || out_repeat == NULL) {
        return false;
    }
    *out_repeat = ctx->repeat;
    return true;
}

bool kira_xkb_key_repeats(uint16_t evdev_code) {
    switch (evdev_code) {
        case KIRA_XKB_KEY_LEFTSHIFT:
        case KIRA_XKB_KEY_RIGHTSHIFT:
        case KIRA_XKB_KEY_LEFTCTRL:
        case KIRA_XKB_KEY_RIGHTCTRL:
        case KIRA_XKB_KEY_LEFTALT:
        case KIRA_XKB_KEY_RIGHTALT:
        case KIRA_XKB_KEY_LEFTMETA:
        case KIRA_XKB_KEY_RIGHTMETA:
        case KIRA_XKB_KEY_CAPSLOCK:
            return false;
        default:
            return evdev_code != 0U;
    }
}

uint32_t kira_xkb_get_mods(const kira_xkb_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_XKB_MOD_NONE;
    }
    return ctx->mods;
}

size_t kira_xkb_encode_utf8(uint32_t codepoint, char out[KIRA_XKB_UTF8_MAX]) {
    if (out == NULL) {
        return 0U;
    }
    memset(out, 0, KIRA_XKB_UTF8_MAX);

    /* Reject invalid Unicode scalar values (surrogates or > U+10FFFF) */
    if (codepoint == 0U || codepoint > 0x10FFFFU ||
        (codepoint >= 0xD800U && codepoint <= 0xDFFFU)) {
        return 0U;
    }

    if (codepoint <= 0x7FU) {
        out[0] = (char)codepoint;
        out[1] = '\0';
        return 1U;
    }
    if (codepoint <= 0x7FFU) {
        out[0] = (char)(0xC0U | (codepoint >> 6));
        out[1] = (char)(0x80U | (codepoint & 0x3FU));
        out[2] = '\0';
        return 2U;
    }
    if (codepoint <= 0xFFFFU) {
        out[0] = (char)(0xE0U | (codepoint >> 12));
        out[1] = (char)(0x80U | ((codepoint >> 6) & 0x3FU));
        out[2] = (char)(0x80U | (codepoint & 0x3FU));
        out[3] = '\0';
        return 3U;
    }

    out[0] = (char)(0xF0U | (codepoint >> 18));
    out[1] = (char)(0x80U | ((codepoint >> 12) & 0x3FU));
    out[2] = (char)(0x80U | ((codepoint >> 6) & 0x3FU));
    out[3] = (char)(0x80U | (codepoint & 0x3FU));
    out[4] = '\0';
    return 4U;
}

bool kira_xkb_process_key(kira_xkb_ctx_t *ctx,
                          uint16_t evdev_code,
                          bool pressed,
                          kira_xkb_event_t *out_event) {
    if (ctx == NULL || out_event == NULL) {
        return false;
    }

    memset(out_event, 0, sizeof(*out_event));
    out_event->evdev_code = evdev_code;
    out_event->pressed    = pressed;
    out_event->layout     = ctx->layout;
    out_event->repeatable = kira_xkb_key_repeats(evdev_code);

    /* 1. Modifier keys update live state and emit no UTF-8 text */
    uint32_t mod_sym = KIRA_XKB_SYM_NONE;
    if (kira_xkb_update_modifier(ctx, evdev_code, pressed, &mod_sym)) {
        out_event->is_modifier = true;
        out_event->mods        = ctx->mods;
        out_event->keysym      = mod_sym;
        return true;
    }

    out_event->mods = ctx->mods;

    /* Suppress text output when non-text shortcuts (Ctrl/Alt/Super) are held */
    bool suppress_text = ((ctx->mods & (KIRA_XKB_MOD_CTRL |
                                        KIRA_XKB_MOD_ALT |
                                        KIRA_XKB_MOD_SUPER)) != 0U);

    /* 2. Control / navigation / function keys */
    uint32_t ctrl_cp = 0U;
    uint32_t ctrl_sym = kira_xkb_lookup_control_sym(evdev_code, &ctrl_cp);
    if (ctrl_sym != KIRA_XKB_SYM_NONE) {
        out_event->keysym = ctrl_sym;
        if (pressed && !suppress_text && ctrl_cp != 0U) {
            out_event->codepoint = ctrl_cp;
            out_event->utf8_len  = kira_xkb_encode_utf8(ctrl_cp, out_event->utf8);
        }
        return true;
    }

    /* 3. Layout-dependent printable keys */
    const kira_xkb_map_entry_t *entry = kira_xkb_find_entry(ctx->layout, evdev_code);
    if (entry == NULL) {
        return true;
    }

    bool shift_on = (ctx->mods & KIRA_XKB_MOD_SHIFT) != 0U;
    bool caps_on  = (ctx->mods & KIRA_XKB_MOD_CAPSLOCK) != 0U;
    bool altgr_on = (ctx->mods & KIRA_XKB_MOD_ALTGR) != 0U;

    uint32_t cp = 0U;
    if (altgr_on && entry->altgr != 0U) {
        cp = entry->altgr;
    } else if (entry->is_alpha) {
        cp = (shift_on ^ caps_on) ? entry->shifted : entry->normal;
    } else {
        cp = shift_on ? entry->shifted : entry->normal;
    }

    out_event->keysym = cp;

    /* Only key presses without Ctrl/Alt/Super emit UTF-8 text */
    if (pressed && !suppress_text && cp != 0U) {
        out_event->codepoint = cp;
        out_event->utf8_len  = kira_xkb_encode_utf8(cp, out_event->utf8);
    }

    return true;
}
