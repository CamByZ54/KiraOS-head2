/*
 * kira_hotkey.c — Global Hotkey & Keybinding Registry Engine for KiraOS v1.9.0
 *
 * Pure C11, self-contained implementation with zero external dependencies.
 */

#include "kira_hotkey.h"

#include <ctype.h>
#include <string.h>

typedef struct {
    uint16_t    keycode;
    const char *canonical;
    const char *alias1;
    const char *alias2;
} kira_key_entry_t;

static const kira_key_entry_t k_key_table[] = {
    /* Letters */
    { KIRA_KEY_A, "A", NULL, NULL },
    { KIRA_KEY_B, "B", NULL, NULL },
    { KIRA_KEY_C, "C", NULL, NULL },
    { KIRA_KEY_D, "D", NULL, NULL },
    { KIRA_KEY_E, "E", NULL, NULL },
    { KIRA_KEY_F, "F", NULL, NULL },
    { KIRA_KEY_G, "G", NULL, NULL },
    { KIRA_KEY_H, "H", NULL, NULL },
    { KIRA_KEY_I, "I", NULL, NULL },
    { KIRA_KEY_J, "J", NULL, NULL },
    { KIRA_KEY_K, "K", NULL, NULL },
    { KIRA_KEY_L, "L", NULL, NULL },
    { KIRA_KEY_M, "M", NULL, NULL },
    { KIRA_KEY_N, "N", NULL, NULL },
    { KIRA_KEY_O, "O", NULL, NULL },
    { KIRA_KEY_P, "P", NULL, NULL },
    { KIRA_KEY_Q, "Q", NULL, NULL },
    { KIRA_KEY_R, "R", NULL, NULL },
    { KIRA_KEY_S, "S", NULL, NULL },
    { KIRA_KEY_T, "T", NULL, NULL },
    { KIRA_KEY_U, "U", NULL, NULL },
    { KIRA_KEY_V, "V", NULL, NULL },
    { KIRA_KEY_W, "W", NULL, NULL },
    { KIRA_KEY_X, "X", NULL, NULL },
    { KIRA_KEY_Y, "Y", NULL, NULL },
    { KIRA_KEY_Z, "Z", NULL, NULL },

    /* Digits */
    { KIRA_KEY_0, "0", NULL, NULL },
    { KIRA_KEY_1, "1", NULL, NULL },
    { KIRA_KEY_2, "2", NULL, NULL },
    { KIRA_KEY_3, "3", NULL, NULL },
    { KIRA_KEY_4, "4", NULL, NULL },
    { KIRA_KEY_5, "5", NULL, NULL },
    { KIRA_KEY_6, "6", NULL, NULL },
    { KIRA_KEY_7, "7", NULL, NULL },
    { KIRA_KEY_8, "8", NULL, NULL },
    { KIRA_KEY_9, "9", NULL, NULL },

    /* Function keys */
    { KIRA_KEY_F1,  "F1",  NULL, NULL },
    { KIRA_KEY_F2,  "F2",  NULL, NULL },
    { KIRA_KEY_F3,  "F3",  NULL, NULL },
    { KIRA_KEY_F4,  "F4",  NULL, NULL },
    { KIRA_KEY_F5,  "F5",  NULL, NULL },
    { KIRA_KEY_F6,  "F6",  NULL, NULL },
    { KIRA_KEY_F7,  "F7",  NULL, NULL },
    { KIRA_KEY_F8,  "F8",  NULL, NULL },
    { KIRA_KEY_F9,  "F9",  NULL, NULL },
    { KIRA_KEY_F10, "F10", NULL, NULL },
    { KIRA_KEY_F11, "F11", NULL, NULL },
    { KIRA_KEY_F12, "F12", NULL, NULL },

    /* Editing & navigation */
    { KIRA_KEY_ENTER,     "Enter",     "Return", "Ret" },
    { KIRA_KEY_ESCAPE,    "Escape",    "Esc",    NULL },
    { KIRA_KEY_BACKSPACE, "Backspace", "Bksp",   "BS" },
    { KIRA_KEY_TAB,       "Tab",       NULL,     NULL },
    { KIRA_KEY_SPACE,     "Space",     "Spacebar", NULL },
    { KIRA_KEY_DELETE,    "Delete",    "Del",    NULL },
    { KIRA_KEY_INSERT,    "Insert",    "Ins",    NULL },
    { KIRA_KEY_HOME,      "Home",      NULL,     NULL },
    { KIRA_KEY_END,       "End",       NULL,     NULL },
    { KIRA_KEY_PAGE_UP,   "PageUp",    "PgUp",   "Page_Up" },
    { KIRA_KEY_PAGE_DOWN, "PageDown",  "PgDn",   "Page_Down" },
    { KIRA_KEY_UP,        "Up",        "ArrowUp", NULL },
    { KIRA_KEY_DOWN,      "Down",      "ArrowDown", NULL },
    { KIRA_KEY_LEFT,      "Left",      "ArrowLeft", NULL },
    { KIRA_KEY_RIGHT,     "Right",     "ArrowRight", NULL },

    /* Punctuation & symbols */
    { KIRA_KEY_MINUS,      "Minus",      "-",  "Dash" },
    { KIRA_KEY_EQUAL,      "Equal",      "=",  "Equals" },
    { KIRA_KEY_PLUS,       "Plus",       NULL, NULL },
    { KIRA_KEY_LBRACKET,   "LeftBracket","[",  "LBracket" },
    { KIRA_KEY_RBRACKET,   "RightBracket","]", "RBracket" },
    { KIRA_KEY_BACKSLASH,  "Backslash",  "\\", NULL },
    { KIRA_KEY_SEMICOLON,  "Semicolon",  ";",  NULL },
    { KIRA_KEY_APOSTROPHE, "Apostrophe", "'",  "Quote" },
    { KIRA_KEY_GRAVE,      "Grave",      "`",  "Backtick" },
    { KIRA_KEY_COMMA,      "Comma",      ",",  NULL },
    { KIRA_KEY_PERIOD,     "Period",     ".",  "Dot" },
    { KIRA_KEY_SLASH,      "Slash",      "/",  NULL },

    /* System & media keys */
    { KIRA_KEY_PRINT_SCREEN,    "PrintScreen",    "PrtSc",  "Print" },
    { KIRA_KEY_VOLUME_UP,       "VolumeUp",       "VolUp",  "XF86AudioRaiseVolume" },
    { KIRA_KEY_VOLUME_DOWN,     "VolumeDown",     "VolDown","XF86AudioLowerVolume" },
    { KIRA_KEY_VOLUME_MUTE,     "VolumeMute",     "Mute",   "XF86AudioMute" },
    { KIRA_KEY_MEDIA_PLAY,      "MediaPlay",      "Play",   "XF86AudioPlay" },
    { KIRA_KEY_MEDIA_NEXT,      "MediaNext",      "Next",   "XF86AudioNext" },
    { KIRA_KEY_MEDIA_PREV,      "MediaPrev",      "Prev",   "XF86AudioPrev" },
    { KIRA_KEY_BRIGHTNESS_UP,   "BrightnessUp",   "BriUp",  "XF86MonBrightnessUp" },
    { KIRA_KEY_BRIGHTNESS_DOWN, "BrightnessDown", "BriDown","XF86MonBrightnessDown" }
};

static const size_t k_key_table_len = sizeof(k_key_table) / sizeof(k_key_table[0]);

static bool str_ieq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool str_ieq_n(const char *a, size_t a_len, const char *b) {
    if (!a || !b) {
        return false;
    }
    size_t i = 0;
    while (i < a_len && b[i] != '\0') {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
        i++;
    }
    return i == a_len && b[i] == '\0';
}

static void copy_name(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static uint8_t parse_modifier_token(const char *tok, size_t len) {
    if (str_ieq_n(tok, len, "Super") ||
        str_ieq_n(tok, len, "Meta") ||
        str_ieq_n(tok, len, "Win") ||
        str_ieq_n(tok, len, "Cmd") ||
        str_ieq_n(tok, len, "Mod4")) {
        return KIRA_MOD_SUPER;
    }
    if (str_ieq_n(tok, len, "Ctrl") ||
        str_ieq_n(tok, len, "Control")) {
        return KIRA_MOD_CTRL;
    }
    if (str_ieq_n(tok, len, "Alt") ||
        str_ieq_n(tok, len, "Option") ||
        str_ieq_n(tok, len, "Mod1")) {
        return KIRA_MOD_ALT;
    }
    if (str_ieq_n(tok, len, "Shift")) {
        return KIRA_MOD_SHIFT;
    }
    return KIRA_MOD_NONE;
}

static uint16_t parse_key_token(const char *tok, size_t len) {
    if (!tok || len == 0) {
        return KIRA_KEY_NONE;
    }
    for (size_t i = 0; i < k_key_table_len; i++) {
        if (str_ieq_n(tok, len, k_key_table[i].canonical) ||
            (k_key_table[i].alias1 && str_ieq_n(tok, len, k_key_table[i].alias1)) ||
            (k_key_table[i].alias2 && str_ieq_n(tok, len, k_key_table[i].alias2))) {
            return k_key_table[i].keycode;
        }
    }
    return KIRA_KEY_NONE;
}

static kira_hotkey_binding_t *find_slot_by_id(kira_hotkey_registry_t *reg, uint32_t binding_id) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        if (reg->bindings[i].active && reg->bindings[i].binding_id == binding_id) {
            return &reg->bindings[i];
        }
    }
    return NULL;
}

static kira_hotkey_binding_t *find_slot_by_chord(kira_hotkey_registry_t *reg, kira_key_chord_t chord) {
    if (!reg || !kira_hotkey_chord_is_valid(chord)) {
        return NULL;
    }
    uint8_t norm_mods = (uint8_t)(chord.mods & KIRA_MOD_MASK);
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        if (reg->bindings[i].active &&
            reg->bindings[i].chord.keycode == chord.keycode &&
            (reg->bindings[i].chord.mods & KIRA_MOD_MASK) == norm_mods) {
            return &reg->bindings[i];
        }
    }
    return NULL;
}

/* Lifecycle & global control */

void kira_hotkey_init(kira_hotkey_registry_t *reg) {
    if (!reg) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
    reg->next_binding_id = 1U;
}

void kira_hotkey_clear(kira_hotkey_registry_t *reg) {
    if (!reg) {
        return;
    }
    uint32_t next_id = reg->next_binding_id;
    if (next_id == KIRA_HOTKEY_INVALID_ID) {
        next_id = 1U;
    }
    memset(reg->bindings, 0, sizeof(reg->bindings));
    reg->count = 0;
    reg->next_binding_id = next_id;
}

void kira_hotkey_set_suspended(kira_hotkey_registry_t *reg, bool suspended) {
    if (!reg) {
        return;
    }
    reg->suspended = suspended;
}

bool kira_hotkey_is_suspended(const kira_hotkey_registry_t *reg) {
    if (!reg) {
        return false;
    }
    return reg->suspended;
}

/* Chord utilities, parsing & formatting */

kira_key_chord_t kira_hotkey_chord(uint8_t mods, uint16_t keycode) {
    kira_key_chord_t c;
    c.mods = (uint8_t)(mods & KIRA_MOD_MASK);
    c.keycode = keycode;
    return c;
}

bool kira_hotkey_chord_is_valid(kira_key_chord_t chord) {
    return chord.keycode > KIRA_KEY_NONE && chord.keycode < KIRA_KEY_COUNT;
}

bool kira_hotkey_chords_equal(kira_key_chord_t a, kira_key_chord_t b) {
    return a.keycode == b.keycode &&
           (a.mods & KIRA_MOD_MASK) == (b.mods & KIRA_MOD_MASK);
}

const char *kira_hotkey_key_name(uint16_t keycode) {
    for (size_t i = 0; i < k_key_table_len; i++) {
        if (k_key_table[i].keycode == keycode) {
            return k_key_table[i].canonical;
        }
    }
    return NULL;
}

uint16_t kira_hotkey_key_from_name(const char *name) {
    if (!name || name[0] == '\0') {
        return KIRA_KEY_NONE;
    }
    for (size_t i = 0; i < k_key_table_len; i++) {
        if (str_ieq(name, k_key_table[i].canonical) ||
            (k_key_table[i].alias1 && str_ieq(name, k_key_table[i].alias1)) ||
            (k_key_table[i].alias2 && str_ieq(name, k_key_table[i].alias2))) {
            return k_key_table[i].keycode;
        }
    }
    return KIRA_KEY_NONE;
}

kira_hotkey_status_t kira_hotkey_parse_chord(const char *str, kira_key_chord_t *out_chord) {
    if (!str || !out_chord) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }

    uint8_t  mods = KIRA_MOD_NONE;
    uint16_t keycode = KIRA_KEY_NONE;

    const char *p = str;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '\0') {
        return KIRA_HOTKEY_ERR_PARSE;
    }

    for (;;) {
        const char *seg_start = p;
        while (*p != '\0' && *p != '+') {
            p++;
        }
        const char *seg_end = p;

        /* Trim whitespace around segment */
        while (seg_start < seg_end && isspace((unsigned char)*seg_start)) {
            seg_start++;
        }
        while (seg_end > seg_start && isspace((unsigned char)*(seg_end - 1))) {
            seg_end--;
        }

        size_t tok_len = (size_t)(seg_end - seg_start);
        if (tok_len == 0) {
            return KIRA_HOTKEY_ERR_PARSE;
        }

        uint8_t mod = parse_modifier_token(seg_start, tok_len);
        if (mod != KIRA_MOD_NONE) {
            if ((mods & mod) != 0U) {
                /* Duplicate modifier like "Ctrl+Ctrl+A" */
                return KIRA_HOTKEY_ERR_PARSE;
            }
            mods = (uint8_t)(mods | mod);
        } else {
            uint16_t key = parse_key_token(seg_start, tok_len);
            if (key == KIRA_KEY_NONE || keycode != KIRA_KEY_NONE) {
                /* Unknown token or multiple non-modifier keys */
                return KIRA_HOTKEY_ERR_PARSE;
            }
            keycode = key;
        }

        if (*p == '\0') {
            break;
        }
        /* Advance past '+' */
        p++;
    }

    if (keycode == KIRA_KEY_NONE) {
        /* Modifier-only chord with no key */
        return KIRA_HOTKEY_ERR_PARSE;
    }

    out_chord->mods = mods;
    out_chord->keycode = keycode;
    return KIRA_HOTKEY_OK;
}

static bool append_token(char *buf, size_t buf_size, size_t *pos, const char *tok, bool need_plus) {
    size_t tok_len = strlen(tok);
    size_t extra = (need_plus ? 1U : 0U) + tok_len;
    if (*pos + extra + 1U > buf_size) {
        return false;
    }
    if (need_plus) {
        buf[(*pos)++] = '+';
    }
    memcpy(buf + *pos, tok, tok_len);
    *pos += tok_len;
    buf[*pos] = '\0';
    return true;
}

kira_hotkey_status_t kira_hotkey_format_chord(kira_key_chord_t chord, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0 || !kira_hotkey_chord_is_valid(chord)) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }

    const char *key_str = kira_hotkey_key_name(chord.keycode);
    if (!key_str) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }

    size_t pos = 0;
    buf[0] = '\0';

    if ((chord.mods & KIRA_MOD_SUPER) != 0U) {
        if (!append_token(buf, buf_size, &pos, "Super", pos > 0)) {
            buf[0] = '\0';
            return KIRA_HOTKEY_ERR_BUFFER_TOO_SMALL;
        }
    }
    if ((chord.mods & KIRA_MOD_CTRL) != 0U) {
        if (!append_token(buf, buf_size, &pos, "Ctrl", pos > 0)) {
            buf[0] = '\0';
            return KIRA_HOTKEY_ERR_BUFFER_TOO_SMALL;
        }
    }
    if ((chord.mods & KIRA_MOD_ALT) != 0U) {
        if (!append_token(buf, buf_size, &pos, "Alt", pos > 0)) {
            buf[0] = '\0';
            return KIRA_HOTKEY_ERR_BUFFER_TOO_SMALL;
        }
    }
    if ((chord.mods & KIRA_MOD_SHIFT) != 0U) {
        if (!append_token(buf, buf_size, &pos, "Shift", pos > 0)) {
            buf[0] = '\0';
            return KIRA_HOTKEY_ERR_BUFFER_TOO_SMALL;
        }
    }

    if (!append_token(buf, buf_size, &pos, key_str, pos > 0)) {
        buf[0] = '\0';
        return KIRA_HOTKEY_ERR_BUFFER_TOO_SMALL;
    }

    return KIRA_HOTKEY_OK;
}

/* Binding registration & management */

bool kira_hotkey_has_conflict(const kira_hotkey_registry_t *reg,
                              kira_key_chord_t chord,
                              uint32_t ignore_binding_id,
                              uint32_t *out_conflicting_id) {
    if (!reg || !kira_hotkey_chord_is_valid(chord)) {
        return false;
    }
    uint8_t norm_mods = (uint8_t)(chord.mods & KIRA_MOD_MASK);
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        const kira_hotkey_binding_t *b = &reg->bindings[i];
        if (b->active &&
            b->binding_id != ignore_binding_id &&
            b->chord.keycode == chord.keycode &&
            (b->chord.mods & KIRA_MOD_MASK) == norm_mods) {
            if (out_conflicting_id) {
                *out_conflicting_id = b->binding_id;
            }
            return true;
        }
    }
    return false;
}

kira_hotkey_status_t kira_hotkey_register(kira_hotkey_registry_t *reg,
                                          kira_key_chord_t chord,
                                          uint32_t action_id,
                                          const char *name,
                                          kira_hotkey_cb callback,
                                          void *userdata,
                                          uint32_t flags,
                                          uint32_t *out_binding_id) {
    if (!reg || !kira_hotkey_chord_is_valid(chord)) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }

    chord.mods = (uint8_t)(chord.mods & KIRA_MOD_MASK);

    if (kira_hotkey_has_conflict(reg, chord, KIRA_HOTKEY_INVALID_ID, NULL)) {
        return KIRA_HOTKEY_ERR_CONFLICT;
    }

    if (reg->count >= KIRA_HOTKEY_MAX_BINDINGS) {
        return KIRA_HOTKEY_ERR_FULL;
    }

    kira_hotkey_binding_t *slot = NULL;
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        if (!reg->bindings[i].active) {
            slot = &reg->bindings[i];
            break;
        }
    }
    if (!slot) {
        return KIRA_HOTKEY_ERR_FULL;
    }

    uint32_t id = reg->next_binding_id++;
    if (id == KIRA_HOTKEY_INVALID_ID) {
        id = reg->next_binding_id++;
    }

    memset(slot, 0, sizeof(*slot));
    slot->binding_id    = id;
    slot->action_id     = action_id;
    copy_name(slot->name, sizeof(slot->name), name);
    slot->chord         = chord;
    slot->callback      = callback;
    slot->userdata      = userdata;
    slot->flags         = flags;
    slot->enabled       = true;
    slot->active        = true;
    slot->trigger_count = 0;

    reg->count++;
    if (out_binding_id) {
        *out_binding_id = id;
    }
    return KIRA_HOTKEY_OK;
}

kira_hotkey_status_t kira_hotkey_register_str(kira_hotkey_registry_t *reg,
                                              const char *chord_str,
                                              uint32_t action_id,
                                              const char *name,
                                              kira_hotkey_cb callback,
                                              void *userdata,
                                              uint32_t flags,
                                              uint32_t *out_binding_id) {
    if (!reg || !chord_str) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_key_chord_t chord;
    kira_hotkey_status_t st = kira_hotkey_parse_chord(chord_str, &chord);
    if (st != KIRA_HOTKEY_OK) {
        return st;
    }
    return kira_hotkey_register(reg, chord, action_id, name, callback, userdata, flags, out_binding_id);
}

kira_hotkey_status_t kira_hotkey_unregister(kira_hotkey_registry_t *reg, uint32_t binding_id) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_hotkey_binding_t *slot = find_slot_by_id(reg, binding_id);
    if (!slot) {
        return KIRA_HOTKEY_ERR_NOT_FOUND;
    }
    memset(slot, 0, sizeof(*slot));
    if (reg->count > 0) {
        reg->count--;
    }
    return KIRA_HOTKEY_OK;
}

size_t kira_hotkey_unregister_action(kira_hotkey_registry_t *reg, uint32_t action_id) {
    if (!reg) {
        return 0;
    }
    size_t removed = 0;
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        if (reg->bindings[i].active && reg->bindings[i].action_id == action_id) {
            memset(&reg->bindings[i], 0, sizeof(reg->bindings[i]));
            if (reg->count > 0) {
                reg->count--;
            }
            removed++;
        }
    }
    return removed;
}

kira_hotkey_status_t kira_hotkey_rebind(kira_hotkey_registry_t *reg,
                                        uint32_t binding_id,
                                        kira_key_chord_t new_chord) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID || !kira_hotkey_chord_is_valid(new_chord)) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_hotkey_binding_t *slot = find_slot_by_id(reg, binding_id);
    if (!slot) {
        return KIRA_HOTKEY_ERR_NOT_FOUND;
    }

    new_chord.mods = (uint8_t)(new_chord.mods & KIRA_MOD_MASK);

    if (kira_hotkey_has_conflict(reg, new_chord, binding_id, NULL)) {
        return KIRA_HOTKEY_ERR_CONFLICT;
    }

    slot->chord = new_chord;
    return KIRA_HOTKEY_OK;
}

kira_hotkey_status_t kira_hotkey_rebind_str(kira_hotkey_registry_t *reg,
                                            uint32_t binding_id,
                                            const char *new_chord_str) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID || !new_chord_str) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_key_chord_t chord;
    kira_hotkey_status_t st = kira_hotkey_parse_chord(new_chord_str, &chord);
    if (st != KIRA_HOTKEY_OK) {
        return st;
    }
    return kira_hotkey_rebind(reg, binding_id, chord);
}

kira_hotkey_status_t kira_hotkey_set_enabled(kira_hotkey_registry_t *reg,
                                             uint32_t binding_id,
                                             bool enabled) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_hotkey_binding_t *slot = find_slot_by_id(reg, binding_id);
    if (!slot) {
        return KIRA_HOTKEY_ERR_NOT_FOUND;
    }
    slot->enabled = enabled;
    return KIRA_HOTKEY_OK;
}

/* Reserved Secure Attention Sequence (SAS) protection */

bool kira_hotkey_is_reserved_sas(uint32_t mods, uint32_t keycode) {
    uint32_t norm_mods = mods & KIRA_MOD_MASK;
    if (norm_mods == (KIRA_MOD_CTRL | KIRA_MOD_ALT) && keycode == KIRA_KEY_DELETE) {
        return true;
    }
    if (norm_mods == KIRA_MOD_SUPER && keycode == KIRA_KEY_L) {
        return true;
    }
    return false;
}

kira_hotkey_status_t kira_hotkey_register_client(kira_hotkey_registry_t *reg,
                                                 kira_key_chord_t chord,
                                                 uint32_t action_id,
                                                 const char *name,
                                                 kira_hotkey_cb callback,
                                                 void *userdata,
                                                 uint32_t flags,
                                                 uint32_t *out_binding_id) {
    if (!reg || !kira_hotkey_chord_is_valid(chord)) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    if (kira_hotkey_is_reserved_sas(chord.mods, chord.keycode)) {
        return KIRA_HOTKEY_ERR_PERM;
    }
    return kira_hotkey_register(reg, chord, action_id, name, callback, userdata, flags, out_binding_id);
}

kira_hotkey_status_t kira_hotkey_register_client_str(kira_hotkey_registry_t *reg,
                                                     const char *chord_str,
                                                     uint32_t action_id,
                                                     const char *name,
                                                     kira_hotkey_cb callback,
                                                     void *userdata,
                                                     uint32_t flags,
                                                     uint32_t *out_binding_id) {
    if (!reg || !chord_str) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_key_chord_t chord;
    kira_hotkey_status_t st = kira_hotkey_parse_chord(chord_str, &chord);
    if (st != KIRA_HOTKEY_OK) {
        return st;
    }
    return kira_hotkey_register_client(reg, chord, action_id, name, callback, userdata, flags, out_binding_id);
}

kira_hotkey_status_t kira_hotkey_unregister_client(kira_hotkey_registry_t *reg,
                                                   uint32_t binding_id) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_hotkey_binding_t *slot = find_slot_by_id(reg, binding_id);
    if (!slot) {
        return KIRA_HOTKEY_ERR_NOT_FOUND;
    }
    if (kira_hotkey_is_reserved_sas(slot->chord.mods, slot->chord.keycode)) {
        return KIRA_HOTKEY_ERR_PERM;
    }
    return kira_hotkey_unregister(reg, binding_id);
}

kira_hotkey_status_t kira_hotkey_rebind_client(kira_hotkey_registry_t *reg,
                                               uint32_t binding_id,
                                               kira_key_chord_t new_chord) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID || !kira_hotkey_chord_is_valid(new_chord)) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_hotkey_binding_t *slot = find_slot_by_id(reg, binding_id);
    if (!slot) {
        return KIRA_HOTKEY_ERR_NOT_FOUND;
    }
    if (kira_hotkey_is_reserved_sas(slot->chord.mods, slot->chord.keycode) ||
        kira_hotkey_is_reserved_sas(new_chord.mods, new_chord.keycode)) {
        return KIRA_HOTKEY_ERR_PERM;
    }
    return kira_hotkey_rebind(reg, binding_id, new_chord);
}

kira_hotkey_status_t kira_hotkey_set_enabled_client(kira_hotkey_registry_t *reg,
                                                    uint32_t binding_id,
                                                    bool enabled) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID) {
        return KIRA_HOTKEY_ERR_INVALID_ARG;
    }
    kira_hotkey_binding_t *slot = find_slot_by_id(reg, binding_id);
    if (!slot) {
        return KIRA_HOTKEY_ERR_NOT_FOUND;
    }
    if (kira_hotkey_is_reserved_sas(slot->chord.mods, slot->chord.keycode)) {
        return KIRA_HOTKEY_ERR_PERM;
    }
    return kira_hotkey_set_enabled(reg, binding_id, enabled);
}

/* Lookup & iteration */

const kira_hotkey_binding_t *kira_hotkey_find_by_id(const kira_hotkey_registry_t *reg,
                                                    uint32_t binding_id) {
    if (!reg || binding_id == KIRA_HOTKEY_INVALID_ID) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        if (reg->bindings[i].active && reg->bindings[i].binding_id == binding_id) {
            return &reg->bindings[i];
        }
    }
    return NULL;
}

const kira_hotkey_binding_t *kira_hotkey_find_by_chord(const kira_hotkey_registry_t *reg,
                                                       kira_key_chord_t chord) {
    if (!reg || !kira_hotkey_chord_is_valid(chord)) {
        return NULL;
    }
    uint8_t norm_mods = (uint8_t)(chord.mods & KIRA_MOD_MASK);
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        if (reg->bindings[i].active &&
            reg->bindings[i].chord.keycode == chord.keycode &&
            (reg->bindings[i].chord.mods & KIRA_MOD_MASK) == norm_mods) {
            return &reg->bindings[i];
        }
    }
    return NULL;
}

const kira_hotkey_binding_t *kira_hotkey_find_by_action(const kira_hotkey_registry_t *reg,
                                                        uint32_t action_id) {
    if (!reg) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        if (reg->bindings[i].active && reg->bindings[i].action_id == action_id) {
            return &reg->bindings[i];
        }
    }
    return NULL;
}

size_t kira_hotkey_count(const kira_hotkey_registry_t *reg) {
    if (!reg) {
        return 0;
    }
    return reg->count;
}

void kira_hotkey_foreach(const kira_hotkey_registry_t *reg,
                         kira_hotkey_iter_fn iter,
                         void *userdata) {
    if (!reg || !iter) {
        return;
    }
    for (size_t i = 0; i < KIRA_HOTKEY_MAX_BINDINGS; i++) {
        if (reg->bindings[i].active) {
            iter(&reg->bindings[i], userdata);
        }
    }
}

/* Live key event dispatch */

kira_hotkey_dispatch_result_t kira_hotkey_dispatch(kira_hotkey_registry_t *reg,
                                                   const kira_key_event_t *event) {
    kira_hotkey_dispatch_result_t res;
    res.matched    = false;
    res.consumed   = false;
    res.binding_id = KIRA_HOTKEY_INVALID_ID;
    res.action_id  = 0;

    if (!reg || !event) {
        return res;
    }

    reg->total_events_processed++;

    if (reg->suspended) {
        return res;
    }

    kira_key_chord_t chord = kira_hotkey_chord(event->mods, event->keycode);
    kira_hotkey_binding_t *slot = find_slot_by_chord(reg, chord);
    if (!slot || !slot->enabled) {
        return res;
    }

    bool trigger_on_release = (slot->flags & KIRA_HOTKEY_FLAG_ON_RELEASE) != 0U;
    if (trigger_on_release) {
        if (event->pressed) {
            return res;
        }
    } else {
        if (!event->pressed) {
            return res;
        }
    }

    if (event->repeat && (slot->flags & KIRA_HOTKEY_FLAG_ALLOW_REPEAT) == 0U) {
        return res;
    }

    /* Snapshot fields before callback in case callback mutates the registry */
    uint32_t       binding_id = slot->binding_id;
    uint32_t       action_id  = slot->action_id;
    uint32_t       flags      = slot->flags;
    kira_hotkey_cb cb         = slot->callback;
    void          *userdata   = slot->userdata;

    slot->trigger_count++;
    reg->total_dispatches++;

    res.matched    = true;
    res.consumed   = (flags & KIRA_HOTKEY_FLAG_PASSTHROUGH) == 0U;
    res.binding_id = binding_id;
    res.action_id  = action_id;

    if (cb) {
        cb(action_id, event, userdata);
    }

    return res;
}

const char *kira_hotkey_status_str(kira_hotkey_status_t status) {
    switch (status) {
        case KIRA_HOTKEY_OK:                   return "OK";
        case KIRA_HOTKEY_ERR_INVALID_ARG:      return "INVALID_ARG";
        case KIRA_HOTKEY_ERR_CONFLICT:         return "CONFLICT";
        case KIRA_HOTKEY_ERR_NOT_FOUND:        return "NOT_FOUND";
        case KIRA_HOTKEY_ERR_FULL:             return "FULL";
        case KIRA_HOTKEY_ERR_PARSE:            return "PARSE_ERROR";
        case KIRA_HOTKEY_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
        case KIRA_HOTKEY_ERR_PERM:             return "PERM";
        default:                               return "UNKNOWN";
    }
}
