/*
 * kira_xkb.h — Linux evdev Scancode-to-UTF-8 Keymap & Modifier State Machine
 * for KiraOS v2.1.0 (US QWERTY + Hindi InScript Devanagari UTF-8 layer).
 *
 * Pure C11, zero external libraries. All public symbols are prefixed with
 * `kira_xkb_` / `KIRA_XKB_` to avoid collisions with `kira_keymap` or `kira_utf8`.
 */
#ifndef KIRA_XKB_H
#define KIRA_XKB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum UTF-8 output bytes per key event (4 UTF-8 bytes + NUL terminator) */
#define KIRA_XKB_UTF8_MAX 8U

/* Default key-repeat parameters (matches standard Linux/Wayland defaults) */
#define KIRA_XKB_DEFAULT_REPEAT_DELAY_MS 400U
#define KIRA_XKB_DEFAULT_REPEAT_RATE_HZ   25U

/* Standard Linux <linux/input-event-codes.h> evdev scancodes */
#define KIRA_XKB_KEY_ESC         1U
#define KIRA_XKB_KEY_1           2U
#define KIRA_XKB_KEY_2           3U
#define KIRA_XKB_KEY_3           4U
#define KIRA_XKB_KEY_4           5U
#define KIRA_XKB_KEY_5           6U
#define KIRA_XKB_KEY_6           7U
#define KIRA_XKB_KEY_7           8U
#define KIRA_XKB_KEY_8           9U
#define KIRA_XKB_KEY_9           10U
#define KIRA_XKB_KEY_0           11U
#define KIRA_XKB_KEY_MINUS       12U
#define KIRA_XKB_KEY_EQUAL       13U
#define KIRA_XKB_KEY_BACKSPACE   14U
#define KIRA_XKB_KEY_TAB         15U
#define KIRA_XKB_KEY_Q           16U
#define KIRA_XKB_KEY_W           17U
#define KIRA_XKB_KEY_E           18U
#define KIRA_XKB_KEY_R           19U
#define KIRA_XKB_KEY_T           20U
#define KIRA_XKB_KEY_Y           21U
#define KIRA_XKB_KEY_U           22U
#define KIRA_XKB_KEY_I           23U
#define KIRA_XKB_KEY_O           24U
#define KIRA_XKB_KEY_P           25U
#define KIRA_XKB_KEY_LEFTBRACE   26U
#define KIRA_XKB_KEY_RIGHTBRACE  27U
#define KIRA_XKB_KEY_ENTER       28U
#define KIRA_XKB_KEY_LEFTCTRL    29U
#define KIRA_XKB_KEY_A           30U
#define KIRA_XKB_KEY_S           31U
#define KIRA_XKB_KEY_D           32U
#define KIRA_XKB_KEY_F           33U
#define KIRA_XKB_KEY_G           34U
#define KIRA_XKB_KEY_H           35U
#define KIRA_XKB_KEY_J           36U
#define KIRA_XKB_KEY_K           37U
#define KIRA_XKB_KEY_L           38U
#define KIRA_XKB_KEY_SEMICOLON   39U
#define KIRA_XKB_KEY_APOSTROPHE  40U
#define KIRA_XKB_KEY_GRAVE       41U
#define KIRA_XKB_KEY_LEFTSHIFT   42U
#define KIRA_XKB_KEY_BACKSLASH   43U
#define KIRA_XKB_KEY_Z           44U
#define KIRA_XKB_KEY_X           45U
#define KIRA_XKB_KEY_C           46U
#define KIRA_XKB_KEY_V           47U
#define KIRA_XKB_KEY_B           48U
#define KIRA_XKB_KEY_N           49U
#define KIRA_XKB_KEY_M           50U
#define KIRA_XKB_KEY_COMMA       51U
#define KIRA_XKB_KEY_DOT         52U
#define KIRA_XKB_KEY_SLASH       53U
#define KIRA_XKB_KEY_RIGHTSHIFT  54U
#define KIRA_XKB_KEY_LEFTALT     56U
#define KIRA_XKB_KEY_SPACE       57U
#define KIRA_XKB_KEY_CAPSLOCK    58U
#define KIRA_XKB_KEY_F1          59U
#define KIRA_XKB_KEY_F2          60U
#define KIRA_XKB_KEY_F3          61U
#define KIRA_XKB_KEY_F4          62U
#define KIRA_XKB_KEY_F5          63U
#define KIRA_XKB_KEY_F6          64U
#define KIRA_XKB_KEY_F7          65U
#define KIRA_XKB_KEY_F8          66U
#define KIRA_XKB_KEY_F9          67U
#define KIRA_XKB_KEY_F10         68U
#define KIRA_XKB_KEY_F11         87U
#define KIRA_XKB_KEY_F12         88U
#define KIRA_XKB_KEY_RIGHTCTRL   97U
#define KIRA_XKB_KEY_RIGHTALT    100U
#define KIRA_XKB_KEY_HOME        102U
#define KIRA_XKB_KEY_UP          103U
#define KIRA_XKB_KEY_PAGEUP      104U
#define KIRA_XKB_KEY_LEFT        105U
#define KIRA_XKB_KEY_RIGHT       106U
#define KIRA_XKB_KEY_END         107U
#define KIRA_XKB_KEY_DOWN        108U
#define KIRA_XKB_KEY_PAGEDOWN    109U
#define KIRA_XKB_KEY_INSERT      110U
#define KIRA_XKB_KEY_DELETE      111U
#define KIRA_XKB_KEY_LEFTMETA    125U
#define KIRA_XKB_KEY_RIGHTMETA   126U

/* Built-in keyboard layouts */
typedef enum {
    KIRA_XKB_LAYOUT_US          = 0,
    KIRA_XKB_LAYOUT_HI_INSCRIPT = 1,
    KIRA_XKB_LAYOUT_COUNT       = 2
} kira_xkb_layout_t;

/* Live modifier bitmask flags */
typedef enum {
    KIRA_XKB_MOD_NONE     = 0U,
    KIRA_XKB_MOD_SHIFT    = (1U << 0),
    KIRA_XKB_MOD_CTRL     = (1U << 1),
    KIRA_XKB_MOD_ALT      = (1U << 2),
    KIRA_XKB_MOD_ALTGR    = (1U << 3),
    KIRA_XKB_MOD_SUPER    = (1U << 4),
    KIRA_XKB_MOD_CAPSLOCK = (1U << 5)
} kira_xkb_mod_t;

/* Non-Unicode symbolic keysyms (Unicode codepoints occupy 0x000000..0x10FFFF) */
typedef enum {
    KIRA_XKB_SYM_NONE        = 0x00000000U,
    KIRA_XKB_SYM_RETURN      = 0x0100FF0DU,
    KIRA_XKB_SYM_BACKSPACE   = 0x0100FF08U,
    KIRA_XKB_SYM_TAB         = 0x0100FF09U,
    KIRA_XKB_SYM_ESCAPE      = 0x0100FF1BU,
    KIRA_XKB_SYM_LEFT        = 0x0100FF51U,
    KIRA_XKB_SYM_UP          = 0x0100FF52U,
    KIRA_XKB_SYM_RIGHT       = 0x0100FF53U,
    KIRA_XKB_SYM_DOWN        = 0x0100FF54U,
    KIRA_XKB_SYM_HOME        = 0x0100FF50U,
    KIRA_XKB_SYM_END         = 0x0100FF57U,
    KIRA_XKB_SYM_PAGEUP      = 0x0100FF55U,
    KIRA_XKB_SYM_PAGEDOWN    = 0x0100FF56U,
    KIRA_XKB_SYM_INSERT      = 0x0100FF63U,
    KIRA_XKB_SYM_DELETE      = 0x0100FFFFU,
    KIRA_XKB_SYM_F1          = 0x0100FFBEU,
    KIRA_XKB_SYM_F2          = 0x0100FFBFU,
    KIRA_XKB_SYM_F3          = 0x0100FFC0U,
    KIRA_XKB_SYM_F4          = 0x0100FFC1U,
    KIRA_XKB_SYM_F5          = 0x0100FFC2U,
    KIRA_XKB_SYM_F6          = 0x0100FFC3U,
    KIRA_XKB_SYM_F7          = 0x0100FFC4U,
    KIRA_XKB_SYM_F8          = 0x0100FFC5U,
    KIRA_XKB_SYM_F9          = 0x0100FFC6U,
    KIRA_XKB_SYM_F10         = 0x0100FFC7U,
    KIRA_XKB_SYM_F11         = 0x0100FFC8U,
    KIRA_XKB_SYM_F12         = 0x0100FFC9U,
    KIRA_XKB_SYM_SHIFT_L     = 0x0100FFE1U,
    KIRA_XKB_SYM_SHIFT_R     = 0x0100FFE2U,
    KIRA_XKB_SYM_CTRL_L      = 0x0100FFE3U,
    KIRA_XKB_SYM_CTRL_R      = 0x0100FFE4U,
    KIRA_XKB_SYM_CAPSLOCK    = 0x0100FFE5U,
    KIRA_XKB_SYM_ALT_L       = 0x0100FFE9U,
    KIRA_XKB_SYM_ALTGR       = 0x0100FE03U,
    KIRA_XKB_SYM_SUPER_L     = 0x0100FFEBU,
    KIRA_XKB_SYM_SUPER_R     = 0x0100FFECU
} kira_xkb_keysym_t;

/* Key auto-repeat configuration */
typedef struct {
    uint32_t delay_ms; /* Initial delay before repeating (milliseconds) */
    uint32_t rate_hz;  /* Repeat frequency in events per second (0 = disabled) */
} kira_xkb_repeat_t;

/* Translated output event produced by kira_xkb_process_key() */
typedef struct {
    uint16_t          evdev_code;
    bool              pressed;
    bool              is_modifier;
    bool              repeatable;
    uint32_t          mods;                    /* Bitmask of kira_xkb_mod_t */
    kira_xkb_layout_t layout;
    uint32_t          keysym;                  /* Unicode codepoint or KIRA_XKB_SYM_* */
    uint32_t          codepoint;               /* Unicode scalar value (0 if non-text) */
    char              utf8[KIRA_XKB_UTF8_MAX]; /* NUL-terminated UTF-8 sequence */
    size_t            utf8_len;                /* Byte length excluding NUL */
} kira_xkb_event_t;

/* Stateful XKB-style keyboard context */
typedef struct {
    kira_xkb_layout_t layout;
    uint32_t          mods;
    kira_xkb_repeat_t repeat;

    /* Individual physical modifier key states to handle L/R overlap cleanly */
    bool lshift_down;
    bool rshift_down;
    bool lctrl_down;
    bool rctrl_down;
    bool lalt_down;
    bool ralt_down;
    bool lsuper_down;
    bool rsuper_down;
    bool capslock_down;
    bool capslock_latched;
} kira_xkb_ctx_t;

/* Initialize context with specified layout and default key-repeat parameters. */
void kira_xkb_init(kira_xkb_ctx_t *ctx, kira_xkb_layout_t layout);

/* Reset all live modifier states (preserves active layout and repeat settings). */
void kira_xkb_reset(kira_xkb_ctx_t *ctx);

/* Switch active keyboard layout. Returns true if layout is valid. */
bool kira_xkb_set_layout(kira_xkb_ctx_t *ctx, kira_xkb_layout_t layout);

/* Query active keyboard layout. */
kira_xkb_layout_t kira_xkb_get_layout(const kira_xkb_ctx_t *ctx);

/* Cycle to the next built-in layout and return it. */
kira_xkb_layout_t kira_xkb_cycle_layout(kira_xkb_ctx_t *ctx);

/* Return short human-readable layout identifier ("us", "hi-inscript", etc.). */
const char *kira_xkb_layout_name(kira_xkb_layout_t layout);

/* Configure key-repeat delay (ms) and rate (Hz). */
bool kira_xkb_set_repeat(kira_xkb_ctx_t *ctx, uint32_t delay_ms, uint32_t rate_hz);

/* Retrieve current key-repeat configuration. */
bool kira_xkb_get_repeat(const kira_xkb_ctx_t *ctx, kira_xkb_repeat_t *out_repeat);

/* Query whether an evdev scancode is eligible for key auto-repeat. */
bool kira_xkb_key_repeats(uint16_t evdev_code);

/* Query current live modifier bitmask (KIRA_XKB_MOD_*). */
uint32_t kira_xkb_get_mods(const kira_xkb_ctx_t *ctx);

/* Encode a Unicode scalar value to NUL-terminated UTF-8. Returns byte count (0..4). */
size_t kira_xkb_encode_utf8(uint32_t codepoint, char out[KIRA_XKB_UTF8_MAX]);

/*
 * Process an evdev key press or release event, updating modifier state and
 * populating `out_event` with resolved keysym, modifiers, and UTF-8 bytes.
 * Returns true on success, false if `ctx` or `out_event` is NULL.
 */
bool kira_xkb_process_key(kira_xkb_ctx_t *ctx,
                          uint16_t evdev_code,
                          bool pressed,
                          kira_xkb_event_t *out_event);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_XKB_H */
