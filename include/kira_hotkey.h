#ifndef KIRA_HOTKEY_H
#define KIRA_HOTKEY_H

/*
 * kira_hotkey.h — Global Hotkey & Keybinding Registry Engine for KiraOS v1.9.0
 *
 * Pure C11, self-contained, zero-allocation global shortcut registry supporting
 * modifier bitmasks (Super/Ctrl/Alt/Shift), duplicate chord conflict detection,
 * canonical string parsing/formatting ("Super+Shift+S", "Ctrl+Alt+T"), and
 * live key event dispatch.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_HOTKEY_INVALID_ID    0U
#define KIRA_HOTKEY_MAX_BINDINGS  128U
#define KIRA_HOTKEY_NAME_MAX      64U
#define KIRA_HOTKEY_STR_MAX       64U

/* Modifier bitmask flags */
#define KIRA_MOD_NONE             0x00U
#define KIRA_MOD_SUPER            (1U << 0)
#define KIRA_MOD_CTRL             (1U << 1)
#define KIRA_MOD_ALT              (1U << 2)
#define KIRA_MOD_SHIFT            (1U << 3)
#define KIRA_MOD_MASK             (KIRA_MOD_SUPER | KIRA_MOD_CTRL | KIRA_MOD_ALT | KIRA_MOD_SHIFT)

/* Binding behavior flags */
#define KIRA_HOTKEY_FLAG_NONE         0x00U
#define KIRA_HOTKEY_FLAG_ALLOW_REPEAT (1U << 0) /* Fire on auto-repeat key events */
#define KIRA_HOTKEY_FLAG_ON_RELEASE   (1U << 1) /* Fire on key release instead of press */
#define KIRA_HOTKEY_FLAG_PASSTHROUGH  (1U << 2) /* Do not mark event as consumed */

/* Logical keycodes */
typedef enum {
    KIRA_KEY_NONE = 0,

    /* Letters */
    KIRA_KEY_A,
    KIRA_KEY_B,
    KIRA_KEY_C,
    KIRA_KEY_D,
    KIRA_KEY_E,
    KIRA_KEY_F,
    KIRA_KEY_G,
    KIRA_KEY_H,
    KIRA_KEY_I,
    KIRA_KEY_J,
    KIRA_KEY_K,
    KIRA_KEY_L,
    KIRA_KEY_M,
    KIRA_KEY_N,
    KIRA_KEY_O,
    KIRA_KEY_P,
    KIRA_KEY_Q,
    KIRA_KEY_R,
    KIRA_KEY_S,
    KIRA_KEY_T,
    KIRA_KEY_U,
    KIRA_KEY_V,
    KIRA_KEY_W,
    KIRA_KEY_X,
    KIRA_KEY_Y,
    KIRA_KEY_Z,

    /* Digits */
    KIRA_KEY_0,
    KIRA_KEY_1,
    KIRA_KEY_2,
    KIRA_KEY_3,
    KIRA_KEY_4,
    KIRA_KEY_5,
    KIRA_KEY_6,
    KIRA_KEY_7,
    KIRA_KEY_8,
    KIRA_KEY_9,

    /* Function keys */
    KIRA_KEY_F1,
    KIRA_KEY_F2,
    KIRA_KEY_F3,
    KIRA_KEY_F4,
    KIRA_KEY_F5,
    KIRA_KEY_F6,
    KIRA_KEY_F7,
    KIRA_KEY_F8,
    KIRA_KEY_F9,
    KIRA_KEY_F10,
    KIRA_KEY_F11,
    KIRA_KEY_F12,

    /* Editing & navigation */
    KIRA_KEY_ENTER,
    KIRA_KEY_ESCAPE,
    KIRA_KEY_BACKSPACE,
    KIRA_KEY_TAB,
    KIRA_KEY_SPACE,
    KIRA_KEY_DELETE,
    KIRA_KEY_INSERT,
    KIRA_KEY_HOME,
    KIRA_KEY_END,
    KIRA_KEY_PAGE_UP,
    KIRA_KEY_PAGE_DOWN,
    KIRA_KEY_UP,
    KIRA_KEY_DOWN,
    KIRA_KEY_LEFT,
    KIRA_KEY_RIGHT,

    /* Punctuation & symbols */
    KIRA_KEY_MINUS,
    KIRA_KEY_EQUAL,
    KIRA_KEY_PLUS,
    KIRA_KEY_LBRACKET,
    KIRA_KEY_RBRACKET,
    KIRA_KEY_BACKSLASH,
    KIRA_KEY_SEMICOLON,
    KIRA_KEY_APOSTROPHE,
    KIRA_KEY_GRAVE,
    KIRA_KEY_COMMA,
    KIRA_KEY_PERIOD,
    KIRA_KEY_SLASH,

    /* System & media keys */
    KIRA_KEY_PRINT_SCREEN,
    KIRA_KEY_VOLUME_UP,
    KIRA_KEY_VOLUME_DOWN,
    KIRA_KEY_VOLUME_MUTE,
    KIRA_KEY_MEDIA_PLAY,
    KIRA_KEY_MEDIA_NEXT,
    KIRA_KEY_MEDIA_PREV,
    KIRA_KEY_BRIGHTNESS_UP,
    KIRA_KEY_BRIGHTNESS_DOWN,

    KIRA_KEY_COUNT
} kira_keycode_t;

typedef enum {
    KIRA_HOTKEY_OK = 0,
    KIRA_HOTKEY_ERR_INVALID_ARG,
    KIRA_HOTKEY_ERR_CONFLICT,
    KIRA_HOTKEY_ERR_NOT_FOUND,
    KIRA_HOTKEY_ERR_FULL,
    KIRA_HOTKEY_ERR_PARSE,
    KIRA_HOTKEY_ERR_BUFFER_TOO_SMALL,
    KIRA_HOTKEY_ERR_PERM
} kira_hotkey_status_t;

typedef struct {
    uint8_t  mods;
    uint16_t keycode;
} kira_key_chord_t;

typedef struct {
    uint8_t  mods;
    uint16_t keycode;
    bool     pressed;
    bool     repeat;
    uint64_t timestamp_ms;
} kira_key_event_t;

typedef void (*kira_hotkey_cb)(uint32_t action_id,
                               const kira_key_event_t *event,
                               void *userdata);

typedef struct {
    uint32_t         binding_id;
    uint32_t         action_id;
    char             name[KIRA_HOTKEY_NAME_MAX];
    kira_key_chord_t chord;
    kira_hotkey_cb   callback;
    void            *userdata;
    uint32_t         flags;
    bool             enabled;
    bool             active;
    uint64_t         trigger_count;
} kira_hotkey_binding_t;

typedef struct {
    bool     matched;
    bool     consumed;
    uint32_t binding_id;
    uint32_t action_id;
} kira_hotkey_dispatch_result_t;

typedef struct {
    kira_hotkey_binding_t bindings[KIRA_HOTKEY_MAX_BINDINGS];
    size_t                count;
    uint32_t              next_binding_id;
    bool                  suspended;
    uint64_t              total_events_processed;
    uint64_t              total_dispatches;
} kira_hotkey_registry_t;

typedef void (*kira_hotkey_iter_fn)(const kira_hotkey_binding_t *binding, void *userdata);

/* Lifecycle & global control */
void kira_hotkey_init(kira_hotkey_registry_t *reg);
void kira_hotkey_clear(kira_hotkey_registry_t *reg);
void kira_hotkey_set_suspended(kira_hotkey_registry_t *reg, bool suspended);
bool kira_hotkey_is_suspended(const kira_hotkey_registry_t *reg);

/* Chord utilities, parsing & formatting */
kira_key_chord_t kira_hotkey_chord(uint8_t mods, uint16_t keycode);
bool kira_hotkey_chord_is_valid(kira_key_chord_t chord);
bool kira_hotkey_chords_equal(kira_key_chord_t a, kira_key_chord_t b);
const char *kira_hotkey_key_name(uint16_t keycode);
uint16_t kira_hotkey_key_from_name(const char *name);
kira_hotkey_status_t kira_hotkey_parse_chord(const char *str, kira_key_chord_t *out_chord);
kira_hotkey_status_t kira_hotkey_format_chord(kira_key_chord_t chord, char *buf, size_t buf_size);

/* Binding registration & management */
kira_hotkey_status_t kira_hotkey_register(kira_hotkey_registry_t *reg,
                                          kira_key_chord_t chord,
                                          uint32_t action_id,
                                          const char *name,
                                          kira_hotkey_cb callback,
                                          void *userdata,
                                          uint32_t flags,
                                          uint32_t *out_binding_id);

kira_hotkey_status_t kira_hotkey_register_str(kira_hotkey_registry_t *reg,
                                              const char *chord_str,
                                              uint32_t action_id,
                                              const char *name,
                                              kira_hotkey_cb callback,
                                              void *userdata,
                                              uint32_t flags,
                                              uint32_t *out_binding_id);

kira_hotkey_status_t kira_hotkey_unregister(kira_hotkey_registry_t *reg, uint32_t binding_id);
size_t kira_hotkey_unregister_action(kira_hotkey_registry_t *reg, uint32_t action_id);

kira_hotkey_status_t kira_hotkey_rebind(kira_hotkey_registry_t *reg,
                                        uint32_t binding_id,
                                        kira_key_chord_t new_chord);

kira_hotkey_status_t kira_hotkey_rebind_str(kira_hotkey_registry_t *reg,
                                            uint32_t binding_id,
                                            const char *new_chord_str);

kira_hotkey_status_t kira_hotkey_set_enabled(kira_hotkey_registry_t *reg,
                                             uint32_t binding_id,
                                             bool enabled);

/* Reserved Secure Attention Sequence (SAS) protection (Ctrl+Alt+Del, Super+L) */
bool kira_hotkey_is_reserved_sas(uint32_t mods, uint32_t keycode);

/* Unprivileged client registration & management (blocks reserved SAS chords) */
kira_hotkey_status_t kira_hotkey_register_client(kira_hotkey_registry_t *reg,
                                                 kira_key_chord_t chord,
                                                 uint32_t action_id,
                                                 const char *name,
                                                 kira_hotkey_cb callback,
                                                 void *userdata,
                                                 uint32_t flags,
                                                 uint32_t *out_binding_id);

kira_hotkey_status_t kira_hotkey_register_client_str(kira_hotkey_registry_t *reg,
                                                     const char *chord_str,
                                                     uint32_t action_id,
                                                     const char *name,
                                                     kira_hotkey_cb callback,
                                                     void *userdata,
                                                     uint32_t flags,
                                                     uint32_t *out_binding_id);

kira_hotkey_status_t kira_hotkey_unregister_client(kira_hotkey_registry_t *reg,
                                                   uint32_t binding_id);

kira_hotkey_status_t kira_hotkey_rebind_client(kira_hotkey_registry_t *reg,
                                               uint32_t binding_id,
                                               kira_key_chord_t new_chord);

kira_hotkey_status_t kira_hotkey_set_enabled_client(kira_hotkey_registry_t *reg,
                                                    uint32_t binding_id,
                                                    bool enabled);

/* Conflict detection & lookup */
bool kira_hotkey_has_conflict(const kira_hotkey_registry_t *reg,
                              kira_key_chord_t chord,
                              uint32_t ignore_binding_id,
                              uint32_t *out_conflicting_id);

const kira_hotkey_binding_t *kira_hotkey_find_by_id(const kira_hotkey_registry_t *reg,
                                                    uint32_t binding_id);
const kira_hotkey_binding_t *kira_hotkey_find_by_chord(const kira_hotkey_registry_t *reg,
                                                       kira_key_chord_t chord);
const kira_hotkey_binding_t *kira_hotkey_find_by_action(const kira_hotkey_registry_t *reg,
                                                        uint32_t action_id);
size_t kira_hotkey_count(const kira_hotkey_registry_t *reg);
void kira_hotkey_foreach(const kira_hotkey_registry_t *reg,
                         kira_hotkey_iter_fn iter,
                         void *userdata);

/* Live key event dispatch */
kira_hotkey_dispatch_result_t kira_hotkey_dispatch(kira_hotkey_registry_t *reg,
                                                   const kira_key_event_t *event);

/* Human-readable status string */
const char *kira_hotkey_status_str(kira_hotkey_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HOTKEY_H */
