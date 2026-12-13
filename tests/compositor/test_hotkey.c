/*
 * test_hotkey.c — Comprehensive unit tests for KiraOS v1.9.0 Global Hotkey Engine
 */

#include "kira_hotkey.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return 0; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    int64_t _a = (int64_t)(a); \
    int64_t _b = (int64_t)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: expected %lld == %lld (%s == %s)\n", \
                __FILE__, __LINE__, (long long)_a, (long long)_b, #a, #b); \
        return 0; \
    } \
} while (0)

#define ASSERT_STREQ(a, b) do { \
    if (strcmp((a), (b)) != 0) { \
        fprintf(stderr, "FAIL %s:%d: expected \"%s\" == \"%s\"\n", __FILE__, __LINE__, (a), (b)); \
        return 0; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    g_tests_run++; \
    if (fn()) { \
        g_tests_passed++; \
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

typedef struct {
    uint32_t last_action_id;
    uint16_t last_keycode;
    uint8_t  last_mods;
    uint64_t last_ts;
    int      call_count;
} cb_capture_t;

static void record_cb(uint32_t action_id, const kira_key_event_t *event, void *userdata) {
    cb_capture_t *cap = (cb_capture_t *)userdata;
    cap->last_action_id = action_id;
    cap->last_keycode   = event->keycode;
    cap->last_mods      = event->mods;
    cap->last_ts        = event->timestamp_ms;
    cap->call_count++;
}

typedef struct {
    kira_hotkey_registry_t *reg;
    uint32_t                binding_to_remove;
    int                     calls;
} self_unreg_ctx_t;

static void self_unregister_cb(uint32_t action_id, const kira_key_event_t *event, void *userdata) {
    (void)action_id;
    (void)event;
    self_unreg_ctx_t *ctx = (self_unreg_ctx_t *)userdata;
    ctx->calls++;
    (void)kira_hotkey_unregister(ctx->reg, ctx->binding_to_remove);
}

static void count_iter_cb(const kira_hotkey_binding_t *binding, void *userdata) {
    (void)binding;
    size_t *n = (size_t *)userdata;
    (*n)++;
}

static int test_parse_and_format_chords(void) {
    kira_key_chord_t c;
    char buf[KIRA_HOTKEY_STR_MAX];

    ASSERT_EQ_INT(kira_hotkey_parse_chord("Super+Shift+S", &c), KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(c.mods, KIRA_MOD_SUPER | KIRA_MOD_SHIFT);
    ASSERT_EQ_INT(c.keycode, KIRA_KEY_S);
    ASSERT_EQ_INT(kira_hotkey_format_chord(c, buf, sizeof(buf)), KIRA_HOTKEY_OK);
    ASSERT_STREQ(buf, "Super+Shift+S");

    ASSERT_EQ_INT(kira_hotkey_parse_chord("Ctrl+Alt+T", &c), KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(c.mods, KIRA_MOD_CTRL | KIRA_MOD_ALT);
    ASSERT_EQ_INT(c.keycode, KIRA_KEY_T);
    ASSERT_EQ_INT(kira_hotkey_format_chord(c, buf, sizeof(buf)), KIRA_HOTKEY_OK);
    ASSERT_STREQ(buf, "Ctrl+Alt+T");

    /* Case-insensitive, whitespace-tolerant, modifier aliases, canonical reordering */
    ASSERT_EQ_INT(kira_hotkey_parse_chord("  shift + option + control + meta + f12  ", &c), KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(c.mods, KIRA_MOD_SUPER | KIRA_MOD_CTRL | KIRA_MOD_ALT | KIRA_MOD_SHIFT);
    ASSERT_EQ_INT(c.keycode, KIRA_KEY_F12);
    ASSERT_EQ_INT(kira_hotkey_format_chord(c, buf, sizeof(buf)), KIRA_HOTKEY_OK);
    ASSERT_STREQ(buf, "Super+Ctrl+Alt+Shift+F12");

    /* Single key without modifiers and key aliases */
    ASSERT_EQ_INT(kira_hotkey_parse_chord("PrtSc", &c), KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(c.mods, KIRA_MOD_NONE);
    ASSERT_EQ_INT(c.keycode, KIRA_KEY_PRINT_SCREEN);
    ASSERT_EQ_INT(kira_hotkey_format_chord(c, buf, sizeof(buf)), KIRA_HOTKEY_OK);
    ASSERT_STREQ(buf, "PrintScreen");

    ASSERT_EQ_INT(kira_hotkey_parse_chord("Win+Return", &c), KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(c.mods, KIRA_MOD_SUPER);
    ASSERT_EQ_INT(c.keycode, KIRA_KEY_ENTER);
    ASSERT_EQ_INT(kira_hotkey_format_chord(c, buf, sizeof(buf)), KIRA_HOTKEY_OK);
    ASSERT_STREQ(buf, "Super+Enter");

    /* Buffer too small */
    char tiny[8];
    ASSERT_EQ_INT(kira_hotkey_format_chord(c, tiny, sizeof(tiny)), KIRA_HOTKEY_ERR_BUFFER_TOO_SMALL);
    ASSERT_STREQ(tiny, "");

    return 1;
}

static int test_parse_invalid_chords(void) {
    kira_key_chord_t c;

    ASSERT_EQ_INT(kira_hotkey_parse_chord(NULL, &c), KIRA_HOTKEY_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("Ctrl+A", NULL), KIRA_HOTKEY_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("   ", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("Ctrl+Shift", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("Ctrl+Ctrl+A", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("Super+Meta+S", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("Ctrl+A+B", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("+A", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("Ctrl+", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("Ctrl++A", &c), KIRA_HOTKEY_ERR_PARSE);
    ASSERT_EQ_INT(kira_hotkey_parse_chord("Ctrl+UnknownKey", &c), KIRA_HOTKEY_ERR_PARSE);

    return 1;
}

static int test_register_and_conflict_detection(void) {
    kira_hotkey_registry_t reg;
    kira_hotkey_init(&reg);

    uint32_t id1 = 0, id2 = 0, conflict_id = 0;
    cb_capture_t cap = {0};

    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Super+Shift+S", 101, "Screenshot",
                                           record_cb, &cap, KIRA_HOTKEY_FLAG_NONE, &id1),
                  KIRA_HOTKEY_OK);
    ASSERT_TRUE(id1 != KIRA_HOTKEY_INVALID_ID);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 1);

    /* Exact duplicate must be rejected */
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Super+Shift+S", 102, "Duplicate",
                                           record_cb, &cap, KIRA_HOTKEY_FLAG_NONE, &id2),
                  KIRA_HOTKEY_ERR_CONFLICT);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 1);

    /* Reordered / aliased equivalent chord must also conflict */
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "shift + meta + s", 103, "AliasDup",
                                           record_cb, &cap, KIRA_HOTKEY_FLAG_NONE, &id2),
                  KIRA_HOTKEY_ERR_CONFLICT);

    kira_key_chord_t c_ss = kira_hotkey_chord(KIRA_MOD_SUPER | KIRA_MOD_SHIFT, KIRA_KEY_S);
    ASSERT_TRUE(kira_hotkey_has_conflict(&reg, c_ss, KIRA_HOTKEY_INVALID_ID, &conflict_id));
    ASSERT_EQ_INT(conflict_id, id1);
    /* Ignoring self should report no conflict */
    ASSERT_TRUE(!kira_hotkey_has_conflict(&reg, c_ss, id1, NULL));

    /* Distinct modifier set on same key must succeed */
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Ctrl+S", 104, "Save",
                                           record_cb, &cap, KIRA_HOTKEY_FLAG_NONE, &id2),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 2);
    ASSERT_TRUE(id1 != id2);

    return 1;
}

static int test_dispatch_press_release_repeat_and_masking(void) {
    kira_hotkey_registry_t reg;
    kira_hotkey_init(&reg);

    cb_capture_t cap_term = {0};
    cb_capture_t cap_vol  = {0};
    cb_capture_t cap_rel  = {0};
    cb_capture_t cap_pass = {0};

    uint32_t id_term = 0, id_vol = 0, id_rel = 0, id_pass = 0;

    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Ctrl+Alt+T", 200, "OpenTerminal",
                                           record_cb, &cap_term, KIRA_HOTKEY_FLAG_NONE, &id_term),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "VolumeUp", 201, "VolUp",
                                           record_cb, &cap_vol, KIRA_HOTKEY_FLAG_ALLOW_REPEAT, &id_vol),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Super+L", 202, "LockOnRelease",
                                           record_cb, &cap_rel, KIRA_HOTKEY_FLAG_ON_RELEASE, &id_rel),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Alt+Tab", 203, "PassThrough",
                                           record_cb, &cap_pass, KIRA_HOTKEY_FLAG_PASSTHROUGH, &id_pass),
                  KIRA_HOTKEY_OK);

    /* Normal press dispatch with extra high bits in mods (e.g., CapsLock/NumLock) */
    kira_key_event_t ev = {
        .mods = (uint8_t)(KIRA_MOD_CTRL | KIRA_MOD_ALT | 0x80U),
        .keycode = KIRA_KEY_T,
        .pressed = true,
        .repeat = false,
        .timestamp_ms = 12345
    };
    kira_hotkey_dispatch_result_t r = kira_hotkey_dispatch(&reg, &ev);
    ASSERT_TRUE(r.matched);
    ASSERT_TRUE(r.consumed);
    ASSERT_EQ_INT(r.binding_id, id_term);
    ASSERT_EQ_INT(r.action_id, 200);
    ASSERT_EQ_INT(cap_term.call_count, 1);
    ASSERT_EQ_INT(cap_term.last_action_id, 200);
    ASSERT_EQ_INT(cap_term.last_ts, 12345);

    /* Repeat should be ignored when ALLOW_REPEAT is not set */
    ev.repeat = true;
    r = kira_hotkey_dispatch(&reg, &ev);
    ASSERT_TRUE(!r.matched);
    ASSERT_EQ_INT(cap_term.call_count, 1);

    /* Release should be ignored when ON_RELEASE is not set */
    ev.repeat = false;
    ev.pressed = false;
    r = kira_hotkey_dispatch(&reg, &ev);
    ASSERT_TRUE(!r.matched);
    ASSERT_EQ_INT(cap_term.call_count, 1);

    /* Repeat allowed on VolumeUp */
    kira_key_event_t ev_vol = {
        .mods = KIRA_MOD_NONE,
        .keycode = KIRA_KEY_VOLUME_UP,
        .pressed = true,
        .repeat = true,
        .timestamp_ms = 20000
    };
    r = kira_hotkey_dispatch(&reg, &ev_vol);
    ASSERT_TRUE(r.matched);
    ASSERT_TRUE(r.consumed);
    ASSERT_EQ_INT(cap_vol.call_count, 1);

    /* On-release binding ignores press, fires on release */
    kira_key_event_t ev_lock = {
        .mods = KIRA_MOD_SUPER,
        .keycode = KIRA_KEY_L,
        .pressed = true,
        .repeat = false,
        .timestamp_ms = 30000
    };
    r = kira_hotkey_dispatch(&reg, &ev_lock);
    ASSERT_TRUE(!r.matched);
    ASSERT_EQ_INT(cap_rel.call_count, 0);

    ev_lock.pressed = false;
    r = kira_hotkey_dispatch(&reg, &ev_lock);
    ASSERT_TRUE(r.matched);
    ASSERT_TRUE(r.consumed);
    ASSERT_EQ_INT(cap_rel.call_count, 1);

    /* Passthrough flag: matched=true, consumed=false */
    kira_key_event_t ev_pass = {
        .mods = KIRA_MOD_ALT,
        .keycode = KIRA_KEY_TAB,
        .pressed = true,
        .repeat = false,
        .timestamp_ms = 40000
    };
    r = kira_hotkey_dispatch(&reg, &ev_pass);
    ASSERT_TRUE(r.matched);
    ASSERT_TRUE(!r.consumed);
    ASSERT_EQ_INT(cap_pass.call_count, 1);

    ASSERT_EQ_INT(reg.total_dispatches, 4);
    ASSERT_EQ_INT(kira_hotkey_find_by_id(&reg, id_term)->trigger_count, 1);

    return 1;
}

static int test_rebind_enable_suspend_and_unregister(void) {
    kira_hotkey_registry_t reg;
    kira_hotkey_init(&reg);

    cb_capture_t cap = {0};
    uint32_t id1 = 0, id2 = 0;

    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Super+E", 300, "Files",
                                           record_cb, &cap, KIRA_HOTKEY_FLAG_NONE, &id1),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Super+R", 301, "Run",
                                           record_cb, &cap, KIRA_HOTKEY_FLAG_NONE, &id2),
                  KIRA_HOTKEY_OK);

    /* Rebind conflict with id2 must fail */
    ASSERT_EQ_INT(kira_hotkey_rebind_str(&reg, id1, "Super+R"), KIRA_HOTKEY_ERR_CONFLICT);

    /* Rebind to free chord succeeds */
    ASSERT_EQ_INT(kira_hotkey_rebind_str(&reg, id1, "Super+F"), KIRA_HOTKEY_OK);

    /* Old chord no longer fires, new chord fires */
    kira_key_event_t ev = { .mods = KIRA_MOD_SUPER, .keycode = KIRA_KEY_E, .pressed = true };
    ASSERT_TRUE(!kira_hotkey_dispatch(&reg, &ev).matched);
    ev.keycode = KIRA_KEY_F;
    ASSERT_TRUE(kira_hotkey_dispatch(&reg, &ev).matched);
    ASSERT_EQ_INT(cap.call_count, 1);

    /* Disable binding prevents dispatch */
    ASSERT_EQ_INT(kira_hotkey_set_enabled(&reg, id1, false), KIRA_HOTKEY_OK);
    ASSERT_TRUE(!kira_hotkey_dispatch(&reg, &ev).matched);
    ASSERT_EQ_INT(kira_hotkey_set_enabled(&reg, id1, true), KIRA_HOTKEY_OK);
    ASSERT_TRUE(kira_hotkey_dispatch(&reg, &ev).matched);
    ASSERT_EQ_INT(cap.call_count, 2);

    /* Global suspend prevents all dispatches */
    kira_hotkey_set_suspended(&reg, true);
    ASSERT_TRUE(kira_hotkey_is_suspended(&reg));
    ASSERT_TRUE(!kira_hotkey_dispatch(&reg, &ev).matched);
    kira_hotkey_set_suspended(&reg, false);
    ASSERT_TRUE(kira_hotkey_dispatch(&reg, &ev).matched);
    ASSERT_EQ_INT(cap.call_count, 3);

    /* Unregister by action removes multiple bindings for the same action */
    uint32_t id3 = 0;
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Ctrl+Shift+F", 300, "FilesAlt",
                                           record_cb, &cap, KIRA_HOTKEY_FLAG_NONE, &id3),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 3);
    ASSERT_EQ_INT(kira_hotkey_unregister_action(&reg, 300), 2);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 1);
    ASSERT_TRUE(kira_hotkey_find_by_id(&reg, id1) == NULL);
    ASSERT_TRUE(kira_hotkey_find_by_id(&reg, id3) == NULL);
    ASSERT_TRUE(kira_hotkey_find_by_id(&reg, id2) != NULL);

    /* Unregister unknown id */
    ASSERT_EQ_INT(kira_hotkey_unregister(&reg, id1), KIRA_HOTKEY_ERR_NOT_FOUND);

    return 1;
}

static int test_reentrant_unregister_and_capacity(void) {
    kira_hotkey_registry_t reg;
    kira_hotkey_init(&reg);

    /* Re-entrant self-unregister inside callback */
    self_unreg_ctx_t ctx = { .reg = &reg, .binding_to_remove = 0, .calls = 0 };
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Super+Space", 400, "OneShot",
                                           self_unregister_cb, &ctx, KIRA_HOTKEY_FLAG_NONE,
                                           &ctx.binding_to_remove),
                  KIRA_HOTKEY_OK);

    kira_key_event_t ev = { .mods = KIRA_MOD_SUPER, .keycode = KIRA_KEY_SPACE, .pressed = true };
    kira_hotkey_dispatch_result_t r = kira_hotkey_dispatch(&reg, &ev);
    ASSERT_TRUE(r.matched);
    ASSERT_EQ_INT(ctx.calls, 1);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 0);

    /* Fill to capacity and verify FULL error */
    uint32_t count_added = 0;
    for (uint8_t m = 0; m <= KIRA_MOD_MASK && count_added < KIRA_HOTKEY_MAX_BINDINGS; m++) {
        for (uint16_t k = KIRA_KEY_A; k <= KIRA_KEY_Z && count_added < KIRA_HOTKEY_MAX_BINDINGS; k++) {
            ASSERT_EQ_INT(kira_hotkey_register(&reg, kira_hotkey_chord(m, k),
                                               1000U + count_added, "Bulk",
                                               NULL, NULL, KIRA_HOTKEY_FLAG_NONE, NULL),
                          KIRA_HOTKEY_OK);
            count_added++;
        }
    }
    ASSERT_EQ_INT(kira_hotkey_count(&reg), KIRA_HOTKEY_MAX_BINDINGS);

    /* Iteration visits all active bindings */
    size_t visited = 0;
    kira_hotkey_foreach(&reg, count_iter_cb, &visited);
    ASSERT_EQ_INT(visited, KIRA_HOTKEY_MAX_BINDINGS);

    /* One more must return FULL */
    ASSERT_EQ_INT(kira_hotkey_register(&reg, kira_hotkey_chord(KIRA_MOD_SUPER, KIRA_KEY_F12),
                                       9999, "Overflow", NULL, NULL, KIRA_HOTKEY_FLAG_NONE, NULL),
                  KIRA_HOTKEY_ERR_FULL);

    /* Clear resets count */
    kira_hotkey_clear(&reg);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 0);

    return 1;
}

static int test_lookups_and_status_strings(void) {
    kira_hotkey_registry_t reg;
    kira_hotkey_init(&reg);

    uint32_t id = 0;
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Ctrl+Shift+Esc", 500, "TaskManager",
                                           NULL, NULL, KIRA_HOTKEY_FLAG_NONE, &id),
                  KIRA_HOTKEY_OK);

    const kira_hotkey_binding_t *b1 = kira_hotkey_find_by_id(&reg, id);
    const kira_hotkey_binding_t *b2 = kira_hotkey_find_by_chord(
        &reg, kira_hotkey_chord(KIRA_MOD_CTRL | KIRA_MOD_SHIFT, KIRA_KEY_ESCAPE));
    const kira_hotkey_binding_t *b3 = kira_hotkey_find_by_action(&reg, 500);

    ASSERT_TRUE(b1 != NULL && b1 == b2 && b2 == b3);
    ASSERT_STREQ(b1->name, "TaskManager");
    ASSERT_STREQ(kira_hotkey_key_name(KIRA_KEY_ESCAPE), "Escape");
    ASSERT_EQ_INT(kira_hotkey_key_from_name("esc"), KIRA_KEY_ESCAPE);
    ASSERT_STREQ(kira_hotkey_status_str(KIRA_HOTKEY_OK), "OK");
    ASSERT_STREQ(kira_hotkey_status_str(KIRA_HOTKEY_ERR_CONFLICT), "CONFLICT");

    return 1;
}

static int test_reserved_sas_detection(void) {
    /* Exact SAS chords must be detected */
    ASSERT_TRUE(kira_hotkey_is_reserved_sas(KIRA_MOD_CTRL | KIRA_MOD_ALT, KIRA_KEY_DELETE));
    ASSERT_TRUE(kira_hotkey_is_reserved_sas(KIRA_MOD_SUPER, KIRA_KEY_L));

    /* Extra lock/high bits outside KIRA_MOD_MASK must still match SAS */
    ASSERT_TRUE(kira_hotkey_is_reserved_sas(KIRA_MOD_CTRL | KIRA_MOD_ALT | 0x80U, KIRA_KEY_DELETE));
    ASSERT_TRUE(kira_hotkey_is_reserved_sas(KIRA_MOD_SUPER | 0x40U, KIRA_KEY_L));

    /* Non-SAS chords must not be flagged */
    ASSERT_TRUE(!kira_hotkey_is_reserved_sas(KIRA_MOD_CTRL | KIRA_MOD_ALT, KIRA_KEY_T));
    ASSERT_TRUE(!kira_hotkey_is_reserved_sas(KIRA_MOD_SUPER, KIRA_KEY_E));
    ASSERT_TRUE(!kira_hotkey_is_reserved_sas(KIRA_MOD_CTRL, KIRA_KEY_DELETE));
    ASSERT_TRUE(!kira_hotkey_is_reserved_sas(KIRA_MOD_ALT, KIRA_KEY_DELETE));
    ASSERT_TRUE(!kira_hotkey_is_reserved_sas(KIRA_MOD_CTRL | KIRA_MOD_ALT | KIRA_MOD_SHIFT, KIRA_KEY_DELETE));
    ASSERT_TRUE(!kira_hotkey_is_reserved_sas(KIRA_MOD_SUPER | KIRA_MOD_SHIFT, KIRA_KEY_L));
    ASSERT_TRUE(!kira_hotkey_is_reserved_sas(KIRA_MOD_NONE, KIRA_KEY_DELETE));
    ASSERT_TRUE(!kira_hotkey_is_reserved_sas(KIRA_MOD_NONE, KIRA_KEY_L));

    ASSERT_STREQ(kira_hotkey_status_str(KIRA_HOTKEY_ERR_PERM), "PERM");
    return 1;
}

static int test_client_sas_protection(void) {
    kira_hotkey_registry_t reg;
    kira_hotkey_init(&reg);

    cb_capture_t cap_sys_cad  = {0};
    cb_capture_t cap_sys_lock = {0};
    cb_capture_t cap_client   = {0};

    uint32_t id_cad = 0, id_lock = 0, id_client = 0, id_bad = 0;

    /* Unprivileged client cannot register Ctrl+Alt+Del or Super+L before system binds them */
    ASSERT_EQ_INT(kira_hotkey_register_client(&reg,
                                              kira_hotkey_chord(KIRA_MOD_CTRL | KIRA_MOD_ALT, KIRA_KEY_DELETE),
                                              600, "HijackCAD", record_cb, &cap_client,
                                              KIRA_HOTKEY_FLAG_NONE, &id_bad),
                  KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_register_client_str(&reg, "Control+Option+Del",
                                                  601, "HijackCADAlias", record_cb, &cap_client,
                                                  KIRA_HOTKEY_FLAG_NONE, &id_bad),
                  KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_register_client(&reg,
                                              kira_hotkey_chord(KIRA_MOD_SUPER, KIRA_KEY_L),
                                              602, "HijackLock", record_cb, &cap_client,
                                              KIRA_HOTKEY_FLAG_NONE, &id_bad),
                  KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_register_client_str(&reg, "Meta+L",
                                                  603, "HijackLockAlias", record_cb, &cap_client,
                                                  KIRA_HOTKEY_FLAG_NONE, &id_bad),
                  KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 0);

    /* Privileged compositor/system registration of SAS chords succeeds */
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Ctrl+Alt+Del", 700, "SystemSAS",
                                           record_cb, &cap_sys_cad, KIRA_HOTKEY_FLAG_NONE, &id_cad),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_register_str(&reg, "Super+L", 701, "SystemLock",
                                           record_cb, &cap_sys_lock, KIRA_HOTKEY_FLAG_NONE, &id_lock),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 2);

    /* Client attempting to shadow already-registered SAS chords still fails with PERM */
    ASSERT_EQ_INT(kira_hotkey_register_client_str(&reg, "Ctrl+Alt+Delete", 604, "ShadowCAD",
                                                  record_cb, &cap_client, KIRA_HOTKEY_FLAG_NONE, &id_bad),
                  KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_register_client_str(&reg, "Win+L", 605, "ShadowLock",
                                                  record_cb, &cap_client, KIRA_HOTKEY_FLAG_NONE, &id_bad),
                  KIRA_HOTKEY_ERR_PERM);

    /* Client attempting to unregister, disable, or rebind SAS bindings fails with PERM */
    ASSERT_EQ_INT(kira_hotkey_unregister_client(&reg, id_cad), KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_unregister_client(&reg, id_lock), KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_set_enabled_client(&reg, id_cad, false), KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_set_enabled_client(&reg, id_lock, false), KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_rebind_client(&reg, id_cad, kira_hotkey_chord(KIRA_MOD_CTRL, KIRA_KEY_K)),
                  KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 2);

    /* Privileged SAS bindings still dispatch normally to system callbacks */
    kira_key_event_t ev_cad = { .mods = KIRA_MOD_CTRL | KIRA_MOD_ALT, .keycode = KIRA_KEY_DELETE, .pressed = true };
    kira_hotkey_dispatch_result_t r = kira_hotkey_dispatch(&reg, &ev_cad);
    ASSERT_TRUE(r.matched);
    ASSERT_EQ_INT(r.action_id, 700);
    ASSERT_EQ_INT(cap_sys_cad.call_count, 1);

    kira_key_event_t ev_lock = { .mods = KIRA_MOD_SUPER, .keycode = KIRA_KEY_L, .pressed = true };
    r = kira_hotkey_dispatch(&reg, &ev_lock);
    ASSERT_TRUE(r.matched);
    ASSERT_EQ_INT(r.action_id, 701);
    ASSERT_EQ_INT(cap_sys_lock.call_count, 1);

    /* Normal non-SAS client hotkeys still register, dispatch, rebind, toggle, and unregister */
    ASSERT_EQ_INT(kira_hotkey_register_client_str(&reg, "Ctrl+Shift+K", 800, "ClientAction",
                                                  record_cb, &cap_client, KIRA_HOTKEY_FLAG_NONE, &id_client),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 3);

    kira_key_event_t ev_cli = { .mods = KIRA_MOD_CTRL | KIRA_MOD_SHIFT, .keycode = KIRA_KEY_K, .pressed = true };
    r = kira_hotkey_dispatch(&reg, &ev_cli);
    ASSERT_TRUE(r.matched);
    ASSERT_EQ_INT(r.action_id, 800);
    ASSERT_EQ_INT(cap_client.call_count, 1);

    /* Client cannot rebind its own normal hotkey onto a reserved SAS chord */
    ASSERT_EQ_INT(kira_hotkey_rebind_client(&reg, id_client,
                                            kira_hotkey_chord(KIRA_MOD_CTRL | KIRA_MOD_ALT, KIRA_KEY_DELETE)),
                  KIRA_HOTKEY_ERR_PERM);
    ASSERT_EQ_INT(kira_hotkey_rebind_client(&reg, id_client,
                                            kira_hotkey_chord(KIRA_MOD_SUPER, KIRA_KEY_L)),
                  KIRA_HOTKEY_ERR_PERM);

    /* Client can rebind to another normal chord, toggle enabled, and unregister its own binding */
    ASSERT_EQ_INT(kira_hotkey_rebind_client(&reg, id_client,
                                            kira_hotkey_chord(KIRA_MOD_CTRL | KIRA_MOD_SHIFT, KIRA_KEY_J)),
                  KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_set_enabled_client(&reg, id_client, false), KIRA_HOTKEY_OK);
    ev_cli.keycode = KIRA_KEY_J;
    ASSERT_TRUE(!kira_hotkey_dispatch(&reg, &ev_cli).matched);
    ASSERT_EQ_INT(kira_hotkey_set_enabled_client(&reg, id_client, true), KIRA_HOTKEY_OK);
    ASSERT_TRUE(kira_hotkey_dispatch(&reg, &ev_cli).matched);
    ASSERT_EQ_INT(cap_client.call_count, 2);

    ASSERT_EQ_INT(kira_hotkey_unregister_client(&reg, id_client), KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 2);

    /* Privileged unregister still removes system SAS bindings */
    ASSERT_EQ_INT(kira_hotkey_unregister(&reg, id_cad), KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_unregister(&reg, id_lock), KIRA_HOTKEY_OK);
    ASSERT_EQ_INT(kira_hotkey_count(&reg), 0);

    return 1;
}

int main(void) {
    printf("=== KiraOS v1.9.0 Global Hotkey Engine Unit Tests ===\n");
    RUN_TEST(test_parse_and_format_chords);
    RUN_TEST(test_parse_invalid_chords);
    RUN_TEST(test_register_and_conflict_detection);
    RUN_TEST(test_dispatch_press_release_repeat_and_masking);
    RUN_TEST(test_rebind_enable_suspend_and_unregister);
    RUN_TEST(test_reentrant_unregister_and_capacity);
    RUN_TEST(test_lookups_and_status_strings);
    RUN_TEST(test_reserved_sas_detection);
    RUN_TEST(test_client_sas_protection);

    printf("Passed %d / %d tests.\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? EXIT_SUCCESS : EXIT_FAILURE;
}
