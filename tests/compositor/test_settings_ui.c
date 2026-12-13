/*
 * KiraOS v1.1.0 — System Settings Panel & Control Model Test Suite
 *
 * Pure C11, 100% self-contained.
 */

#include "kira_settings_ui.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg) do {                                           \
    if (cond) {                                                               \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));     \
    }                                                                         \
} while (0)

#define EXPECT_EQ_I32(actual, expected, msg) do {                             \
    int32_t _a = (int32_t)(actual);                                           \
    int32_t _e = (int32_t)(expected);                                         \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n",           \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

#define EXPECT_EQ_SZ(actual, expected, msg) do {                              \
    size_t _a = (size_t)(actual);                                             \
    size_t _e = (size_t)(expected);                                           \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %zu, expected %zu)\n",         \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

#define EXPECT_STR_EQ(actual, expected, msg) do {                             \
    const char *_a = (actual);                                                \
    const char *_e = (expected);                                              \
    if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) {                    \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got '%s', expected '%s')\n",       \
                __FILE__, __LINE__, (msg),                                    \
                _a ? _a : "(null)", _e ? _e : "(null)");                      \
    }                                                                         \
} while (0)

/* -------------------------------------------------------------------------
 * 1. Categories & Default Catalog Initialization
 * ------------------------------------------------------------------------- */
static void test_categories_and_defaults(void)
{
    kira_settings_panel_t panel;
    EXPECT_EQ_I32(kira_settings_ui_init_defaults(&panel), KIRA_SETTINGS_OK,
                  "init_defaults succeeds");

    EXPECT_EQ_I32(KIRA_SETTINGS_CAT_COUNT, 7, "7 settings categories defined");
    EXPECT_STR_EQ(kira_settings_category_name(KIRA_SETTINGS_CAT_DISPLAY), "DISPLAY", "DISPLAY name");
    EXPECT_STR_EQ(kira_settings_category_name(KIRA_SETTINGS_CAT_SOUND), "SOUND", "SOUND name");
    EXPECT_STR_EQ(kira_settings_category_name(KIRA_SETTINGS_CAT_NETWORK), "NETWORK", "NETWORK name");
    EXPECT_STR_EQ(kira_settings_category_name(KIRA_SETTINGS_CAT_GAMING), "GAMING", "GAMING name");
    EXPECT_STR_EQ(kira_settings_category_name(KIRA_SETTINGS_CAT_SECURITY), "SECURITY", "SECURITY name");
    EXPECT_STR_EQ(kira_settings_category_name(KIRA_SETTINGS_CAT_KIRAAI), "KIRAAI", "KIRAAI name");
    EXPECT_STR_EQ(kira_settings_category_name(KIRA_SETTINGS_CAT_ABOUT), "ABOUT", "ABOUT name");

    kira_settings_category_t parsed = KIRA_SETTINGS_CAT_DISPLAY;
    EXPECT_TRUE(kira_settings_category_from_name("kiraai", &parsed), "case-insensitive category parse");
    EXPECT_EQ_I32(parsed, KIRA_SETTINGS_CAT_KIRAAI, "parsed KIRAAI category");
    EXPECT_TRUE(!kira_settings_category_from_name("NONEXISTENT", &parsed), "unknown category rejected");

    /* Every category must have populated controls */
    for (int i = 0; i < (int)KIRA_SETTINGS_CAT_COUNT; i++) {
        size_t cnt = kira_settings_ui_category_count(&panel, (kira_settings_category_t)i);
        EXPECT_TRUE(cnt >= 5U, "each category has at least 5 controls");
    }

    /* Freshly initialized panel has zero dirty controls */
    EXPECT_TRUE(!kira_settings_ui_is_dirty(&panel), "fresh panel is clean");
    EXPECT_EQ_SZ(kira_settings_ui_dirty_count(&panel), 0U, "dirty count == 0");

    /* Verify ABOUT info metadata */
    const char *ver = NULL;
    const char *bdate = NULL;
    EXPECT_EQ_I32(kira_settings_ui_get_info(&panel, "about.os_version", &ver),
                  KIRA_SETTINGS_OK, "get about.os_version");
    EXPECT_STR_EQ(ver, "KiraOS v1.1.0", "OS version matches v1.1.0");
    EXPECT_EQ_I32(kira_settings_ui_get_info(&panel, "about.build_date", &bdate),
                  KIRA_SETTINGS_OK, "get about.build_date");
    EXPECT_STR_EQ(bdate, "2026-12-06", "build date matches 2026-12-06");
}

/* -------------------------------------------------------------------------
 * 2. Typed Controls: TOGGLE, SLIDER (with min/max clamping), CHOICE, INFO
 * ------------------------------------------------------------------------- */
static void test_typed_controls_and_clamping(void)
{
    kira_settings_panel_t panel;
    kira_settings_ui_init_defaults(&panel);

    /* TOGGLE */
    bool night = true;
    EXPECT_EQ_I32(kira_settings_ui_get_toggle(&panel, "display.night_light", &night),
                  KIRA_SETTINGS_OK, "get night_light default");
    EXPECT_TRUE(!night, "night_light defaults to false");

    EXPECT_EQ_I32(kira_settings_ui_set_toggle(&panel, "display.night_light", true),
                  KIRA_SETTINGS_OK, "set night_light true");
    EXPECT_EQ_I32(kira_settings_ui_get_toggle(&panel, "display.night_light", &night),
                  KIRA_SETTINGS_OK, "get night_light after set");
    EXPECT_TRUE(night, "night_light is now true");

    bool toggled = true;
    EXPECT_EQ_I32(kira_settings_ui_toggle(&panel, "display.night_light", &toggled),
                  KIRA_SETTINGS_OK, "toggle night_light");
    EXPECT_TRUE(!toggled, "night_light toggled back to false");

    /* SLIDER min/max clamping */
    int32_t clamped = 0;
    EXPECT_EQ_I32(kira_settings_ui_set_slider(&panel, "display.brightness", 250, &clamped),
                  KIRA_SETTINGS_OK, "set brightness above max");
    EXPECT_EQ_I32(clamped, 100, "brightness clamped to max 100");

    EXPECT_EQ_I32(kira_settings_ui_set_slider(&panel, "display.brightness", -42, &clamped),
                  KIRA_SETTINGS_OK, "set brightness below min");
    EXPECT_EQ_I32(clamped, 0, "brightness clamped to min 0");

    EXPECT_EQ_I32(kira_settings_ui_step_slider(&panel, "display.brightness", 3, &clamped),
                  KIRA_SETTINGS_OK, "step brightness +3 steps (3*5=15)");
    EXPECT_EQ_I32(clamped, 15, "brightness stepped to 15");

    /* Extreme overflow-safe clamping on step_slider */
    EXPECT_EQ_I32(kira_settings_ui_step_slider(&panel, "display.color_temp", INT32_MAX, &clamped),
                  KIRA_SETTINGS_OK, "step color_temp with INT32_MAX");
    EXPECT_EQ_I32(clamped, 6500, "color_temp clamped to 6500K without overflow");

    EXPECT_EQ_I32(kira_settings_ui_step_slider(&panel, "display.color_temp", INT32_MIN, &clamped),
                  KIRA_SETTINGS_OK, "step color_temp with INT32_MIN");
    EXPECT_EQ_I32(clamped, 1900, "color_temp clamped to 1900K without overflow");

    /* CHOICE */
    uint32_t idx = 99U;
    const char *label = NULL;
    EXPECT_EQ_I32(kira_settings_ui_get_choice(&panel, "gaming.perf_profile", &idx, &label),
                  KIRA_SETTINGS_OK, "get gaming.perf_profile");
    EXPECT_EQ_I32((int32_t)idx, 1, "perf_profile default index is 1");
    EXPECT_STR_EQ(label, "Balanced", "perf_profile default label is Balanced");

    EXPECT_EQ_I32(kira_settings_ui_set_choice_by_label(&panel, "gaming.perf_profile", "extreme"),
                  KIRA_SETTINGS_OK, "set choice case-insensitively by label");
    EXPECT_EQ_I32(kira_settings_ui_get_choice(&panel, "gaming.perf_profile", &idx, &label),
                  KIRA_SETTINGS_OK, "get perf_profile after label set");
    EXPECT_EQ_I32((int32_t)idx, 3, "perf_profile index is 3");
    EXPECT_STR_EQ(label, "Extreme", "perf_profile label is Extreme");

    /* Wrap-around cycle forward and backward */
    uint32_t cycled = 0U;
    EXPECT_EQ_I32(kira_settings_ui_cycle_choice(&panel, "gaming.perf_profile", 1, &cycled),
                  KIRA_SETTINGS_OK, "cycle choice wraps forward");
    EXPECT_EQ_I32((int32_t)cycled, 0, "wrapped to index 0 (Power Saver)");
    EXPECT_EQ_I32(kira_settings_ui_cycle_choice(&panel, "gaming.perf_profile", -1, &cycled),
                  KIRA_SETTINGS_OK, "cycle choice wraps backward");
    EXPECT_EQ_I32((int32_t)cycled, 3, "wrapped back to index 3 (Extreme)");

    /* Out-of-range choice & type mismatch & read-only enforcement */
    EXPECT_EQ_I32(kira_settings_ui_set_choice(&panel, "gaming.perf_profile", 99U),
                  KIRA_SETTINGS_ERR_OUT_OF_RANGE, "out-of-range choice rejected");
    EXPECT_EQ_I32(kira_settings_ui_set_slider(&panel, "display.night_light", 50, NULL),
                  KIRA_SETTINGS_ERR_TYPE_MISMATCH, "slider setter on toggle rejected");
    EXPECT_EQ_I32(kira_settings_ui_set_toggle(&panel, "about.os_version", true),
                  KIRA_SETTINGS_ERR_READ_ONLY, "mutating INFO control rejected as read-only");
    EXPECT_EQ_I32(kira_settings_ui_reset_control(&panel, "about.os_version"),
                  KIRA_SETTINGS_ERR_READ_ONLY, "resetting INFO control rejected as read-only");
}

/* -------------------------------------------------------------------------
 * 3. Dirty-Flag Tracking, Commit, Revert & Observer Callback
 * ------------------------------------------------------------------------- */
typedef struct {
    int  calls;
    char last_key[KIRA_SETTINGS_KEY_LEN];
    int32_t last_old;
    int32_t last_new;
} cb_log_t;

static void on_setting_changed(const kira_settings_panel_t   *panel,
                               const kira_settings_control_t *ctrl,
                               int32_t                        old_value,
                               int32_t                        new_value,
                               void                          *user_data)
{
    (void)panel;
    cb_log_t *log = (cb_log_t *)user_data;
    log->calls++;
    strncpy(log->last_key, ctrl->key, sizeof(log->last_key) - 1U);
    log->last_key[sizeof(log->last_key) - 1U] = '\0';
    log->last_old = old_value;
    log->last_new = new_value;
}

static void test_dirty_tracking_and_observer(void)
{
    kira_settings_panel_t panel;
    kira_settings_ui_init_defaults(&panel);

    cb_log_t log;
    memset(&log, 0, sizeof(log));
    kira_settings_ui_set_change_cb(&panel, on_setting_changed, &log);

    /* Setting to the same value is a no-op (not dirty, no callback, no revision bump) */
    uint64_t rev0 = panel.revision;
    kira_settings_ui_set_slider(&panel, "sound.master_volume", 75, NULL);
    EXPECT_TRUE(!kira_settings_ui_is_dirty(&panel), "idempotent set keeps panel clean");
    EXPECT_EQ_I32(log.calls, 0, "idempotent set does not fire callback");
    EXPECT_TRUE(panel.revision == rev0, "idempotent set does not bump revision");

    /* Modify 2 controls across 2 categories */
    kira_settings_ui_set_slider(&panel, "sound.master_volume", 40, NULL);
    kira_settings_ui_set_toggle(&panel, "network.airplane_mode", true);

    EXPECT_TRUE(kira_settings_ui_is_dirty(&panel), "panel is dirty after modifications");
    EXPECT_EQ_SZ(kira_settings_ui_dirty_count(&panel), 2U, "dirty count == 2");
    EXPECT_EQ_SZ(kira_settings_ui_category_dirty_count(&panel, KIRA_SETTINGS_CAT_SOUND), 1U,
                 "SOUND category dirty count == 1");
    EXPECT_EQ_SZ(kira_settings_ui_category_dirty_count(&panel, KIRA_SETTINGS_CAT_NETWORK), 1U,
                 "NETWORK category dirty count == 1");
    EXPECT_EQ_I32(log.calls, 2, "observer fired twice");
    EXPECT_STR_EQ(log.last_key, "network.airplane_mode", "observer recorded last key");
    EXPECT_EQ_I32(log.last_old, 0, "observer recorded old value 0");
    EXPECT_EQ_I32(log.last_new, 1, "observer recorded new value 1");

    /* Changing back to committed value clears dirty flag automatically */
    kira_settings_ui_set_toggle(&panel, "network.airplane_mode", false);
    EXPECT_EQ_SZ(kira_settings_ui_dirty_count(&panel), 1U, "returning to committed value clears dirty");
    EXPECT_EQ_SZ(kira_settings_ui_category_dirty_count(&panel, KIRA_SETTINGS_CAT_NETWORK), 0U,
                 "NETWORK category clean again");

    /* Commit SOUND category */
    size_t committed = kira_settings_ui_commit_category(&panel, KIRA_SETTINGS_CAT_SOUND);
    EXPECT_EQ_SZ(committed, 1U, "committed 1 control in SOUND");
    EXPECT_TRUE(!kira_settings_ui_is_dirty(&panel), "panel clean after commit");

    /* Modify again then revert uncommitted */
    kira_settings_ui_set_slider(&panel, "sound.master_volume", 95, NULL);
    EXPECT_TRUE(kira_settings_ui_is_dirty(&panel), "panel dirty after second edit");
    size_t reverted = kira_settings_ui_revert_uncommitted(&panel);
    EXPECT_EQ_SZ(reverted, 1U, "reverted 1 uncommitted control");
    int32_t vol = 0;
    kira_settings_ui_get_slider(&panel, "sound.master_volume", &vol);
    EXPECT_EQ_I32(vol, 40, "reverted to committed value 40");
    EXPECT_TRUE(!kira_settings_ui_is_dirty(&panel), "panel clean after revert");
}

/* -------------------------------------------------------------------------
 * 4. Reset-to-Defaults (Control, Category, All)
 * ------------------------------------------------------------------------- */
static void test_reset_to_defaults(void)
{
    kira_settings_panel_t panel;
    kira_settings_ui_init_defaults(&panel);

    /* Modify DISPLAY, GAMING, and KIRAAI */
    kira_settings_ui_set_slider(&panel, "display.brightness", 25, NULL);
    kira_settings_ui_set_choice(&panel, "display.theme", 2U);
    kira_settings_ui_set_toggle(&panel, "gaming.game_mode", true);
    kira_settings_ui_set_slider(&panel, "kiraai.temperature_pct", 85, NULL);

    /* Commit these non-default values */
    EXPECT_EQ_SZ(kira_settings_ui_commit(&panel), 4U, "committed 4 non-default values");
    EXPECT_TRUE(!kira_settings_ui_is_dirty(&panel), "clean after commit");

    /* Reset single control -> returns to default and marks dirty (differs from committed) */
    EXPECT_EQ_I32(kira_settings_ui_reset_control(&panel, "display.brightness"),
                  KIRA_SETTINGS_OK, "reset display.brightness");
    int32_t br = 0;
    kira_settings_ui_get_slider(&panel, "display.brightness", &br);
    EXPECT_EQ_I32(br, 80, "brightness restored to default 80");
    EXPECT_TRUE(kira_settings_ui_is_default(kira_settings_ui_find(&panel, "display.brightness")),
                "brightness is at default");
    EXPECT_EQ_SZ(kira_settings_ui_dirty_count(&panel), 1U, "reset control is dirty vs committed");

    /* Reset entire DISPLAY category -> resets display.theme (brightness already default) */
    size_t cat_reset = kira_settings_ui_reset_category(&panel, KIRA_SETTINGS_CAT_DISPLAY);
    EXPECT_EQ_SZ(cat_reset, 1U, "reset_category changed 1 remaining control in DISPLAY");
    uint32_t theme_idx = 99U;
    kira_settings_ui_get_choice(&panel, "display.theme", &theme_idx, NULL);
    EXPECT_EQ_I32((int32_t)theme_idx, 0, "theme restored to default 0");

    /* Reset all -> resets gaming.game_mode and kiraai.temperature_pct */
    size_t all_reset = kira_settings_ui_reset_all(&panel);
    EXPECT_EQ_SZ(all_reset, 2U, "reset_all restored 2 remaining controls");
    bool gm = true;
    int32_t temp = 0;
    kira_settings_ui_get_toggle(&panel, "gaming.game_mode", &gm);
    kira_settings_ui_get_slider(&panel, "kiraai.temperature_pct", &temp);
    EXPECT_TRUE(!gm, "gaming.game_mode restored to false");
    EXPECT_EQ_I32(temp, 30, "kiraai.temperature_pct restored to 30");
    EXPECT_EQ_SZ(kira_settings_ui_dirty_count(&panel), 4U, "all 4 reset controls dirty until committed");
    EXPECT_EQ_SZ(kira_settings_ui_commit(&panel), 4U, "commit defaults clears dirty");
    EXPECT_TRUE(!kira_settings_ui_is_dirty(&panel), "panel clean after committing defaults");
}

/* -------------------------------------------------------------------------
 * 5. Navigation, Focus, Interactive Adjust, Search, Formatting & Serialization
 * ------------------------------------------------------------------------- */
static void test_navigation_search_and_serialization(void)
{
    kira_settings_panel_t panel;
    kira_settings_ui_init_defaults(&panel);

    /* Category navigation wraps cleanly */
    EXPECT_EQ_I32(panel.active_category, KIRA_SETTINGS_CAT_DISPLAY, "starts on DISPLAY");
    EXPECT_EQ_I32(kira_settings_ui_prev_category(&panel), KIRA_SETTINGS_CAT_ABOUT,
                  "prev_category wraps to ABOUT");
    EXPECT_EQ_I32(kira_settings_ui_next_category(&panel), KIRA_SETTINGS_CAT_DISPLAY,
                  "next_category wraps back to DISPLAY");

    /* Focus navigation & interactive adjustment on brightness (index 0) and night_light (index 1) */
    const kira_settings_control_t *focused = kira_settings_ui_get_focused(&panel);
    EXPECT_TRUE(focused != NULL, "focused control exists");
    EXPECT_STR_EQ(focused->key, "display.brightness", "initial focus is display.brightness");

    EXPECT_EQ_I32(kira_settings_ui_adjust_focused(&panel, -2), KIRA_SETTINGS_OK,
                  "adjust focused slider -2 steps");
    int32_t br = 0;
    kira_settings_ui_get_slider(&panel, "display.brightness", &br);
    EXPECT_EQ_I32(br, 70, "brightness adjusted from 80 to 70");

    EXPECT_EQ_SZ(kira_settings_ui_focus_next(&panel), 1U, "focus moves to index 1");
    EXPECT_EQ_I32(kira_settings_ui_activate_focused(&panel), KIRA_SETTINGS_OK,
                  "activate focused toggle");
    bool night = false;
    kira_settings_ui_get_toggle(&panel, "display.night_light", &night);
    EXPECT_TRUE(night, "night_light activated to true");

    /* Formatted value display */
    char fmt[64];
    EXPECT_EQ_I32(kira_settings_ui_format_value(kira_settings_ui_find(&panel, "display.brightness"),
                                                fmt, sizeof(fmt)),
                  KIRA_SETTINGS_OK, "format slider with %");
    EXPECT_STR_EQ(fmt, "70%", "formatted brightness == 70%");

    EXPECT_EQ_I32(kira_settings_ui_format_value(kira_settings_ui_find(&panel, "gaming.frame_limit"),
                                                fmt, sizeof(fmt)),
                  KIRA_SETTINGS_OK, "format slider with FPS");
    EXPECT_STR_EQ(fmt, "120 FPS", "formatted frame_limit == 120 FPS");

    EXPECT_EQ_I32(kira_settings_ui_format_value(kira_settings_ui_find(&panel, "display.night_light"),
                                                fmt, sizeof(fmt)),
                  KIRA_SETTINGS_OK, "format toggle");
    EXPECT_STR_EQ(fmt, "On", "formatted night_light == On");

    /* Search across categories */
    size_t hits[16];
    size_t n_hits = kira_settings_ui_search(&panel, "bluetooth", hits, 16U);
    EXPECT_TRUE(n_hits >= 1U, "search finds bluetooth control");
    EXPECT_STR_EQ(panel.controls[hits[0]].key, "network.bluetooth_enabled",
                  "first bluetooth search hit is network.bluetooth_enabled");

    /* Serialize & deserialize round-trip into a fresh panel */
    kira_settings_ui_set_choice(&panel, "display.theme", 2U); /* OLED Midnight */
    kira_settings_ui_set_slider(&panel, "gaming.frame_limit", 180, NULL);

    char serialized[4096];
    size_t ser_len = 0U;
    EXPECT_EQ_I32(kira_settings_ui_serialize(&panel, serialized, sizeof(serialized), &ser_len),
                  KIRA_SETTINGS_OK, "serialize panel");
    EXPECT_TRUE(ser_len > 100U, "serialized output is non-empty");

    kira_settings_panel_t restored;
    kira_settings_ui_init_defaults(&restored);
    size_t applied = 0U;
    EXPECT_EQ_I32(kira_settings_ui_deserialize(&restored, serialized, &applied),
                  KIRA_SETTINGS_OK, "deserialize into fresh panel");
    EXPECT_TRUE(applied >= 30U, "applied all writable settings");

    int32_t r_br = 0, r_fps = 0;
    bool r_night = false;
    uint32_t r_theme = 0U;
    kira_settings_ui_get_slider(&restored, "display.brightness", &r_br);
    kira_settings_ui_get_slider(&restored, "gaming.frame_limit", &r_fps);
    kira_settings_ui_get_toggle(&restored, "display.night_light", &r_night);
    kira_settings_ui_get_choice(&restored, "display.theme", &r_theme, NULL);
    EXPECT_EQ_I32(r_br, 70, "round-trip brightness == 70");
    EXPECT_EQ_I32(r_fps, 180, "round-trip frame_limit == 180");
    EXPECT_TRUE(r_night, "round-trip night_light == true");
    EXPECT_EQ_I32((int32_t)r_theme, 2, "round-trip theme == 2 (OLED Midnight)");

    /* Deserializing out-of-range slider value clamps cleanly */
    size_t clamp_applied = 0U;
    EXPECT_EQ_I32(kira_settings_ui_deserialize(&restored, "display.brightness=999\n", &clamp_applied),
                  KIRA_SETTINGS_OK, "deserialize clamps out-of-range slider");
    EXPECT_EQ_SZ(clamp_applied, 1U, "1 setting applied");
    kira_settings_ui_get_slider(&restored, "display.brightness", &r_br);
    EXPECT_EQ_I32(r_br, 100, "deserialized brightness clamped to 100");
}

/* -------------------------------------------------------------------------
 * 6. Custom Registration & Edge-Case Guards
 * ------------------------------------------------------------------------- */
static void test_custom_registration_guards(void)
{
    kira_settings_panel_t panel;
    kira_settings_ui_init_empty(&panel);

    EXPECT_EQ_I32(kira_settings_ui_add_slider(&panel, KIRA_SETTINGS_CAT_SOUND,
                                              "custom.bad", "Bad Slider", "desc",
                                              100, 10, 5, 50, "%"),
                  KIRA_SETTINGS_ERR_INVALID_ARG, "min > max rejected");

    EXPECT_EQ_I32(kira_settings_ui_add_slider(&panel, KIRA_SETTINGS_CAT_SOUND,
                                              "custom.zero_step", "Zero Step", "desc",
                                              0, 100, 0, 50, "%"),
                  KIRA_SETTINGS_ERR_INVALID_ARG, "step <= 0 rejected");

    EXPECT_EQ_I32(kira_settings_ui_add_toggle(&panel, KIRA_SETTINGS_CAT_SOUND,
                                              "custom.dup", "First", "desc", true),
                  KIRA_SETTINGS_OK, "first registration succeeds");
    EXPECT_EQ_I32(kira_settings_ui_add_toggle(&panel, KIRA_SETTINGS_CAT_SOUND,
                                              "custom.dup", "Second", "desc", false),
                  KIRA_SETTINGS_ERR_DUPLICATE, "duplicate key rejected");
}

int main(void)
{
    test_categories_and_defaults();
    test_typed_controls_and_clamping();
    test_dirty_tracking_and_observer();
    test_reset_to_defaults();
    test_navigation_search_and_serialization();
    test_custom_registration_guards();

    printf("KiraOS v%s Settings UI tests: %d passed, %d failed\n",
           KIRA_SETTINGS_UI_VERSION, g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
