/*
 * KiraOS v1.1.0 — System Settings Panel & Control Model Implementation
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 */

#include "kira_settings_ui.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal string & numeric helpers (strict C11, no POSIX extensions)
 * ------------------------------------------------------------------------- */

static void kira_str_copy(char *dst, size_t dst_size, const char *src)
{
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static bool kira_str_ieq(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if (tolower(ca) != tolower(cb)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static bool kira_str_icontains(const char *haystack, const char *needle)
{
    if (haystack == NULL || needle == NULL) {
        return false;
    }
    if (needle[0] == '\0') {
        return true;
    }
    size_t nlen = strlen(needle);
    for (size_t i = 0U; haystack[i] != '\0'; i++) {
        size_t j = 0U;
        while (j < nlen && haystack[i + j] != '\0') {
            unsigned char ch = (unsigned char)haystack[i + j];
            unsigned char cn = (unsigned char)needle[j];
            if (tolower(ch) != tolower(cn)) {
                break;
            }
            j++;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

static int32_t kira_clamp_i32(int64_t val, int32_t lo, int32_t hi)
{
    if (val < (int64_t)lo) {
        return lo;
    }
    if (val > (int64_t)hi) {
        return hi;
    }
    return (int32_t)val;
}

static bool kira_cat_valid(kira_settings_category_t cat)
{
    return ((int)cat >= 0 && cat < KIRA_SETTINGS_CAT_COUNT);
}

static kira_settings_control_t *kira_find_mut(kira_settings_panel_t *panel, const char *key)
{
    if (panel == NULL || key == NULL || key[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (strcmp(panel->controls[i].key, key) == 0) {
            return &panel->controls[i];
        }
    }
    return NULL;
}

static kira_settings_control_t *kira_cat_get_mut(kira_settings_panel_t   *panel,
                                                 kira_settings_category_t cat,
                                                 size_t                   index_in_cat)
{
    if (panel == NULL || !kira_cat_valid(cat)) {
        return NULL;
    }
    size_t seen = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (panel->controls[i].category == cat) {
            if (seen == index_in_cat) {
                return &panel->controls[i];
            }
            seen++;
        }
    }
    return NULL;
}

static void kira_apply_value(kira_settings_panel_t   *panel,
                             kira_settings_control_t *ctrl,
                             int32_t                  new_val)
{
    if (ctrl->value == new_val) {
        return;
    }
    int32_t old_val = ctrl->value;
    ctrl->value = new_val;
    ctrl->dirty = (ctrl->value != ctrl->committed_value);
    panel->revision++;
    if (panel->on_change != NULL) {
        panel->on_change(panel, ctrl, old_val, new_val, panel->on_change_user_data);
    }
}

static bool kira_parse_i32_strict(const char *s, int32_t *out_val)
{
    if (s == NULL || s[0] == '\0' || out_val == NULL) {
        return false;
    }
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0') {
        return false;
    }
    if (v < (long)INT32_MIN || v > (long)INT32_MAX) {
        return false;
    }
    *out_val = (int32_t)v;
    return true;
}

/* -------------------------------------------------------------------------
 * Category & type metadata
 * ------------------------------------------------------------------------- */

static const char *const k_cat_names[KIRA_SETTINGS_CAT_COUNT] = {
    "DISPLAY",
    "SOUND",
    "NETWORK",
    "GAMING",
    "SECURITY",
    "KIRAAI",
    "ABOUT"
};

static const char *const k_cat_titles[KIRA_SETTINGS_CAT_COUNT] = {
    "Display & Appearance",
    "Sound & Audio",
    "Network & Connectivity",
    "Gaming & Performance",
    "Security & Privacy",
    "KiraAI Assistant",
    "About KiraOS"
};

const char *kira_settings_category_name(kira_settings_category_t cat)
{
    if (!kira_cat_valid(cat)) {
        return "UNKNOWN";
    }
    return k_cat_names[cat];
}

const char *kira_settings_category_title(kira_settings_category_t cat)
{
    if (!kira_cat_valid(cat)) {
        return "Unknown";
    }
    return k_cat_titles[cat];
}

bool kira_settings_category_from_name(const char *name, kira_settings_category_t *out_cat)
{
    if (name == NULL || out_cat == NULL) {
        return false;
    }
    for (int i = 0; i < (int)KIRA_SETTINGS_CAT_COUNT; i++) {
        if (kira_str_ieq(name, k_cat_names[i])) {
            *out_cat = (kira_settings_category_t)i;
            return true;
        }
    }
    return false;
}

const char *kira_settings_ctrl_type_name(kira_settings_ctrl_type_t type)
{
    switch (type) {
    case KIRA_CTRL_TOGGLE: return "TOGGLE";
    case KIRA_CTRL_SLIDER: return "SLIDER";
    case KIRA_CTRL_CHOICE: return "CHOICE";
    case KIRA_CTRL_INFO:   return "INFO";
    default:               return "UNKNOWN";
    }
}

/* -------------------------------------------------------------------------
 * Lifecycle & defaults
 * ------------------------------------------------------------------------- */

void kira_settings_ui_init_empty(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return;
    }
    memset(panel, 0, sizeof(*panel));
    panel->active_category = KIRA_SETTINGS_CAT_DISPLAY;
    panel->focus_index = 0U;
    panel->revision = 0U;
}

void kira_settings_ui_set_change_cb(kira_settings_panel_t  *panel,
                                    kira_settings_change_cb cb,
                                    void                   *user_data)
{
    if (panel == NULL) {
        return;
    }
    panel->on_change = cb;
    panel->on_change_user_data = user_data;
}

kira_settings_err_t kira_settings_ui_init_defaults(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_ui_init_empty(panel);

    static const char *const k_scales[] = {
        "100%", "125%", "150%", "175%", "200%"
    };
    static const char *const k_themes[] = {
        "Silk Aurora Dark", "Silk Aurora Light", "OLED Midnight"
    };
    static const char *const k_refresh[] = {
        "60 Hz", "90 Hz", "120 Hz", "144 Hz"
    };
    static const char *const k_audio_out[] = {
        "Speakers", "Headphones", "HDMI / DisplayPort", "Bluetooth"
    };
    static const char *const k_dns_modes[] = {
        "Automatic (DHCP)", "Cloudflare (1.1.1.1)", "Google (8.8.8.8)", "Quad9 (9.9.9.9)"
    };
    static const char *const k_perf_profiles[] = {
        "Power Saver", "Balanced", "Performance", "Extreme"
    };
    static const char *const k_tls_versions[] = {
        "TLS 1.2", "TLS 1.3 Only"
    };
    static const char *const k_ctx_windows[] = {
        "4K Tokens", "8K Tokens", "16K Tokens", "32K Tokens"
    };
    static const char *const k_update_channels[] = {
        "Stable", "Beta", "Canary"
    };

    kira_settings_err_t err = KIRA_SETTINGS_OK;

    /* DISPLAY */
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_slider(panel, KIRA_SETTINGS_CAT_DISPLAY,
                                          "display.brightness", "Brightness",
                                          "Backlight panel luminance level",
                                          0, 100, 5, 80, "%");
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_DISPLAY,
                                          "display.night_light", "Night Light",
                                          "Reduce blue light emission at night",
                                          false);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_slider(panel, KIRA_SETTINGS_CAT_DISPLAY,
                                          "display.color_temp", "Color Temperature",
                                          "Night Light warmth in Kelvin",
                                          1900, 6500, 100, 6500, "K");
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_DISPLAY,
                                          "display.scale", "Display Scale",
                                          "UI HiDPI scaling factor",
                                          k_scales, 5U, 0U);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_DISPLAY,
                                          "display.theme", "Theme",
                                          "Glassmorphic desktop color theme",
                                          k_themes, 3U, 0U);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_DISPLAY,
                                          "display.refresh_rate", "Refresh Rate",
                                          "Display panel vertical refresh rate",
                                          k_refresh, 4U, 0U);

    /* SOUND */
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_slider(panel, KIRA_SETTINGS_CAT_SOUND,
                                          "sound.master_volume", "Master Volume",
                                          "Primary system output volume",
                                          0, 100, 5, 75, "%");
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_SOUND,
                                          "sound.muted", "Mute Audio",
                                          "Silence all system audio output",
                                          false);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_slider(panel, KIRA_SETTINGS_CAT_SOUND,
                                          "sound.mic_gain", "Microphone Gain",
                                          "Input capture sensitivity level",
                                          0, 100, 5, 60, "%");
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_SOUND,
                                          "sound.spatial_audio", "Spatial Audio",
                                          "Enable virtual surround processing",
                                          true);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_SOUND,
                                          "sound.output_profile", "Output Device",
                                          "Active audio sink routing profile",
                                          k_audio_out, 4U, 0U);

    /* NETWORK */
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_NETWORK,
                                          "network.wifi_enabled", "Wi-Fi",
                                          "Enable wireless LAN adapter",
                                          true);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_NETWORK,
                                          "network.bluetooth_enabled", "Bluetooth",
                                          "Enable Bluetooth radio and pairing",
                                          true);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_NETWORK,
                                          "network.airplane_mode", "Airplane Mode",
                                          "Disable all wireless transmitters",
                                          false);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_NETWORK,
                                          "network.dns_mode", "DNS Resolver",
                                          "System DNS resolution provider",
                                          k_dns_modes, 4U, 0U);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_NETWORK,
                                          "network.vpn_autoconnect", "VPN Auto-Connect",
                                          "Connect encrypted tunnel on startup",
                                          false);

    /* GAMING */
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_GAMING,
                                          "gaming.game_mode", "Game Mode",
                                          "Prioritize GPU/CPU scheduling for games",
                                          false);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_GAMING,
                                          "gaming.fps_overlay", "FPS HUD Overlay",
                                          "Show real-time frame rate and frametime",
                                          false);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_GAMING,
                                          "gaming.vrr_enabled", "Variable Refresh Rate",
                                          "Synchronize display refresh with GPU frames",
                                          true);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_GAMING,
                                          "gaming.perf_profile", "Performance Profile",
                                          "Thermal and clock frequency governor",
                                          k_perf_profiles, 4U, 1U);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_slider(panel, KIRA_SETTINGS_CAT_GAMING,
                                          "gaming.frame_limit", "Frame Rate Cap",
                                          "Maximum rendered frames per second",
                                          30, 240, 10, 120, "FPS");

    /* SECURITY */
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_SECURITY,
                                          "security.firewall_enabled", "System Firewall",
                                          "Filter inbound network connections",
                                          true);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_slider(panel, KIRA_SETTINGS_CAT_SECURITY,
                                          "security.auto_lock_min", "Auto-Lock Timeout",
                                          "Minutes of inactivity before screen lock",
                                          1, 60, 1, 5, "min");
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_SECURITY,
                                          "security.sandbox_strict", "Strict App Sandboxing",
                                          "Enforce namespace and seccomp isolation",
                                          true);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_SECURITY,
                                          "security.biometric_unlock", "Biometric Unlock",
                                          "Allow fingerprint or face authentication",
                                          false);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_SECURITY,
                                          "security.tls_min_version", "Minimum TLS Version",
                                          "Enforced TLS protocol floor for system sockets",
                                          k_tls_versions, 2U, 1U);

    /* KIRAAI */
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_KIRAAI,
                                          "kiraai.assistant_enabled", "KiraAI Assistant",
                                          "Enable integrated OS AI assistant daemon",
                                          true);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_KIRAAI,
                                          "kiraai.local_inference", "Local On-Device Inference",
                                          "Run quantized models locally without cloud",
                                          true);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_KIRAAI,
                                          "kiraai.context_window", "Context Window",
                                          "Maximum token budget for active sessions",
                                          k_ctx_windows, 4U, 1U);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_slider(panel, KIRA_SETTINGS_CAT_KIRAAI,
                                          "kiraai.temperature_pct", "Response Creativity",
                                          "Sampling temperature scaled 0 to 100%",
                                          0, 100, 5, 30, "%");
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_KIRAAI,
                                          "kiraai.voice_wake", "Voice Wake Word",
                                          "Listen for 'Hey Kira' hands-free trigger",
                                          false);

    /* ABOUT */
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_info(panel, KIRA_SETTINGS_CAT_ABOUT,
                                        "about.os_version", "OS Version",
                                        "Installed KiraOS release version",
                                        "KiraOS v1.1.0");
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_info(panel, KIRA_SETTINGS_CAT_ABOUT,
                                        "about.build_date", "Build Date",
                                        "Release build timestamp",
                                        KIRA_SETTINGS_UI_BUILD_DATE);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_info(panel, KIRA_SETTINGS_CAT_ABOUT,
                                        "about.kernel", "Kernel",
                                        "Core operating system kernel",
                                        "KiraLinux 6.12 LTS");
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_choice(panel, KIRA_SETTINGS_CAT_ABOUT,
                                          "about.update_channel", "Update Channel",
                                          "OTA release track for system updates",
                                          k_update_channels, 3U, 0U);
    if (err == KIRA_SETTINGS_OK)
        err = kira_settings_ui_add_toggle(panel, KIRA_SETTINGS_CAT_ABOUT,
                                          "about.crash_reports", "Crash Diagnostics",
                                          "Collect anonymized crash bundles locally",
                                          false);

    return err;
}

/* -------------------------------------------------------------------------
 * Control registration
 * ------------------------------------------------------------------------- */

static kira_settings_err_t kira_alloc_control(kira_settings_panel_t    *panel,
                                              kira_settings_category_t  cat,
                                              const char               *key,
                                              const char               *label,
                                              const char               *description,
                                              kira_settings_ctrl_type_t type,
                                              kira_settings_control_t **out_ctrl)
{
    if (panel == NULL || !kira_cat_valid(cat) || key == NULL || key[0] == '\0' ||
        label == NULL || label[0] == '\0' || out_ctrl == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    if (kira_find_mut(panel, key) != NULL) {
        return KIRA_SETTINGS_ERR_DUPLICATE;
    }
    if (panel->control_count >= KIRA_SETTINGS_MAX_CONTROLS) {
        return KIRA_SETTINGS_ERR_FULL;
    }

    kira_settings_control_t *c = &panel->controls[panel->control_count];
    memset(c, 0, sizeof(*c));
    kira_str_copy(c->key, sizeof(c->key), key);
    kira_str_copy(c->label, sizeof(c->label), label);
    kira_str_copy(c->description, sizeof(c->description), description != NULL ? description : "");
    c->category = cat;
    c->type = type;
    c->read_only = false;
    c->dirty = false;

    panel->control_count++;
    *out_ctrl = c;
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_add_toggle(kira_settings_panel_t   *panel,
                                                kira_settings_category_t cat,
                                                const char              *key,
                                                const char              *label,
                                                const char              *description,
                                                bool                     default_val)
{
    kira_settings_control_t *c = NULL;
    kira_settings_err_t err = kira_alloc_control(panel, cat, key, label, description,
                                                 KIRA_CTRL_TOGGLE, &c);
    if (err != KIRA_SETTINGS_OK) {
        return err;
    }
    int32_t v = default_val ? 1 : 0;
    c->value = v;
    c->committed_value = v;
    c->default_value = v;
    c->min_val = 0;
    c->max_val = 1;
    c->step = 1;
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_add_slider(kira_settings_panel_t   *panel,
                                                kira_settings_category_t cat,
                                                const char              *key,
                                                const char              *label,
                                                const char              *description,
                                                int32_t                  min_val,
                                                int32_t                  max_val,
                                                int32_t                  step,
                                                int32_t                  default_val,
                                                const char              *unit)
{
    if (min_val > max_val || step <= 0) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = NULL;
    kira_settings_err_t err = kira_alloc_control(panel, cat, key, label, description,
                                                 KIRA_CTRL_SLIDER, &c);
    if (err != KIRA_SETTINGS_OK) {
        return err;
    }
    int32_t clamped = kira_clamp_i32((int64_t)default_val, min_val, max_val);
    c->min_val = min_val;
    c->max_val = max_val;
    c->step = step;
    c->value = clamped;
    c->committed_value = clamped;
    c->default_value = clamped;
    kira_str_copy(c->unit, sizeof(c->unit), unit != NULL ? unit : "");
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_add_choice(kira_settings_panel_t   *panel,
                                                kira_settings_category_t cat,
                                                const char              *key,
                                                const char              *label,
                                                const char              *description,
                                                const char *const       *options,
                                                uint32_t                 option_count,
                                                uint32_t                 default_index)
{
    if (options == NULL || option_count == 0U || option_count > KIRA_SETTINGS_MAX_CHOICES ||
        default_index >= option_count) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    for (uint32_t i = 0U; i < option_count; i++) {
        if (options[i] == NULL || options[i][0] == '\0') {
            return KIRA_SETTINGS_ERR_INVALID_ARG;
        }
    }

    kira_settings_control_t *c = NULL;
    kira_settings_err_t err = kira_alloc_control(panel, cat, key, label, description,
                                                 KIRA_CTRL_CHOICE, &c);
    if (err != KIRA_SETTINGS_OK) {
        return err;
    }
    c->option_count = option_count;
    for (uint32_t i = 0U; i < option_count; i++) {
        kira_str_copy(c->options[i], sizeof(c->options[i]), options[i]);
    }
    c->min_val = 0;
    c->max_val = (int32_t)(option_count - 1U);
    c->step = 1;
    c->value = (int32_t)default_index;
    c->committed_value = (int32_t)default_index;
    c->default_value = (int32_t)default_index;
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_add_info(kira_settings_panel_t   *panel,
                                              kira_settings_category_t cat,
                                              const char              *key,
                                              const char              *label,
                                              const char              *description,
                                              const char              *info_text)
{
    if (info_text == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = NULL;
    kira_settings_err_t err = kira_alloc_control(panel, cat, key, label, description,
                                                 KIRA_CTRL_INFO, &c);
    if (err != KIRA_SETTINGS_OK) {
        return err;
    }
    c->read_only = true;
    kira_str_copy(c->info_text, sizeof(c->info_text), info_text);
    return KIRA_SETTINGS_OK;
}

/* -------------------------------------------------------------------------
 * Lookup & enumeration
 * ------------------------------------------------------------------------- */

const kira_settings_control_t *kira_settings_ui_find(const kira_settings_panel_t *panel,
                                                     const char                  *key)
{
    if (panel == NULL || key == NULL || key[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (strcmp(panel->controls[i].key, key) == 0) {
            return &panel->controls[i];
        }
    }
    return NULL;
}

size_t kira_settings_ui_category_count(const kira_settings_panel_t *panel,
                                       kira_settings_category_t     cat)
{
    if (panel == NULL || !kira_cat_valid(cat)) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (panel->controls[i].category == cat) {
            count++;
        }
    }
    return count;
}

const kira_settings_control_t *kira_settings_ui_category_get(const kira_settings_panel_t *panel,
                                                             kira_settings_category_t     cat,
                                                             size_t                       index_in_cat)
{
    if (panel == NULL || !kira_cat_valid(cat)) {
        return NULL;
    }
    size_t seen = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (panel->controls[i].category == cat) {
            if (seen == index_in_cat) {
                return &panel->controls[i];
            }
            seen++;
        }
    }
    return NULL;
}

/* -------------------------------------------------------------------------
 * Typed getters
 * ------------------------------------------------------------------------- */

kira_settings_err_t kira_settings_ui_get_toggle(const kira_settings_panel_t *panel,
                                                const char                  *key,
                                                bool                        *out_val)
{
    if (panel == NULL || key == NULL || out_val == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    const kira_settings_control_t *c = kira_settings_ui_find(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->type != KIRA_CTRL_TOGGLE) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    *out_val = (c->value != 0);
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_get_slider(const kira_settings_panel_t *panel,
                                                const char                  *key,
                                                int32_t                     *out_val)
{
    if (panel == NULL || key == NULL || out_val == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    const kira_settings_control_t *c = kira_settings_ui_find(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->type != KIRA_CTRL_SLIDER) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    *out_val = c->value;
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_get_choice(const kira_settings_panel_t *panel,
                                                const char                  *key,
                                                uint32_t                    *out_index,
                                                const char                 **out_label)
{
    if (panel == NULL || key == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    const kira_settings_control_t *c = kira_settings_ui_find(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->type != KIRA_CTRL_CHOICE) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    uint32_t idx = (uint32_t)c->value;
    if (out_index != NULL) {
        *out_index = idx;
    }
    if (out_label != NULL) {
        *out_label = c->options[idx];
    }
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_get_info(const kira_settings_panel_t *panel,
                                              const char                  *key,
                                              const char                 **out_text)
{
    if (panel == NULL || key == NULL || out_text == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    const kira_settings_control_t *c = kira_settings_ui_find(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->type != KIRA_CTRL_INFO) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    *out_text = c->info_text;
    return KIRA_SETTINGS_OK;
}

/* -------------------------------------------------------------------------
 * Typed setters & mutators
 * ------------------------------------------------------------------------- */

kira_settings_err_t kira_settings_ui_set_toggle(kira_settings_panel_t *panel,
                                                const char            *key,
                                                bool                   val)
{
    if (panel == NULL || key == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_find_mut(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    if (c->type != KIRA_CTRL_TOGGLE) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    kira_apply_value(panel, c, val ? 1 : 0);
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_toggle(kira_settings_panel_t *panel,
                                            const char            *key,
                                            bool                  *out_new_val)
{
    if (panel == NULL || key == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_find_mut(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    if (c->type != KIRA_CTRL_TOGGLE) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    int32_t next = (c->value == 0) ? 1 : 0;
    kira_apply_value(panel, c, next);
    if (out_new_val != NULL) {
        *out_new_val = (next != 0);
    }
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_set_slider(kira_settings_panel_t *panel,
                                                const char            *key,
                                                int32_t                val,
                                                int32_t               *out_clamped)
{
    if (panel == NULL || key == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_find_mut(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    if (c->type != KIRA_CTRL_SLIDER) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    int32_t clamped = kira_clamp_i32((int64_t)val, c->min_val, c->max_val);
    kira_apply_value(panel, c, clamped);
    if (out_clamped != NULL) {
        *out_clamped = clamped;
    }
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_step_slider(kira_settings_panel_t *panel,
                                                 const char            *key,
                                                 int32_t                delta_steps,
                                                 int32_t               *out_clamped)
{
    if (panel == NULL || key == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_find_mut(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    if (c->type != KIRA_CTRL_SLIDER) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    int64_t candidate = (int64_t)c->value + ((int64_t)delta_steps * (int64_t)c->step);
    int32_t clamped = kira_clamp_i32(candidate, c->min_val, c->max_val);
    kira_apply_value(panel, c, clamped);
    if (out_clamped != NULL) {
        *out_clamped = clamped;
    }
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_set_choice(kira_settings_panel_t *panel,
                                                const char            *key,
                                                uint32_t               index)
{
    if (panel == NULL || key == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_find_mut(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    if (c->type != KIRA_CTRL_CHOICE) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    if (index >= c->option_count) {
        return KIRA_SETTINGS_ERR_OUT_OF_RANGE;
    }
    kira_apply_value(panel, c, (int32_t)index);
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_set_choice_by_label(kira_settings_panel_t *panel,
                                                         const char            *key,
                                                         const char            *option_label)
{
    if (panel == NULL || key == NULL || option_label == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_find_mut(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    if (c->type != KIRA_CTRL_CHOICE) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    for (uint32_t i = 0U; i < c->option_count; i++) {
        if (kira_str_ieq(c->options[i], option_label)) {
            kira_apply_value(panel, c, (int32_t)i);
            return KIRA_SETTINGS_OK;
        }
    }
    return KIRA_SETTINGS_ERR_OUT_OF_RANGE;
}

kira_settings_err_t kira_settings_ui_cycle_choice(kira_settings_panel_t *panel,
                                                  const char            *key,
                                                  int32_t                delta,
                                                  uint32_t              *out_new_index)
{
    if (panel == NULL || key == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_find_mut(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    if (c->type != KIRA_CTRL_CHOICE) {
        return KIRA_SETTINGS_ERR_TYPE_MISMATCH;
    }
    int64_t n = (int64_t)c->option_count;
    int64_t next = ((int64_t)c->value + (int64_t)delta) % n;
    if (next < 0) {
        next += n;
    }
    kira_apply_value(panel, c, (int32_t)next);
    if (out_new_index != NULL) {
        *out_new_index = (uint32_t)next;
    }
    return KIRA_SETTINGS_OK;
}

/* -------------------------------------------------------------------------
 * Dirty-flag tracking, commit & revert
 * ------------------------------------------------------------------------- */

bool kira_settings_ui_is_dirty(const kira_settings_panel_t *panel)
{
    return (kira_settings_ui_dirty_count(panel) > 0U);
}

size_t kira_settings_ui_dirty_count(const kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (panel->controls[i].dirty) {
            count++;
        }
    }
    return count;
}

size_t kira_settings_ui_category_dirty_count(const kira_settings_panel_t *panel,
                                             kira_settings_category_t     cat)
{
    if (panel == NULL || !kira_cat_valid(cat)) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (panel->controls[i].category == cat && panel->controls[i].dirty) {
            count++;
        }
    }
    return count;
}

bool kira_settings_ui_is_default(const kira_settings_control_t *ctrl)
{
    if (ctrl == NULL) {
        return true;
    }
    if (ctrl->type == KIRA_CTRL_INFO) {
        return true;
    }
    return (ctrl->value == ctrl->default_value);
}

size_t kira_settings_ui_commit(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return 0U;
    }
    size_t committed = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (panel->controls[i].dirty) {
            panel->controls[i].committed_value = panel->controls[i].value;
            panel->controls[i].dirty = false;
            committed++;
        }
    }
    return committed;
}

size_t kira_settings_ui_commit_category(kira_settings_panel_t   *panel,
                                        kira_settings_category_t cat)
{
    if (panel == NULL || !kira_cat_valid(cat)) {
        return 0U;
    }
    size_t committed = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        if (panel->controls[i].category == cat && panel->controls[i].dirty) {
            panel->controls[i].committed_value = panel->controls[i].value;
            panel->controls[i].dirty = false;
            committed++;
        }
    }
    return committed;
}

size_t kira_settings_ui_revert_uncommitted(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return 0U;
    }
    size_t reverted = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        kira_settings_control_t *c = &panel->controls[i];
        if (c->dirty) {
            kira_apply_value(panel, c, c->committed_value);
            reverted++;
        }
    }
    return reverted;
}

/* -------------------------------------------------------------------------
 * Reset-to-defaults
 * ------------------------------------------------------------------------- */

kira_settings_err_t kira_settings_ui_reset_control(kira_settings_panel_t *panel,
                                                   const char            *key)
{
    if (panel == NULL || key == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_find_mut(panel, key);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    kira_apply_value(panel, c, c->default_value);
    return KIRA_SETTINGS_OK;
}

size_t kira_settings_ui_reset_category(kira_settings_panel_t   *panel,
                                       kira_settings_category_t cat)
{
    if (panel == NULL || !kira_cat_valid(cat)) {
        return 0U;
    }
    size_t changed = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        kira_settings_control_t *c = &panel->controls[i];
        if (c->category == cat && !c->read_only && c->value != c->default_value) {
            kira_apply_value(panel, c, c->default_value);
            changed++;
        }
    }
    return changed;
}

size_t kira_settings_ui_reset_all(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return 0U;
    }
    size_t changed = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        kira_settings_control_t *c = &panel->controls[i];
        if (!c->read_only && c->value != c->default_value) {
            kira_apply_value(panel, c, c->default_value);
            changed++;
        }
    }
    return changed;
}

/* -------------------------------------------------------------------------
 * Panel navigation & interactive focus control
 * ------------------------------------------------------------------------- */

kira_settings_err_t kira_settings_ui_select_category(kira_settings_panel_t   *panel,
                                                     kira_settings_category_t cat)
{
    if (panel == NULL || !kira_cat_valid(cat)) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    panel->active_category = cat;
    panel->focus_index = 0U;
    return KIRA_SETTINGS_OK;
}

kira_settings_category_t kira_settings_ui_next_category(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return KIRA_SETTINGS_CAT_DISPLAY;
    }
    int next = ((int)panel->active_category + 1) % (int)KIRA_SETTINGS_CAT_COUNT;
    panel->active_category = (kira_settings_category_t)next;
    panel->focus_index = 0U;
    return panel->active_category;
}

kira_settings_category_t kira_settings_ui_prev_category(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return KIRA_SETTINGS_CAT_DISPLAY;
    }
    int prev = ((int)panel->active_category + (int)KIRA_SETTINGS_CAT_COUNT - 1) %
               (int)KIRA_SETTINGS_CAT_COUNT;
    panel->active_category = (kira_settings_category_t)prev;
    panel->focus_index = 0U;
    return panel->active_category;
}

kira_settings_err_t kira_settings_ui_focus_set(kira_settings_panel_t *panel,
                                               size_t                 index_in_cat)
{
    if (panel == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    size_t count = kira_settings_ui_category_count(panel, panel->active_category);
    if (index_in_cat >= count) {
        return KIRA_SETTINGS_ERR_OUT_OF_RANGE;
    }
    panel->focus_index = index_in_cat;
    return KIRA_SETTINGS_OK;
}

size_t kira_settings_ui_focus_next(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return 0U;
    }
    size_t count = kira_settings_ui_category_count(panel, panel->active_category);
    if (count == 0U) {
        panel->focus_index = 0U;
        return 0U;
    }
    panel->focus_index = (panel->focus_index + 1U) % count;
    return panel->focus_index;
}

size_t kira_settings_ui_focus_prev(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return 0U;
    }
    size_t count = kira_settings_ui_category_count(panel, panel->active_category);
    if (count == 0U) {
        panel->focus_index = 0U;
        return 0U;
    }
    panel->focus_index = (panel->focus_index + count - 1U) % count;
    return panel->focus_index;
}

const kira_settings_control_t *kira_settings_ui_get_focused(const kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return NULL;
    }
    return kira_settings_ui_category_get(panel, panel->active_category, panel->focus_index);
}

kira_settings_err_t kira_settings_ui_activate_focused(kira_settings_panel_t *panel)
{
    if (panel == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_cat_get_mut(panel, panel->active_category, panel->focus_index);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    switch (c->type) {
    case KIRA_CTRL_TOGGLE:
        kira_apply_value(panel, c, (c->value == 0) ? 1 : 0);
        return KIRA_SETTINGS_OK;
    case KIRA_CTRL_CHOICE: {
        int32_t next = (c->value + 1) % (int32_t)c->option_count;
        kira_apply_value(panel, c, next);
        return KIRA_SETTINGS_OK;
    }
    case KIRA_CTRL_SLIDER:
        return kira_settings_ui_step_slider(panel, c->key, 1, NULL);
    case KIRA_CTRL_INFO:
    default:
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
}

kira_settings_err_t kira_settings_ui_adjust_focused(kira_settings_panel_t *panel,
                                                    int32_t                delta)
{
    if (panel == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    kira_settings_control_t *c = kira_cat_get_mut(panel, panel->active_category, panel->focus_index);
    if (c == NULL) {
        return KIRA_SETTINGS_ERR_NOT_FOUND;
    }
    if (c->read_only) {
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
    switch (c->type) {
    case KIRA_CTRL_SLIDER:
        return kira_settings_ui_step_slider(panel, c->key, delta, NULL);
    case KIRA_CTRL_CHOICE:
        return kira_settings_ui_cycle_choice(panel, c->key, delta, NULL);
    case KIRA_CTRL_TOGGLE:
        if (delta > 0) {
            kira_apply_value(panel, c, 1);
        } else if (delta < 0) {
            kira_apply_value(panel, c, 0);
        }
        return KIRA_SETTINGS_OK;
    case KIRA_CTRL_INFO:
    default:
        return KIRA_SETTINGS_ERR_READ_ONLY;
    }
}

/* -------------------------------------------------------------------------
 * Search & formatting
 * ------------------------------------------------------------------------- */

size_t kira_settings_ui_search(const kira_settings_panel_t *panel,
                               const char                  *query,
                               size_t                      *out_indices,
                               size_t                       max_out)
{
    if (panel == NULL || query == NULL) {
        return 0U;
    }
    size_t matches = 0U;
    for (size_t i = 0U; i < panel->control_count; i++) {
        const kira_settings_control_t *c = &panel->controls[i];
        if (kira_str_icontains(c->key, query) ||
            kira_str_icontains(c->label, query) ||
            kira_str_icontains(c->description, query)) {
            if (out_indices != NULL && matches < max_out) {
                out_indices[matches] = i;
            }
            matches++;
        }
    }
    return matches;
}

kira_settings_err_t kira_settings_ui_format_value(const kira_settings_control_t *ctrl,
                                                  char                          *buf,
                                                  size_t                         buf_size)
{
    if (ctrl == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    int n = 0;
    switch (ctrl->type) {
    case KIRA_CTRL_TOGGLE:
        n = snprintf(buf, buf_size, "%s", (ctrl->value != 0) ? "On" : "Off");
        break;
    case KIRA_CTRL_SLIDER:
        if (ctrl->unit[0] != '\0') {
            if (strcmp(ctrl->unit, "%") == 0 || strcmp(ctrl->unit, "K") == 0) {
                n = snprintf(buf, buf_size, "%d%s", ctrl->value, ctrl->unit);
            } else {
                n = snprintf(buf, buf_size, "%d %s", ctrl->value, ctrl->unit);
            }
        } else {
            n = snprintf(buf, buf_size, "%d", ctrl->value);
        }
        break;
    case KIRA_CTRL_CHOICE:
        if (ctrl->value >= 0 && (uint32_t)ctrl->value < ctrl->option_count) {
            n = snprintf(buf, buf_size, "%s", ctrl->options[ctrl->value]);
        } else {
            return KIRA_SETTINGS_ERR_OUT_OF_RANGE;
        }
        break;
    case KIRA_CTRL_INFO:
        n = snprintf(buf, buf_size, "%s", ctrl->info_text);
        break;
    default:
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    if (n < 0 || (size_t)n >= buf_size) {
        return KIRA_SETTINGS_ERR_BUF_TOO_SMALL;
    }
    return KIRA_SETTINGS_OK;
}

/* -------------------------------------------------------------------------
 * Deterministic key=value serialization & deserialization
 * ------------------------------------------------------------------------- */

kira_settings_err_t kira_settings_ui_serialize(const kira_settings_panel_t *panel,
                                               char                        *buf,
                                               size_t                       buf_size,
                                               size_t                      *out_len)
{
    if (panel == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    size_t pos = 0U;
    buf[0] = '\0';

    for (size_t i = 0U; i < panel->control_count; i++) {
        const kira_settings_control_t *c = &panel->controls[i];
        if (c->read_only || c->type == KIRA_CTRL_INFO) {
            continue;
        }
        int written = 0;
        size_t rem = buf_size - pos;
        switch (c->type) {
        case KIRA_CTRL_TOGGLE:
            written = snprintf(buf + pos, rem, "%s=%s\n", c->key, (c->value != 0) ? "true" : "false");
            break;
        case KIRA_CTRL_SLIDER:
            written = snprintf(buf + pos, rem, "%s=%d\n", c->key, c->value);
            break;
        case KIRA_CTRL_CHOICE:
            written = snprintf(buf + pos, rem, "%s=%s\n", c->key, c->options[c->value]);
            break;
        case KIRA_CTRL_INFO:
        default:
            continue;
        }
        if (written < 0 || (size_t)written >= rem) {
            return KIRA_SETTINGS_ERR_BUF_TOO_SMALL;
        }
        pos += (size_t)written;
    }

    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_SETTINGS_OK;
}

kira_settings_err_t kira_settings_ui_deserialize(kira_settings_panel_t *panel,
                                                 const char            *text,
                                                 size_t                *out_applied_count)
{
    if (panel == NULL || text == NULL) {
        return KIRA_SETTINGS_ERR_INVALID_ARG;
    }
    size_t applied = 0U;
    const char *p = text;

    while (*p != '\0') {
        /* Skip leading whitespace / blank lines */
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == '\0') {
            break;
        }

        /* Extract single line */
        const char *line_start = p;
        while (*p != '\0' && *p != '\n' && *p != '\r') {
            p++;
        }
        size_t line_len = (size_t)(p - line_start);
        if (line_len == 0U || line_start[0] == '#') {
            continue;
        }

        /* Split on first '=' */
        const char *eq = NULL;
        for (size_t i = 0U; i < line_len; i++) {
            if (line_start[i] == '=') {
                eq = line_start + i;
                break;
            }
        }
        if (eq == NULL || eq == line_start) {
            continue;
        }

        size_t klen = (size_t)(eq - line_start);
        size_t vlen = line_len - klen - 1U;
        if (klen >= KIRA_SETTINGS_KEY_LEN || vlen >= KIRA_SETTINGS_OPTION_LEN) {
            continue;
        }

        char key_buf[KIRA_SETTINGS_KEY_LEN];
        char val_buf[KIRA_SETTINGS_OPTION_LEN];
        memcpy(key_buf, line_start, klen);
        key_buf[klen] = '\0';
        memcpy(val_buf, eq + 1, vlen);
        val_buf[vlen] = '\0';

        /* Trim trailing spaces on key and leading/trailing spaces on value */
        while (klen > 0U && (key_buf[klen - 1U] == ' ' || key_buf[klen - 1U] == '\t')) {
            key_buf[--klen] = '\0';
        }
        char *val = val_buf;
        while (*val == ' ' || *val == '\t') {
            val++;
        }
        size_t trimmed_vlen = strlen(val);
        while (trimmed_vlen > 0U && (val[trimmed_vlen - 1U] == ' ' || val[trimmed_vlen - 1U] == '\t')) {
            val[--trimmed_vlen] = '\0';
        }

        kira_settings_control_t *c = kira_find_mut(panel, key_buf);
        if (c == NULL || c->read_only) {
            continue;
        }

        if (c->type == KIRA_CTRL_TOGGLE) {
            if (kira_str_ieq(val, "true") || strcmp(val, "1") == 0 || kira_str_ieq(val, "on")) {
                kira_apply_value(panel, c, 1);
                applied++;
            } else if (kira_str_ieq(val, "false") || strcmp(val, "0") == 0 || kira_str_ieq(val, "off")) {
                kira_apply_value(panel, c, 0);
                applied++;
            }
        } else if (c->type == KIRA_CTRL_SLIDER) {
            int32_t parsed = 0;
            if (kira_parse_i32_strict(val, &parsed)) {
                int32_t clamped = kira_clamp_i32((int64_t)parsed, c->min_val, c->max_val);
                kira_apply_value(panel, c, clamped);
                applied++;
            }
        } else if (c->type == KIRA_CTRL_CHOICE) {
            if (kira_settings_ui_set_choice_by_label(panel, c->key, val) == KIRA_SETTINGS_OK) {
                applied++;
            } else {
                int32_t idx = 0;
                if (kira_parse_i32_strict(val, &idx) && idx >= 0 && (uint32_t)idx < c->option_count) {
                    kira_apply_value(panel, c, idx);
                    applied++;
                }
            }
        }
    }

    if (out_applied_count != NULL) {
        *out_applied_count = applied;
    }
    return KIRA_SETTINGS_OK;
}
