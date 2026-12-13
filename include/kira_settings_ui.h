/*
 * KiraOS v1.1.0 — System Settings Panel & Control Model
 *
 * Pure C11, 100% self-contained settings model managing structured OS
 * categories (DISPLAY, SOUND, NETWORK, GAMING, SECURITY, KIRAAI, ABOUT),
 * typed controls (TOGGLE, SLIDER with min/max clamping, CHOICE, INFO),
 * per-control and panel-wide dirty-flag tracking, reset-to-defaults,
 * keyboard/focus navigation, search filtering, and key=value serialization.
 */

#ifndef KIRA_SETTINGS_UI_H
#define KIRA_SETTINGS_UI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_SETTINGS_UI_VERSION        "1.1.0"
#define KIRA_SETTINGS_UI_BUILD_DATE     "2026-12-06"

#define KIRA_SETTINGS_MAX_CONTROLS      64U
#define KIRA_SETTINGS_MAX_CHOICES       8U
#define KIRA_SETTINGS_KEY_LEN           48U
#define KIRA_SETTINGS_LABEL_LEN         64U
#define KIRA_SETTINGS_DESC_LEN          128U
#define KIRA_SETTINGS_UNIT_LEN          16U
#define KIRA_SETTINGS_OPTION_LEN        40U
#define KIRA_SETTINGS_INFO_LEN          64U

/* Structured OS settings categories */
typedef enum {
    KIRA_SETTINGS_CAT_DISPLAY = 0,
    KIRA_SETTINGS_CAT_SOUND,
    KIRA_SETTINGS_CAT_NETWORK,
    KIRA_SETTINGS_CAT_GAMING,
    KIRA_SETTINGS_CAT_SECURITY,
    KIRA_SETTINGS_CAT_KIRAAI,
    KIRA_SETTINGS_CAT_ABOUT,
    KIRA_SETTINGS_CAT_COUNT
} kira_settings_category_t;

/* Control widget types */
typedef enum {
    KIRA_CTRL_TOGGLE = 0,
    KIRA_CTRL_SLIDER,
    KIRA_CTRL_CHOICE,
    KIRA_CTRL_INFO
} kira_settings_ctrl_type_t;

/* Return status codes */
typedef enum {
    KIRA_SETTINGS_OK = 0,
    KIRA_SETTINGS_ERR_INVALID_ARG = -1,
    KIRA_SETTINGS_ERR_NOT_FOUND = -2,
    KIRA_SETTINGS_ERR_TYPE_MISMATCH = -3,
    KIRA_SETTINGS_ERR_FULL = -4,
    KIRA_SETTINGS_ERR_DUPLICATE = -5,
    KIRA_SETTINGS_ERR_OUT_OF_RANGE = -6,
    KIRA_SETTINGS_ERR_READ_ONLY = -7,
    KIRA_SETTINGS_ERR_BUF_TOO_SMALL = -8
} kira_settings_err_t;

/* Typed control descriptor and state */
typedef struct {
    char                      key[KIRA_SETTINGS_KEY_LEN];
    char                      label[KIRA_SETTINGS_LABEL_LEN];
    char                      description[KIRA_SETTINGS_DESC_LEN];
    kira_settings_category_t  category;
    kira_settings_ctrl_type_t type;
    bool                      read_only;
    bool                      dirty;

    /* Current, committed, and default values (interpretation depends on type):
     *   TOGGLE: 0 = false, 1 = true
     *   SLIDER: integer in [min_val, max_val]
     *   CHOICE: index in [0, option_count - 1]
     *   INFO:   unused (see info_text)
     */
    int32_t                   value;
    int32_t                   committed_value;
    int32_t                   default_value;

    /* SLIDER bounds and step */
    int32_t                   min_val;
    int32_t                   max_val;
    int32_t                   step;
    char                      unit[KIRA_SETTINGS_UNIT_LEN];

    /* CHOICE option labels */
    uint32_t                  option_count;
    char                      options[KIRA_SETTINGS_MAX_CHOICES][KIRA_SETTINGS_OPTION_LEN];

    /* INFO read-only display string */
    char                      info_text[KIRA_SETTINGS_INFO_LEN];
} kira_settings_control_t;

typedef struct kira_settings_panel kira_settings_panel_t;

/* Optional observer callback invoked whenever a control's value changes */
typedef void (*kira_settings_change_cb)(const kira_settings_panel_t   *panel,
                                        const kira_settings_control_t *ctrl,
                                        int32_t                        old_value,
                                        int32_t                        new_value,
                                        void                          *user_data);

/* Complete System Settings Panel state */
struct kira_settings_panel {
    kira_settings_control_t   controls[KIRA_SETTINGS_MAX_CONTROLS];
    size_t                    control_count;

    kira_settings_category_t  active_category;
    size_t                    focus_index; /* index within active_category */
    uint64_t                  revision;    /* monotonic change counter */

    kira_settings_change_cb   on_change;
    void                     *on_change_user_data;
};

/* Lifecycle & initialization */
void                kira_settings_ui_init_empty(kira_settings_panel_t *panel);
kira_settings_err_t kira_settings_ui_init_defaults(kira_settings_panel_t *panel);
void                kira_settings_ui_set_change_cb(kira_settings_panel_t *panel,
                                                   kira_settings_change_cb cb,
                                                   void                   *user_data);

/* Category metadata */
const char         *kira_settings_category_name(kira_settings_category_t cat);
const char         *kira_settings_category_title(kira_settings_category_t cat);
bool                kira_settings_category_from_name(const char               *name,
                                                     kira_settings_category_t *out_cat);
const char         *kira_settings_ctrl_type_name(kira_settings_ctrl_type_t type);

/* Control registration */
kira_settings_err_t kira_settings_ui_add_toggle(kira_settings_panel_t   *panel,
                                                kira_settings_category_t cat,
                                                const char              *key,
                                                const char              *label,
                                                const char              *description,
                                                bool                     default_val);

kira_settings_err_t kira_settings_ui_add_slider(kira_settings_panel_t   *panel,
                                                kira_settings_category_t cat,
                                                const char              *key,
                                                const char              *label,
                                                const char              *description,
                                                int32_t                  min_val,
                                                int32_t                  max_val,
                                                int32_t                  step,
                                                int32_t                  default_val,
                                                const char              *unit);

kira_settings_err_t kira_settings_ui_add_choice(kira_settings_panel_t   *panel,
                                                kira_settings_category_t cat,
                                                const char              *key,
                                                const char              *label,
                                                const char              *description,
                                                const char *const       *options,
                                                uint32_t                 option_count,
                                                uint32_t                 default_index);

kira_settings_err_t kira_settings_ui_add_info(kira_settings_panel_t   *panel,
                                              kira_settings_category_t cat,
                                              const char              *key,
                                              const char              *label,
                                              const char              *description,
                                              const char              *info_text);

/* Lookup & enumeration */
const kira_settings_control_t *kira_settings_ui_find(const kira_settings_panel_t *panel,
                                                     const char                  *key);
size_t                         kira_settings_ui_category_count(const kira_settings_panel_t *panel,
                                                               kira_settings_category_t     cat);
const kira_settings_control_t *kira_settings_ui_category_get(const kira_settings_panel_t *panel,
                                                             kira_settings_category_t     cat,
                                                             size_t                       index_in_cat);

/* Typed getters */
kira_settings_err_t kira_settings_ui_get_toggle(const kira_settings_panel_t *panel,
                                                const char                  *key,
                                                bool                        *out_val);
kira_settings_err_t kira_settings_ui_get_slider(const kira_settings_panel_t *panel,
                                                const char                  *key,
                                                int32_t                     *out_val);
kira_settings_err_t kira_settings_ui_get_choice(const kira_settings_panel_t *panel,
                                                const char                  *key,
                                                uint32_t                    *out_index,
                                                const char                 **out_label);
kira_settings_err_t kira_settings_ui_get_info(const kira_settings_panel_t *panel,
                                              const char                  *key,
                                              const char                 **out_text);

/* Typed setters & mutators */
kira_settings_err_t kira_settings_ui_set_toggle(kira_settings_panel_t *panel,
                                                const char            *key,
                                                bool                   val);
kira_settings_err_t kira_settings_ui_toggle(kira_settings_panel_t *panel,
                                            const char            *key,
                                            bool                  *out_new_val);

kira_settings_err_t kira_settings_ui_set_slider(kira_settings_panel_t *panel,
                                                const char            *key,
                                                int32_t                val,
                                                int32_t               *out_clamped);
kira_settings_err_t kira_settings_ui_step_slider(kira_settings_panel_t *panel,
                                                 const char            *key,
                                                 int32_t                delta_steps,
                                                 int32_t               *out_clamped);

kira_settings_err_t kira_settings_ui_set_choice(kira_settings_panel_t *panel,
                                                const char            *key,
                                                uint32_t               index);
kira_settings_err_t kira_settings_ui_set_choice_by_label(kira_settings_panel_t *panel,
                                                         const char            *key,
                                                         const char            *option_label);
kira_settings_err_t kira_settings_ui_cycle_choice(kira_settings_panel_t *panel,
                                                  const char            *key,
                                                  int32_t                delta,
                                                  uint32_t              *out_new_index);

/* Dirty-flag tracking & commit/revert */
bool                kira_settings_ui_is_dirty(const kira_settings_panel_t *panel);
size_t              kira_settings_ui_dirty_count(const kira_settings_panel_t *panel);
size_t              kira_settings_ui_category_dirty_count(const kira_settings_panel_t *panel,
                                                          kira_settings_category_t     cat);
bool                kira_settings_ui_is_default(const kira_settings_control_t *ctrl);
size_t              kira_settings_ui_commit(kira_settings_panel_t *panel);
size_t              kira_settings_ui_commit_category(kira_settings_panel_t   *panel,
                                                     kira_settings_category_t cat);
size_t              kira_settings_ui_revert_uncommitted(kira_settings_panel_t *panel);

/* Reset-to-defaults */
kira_settings_err_t kira_settings_ui_reset_control(kira_settings_panel_t *panel,
                                                   const char            *key);
size_t              kira_settings_ui_reset_category(kira_settings_panel_t   *panel,
                                                    kira_settings_category_t cat);
size_t              kira_settings_ui_reset_all(kira_settings_panel_t *panel);

/* Panel navigation & interactive focus control */
kira_settings_err_t            kira_settings_ui_select_category(kira_settings_panel_t   *panel,
                                                                kira_settings_category_t cat);
kira_settings_category_t       kira_settings_ui_next_category(kira_settings_panel_t *panel);
kira_settings_category_t       kira_settings_ui_prev_category(kira_settings_panel_t *panel);
kira_settings_err_t            kira_settings_ui_focus_set(kira_settings_panel_t *panel,
                                                          size_t                 index_in_cat);
size_t                         kira_settings_ui_focus_next(kira_settings_panel_t *panel);
size_t                         kira_settings_ui_focus_prev(kira_settings_panel_t *panel);
const kira_settings_control_t *kira_settings_ui_get_focused(const kira_settings_panel_t *panel);
kira_settings_err_t            kira_settings_ui_activate_focused(kira_settings_panel_t *panel);
kira_settings_err_t            kira_settings_ui_adjust_focused(kira_settings_panel_t *panel,
                                                               int32_t                delta);

/* Search & formatting */
size_t              kira_settings_ui_search(const kira_settings_panel_t *panel,
                                            const char                  *query,
                                            size_t                      *out_indices,
                                            size_t                       max_out);
kira_settings_err_t kira_settings_ui_format_value(const kira_settings_control_t *ctrl,
                                                  char                          *buf,
                                                  size_t                         buf_size);

/* Deterministic key=value serialization & deserialization */
kira_settings_err_t kira_settings_ui_serialize(const kira_settings_panel_t *panel,
                                               char                        *buf,
                                               size_t                       buf_size,
                                               size_t                      *out_len);
kira_settings_err_t kira_settings_ui_deserialize(kira_settings_panel_t *panel,
                                                 const char            *text,
                                                 size_t                *out_applied_count);

#endif /* KIRA_SETTINGS_UI_H */
