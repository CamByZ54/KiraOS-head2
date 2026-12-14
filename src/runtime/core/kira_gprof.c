/*
 * KiraOS v1.9.0 Per-Game Proton/FSR/Controller Profile Matcher
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_gprof.h"

#include <stdio.h>
#include <string.h>

/*
 * Contract: ascii_tolower
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static char ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool ascii_streq_ci(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (ascii_tolower(*a) != ascii_tolower(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/*
 * Contract: bounded_strlen
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static size_t bounded_strlen(const char *s, size_t max_len) {
    if (s == NULL) {
        return 0U;
    }
    size_t len = 0U;
    while (len < max_len && s[len] != '\0') {
        len++;
    }
    return len;
}

static size_t clamped_store_count(const kira_gprof_store_t *store) {
    if (store == NULL) {
        return 0U;
    }
    return (store->count <= KIRA_GPROF_MAX_PROFILES)
               ? store->count
               : KIRA_GPROF_MAX_PROFILES;
}

/*
 * Contract: copy_str_checked
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool copy_str_checked(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U || src == NULL) {
        return false;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        return false;
    }
    memcpy(dst, src, len + 1U);
    return true;
}

/*
 * Contract: validate_profile_settings
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool validate_profile_settings(const kira_gprof_profile_t *prof) {
    if (prof == NULL) {
        return false;
    }
    if ((int)prof->fsr_mode < (int)KIRA_GPROF_FSR_OFF ||
        (int)prof->fsr_mode > (int)KIRA_GPROF_FSR_PERFORMANCE) {
        return false;
    }
    if (prof->fsr_sharpness > KIRA_GPROF_FSR_SHARP_MAX) {
        return false;
    }
    if ((int)prof->mangohud_level < (int)KIRA_GPROF_MANGOHUD_OFF ||
        (int)prof->mangohud_level > (int)KIRA_GPROF_MANGOHUD_FULL) {
        return false;
    }
    if ((int)prof->proton_channel < (int)KIRA_GPROF_PROTON_STABLE ||
        (int)prof->proton_channel > (int)KIRA_GPROF_PROTON_NATIVE) {
        return false;
    }
    if ((int)prof->vsync < (int)KIRA_GPROF_VSYNC_OFF ||
        (int)prof->vsync > (int)KIRA_GPROF_VSYNC_MAILBOX) {
        return false;
    }
    if ((int)prof->gamepad_preset < (int)KIRA_GPROF_PAD_DEFAULT ||
        (int)prof->gamepad_preset > (int)KIRA_GPROF_PAD_KB_MOUSE) {
        return false;
    }
    return true;
}

/*
 * Contract: find_index_by_appid
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int find_index_by_appid(const kira_gprof_store_t *store,
                               uint32_t steam_appid) {
    if (store == NULL || steam_appid == 0U) {
        return -1;
    }
    size_t limit = clamped_store_count(store);
    for (size_t i = 0U; i < limit; i++) {
        if (store->profiles[i].steam_appid == steam_appid) {
            return (int)i;
        }
    }
    return -1;
}

/*
 * Contract: find_index_by_exe
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int find_index_by_exe(const kira_gprof_store_t *store,
                             const char *exe_basename) {
    if (store == NULL || exe_basename == NULL || exe_basename[0] == '\0') {
        return -1;
    }
    size_t limit = clamped_store_count(store);
    for (size_t i = 0U; i < limit; i++) {
        if (store->profiles[i].exe_basename[0] != '\0' &&
            ascii_streq_ci(store->profiles[i].exe_basename, exe_basename)) {
            return (int)i;
        }
    }
    return -1;
}

/*
 * Contract: append_env
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
static int append_env(kira_gprof_env_list_t *env,
                      const char *key,
                      const char *value) {
    if (env == NULL || key == NULL || value == NULL) {
        return KIRA_GPROF_ERR_ARGS;
    }
    if (env->count >= KIRA_GPROF_MAX_ENV_VARS) {
        return KIRA_GPROF_ERR_FULL;
    }
    if (!copy_str_checked(env->vars[env->count].key,
                          KIRA_GPROF_ENV_KEY_MAX, key) ||
        !copy_str_checked(env->vars[env->count].value,
                          KIRA_GPROF_ENV_VAL_MAX, value)) {
        return KIRA_GPROF_ERR_BUFSIZE;
    }
    env->count++;
    return KIRA_GPROF_OK;
}

/*
 * Contract: mangohud_config_for_level
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static const char *mangohud_config_for_level(kira_gprof_mangohud_t level) {
    switch (level) {
        case KIRA_GPROF_MANGOHUD_FPS_ONLY:   return "fps_only";
        case KIRA_GPROF_MANGOHUD_HORIZONTAL: return "preset=2";
        case KIRA_GPROF_MANGOHUD_EXTENDED:   return "preset=3";
        case KIRA_GPROF_MANGOHUD_FULL:       return "full";
        case KIRA_GPROF_MANGOHUD_OFF:
        default:                             return "";
    }
}

static const char *wsi_present_mode_for_vsync(kira_gprof_vsync_t vsync) {
    switch (vsync) {
        case KIRA_GPROF_VSYNC_OFF:      return "immediate";
        case KIRA_GPROF_VSYNC_ON:       return "fifo";
        case KIRA_GPROF_VSYNC_ADAPTIVE: return "fifo_relaxed";
        case KIRA_GPROF_VSYNC_MAILBOX:  return "mailbox";
        default:                        return "fifo";
    }
}

/*
 * Contract: kira_gprof_profile_init_default
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
void kira_gprof_profile_init_default(kira_gprof_profile_t *prof) {
    if (prof == NULL) {
        return;
    }
    memset(prof, 0, sizeof(*prof));
    (void)copy_str_checked(prof->name, sizeof(prof->name), "Default");
    prof->steam_appid    = 0U;
    prof->exe_basename[0] = '\0';
    prof->fps_cap        = 60U;
    prof->fsr_mode       = KIRA_GPROF_FSR_OFF;
    prof->fsr_sharpness  = 2U;
    prof->mangohud_level = KIRA_GPROF_MANGOHUD_OFF;
    prof->proton_channel = KIRA_GPROF_PROTON_STABLE;
    prof->vsync          = KIRA_GPROF_VSYNC_ON;
    prof->gamepad_preset = KIRA_GPROF_PAD_DEFAULT;
    prof->flags          = KIRA_GPROF_FLAG_NONE;
}

/*
 * Contract: kira_gprof_init
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
void kira_gprof_init(kira_gprof_store_t *store) {
    if (store == NULL) {
        return;
    }
    memset(store, 0, sizeof(*store));
    kira_gprof_profile_init_default(&store->default_profile);
}

int kira_gprof_set_default(kira_gprof_store_t *store,
                           const kira_gprof_profile_t *prof) {
    if (store == NULL || prof == NULL) {
        return KIRA_GPROF_ERR_ARGS;
    }
    if (!validate_profile_settings(prof)) {
        return KIRA_GPROF_ERR_INVALID;
    }

    kira_gprof_profile_t normalized = *prof;
    normalized.steam_appid = 0U;
    normalized.exe_basename[0] = '\0';
    if (normalized.name[0] == '\0') {
        (void)copy_str_checked(normalized.name, sizeof(normalized.name), "Default");
    }
    normalized.name[KIRA_GPROF_NAME_MAX - 1U] = '\0';

    store->default_profile = normalized;
    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_get_default
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gprof_get_default(const kira_gprof_store_t *store,
                           kira_gprof_profile_t *out_prof) {
    if (store == NULL || out_prof == NULL) {
        return KIRA_GPROF_ERR_ARGS;
    }
    *out_prof = store->default_profile;
    return KIRA_GPROF_OK;
}

int kira_gprof_extract_basename(const char *path,
                                char *out_buf,
                                size_t buf_size) {
    if (path == NULL || out_buf == NULL || buf_size < 2U) {
        return KIRA_GPROF_ERR_ARGS;
    }

    size_t len = strlen(path);
    while (len > 0U && (path[len - 1U] == '/' || path[len - 1U] == '\\')) {
        len--;
    }
    if (len == 0U) {
        return KIRA_GPROF_ERR_INVALID;
    }

    size_t start = len;
    while (start > 0U && path[start - 1U] != '/' && path[start - 1U] != '\\') {
        start--;
    }

    size_t base_len = len - start;
    if (base_len == 0U) {
        return KIRA_GPROF_ERR_INVALID;
    }
    if ((base_len == 1U && path[start] == '.') ||
        (base_len == 2U && path[start] == '.' && path[start + 1U] == '.')) {
        return KIRA_GPROF_ERR_INVALID;
    }
    if (base_len >= buf_size) {
        return KIRA_GPROF_ERR_BUFSIZE;
    }

    memcpy(out_buf, path + start, base_len);
    out_buf[base_len] = '\0';
    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_upsert
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gprof_upsert(kira_gprof_store_t *store,
                      const kira_gprof_profile_t *prof) {
    if (store == NULL || prof == NULL) {
        return KIRA_GPROF_ERR_ARGS;
    }
    if (!validate_profile_settings(prof)) {
        return KIRA_GPROF_ERR_INVALID;
    }

    kira_gprof_profile_t normalized = *prof;
    normalized.name[KIRA_GPROF_NAME_MAX - 1U] = '\0';
    normalized.exe_basename[KIRA_GPROF_EXE_MAX - 1U] = '\0';

    if (normalized.exe_basename[0] != '\0') {
        char base[KIRA_GPROF_EXE_MAX];
        int rc = kira_gprof_extract_basename(normalized.exe_basename,
                                             base, sizeof(base));
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
        (void)copy_str_checked(normalized.exe_basename,
                               sizeof(normalized.exe_basename), base);
    }

    if (normalized.steam_appid == 0U && normalized.exe_basename[0] == '\0') {
        return KIRA_GPROF_ERR_INVALID;
    }

    if (normalized.name[0] == '\0') {
        if (normalized.exe_basename[0] != '\0') {
            (void)copy_str_checked(normalized.name, sizeof(normalized.name),
                                   normalized.exe_basename);
        } else {
            (void)snprintf(normalized.name, sizeof(normalized.name),
                           "App %u", normalized.steam_appid);
        }
    }

    int app_idx = find_index_by_appid(store, normalized.steam_appid);
    int exe_idx = find_index_by_exe(store, normalized.exe_basename);

    if (app_idx >= 0 && exe_idx >= 0 && app_idx != exe_idx) {
        return KIRA_GPROF_ERR_CONFLICT;
    }

    int target_idx = (app_idx >= 0) ? app_idx : exe_idx;
    if (target_idx >= 0) {
        store->profiles[(size_t)target_idx] = normalized;
        return KIRA_GPROF_OK;
    }

    if (store->count >= KIRA_GPROF_MAX_PROFILES) {
        return KIRA_GPROF_ERR_FULL;
    }

    store->profiles[store->count] = normalized;
    store->count++;
    return KIRA_GPROF_OK;
}

/*
 * Contract: remove_at_index
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void remove_at_index(kira_gprof_store_t *store, size_t idx) {
    if (store == NULL || store->count == 0U) {
        return;
    }
    if (store->count > KIRA_GPROF_MAX_PROFILES) {
        store->count = KIRA_GPROF_MAX_PROFILES;
    }
    if (idx >= store->count) {
        return;
    }
    if (idx + 1U < store->count) {
        memmove(&store->profiles[idx],
                &store->profiles[idx + 1U],
                (store->count - idx - 1U) * sizeof(store->profiles[0]));
    }
    store->count--;
    memset(&store->profiles[store->count], 0, sizeof(store->profiles[0]));
}

/*
 * Contract: kira_gprof_remove_by_appid
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gprof_remove_by_appid(kira_gprof_store_t *store,
                               uint32_t steam_appid) {
    if (store == NULL || steam_appid == 0U) {
        return KIRA_GPROF_ERR_ARGS;
    }
    int idx = find_index_by_appid(store, steam_appid);
    if (idx < 0) {
        return KIRA_GPROF_ERR_NOT_FOUND;
    }
    remove_at_index(store, (size_t)idx);
    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_remove_by_exe
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gprof_remove_by_exe(kira_gprof_store_t *store,
                             const char *exe_path_or_name) {
    if (store == NULL || exe_path_or_name == NULL || exe_path_or_name[0] == '\0') {
        return KIRA_GPROF_ERR_ARGS;
    }
    char base[KIRA_GPROF_EXE_MAX];
    int rc = kira_gprof_extract_basename(exe_path_or_name, base, sizeof(base));
    if (rc != KIRA_GPROF_OK) {
        return rc;
    }
    int idx = find_index_by_exe(store, base);
    if (idx < 0) {
        return KIRA_GPROF_ERR_NOT_FOUND;
    }
    remove_at_index(store, (size_t)idx);
    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_count
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
size_t kira_gprof_count(const kira_gprof_store_t *store) {
    return clamped_store_count(store);
}

int kira_gprof_get_at(const kira_gprof_store_t *store,
                      size_t index,
                      kira_gprof_profile_t *out_prof) {
    if (store == NULL || out_prof == NULL) {
        return KIRA_GPROF_ERR_ARGS;
    }
    size_t limit = clamped_store_count(store);
    if (index >= limit) {
        return KIRA_GPROF_ERR_NOT_FOUND;
    }
    *out_prof = store->profiles[index];
    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_match
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gprof_match(const kira_gprof_store_t *store,
                     uint32_t steam_appid,
                     const char *exe_path_or_name,
                     kira_gprof_match_result_t *out_result) {
    if (store == NULL || out_result == NULL) {
        return KIRA_GPROF_ERR_ARGS;
    }

    if (steam_appid != 0U) {
        int app_idx = find_index_by_appid(store, steam_appid);
        if (app_idx >= 0) {
            out_result->profile       = store->profiles[(size_t)app_idx];
            out_result->source        = KIRA_GPROF_MATCH_APPID;
            out_result->profile_index = (int32_t)app_idx;
            return KIRA_GPROF_OK;
        }
    }

    if (exe_path_or_name != NULL && exe_path_or_name[0] != '\0') {
        char base[KIRA_GPROF_EXE_MAX];
        if (kira_gprof_extract_basename(exe_path_or_name,
                                        base, sizeof(base)) == KIRA_GPROF_OK) {
            int exe_idx = find_index_by_exe(store, base);
            if (exe_idx >= 0) {
                out_result->profile       = store->profiles[(size_t)exe_idx];
                out_result->source        = KIRA_GPROF_MATCH_EXE;
                out_result->profile_index = (int32_t)exe_idx;
                return KIRA_GPROF_OK;
            }
        }
    }

    out_result->profile       = store->default_profile;
    out_result->source        = KIRA_GPROF_MATCH_DEFAULT;
    out_result->profile_index = -1;
    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_export_env
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_gprof_export_env(const kira_gprof_profile_t *prof,
                          kira_gprof_env_list_t *out_env) {
    if (prof == NULL || out_env == NULL) {
        return KIRA_GPROF_ERR_ARGS;
    }
    if (!validate_profile_settings(prof)) {
        return KIRA_GPROF_ERR_INVALID;
    }

    memset(out_env, 0, sizeof(*out_env));

    char num_buf[32];
    int rc;

    /* 1. Frame rate cap */
    (void)snprintf(num_buf, sizeof(num_buf), "%u", prof->fps_cap);
    rc = append_env(out_env, "DXVK_FRAME_RATE", num_buf);
    if (rc != KIRA_GPROF_OK) {
        return rc;
    }

    /* 2. Fullscreen FSR */
    if (prof->fsr_mode == KIRA_GPROF_FSR_OFF) {
        rc = append_env(out_env, "WINE_FULLSCREEN_FSR", "0");
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
    } else {
        rc = append_env(out_env, "WINE_FULLSCREEN_FSR", "1");
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
        rc = append_env(out_env, "WINE_FULLSCREEN_FSR_MODE",
                        kira_gprof_fsr_mode_str(prof->fsr_mode));
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
        (void)snprintf(num_buf, sizeof(num_buf), "%u",
                       (unsigned int)prof->fsr_sharpness);
        rc = append_env(out_env, "WINE_FULLSCREEN_FSR_STRENGTH", num_buf);
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
    }

    /* 3. MangoHud */
    if (prof->mangohud_level == KIRA_GPROF_MANGOHUD_OFF) {
        rc = append_env(out_env, "MANGOHUD", "0");
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
    } else {
        rc = append_env(out_env, "MANGOHUD", "1");
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
        rc = append_env(out_env, "MANGOHUD_CONFIG",
                        mangohud_config_for_level(prof->mangohud_level));
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
    }

    /* 4. Proton channel, VSync / WSI, and gamepad preset */
    rc = append_env(out_env, "KIRA_PROTON_CHANNEL",
                    kira_gprof_proton_channel_str(prof->proton_channel));
    if (rc != KIRA_GPROF_OK) {
        return rc;
    }

    rc = append_env(out_env, "KIRA_VSYNC_MODE",
                    kira_gprof_vsync_str(prof->vsync));
    if (rc != KIRA_GPROF_OK) {
        return rc;
    }

    rc = append_env(out_env, "MESA_VK_WSI_PRESENT_MODE",
                    wsi_present_mode_for_vsync(prof->vsync));
    if (rc != KIRA_GPROF_OK) {
        return rc;
    }

    rc = append_env(out_env, "KIRA_GAMEPAD_PRESET",
                    kira_gprof_gamepad_preset_str(prof->gamepad_preset));
    if (rc != KIRA_GPROF_OK) {
        return rc;
    }

    /* 5. Optional runtime flags */
    if ((prof->flags & KIRA_GPROF_FLAG_GAMEMODE) != 0U) {
        rc = append_env(out_env, "KIRA_GAMEMODE", "1");
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
    }
    if ((prof->flags & KIRA_GPROF_FLAG_HDR) != 0U) {
        rc = append_env(out_env, "DXVK_HDR", "1");
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
    }
    if ((prof->flags & KIRA_GPROF_FLAG_DISABLE_ESYNC) != 0U) {
        rc = append_env(out_env, "PROTON_NO_ESYNC", "1");
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
    }
    if ((prof->flags & KIRA_GPROF_FLAG_DISABLE_FSYNC) != 0U) {
        rc = append_env(out_env, "PROTON_NO_FSYNC", "1");
        if (rc != KIRA_GPROF_OK) {
            return rc;
        }
    }

    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_env_get
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_gprof_env_get(const kira_gprof_env_list_t *env,
                               const char *key) {
    if (env == NULL || key == NULL || key[0] == '\0') {
        return NULL;
    }
    size_t limit = (env->count <= KIRA_GPROF_MAX_ENV_VARS)
                       ? env->count
                       : KIRA_GPROF_MAX_ENV_VARS;
    size_t key_len = strlen(key);
    for (size_t i = 0U; i < limit; i++) {
        size_t klen = bounded_strlen(env->vars[i].key, KIRA_GPROF_ENV_KEY_MAX);
        if (klen == key_len && memcmp(env->vars[i].key, key, klen) == 0) {
            return env->vars[i].value;
        }
    }
    return NULL;
}

/*
 * Contract: format_env_joined
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
static int format_env_joined(const kira_gprof_env_list_t *env,
                             char sep,
                             bool trailing_sep,
                             char *out_buf,
                             size_t buf_size) {
    if (env == NULL || out_buf == NULL || buf_size == 0U) {
        return KIRA_GPROF_ERR_ARGS;
    }
    if (env->count > KIRA_GPROF_MAX_ENV_VARS) {
        out_buf[0] = '\0';
        return KIRA_GPROF_ERR_INVALID;
    }

    size_t pos = 0U;
    out_buf[0] = '\0';

    for (size_t i = 0U; i < env->count; i++) {
        size_t klen = bounded_strlen(env->vars[i].key, KIRA_GPROF_ENV_KEY_MAX);
        size_t vlen = bounded_strlen(env->vars[i].value, KIRA_GPROF_ENV_VAL_MAX);
        bool need_sep = trailing_sep || (i + 1U < env->count);
        size_t needed = klen + 1U + vlen + (need_sep ? 1U : 0U);

        if (needed >= buf_size - pos) {
            out_buf[pos] = '\0';
            return KIRA_GPROF_ERR_BUFSIZE;
        }

        memcpy(out_buf + pos, env->vars[i].key, klen);
        pos += klen;
        out_buf[pos++] = '=';
        memcpy(out_buf + pos, env->vars[i].value, vlen);
        pos += vlen;
        if (need_sep) {
            out_buf[pos++] = sep;
        }
    }

    out_buf[pos] = '\0';
    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_format_env_lines
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_gprof_format_env_lines(const kira_gprof_env_list_t *env,
                                char *out_buf,
                                size_t buf_size) {
    return format_env_joined(env, '\n', true, out_buf, buf_size);
}

int kira_gprof_format_env_inline(const kira_gprof_env_list_t *env,
                                 char *out_buf,
                                 size_t buf_size) {
    return format_env_joined(env, ' ', false, out_buf, buf_size);
}

/*
 * Contract: kira_gprof_format_summary
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_gprof_format_summary(const kira_gprof_match_result_t *result,
                              char *out_buf,
                              size_t buf_size) {
    if (result == NULL || out_buf == NULL || buf_size == 0U) {
        return KIRA_GPROF_ERR_ARGS;
    }

    const kira_gprof_profile_t *p = &result->profile;
    size_t name_len = bounded_strlen(p->name, KIRA_GPROF_NAME_MAX);
    size_t exe_len = bounded_strlen(p->exe_basename, KIRA_GPROF_EXE_MAX);
    int written = snprintf(
        out_buf, buf_size,
        "[%s] %.*s (appid=%u exe=%.*s) fps=%u fsr=%s hud=%s proton=%s vsync=%s pad=%s",
        kira_gprof_match_source_str(result->source),
        (int)(name_len > 0U ? name_len : 7U),
        name_len > 0U ? p->name : "Unnamed",
        p->steam_appid,
        (int)(exe_len > 0U ? exe_len : 1U),
        exe_len > 0U ? p->exe_basename : "-",
        p->fps_cap,
        kira_gprof_fsr_mode_str(p->fsr_mode),
        kira_gprof_mangohud_str(p->mangohud_level),
        kira_gprof_proton_channel_str(p->proton_channel),
        kira_gprof_vsync_str(p->vsync),
        kira_gprof_gamepad_preset_str(p->gamepad_preset));

    if (written < 0 || (size_t)written >= buf_size) {
        out_buf[buf_size - 1U] = '\0';
        return KIRA_GPROF_ERR_BUFSIZE;
    }
    return KIRA_GPROF_OK;
}

/*
 * Contract: kira_gprof_fsr_mode_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_gprof_fsr_mode_str(kira_gprof_fsr_mode_t mode) {
    switch (mode) {
        case KIRA_GPROF_FSR_OFF:         return "off";
        case KIRA_GPROF_FSR_QUALITY:     return "quality";
        case KIRA_GPROF_FSR_BALANCED:    return "balanced";
        case KIRA_GPROF_FSR_PERFORMANCE: return "performance";
        default:                         return "unknown";
    }
}

const char *kira_gprof_mangohud_str(kira_gprof_mangohud_t level) {
    switch (level) {
        case KIRA_GPROF_MANGOHUD_OFF:        return "off";
        case KIRA_GPROF_MANGOHUD_FPS_ONLY:   return "fps_only";
        case KIRA_GPROF_MANGOHUD_HORIZONTAL: return "horizontal";
        case KIRA_GPROF_MANGOHUD_EXTENDED:   return "extended";
        case KIRA_GPROF_MANGOHUD_FULL:       return "full";
        default:                             return "unknown";
    }
}

/*
 * Contract: kira_gprof_proton_channel_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_gprof_proton_channel_str(kira_gprof_proton_channel_t channel) {
    switch (channel) {
        case KIRA_GPROF_PROTON_STABLE:       return "stable";
        case KIRA_GPROF_PROTON_EXPERIMENTAL: return "experimental";
        case KIRA_GPROF_PROTON_GE:           return "ge";
        case KIRA_GPROF_PROTON_HOTFIX:       return "hotfix";
        case KIRA_GPROF_PROTON_NATIVE:       return "native";
        default:                             return "unknown";
    }
}

const char *kira_gprof_vsync_str(kira_gprof_vsync_t vsync) {
    switch (vsync) {
        case KIRA_GPROF_VSYNC_OFF:      return "off";
        case KIRA_GPROF_VSYNC_ON:       return "on";
        case KIRA_GPROF_VSYNC_ADAPTIVE: return "adaptive";
        case KIRA_GPROF_VSYNC_MAILBOX:  return "mailbox";
        default:                        return "unknown";
    }
}

/*
 * Contract: kira_gprof_gamepad_preset_str
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
const char *kira_gprof_gamepad_preset_str(kira_gprof_gamepad_preset_t preset) {
    switch (preset) {
        case KIRA_GPROF_PAD_DEFAULT:   return "default";
        case KIRA_GPROF_PAD_XBOX:      return "xbox";
        case KIRA_GPROF_PAD_DUALSENSE: return "dualsense";
        case KIRA_GPROF_PAD_NINTENDO:  return "nintendo";
        case KIRA_GPROF_PAD_FPS_GYRO:  return "fps_gyro";
        case KIRA_GPROF_PAD_FIGHTING:  return "fighting";
        case KIRA_GPROF_PAD_KB_MOUSE:  return "kb_mouse";
        default:                       return "unknown";
    }
}

/*
 * Contract: kira_gprof_match_source_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_gprof_match_source_str(kira_gprof_match_source_t source) {
    switch (source) {
        case KIRA_GPROF_MATCH_DEFAULT: return "default";
        case KIRA_GPROF_MATCH_EXE:     return "exe";
        case KIRA_GPROF_MATCH_APPID:   return "appid";
        default:                       return "unknown";
    }
}

const char *kira_gprof_strerror(int err) {
    switch (err) {
        case KIRA_GPROF_OK:            return "ok";
        case KIRA_GPROF_ERR_ARGS:      return "invalid arguments";
        case KIRA_GPROF_ERR_FULL:      return "profile store full";
        case KIRA_GPROF_ERR_NOT_FOUND: return "profile not found";
        case KIRA_GPROF_ERR_INVALID:   return "invalid profile configuration";
        case KIRA_GPROF_ERR_CONFLICT:  return "profile key conflict";
        case KIRA_GPROF_ERR_BUFSIZE:   return "output buffer too small";
        default:                       return "unknown error";
    }
}
