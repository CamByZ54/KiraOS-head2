#ifndef KIRA_GPROF_H
#define KIRA_GPROF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.9.0 Per-Game Proton/FSR/Controller Profile Matcher
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Fixed-capacity per-game profile store (zero heap allocations) keyed by
 *     Steam AppID and/or case-insensitive executable basename
 *   - Cross-platform path basename extraction (Unix '/' and Windows '\')
 *   - Deterministic resolution order: Steam AppID -> Exe Basename -> Default
 *   - Per-game graphics, runtime, HUD, and controller settings:
 *     FPS cap, FSR mode (OFF/QUALITY/BALANCED/PERFORMANCE) & sharpness,
 *     MangoHud level, Proton channel, VSync mode, gamepad preset, and flags
 *   - Environment-variable export (DXVK_FRAME_RATE, WINE_FULLSCREEN_FSR,
 *     MANGOHUD, plus companion runtime/WSI/controller variables) and
 *     shell/newline formatters
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_GPROF_OK             0
#define KIRA_GPROF_ERR_ARGS      -1
#define KIRA_GPROF_ERR_FULL      -2
#define KIRA_GPROF_ERR_NOT_FOUND -3
#define KIRA_GPROF_ERR_INVALID   -4
#define KIRA_GPROF_ERR_CONFLICT  -5
#define KIRA_GPROF_ERR_BUFSIZE   -6

/* Static capacity limits (zero heap allocations) */
#define KIRA_GPROF_MAX_PROFILES   128U
#define KIRA_GPROF_NAME_MAX        64U
#define KIRA_GPROF_EXE_MAX         64U
#define KIRA_GPROF_MAX_ENV_VARS    16U
#define KIRA_GPROF_ENV_KEY_MAX     48U
#define KIRA_GPROF_ENV_VAL_MAX     96U
#define KIRA_GPROF_FSR_SHARP_MAX    5U

/* Optional per-game runtime flags */
#define KIRA_GPROF_FLAG_NONE           0x00000000U
#define KIRA_GPROF_FLAG_GAMEMODE       0x00000001U
#define KIRA_GPROF_FLAG_HDR            0x00000002U
#define KIRA_GPROF_FLAG_DISABLE_ESYNC  0x00000004U
#define KIRA_GPROF_FLAG_DISABLE_FSYNC  0x00000008U

/* AMD FidelityFX Super Resolution (FSR) fullscreen upscaling mode */
typedef enum {
    KIRA_GPROF_FSR_OFF         = 0,
    KIRA_GPROF_FSR_QUALITY     = 1,
    KIRA_GPROF_FSR_BALANCED    = 2,
    KIRA_GPROF_FSR_PERFORMANCE = 3
} kira_gprof_fsr_mode_t;

/* MangoHud overlay verbosity level */
typedef enum {
    KIRA_GPROF_MANGOHUD_OFF        = 0,
    KIRA_GPROF_MANGOHUD_FPS_ONLY   = 1,
    KIRA_GPROF_MANGOHUD_HORIZONTAL = 2,
    KIRA_GPROF_MANGOHUD_EXTENDED   = 3,
    KIRA_GPROF_MANGOHUD_FULL       = 4
} kira_gprof_mangohud_t;

/* Proton / compatibility runtime channel */
typedef enum {
    KIRA_GPROF_PROTON_STABLE       = 0,
    KIRA_GPROF_PROTON_EXPERIMENTAL = 1,
    KIRA_GPROF_PROTON_GE           = 2,
    KIRA_GPROF_PROTON_HOTFIX       = 3,
    KIRA_GPROF_PROTON_NATIVE       = 4
} kira_gprof_proton_channel_t;

/* Vertical synchronization / Vulkan WSI present mode */
typedef enum {
    KIRA_GPROF_VSYNC_OFF      = 0,
    KIRA_GPROF_VSYNC_ON       = 1,
    KIRA_GPROF_VSYNC_ADAPTIVE = 2,
    KIRA_GPROF_VSYNC_MAILBOX  = 3
} kira_gprof_vsync_t;

/* Controller / gamepad mapping preset */
typedef enum {
    KIRA_GPROF_PAD_DEFAULT   = 0,
    KIRA_GPROF_PAD_XBOX      = 1,
    KIRA_GPROF_PAD_DUALSENSE = 2,
    KIRA_GPROF_PAD_NINTENDO  = 3,
    KIRA_GPROF_PAD_FPS_GYRO  = 4,
    KIRA_GPROF_PAD_FIGHTING  = 5,
    KIRA_GPROF_PAD_KB_MOUSE  = 6
} kira_gprof_gamepad_preset_t;

/* How a profile match was resolved */
typedef enum {
    KIRA_GPROF_MATCH_DEFAULT = 0,
    KIRA_GPROF_MATCH_EXE     = 1,
    KIRA_GPROF_MATCH_APPID   = 2
} kira_gprof_match_source_t;

/* Per-game profile definition */
typedef struct {
    char                        name[KIRA_GPROF_NAME_MAX];
    uint32_t                    steam_appid;                  /* 0 if unset */
    char                        exe_basename[KIRA_GPROF_EXE_MAX]; /* empty if unset */
    uint32_t                    fps_cap;                      /* 0 = uncapped */
    kira_gprof_fsr_mode_t       fsr_mode;
    uint8_t                     fsr_sharpness;                /* 0..5 (2 = default) */
    kira_gprof_mangohud_t       mangohud_level;
    kira_gprof_proton_channel_t proton_channel;
    kira_gprof_vsync_t          vsync;
    kira_gprof_gamepad_preset_t gamepad_preset;
    uint32_t                    flags;
} kira_gprof_profile_t;

/* Profile store with configurable default fallback */
typedef struct {
    kira_gprof_profile_t profiles[KIRA_GPROF_MAX_PROFILES];
    size_t               count;
    kira_gprof_profile_t default_profile;
} kira_gprof_store_t;

/* Result of matching a game launch against the profile store */
typedef struct {
    kira_gprof_profile_t      profile;
    kira_gprof_match_source_t source;
    int32_t                   profile_index; /* -1 when fallback default matched */
} kira_gprof_match_result_t;

/* Single KEY=VALUE environment variable entry */
typedef struct {
    char key[KIRA_GPROF_ENV_KEY_MAX];
    char value[KIRA_GPROF_ENV_VAL_MAX];
} kira_gprof_env_kv_t;

/* Exported environment variable set for launching a game */
typedef struct {
    kira_gprof_env_kv_t vars[KIRA_GPROF_MAX_ENV_VARS];
    size_t              count;
} kira_gprof_env_list_t;

/* Populate a profile struct with KiraOS default gaming settings */
void kira_gprof_profile_init_default(kira_gprof_profile_t *prof);

/* Initialize an empty profile store with the standard default fallback profile */
void kira_gprof_init(kira_gprof_store_t *store);

/* Replace or retrieve the store's default fallback profile */
int kira_gprof_set_default(kira_gprof_store_t *store,
                           const kira_gprof_profile_t *prof);
int kira_gprof_get_default(const kira_gprof_store_t *store,
                           kira_gprof_profile_t *out_prof);

/*
 * Insert or update a per-game profile.
 * Requires at least one key (steam_appid != 0 or non-empty exe_basename).
 * If exe_basename contains a directory path, its basename is extracted.
 * Returns KIRA_GPROF_ERR_CONFLICT if the update would collide with a second
 * existing profile's key.
 */
int kira_gprof_upsert(kira_gprof_store_t *store,
                      const kira_gprof_profile_t *prof);

/* Remove a stored profile by Steam AppID or executable basename/path */
int kira_gprof_remove_by_appid(kira_gprof_store_t *store, uint32_t steam_appid);
int kira_gprof_remove_by_exe(kira_gprof_store_t *store,
                             const char *exe_path_or_name);

/* Inspect stored profiles */
size_t kira_gprof_count(const kira_gprof_store_t *store);
int kira_gprof_get_at(const kira_gprof_store_t *store,
                      size_t index,
                      kira_gprof_profile_t *out_prof);

/*
 * Resolve the effective profile for a game launch.
 * Resolution priority:
 *   1. Exact Steam AppID match (when steam_appid != 0)
 *   2. Case-insensitive executable basename match (when exe_path_or_name != NULL)
 *   3. Store default fallback profile
 */
int kira_gprof_match(const kira_gprof_store_t *store,
                     uint32_t steam_appid,
                     const char *exe_path_or_name,
                     kira_gprof_match_result_t *out_result);

/*
 * Extract the executable basename from a Unix or Windows path.
 * Strips trailing separators and rejects paths that resolve to empty, ".", or "..".
 */
int kira_gprof_extract_basename(const char *path,
                                char *out_buf,
                                size_t buf_size);

/*
 * Export a profile's runtime environment variables, including:
 *   - DXVK_FRAME_RATE
 *   - WINE_FULLSCREEN_FSR (+ WINE_FULLSCREEN_FSR_MODE, WINE_FULLSCREEN_FSR_STRENGTH)
 *   - MANGOHUD (+ MANGOHUD_CONFIG when enabled)
 *   - KIRA_PROTON_CHANNEL, KIRA_VSYNC_MODE, MESA_VK_WSI_PRESENT_MODE,
 *     KIRA_GAMEPAD_PRESET, and optional flag variables
 */
int kira_gprof_export_env(const kira_gprof_profile_t *prof,
                          kira_gprof_env_list_t *out_env);

/* Look up an exported environment variable by exact key name (NULL if absent) */
const char *kira_gprof_env_get(const kira_gprof_env_list_t *env,
                               const char *key);

/* Format exported environment variables as newline-separated KEY=VALUE lines */
int kira_gprof_format_env_lines(const kira_gprof_env_list_t *env,
                                char *out_buf,
                                size_t buf_size);

/* Format exported environment variables as space-separated KEY=VALUE tokens */
int kira_gprof_format_env_inline(const kira_gprof_env_list_t *env,
                                 char *out_buf,
                                 size_t buf_size);

/* Format a human-readable single-line summary of a match result */
int kira_gprof_format_summary(const kira_gprof_match_result_t *result,
                              char *out_buf,
                              size_t buf_size);

/* Enum and error string helpers */
const char *kira_gprof_fsr_mode_str(kira_gprof_fsr_mode_t mode);
const char *kira_gprof_mangohud_str(kira_gprof_mangohud_t level);
const char *kira_gprof_proton_channel_str(kira_gprof_proton_channel_t channel);
const char *kira_gprof_vsync_str(kira_gprof_vsync_t vsync);
const char *kira_gprof_gamepad_preset_str(kira_gprof_gamepad_preset_t preset);
const char *kira_gprof_match_source_str(kira_gprof_match_source_t source);
const char *kira_gprof_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GPROF_H */
