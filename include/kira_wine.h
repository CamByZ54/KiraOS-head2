#ifndef KIRA_WINE_H
#define KIRA_WINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================== */
/* Constants & Limits                                                         */
/* ========================================================================== */

#define KIRA_WINE_VERSION_STR      "2.1.0"
#define KIRA_WINE_META_FILENAME    "kira_prefix.meta"
#define KIRA_WINE_PATH_MAX         512U
#define KIRA_WINE_DLL_NAME_MAX     64U
#define KIRA_WINE_MAX_DLL_RULES    64U
#define KIRA_WINE_DLL_OVERRIDE_MAX 2048U
#define KIRA_WINE_STR_MAX          256U

/* Bitmask flags for missing components in kira_wine_health_t */
#define KIRA_WINE_MISS_ROOT        (1U << 0)
#define KIRA_WINE_MISS_DRIVE_C     (1U << 1)
#define KIRA_WINE_MISS_SYSTEM32    (1U << 2)
#define KIRA_WINE_MISS_USER_DIR    (1U << 3)
#define KIRA_WINE_MISS_DOSDEVICES  (1U << 4)
#define KIRA_WINE_MISS_META        (1U << 5)

/* ========================================================================== */
/* Enumerations                                                               */
/* ========================================================================== */

typedef enum {
    KIRA_WINE_OK                   =  0,
    KIRA_WINE_ERR_INVALID_ARG      = -1,
    KIRA_WINE_ERR_PATH_TOO_LONG    = -2,
    KIRA_WINE_ERR_IO               = -3,
    KIRA_WINE_ERR_PREFIX_INVALID   = -4,
    KIRA_WINE_ERR_PARSE            = -5,
    KIRA_WINE_ERR_BUFFER_TOO_SMALL = -6,
    KIRA_WINE_ERR_TOO_MANY_RULES   = -7
} kira_wine_status_t;

typedef enum {
    KIRA_WINE_ARCH_WIN64 = 0,
    KIRA_WINE_ARCH_WIN32 = 1
} kira_wine_arch_t;

typedef enum {
    KIRA_WINE_DLL_DISABLED       = 0, /* d   */
    KIRA_WINE_DLL_NATIVE         = 1, /* n   */
    KIRA_WINE_DLL_BUILTIN        = 2, /* b   */
    KIRA_WINE_DLL_NATIVE_BUILTIN = 3, /* n,b */
    KIRA_WINE_DLL_BUILTIN_NATIVE = 4  /* b,n */
} kira_wine_dll_mode_t;

typedef enum {
    KIRA_WINE_SYNC_AUTO   = 0,
    KIRA_WINE_SYNC_NTSYNC = 1,
    KIRA_WINE_SYNC_FSYNC  = 2,
    KIRA_WINE_SYNC_ESYNC  = 3,
    KIRA_WINE_SYNC_NONE   = 4
} kira_wine_sync_mode_t;

/* ========================================================================== */
/* Data Structures                                                            */
/* ========================================================================== */

typedef struct {
    char             prefix_root[KIRA_WINE_PATH_MAX];
    char             drive_c_path[KIRA_WINE_PATH_MAX];
    char             system32_path[KIRA_WINE_PATH_MAX];
    char             user_dir_path[KIRA_WINE_PATH_MAX];
    char             dosdevices_path[KIRA_WINE_PATH_MAX];
    char             meta_path[KIRA_WINE_PATH_MAX];
    kira_wine_arch_t arch;
    int64_t          created_at;
    bool             initialized;
} kira_wine_prefix_t;

typedef struct {
    bool     ready;
    bool     has_root;
    bool     has_drive_c;
    bool     has_system32;
    bool     has_user_dir;
    bool     has_dosdevices;
    bool     has_meta;
    bool     has_c_drive_link;
    uint32_t missing_mask;
    char     summary[KIRA_WINE_STR_MAX];
} kira_wine_health_t;

typedef struct {
    char                 dll_name[KIRA_WINE_DLL_NAME_MAX];
    kira_wine_dll_mode_t mode;
} kira_wine_dll_rule_t;

typedef struct {
    char                  prefix_root[KIRA_WINE_PATH_MAX];
    kira_wine_arch_t      arch;
    bool                  enable_nvapi;
    bool                  emit_nvapi;
    char                  dxvk_hud[KIRA_WINE_STR_MAX];
    char                  vkd3d_config[KIRA_WINE_STR_MAX];
    kira_wine_dll_rule_t  dll_rules[KIRA_WINE_MAX_DLL_RULES];
    size_t                dll_rule_count;
    bool                  enable_esync;
    bool                  enable_fsync;
    kira_wine_sync_mode_t sync_mode;
} kira_wine_config_t;

/* ========================================================================== */
/* Public API (all symbols prefixed with kira_wine_)                          */
/* ========================================================================== */

/**
 * Initialize a real Wine/Proton prefix layout on disk at `prefix_root`:
 *   - drive_c/windows/system32
 *   - drive_c/users/kira
 *   - dosdevices (with c: -> ../drive_c symlink)
 *   - kira_prefix.meta
 * Populates `out` if non-NULL.
 */
kira_wine_status_t kira_wine_prefix_init(const char *prefix_root,
                                         kira_wine_prefix_t *out);

/**
 * Validate an existing Wine/Proton prefix directory structure and metadata.
 * Always populates `health` (when non-NULL).
 * Returns KIRA_WINE_OK if ready, KIRA_WINE_ERR_PREFIX_INVALID if incomplete,
 * or KIRA_WINE_ERR_INVALID_ARG / KIRA_WINE_ERR_PATH_TOO_LONG on bad inputs.
 */
kira_wine_status_t kira_wine_prefix_validate(const char *prefix_root,
                                             kira_wine_health_t *health);

/**
 * Parse a WINEDLLOVERRIDES string (e.g. "d3d11=n,b;dxgi=n;mscoree=d") into
 * `rules[0..max_rules-1]`. Also supports comma-separated DLL names on the left
 * side (e.g. "d3d10,d3d11=n,b") and full mode names ("native", "builtin",
 * "disabled").
 *
 * Returns the number of parsed rules (>= 0), or a negative kira_wine_status_t.
 */
int kira_wine_dll_parse(const char *override_str,
                        kira_wine_dll_rule_t *rules,
                        size_t max_rules);

/**
 * Serialize `rules[0..rule_count-1]` into a canonical WINEDLLOVERRIDES string
 * (e.g. "d3d11=n,b;dxgi=n;mscoree=d").
 *
 * Returns the number of characters written (excluding NUL), or a negative
 * kira_wine_status_t on error.
 */
int kira_wine_dll_format(const kira_wine_dll_rule_t *rules,
                         size_t rule_count,
                         char *out_buf,
                         size_t buf_sz);

/**
 * Validate an environment variable token (e.g. WINEPREFIX, DXVK_HUD,
 * VKD3D_CONFIG), rejecting NULL/empty strings, ASCII control characters
 * (including '\n' and '\r'), and unsafe shell metacharacters (';', '|', '&',
 * '$', '`', etc.).
 */
bool kira_wine_validate_env_token(const char *val);

/**
 * Validate a Wine/Proton prefix path for strict containment:
 *   - Must be an absolute path strictly under "/home/", "/var/", or "/tmp/"
 *   - Rejects root "/", base directories without a subpath, "..", control
 *     characters, shell metacharacters, and paths >= KIRA_WINE_PATH_MAX.
 *
 * Returns KIRA_WINE_OK (0) if valid, or a negative kira_wine_status_t on error.
 */
int kira_wine_validate_prefix_path(const char *prefix);

/**
 * Validate a WINEDLLOVERRIDES specification string (e.g. "d3d11=n,b;dxgi=n;mscoree=d"):
 *   - Allows only [A-Za-z0-9_.,=;-]
 *   - Rejects NULL, empty, overlong (>= KIRA_WINE_DLL_OVERRIDE_MAX), and
 *     injection characters
 *   - Validates each semicolon-separated entry has valid DLL name(s) and mode
 *     (n, b, d, n,b, b,n, or full native/builtin/disabled equivalents).
 *
 * Returns KIRA_WINE_OK (0) if valid, or a negative kira_wine_status_t on error.
 */
int kira_wine_validate_dll_override(const char *override_spec);

/**
 * Probe whether the Linux 6.14+ ntsync character device is available.
 * Opens `dev_path ? dev_path : "/dev/ntsync"` with O_RDONLY | O_NOFOLLOW |
 * O_CLOEXEC and verifies via fstat() that it is a character device (S_ISCHR).
 */
bool kira_wine_probe_ntsync(const char *dev_path);

/**
 * Build newline-delimited KEY=VALUE environment lines for launching Windows
 * .exe / AAA games under Wine/Proton (WINEPREFIX, PROTON_ENABLE_NVAPI,
 * DXVK_HUD, VKD3D_CONFIG, WINEDLLOVERRIDES, WINENTSYNC / WINEESYNC / WINEFSYNC).
 *
 * Returns the number of characters written (excluding NUL), or a negative
 * kira_wine_status_t on error.
 */
int kira_wine_build_env(const kira_wine_config_t *cfg,
                        char *out_buf,
                        size_t buf_sz);

/**
 * Populate a kira_wine_config_t with recommended AAA gaming defaults for
 * KiraOS v2.1.0 (DXVK/VKD3D, NVAPI, AUTO ntsync/fsync/esync negotiation,
 * standard D3D overrides).
 */
kira_wine_status_t kira_wine_config_init_defaults(kira_wine_config_t *cfg,
                                                  const char *prefix_root);

/**
 * Human-readable string for a kira_wine_status_t code.
 */
const char *kira_wine_status_str(kira_wine_status_t status);

/**
 * Canonical short code ("n", "b", "n,b", "b,n", "d") for a DLL override mode.
 */
const char *kira_wine_dll_mode_str(kira_wine_dll_mode_t mode);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WINE_H */
