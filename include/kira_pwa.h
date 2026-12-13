#ifndef KIRA_PWA_H
#define KIRA_PWA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_PWA_NAME_MAX        128U
#define KIRA_PWA_SHORT_NAME_MAX   64U
#define KIRA_PWA_URL_MAX         512U
#define KIRA_PWA_COLOR_MAX        32U
#define KIRA_PWA_CMD_MAX        1024U
#define KIRA_PWA_PROFILE_ID_MAX   64U
#define KIRA_PWA_ARGV_MAX         24U
#define KIRA_PWA_ARG_BUF_MAX    2048U
#define KIRA_PWA_MAX_FILE_SIZE  (256U * 1024U)
#define KIRA_PWA_MAX_DEPTH        32U
#define KIRA_PWA_DEFAULT_PROFILES "/var/lib/kira/pwa/profiles"

typedef enum {
    KIRA_PWA_DISPLAY_BROWSER = 0,
    KIRA_PWA_DISPLAY_MINIMAL_UI,
    KIRA_PWA_DISPLAY_STANDALONE,
    KIRA_PWA_DISPLAY_FULLSCREEN
} kira_pwa_display_t;

typedef enum {
    KIRA_PWA_OK                   =  0,
    KIRA_PWA_ERR_INVALID_ARG      = -1,
    KIRA_PWA_ERR_MALFORMED_JSON   = -2,
    KIRA_PWA_ERR_OVERFLOW         = -3,
    KIRA_PWA_ERR_IO               = -4,
    KIRA_PWA_ERR_INVALID_MANIFEST = -5,
    KIRA_PWA_ERR_UNSAFE_VALUE     = -6
} kira_pwa_err_t;

typedef struct {
    char               name[KIRA_PWA_NAME_MAX];
    char               short_name[KIRA_PWA_SHORT_NAME_MAX];
    char               start_url[KIRA_PWA_URL_MAX];
    char               scope[KIRA_PWA_URL_MAX];
    kira_pwa_display_t display;
    char               theme_color[KIRA_PWA_COLOR_MAX];
    bool               has_name;
    bool               has_short_name;
    bool               has_start_url;
    bool               has_scope;
    bool               has_display;
    bool               has_theme_color;
} kira_pwa_manifest_t;

typedef struct {
    const char *browser_bin;     /* Optional: defaults to "/usr/bin/chromium" */
    const char *profile_dir;     /* Optional: explicit isolated --user-data-dir path */
    const char *origin_url;      /* Optional: base origin for relative start_url/scope */
    bool        no_first_run;    /* Append --no-first-run --no-default-browser-check */
    bool        isolate_class;   /* Append --class=kira-pwa-<slug> for compositor isolation */
    const char *profile_root;    /* Optional: sandboxed PWA root (default "/var/lib/kira/pwa/profiles") */
    const char *profile_id;      /* Optional: explicit app/profile ID joined under profile_root */
    bool        lockdown_jitless;/* Optional: emit KiraLockdownWeb JITless/Wasm-off flags */
    bool        disable_gpu;     /* Optional: emit --disable-gpu (and gate MDWE when lockdown_jitless) */
} kira_pwa_launch_opts_t;

typedef struct {
    char  *argv[KIRA_PWA_ARGV_MAX]; /* NULL-terminated execve()-ready argv array */
    size_t argc;                    /* Number of arguments (excluding trailing NULL) */
    char   storage[KIRA_PWA_ARG_BUF_MAX];
    size_t storage_used;
} kira_pwa_argv_t;

/* Resets a manifest struct to safe defaults (display = KIRA_PWA_DISPLAY_BROWSER). */
void kira_pwa_manifest_init(kira_pwa_manifest_t *out);

/* Parses and validates a W3C manifest.webmanifest JSON buffer in memory. */
int kira_pwa_parse_json(const char *json, size_t json_len, kira_pwa_manifest_t *out);

/* Loads and parses a W3C manifest.webmanifest file from disk (bounded by KIRA_PWA_MAX_FILE_SIZE). */
int kira_pwa_parse_file(const char *path, kira_pwa_manifest_t *out);

/* Converts display enum to canonical W3C string ("standalone", "fullscreen", "minimal-ui", "browser"). */
const char *kira_pwa_display_to_string(kira_pwa_display_t display);

/* Parses a W3C display mode string into kira_pwa_display_t. */
int kira_pwa_parse_display(const char *str, kira_pwa_display_t *out);

/*
 * Strictly validates an absolute PWA start_url / scope URL.
 * Allows only https://, http://localhost, http://127.0.0.1, or http://[::1].
 * Rejects javascript:, file://, data:, chrome://, ".." path segments, whitespace,
 * shell metacharacters, CR/LF, and control/non-ASCII chars.
 */
int kira_pwa_validate_url(const char *url);

/*
 * Strictly validates a Chromium --app=<url> launch target URL.
 * Allows only https:// (and http://127.0.0.1 / http://localhost / http://[::1]
 * for local development). Rejects file://, javascript:, data:, chrome://,
 * whitespace, control/non-ASCII chars, shell metacharacters, ".." path segments,
 * and "--" flag-injection prefixes.
 */
int kira_pwa_validate_app_url(const char *url);

/*
 * Verifies that absolute start_url and scope share the same origin (scheme, host, port)
 * and that start_url's path is contained within scope's path prefix.
 */
bool kira_pwa_validate_scope_match(const char *start_url, const char *scope);

/*
 * Strictly validates a manifest theme_color value (#RGB, #RGBA, #RRGGBB, or #RRGGBBAA),
 * blocking flag injection and shell/control metacharacters.
 */
bool kira_pwa_validate_theme_color(const char *color);

/*
 * Strictly validates a PWA app/profile ID for sandboxed --user-data-dir containment.
 * Strictly allows [a-zA-Z0-9_-]{1,64} (with no leading "-"), rejecting empty strings,
 * ".", "..", "/", "\", spaces, punctuation, shell metacharacters, and control/non-ASCII chars.
 */
int kira_pwa_validate_profile_id(const char *id);

/*
 * Resolves a contained --user-data-dir path as "<profile_root>/<profile_id>".
 * Uses "/var/lib/kira/pwa/profiles" when profile_root is NULL or empty.
 */
int kira_pwa_resolve_profile_dir(const char *profile_root,
                                 const char *profile_id,
                                 char *out_dir,
                                 size_t out_cap);

/*
 * Builds an execve()-ready, NULL-terminated Chromium argv array with no shell interpolation.
 * Includes --app=<url>, --user-data-dir=<isolated_dir>, --no-first-run, and --disable-default-apps.
 */
int kira_pwa_build_argv(const kira_pwa_manifest_t *manifest,
                        const kira_pwa_launch_opts_t *opts,
                        kira_pwa_argv_t *out_argv);

/* Formats a shell-safe, isolated app-mode browser launch command for the parsed PWA manifest. */
int kira_pwa_format_launch_cmd(const kira_pwa_manifest_t *manifest,
                               const kira_pwa_launch_opts_t *opts,
                               char *out_cmd,
                               size_t out_cap);

/*
 * Builds a hardened Chromium PWA launch command string:
 *   chromium --app=<https_url> --user-data-dir=<profile_dir> --no-first-run --disable-background-networking
 * Strictly requires https_url starting with "https://" (rejecting http://, file://,
 * javascript:, data:, whitespace, quotes, and shell metacharacters) and profile_dir
 * starting with "/" with no ".." and no whitespace/shell metacharacters.
 * Returns 0 on success, -1 on invalid input or buffer overflow.
 */
int kira_pwa_build_chromium_cmd(const char *https_url,
                                const char *profile_dir,
                                char *out_buf,
                                size_t out_cap);

/* Returns a human-readable error message for a kira_pwa_err_t code. */
const char *kira_pwa_strerror(int err);

/* Wave 21 L6: Lacros-Free PWA fscrypt v2 Per-Profile Locking */
typedef struct {
    bool     fs_supports_fscrypt_v2;
    bool     fallback_warn;
    bool     lacros_disabled;
    bool     crosvm_disabled;
    uint64_t fs_magic;
    char     fs_name[16];
} kira_pwa_fscrypt_status_t;

typedef struct {
    bool cgroup_kill_first;
    bool evict_fscrypt_v2_key;
    bool require_populated_zero;
} kira_pwa_lock_plan_t;

int kira_pwa_probe_fscrypt_v2(const char *profile_dir, kira_pwa_fscrypt_status_t *out);
int kira_pwa_build_lock_plan(bool fscrypt_active, kira_pwa_lock_plan_t *out);
int kira_pwa_w28_selftest(void);

/*
 * Validates that start_url (and optional scope) use a permitted secure context
 * (https://, http://localhost, or http://127.0.0.1), contain no credentials
 * ('@') or path-traversal ("..") segments, and keep start_url confined to
 * scope's origin and path boundary.
 */
int kira_pwa_validate_origin_scope(const char *start_url, const char *scope);

/* Self-test for PWA origin and scope isolation validation. Returns 0 on pass. */
int kira_pwa_origin_selftest(void);

#endif /* KIRA_PWA_H */
