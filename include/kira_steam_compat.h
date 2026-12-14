#ifndef KIRA_STEAM_COMPAT_H
#define KIRA_STEAM_COMPAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.5.0 Steam AppManifest (.acf) Library Scanner & Proton Launch Resolver
 * Pure C11, self-contained, zero external dependencies.
 *
 * All public symbols use the `kira_steam_` prefix to avoid collisions with
 * `kira_vdf` and `kira_gaming`.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Buffer and parser limits */
#define KIRA_STEAM_MAX_NAME       256U
#define KIRA_STEAM_MAX_PATH       512U
#define KIRA_STEAM_MAX_DEPTH      32U

/* Status / error codes */
#define KIRA_STEAM_OK             0
#define KIRA_STEAM_ERR_ARGS      -1
#define KIRA_STEAM_ERR_SYNTAX    -2
#define KIRA_STEAM_ERR_FORMAT    -3
#define KIRA_STEAM_ERR_IO        -4
#define KIRA_STEAM_ERR_BUFSIZE   -5
#define KIRA_STEAM_ERR_UNSAFE    -6
#define KIRA_STEAM_ERR_NOMEM     -7

/* Steam AppState StateFlags bitmask values (guarded against kira_vdf.h) */
#ifndef KIRA_STEAM_STATE_UNINSTALLED
#define KIRA_STEAM_STATE_UNINSTALLED      0x000001U
#endif
#ifndef KIRA_STEAM_STATE_UPDATE_REQUIRED
#define KIRA_STEAM_STATE_UPDATE_REQUIRED  0x000002U
#endif
#ifndef KIRA_STEAM_STATE_FULLY_INSTALLED
#define KIRA_STEAM_STATE_FULLY_INSTALLED  0x000004U
#endif
#ifndef KIRA_STEAM_STATE_UPDATE_RUNNING
#define KIRA_STEAM_STATE_UPDATE_RUNNING   0x000100U
#endif
#ifndef KIRA_STEAM_STATE_DOWNLOADING
#define KIRA_STEAM_STATE_DOWNLOADING      0x100000U
#endif

/* Explicit compat alias for STATE_FULLY_INSTALLED = 4 */
#define KIRA_STEAM_COMPAT_STATE_FULLY_INSTALLED 4U

/* Parsed Steam game metadata from appmanifest_<appid>.acf */
typedef struct {
    uint32_t appid;
    char     name[KIRA_STEAM_MAX_NAME];
    char     installdir[KIRA_STEAM_MAX_PATH];
    uint32_t state_flags;
    bool     is_fully_installed;
    uint64_t size_on_disk;
    uint64_t last_played;
    char     steamapps_dir[KIRA_STEAM_MAX_PATH];
} kira_steam_game_t;

/*
 * Parse a Steam "AppState" ACF manifest string into `out`.
 * Extracts: appid, name, installdir, StateFlags (setting is_fully_installed
 * when (StateFlags & 4) != 0), SizeOnDisk, and LastPlayed.
 *
 * Returns KIRA_STEAM_OK on success, or a negative KIRA_STEAM_ERR_* code.
 */
/*
 * Contract: kira_steam_parse_acf / kira_steam_parse_acf_file
 *   requires:   acf_text != NULL (or acf_path != NULL) && out != NULL.
 *   ensures:    zero-initializes *out, parses bounded VDF/ACF fields, rejects '..' traversal in
 *               installdir, and opens files with O_NOFOLLOW + kira_huge_alloc (no 4 MiB cap).
 *   terminates: bounded by input length and KIRA_STEAM_MAX_DEPTH.
 *   effects:    mutates *out (parse_acf_file reads filesystem via fd).
 */
int kira_steam_parse_acf(const char *acf_text, kira_steam_game_t *out);

/*
 * Scan `dir_path` for real `appmanifest_*.acf` files and parse up to
 * `max_games` entries into `out` (sorted deterministically by appid).
 * Invalid or unreadable manifest files are skipped without aborting the scan.
 *
 * Returns the number of games parsed (>= 0), or a negative KIRA_STEAM_ERR_*
 * code on invalid arguments or directory open failure.
 */
/*
 * Contract: kira_steam_scan_steamapps / build_launch_cmd / is_fully_installed / shell_escape
 *   requires:   dir_path != NULL && out != NULL (or valid game/paths/dst buffers).
 *   ensures:    validates paths against '..' traversal, scans with O_NOFOLLOW, and escapes
 *               shell metacharacters without buffer overflow.
 *   terminates: bounded by max_games and path lengths.
 *   effects:    reads filesystem on scan_steamapps; mutates *out / out_cmd / dst.
 */
int kira_steam_scan_steamapps(const char *dir_path,
                              kira_steam_game_t *out,
                              size_t max_games);

/*
 * Construct a shell-safe Proton launch command line for `game`:
 *   STEAM_COMPAT_DATA_PATH="<compatdata_root>/<appid>"
 *   STEAM_COMPAT_CLIENT_INSTALL_PATH="<steam_root>"
 *   "<proton_path>/proton" run "<game_install_path>"
 *
 * Rejects control characters, path traversal in installdir, and escapes
 * shell metacharacters inside double quotes.
 *
 * Returns KIRA_STEAM_OK on success, or a negative KIRA_STEAM_ERR_* code.
 */
int kira_steam_build_launch_cmd(const kira_steam_game_t *game,
                                const char *proton_path,
                                const char *compatdata_root,
                                char *out_cmd,
                                size_t cmd_sz);

/*
 * Returns true if `game` is non-NULL and has STATE_FULLY_INSTALLED (bit 4) set.
 */
bool kira_steam_is_fully_installed(const kira_steam_game_t *game);

/*
 * Safely escape `src` for inclusion inside POSIX double quotes ("...").
 * Escapes `"`, `\`, `$`, and `` ` ``, and rejects ASCII control characters.
 *
 * Returns KIRA_STEAM_OK on success, KIRA_STEAM_ERR_UNSAFE on forbidden chars,
 * or KIRA_STEAM_ERR_BUFSIZE if `dst` is too small.
 */
int kira_steam_shell_escape(const char *src, char *dst, size_t dst_sz);

/*
 * Validate a Steam AppID string: must be a non-empty ASCII decimal integer
 * in [1, UINT32_MAX] (rejects AppID 0, whitespace, signs, and non-numeric
 * characters). If `out_appid` is non-NULL, stores the parsed value on success.
 *
 * Returns KIRA_STEAM_OK on success, KIRA_STEAM_ERR_ARGS on NULL `appid_str`,
 * or KIRA_STEAM_ERR_FORMAT on invalid/zero/non-numeric strings.
 */
int kira_steam_compat_validate_appid_str(const char *appid_str,
                                         uint32_t *out_appid);

/*
 * Validate a Steam compatdata/Proton prefix path against traversal (`..`),
 * backslashes, ASCII control chars (< 0x20), DEL/non-ASCII (>= 0x7F),
 * and oversized length (>= KIRA_STEAM_MAX_PATH).
 *
 * Returns KIRA_STEAM_OK on success, KIRA_STEAM_ERR_ARGS on NULL/empty,
 * KIRA_STEAM_ERR_UNSAFE on traversal or forbidden chars, or
 * KIRA_STEAM_ERR_BUFSIZE if the path exceeds KIRA_STEAM_MAX_PATH - 1.
 */
/*
 * Contract: kira_steam_compat_validate_prefix_path / apply_prefix_hardening / prefix_hardened_ok
 *   requires:   prefix_path != NULL && prefix_path[0] != '\0'.
 *   ensures:    rejects '..' traversal, control chars, shell metacharacters, and symlinks;
 *               applies/verifies hardened 0700 prefix layout.
 *   terminates: bounded by KIRA_STEAM_MAX_PATH.
 *   effects:    validate/hardened_ok inspect path/stat; apply_prefix_hardening creates dirs/sentinel.
 */
int kira_steam_compat_validate_prefix_path(const char *prefix_path);

/*
 * Verify that a Steam compatdata / Proton / Wine prefix directory at
 * `prefix_path` is hardened:
 *   - `prefix_path` passes prefix path validation (no `..` or control chars)
 *   - `prefix_path` is a real directory (not a symlink) with exact mode 0700
 *   - Neither `<prefix_path>/dosdevices/z:` (or `Z:`) nor
 *     `<prefix_path>/pfx/dosdevices/z:` (or `Z:`) exists (no host root exposure)
 *   - Intermediate `pfx` / `dosdevices` entries, if present, are not symlinks
 *
 * Returns true if hardened, false otherwise.
 */
bool kira_steam_compat_prefix_hardened_ok(const char *prefix_path);

/* Default EEVDF gaming scheduler slice (2 ms) */
#define KIRA_STEAM_EEVDF_SLICE_NS 2000000ULL

/* Anticheat classification for Steam Play / Proton compatibility resolution */
typedef enum {
    KIRA_AC_NONE = 0,
    KIRA_AC_EAC = 1,
    KIRA_AC_BATTLEYE = 2,
    KIRA_AC_KERNEL_ONLY = 3
} kira_anticheat_t;

/* Resolved Proton launchability, ntsync, and EEVDF scheduling verdict */
typedef struct {
    int      launchable;
    int      needs_ntsync;
    uint64_t eevdf_slice_ns;
    char     runtime_note[64];
} kira_compat_verdict_t;

/*
 * Resolve Steam Play / Proton compatibility verdict for an anticheat profile.
 *   - KIRA_AC_KERNEL_ONLY: always sets launchable = 0 (honest fail; kernel-only
 *     Windows anticheat is never claimed to work on Linux).
 *   - KIRA_AC_EAC / KIRA_AC_BATTLEYE: launchable = (has_linux_ac_so != 0).
 *   - KIRA_AC_NONE: launchable = 1.
 * Sets eevdf_slice_ns = 2000000ULL and needs_ntsync = (has_ntsync != 0).
 *
 * Returns KIRA_STEAM_OK on success, or KIRA_STEAM_ERR_ARGS on NULL `out` or
 * unrecognized `ac` enum value.
 */
int kira_steam_resolve_compat_verdict(kira_anticheat_t ac,
                                      int has_linux_ac_so,
                                      int has_ntsync,
                                      kira_compat_verdict_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_STEAM_COMPAT_H */
