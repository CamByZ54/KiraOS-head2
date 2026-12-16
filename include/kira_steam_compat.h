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
#define KIRA_STEAM_MAX_ACF_BYTES  ((size_t)64U * 1024U * 1024U)

/* Structured execve launch descriptor limits */
#define KIRA_STEAM_ENV_MAX        (KIRA_STEAM_MAX_PATH + 64U)
#define KIRA_STEAM_TARGET_MAX     (KIRA_STEAM_MAX_PATH * 2U)
#define KIRA_STEAM_ARGV_COUNT     4U
#define KIRA_STEAM_ENVP_COUNT     3U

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
 * Structured, shell-free Proton launch descriptor with openat2(RESOLVE_NO_SYMLINKS)
 * FD-pinned targets and execve-ready argv/envp arrays.
 */
typedef struct {
    int         proton_dir_fd;
    int         proton_bin_fd;
    int         compatdata_fd;
    int         game_dir_fd;
    char        proton_bin[KIRA_STEAM_MAX_PATH + 16U];
    char        game_target[KIRA_STEAM_TARGET_MAX];
    char        env_compat_data[KIRA_STEAM_ENV_MAX];
    char        env_client_install[KIRA_STEAM_ENV_MAX];
    const char *argv[KIRA_STEAM_ARGV_COUNT];
    const char *envp[KIRA_STEAM_ENVP_COUNT];
} kira_steam_launch_desc_t;

/*
 * Parse a bounded Steam "AppState" ACF manifest buffer of `acf_len` bytes into `out`.
 * Rejects embedded NUL bytes, '..' traversal, and control bytes in installdir/name.
 *
 * Contract: kira_steam_parse_acf_n
 *   requires:   acf_text != NULL && out != NULL.
 *   ensures:    zero-initializes *out, parses bounded VDF/ACF fields within
 *               acf_text[0..acf_len), and rejects embedded NUL bytes, '..'
 *               traversal, or control bytes in installdir/name.
 *   terminates: bounded by acf_len and KIRA_STEAM_MAX_DEPTH.
 *   effects:    mutates *out only.
 */
int kira_steam_parse_acf_n(const char *acf_text, size_t acf_len, kira_steam_game_t *out);

/*
 * Parse a Steam "AppState" ACF manifest string into `out`.
 * Enforces bounded scan length (up to KIRA_STEAM_MAX_ACF_BYTES) before parsing.
 * Extracts: appid, name, installdir, StateFlags (setting is_fully_installed
 * when (StateFlags & 4) != 0), SizeOnDisk, and LastPlayed.
 *
 * Contract: kira_steam_parse_acf
 *   requires:   acf_text != NULL && out != NULL.
 *   ensures:    zero-initializes *out, bounds string scan via strnlen to
 *               KIRA_STEAM_MAX_ACF_BYTES, and delegates to kira_steam_parse_acf_n.
 *   terminates: bounded by min(strlen(acf_text), KIRA_STEAM_MAX_ACF_BYTES) and KIRA_STEAM_MAX_DEPTH.
 *   effects:    mutates *out only.
 */
int kira_steam_parse_acf(const char *acf_text, kira_steam_game_t *out);

/*
 * Scan `dir_path` for real `appmanifest_*.acf` files and parse up to
 * `max_games` entries into `out` (sorted deterministically by appid).
 * Invalid or unreadable manifest files are skipped without aborting the scan.
 *
 * Contract: kira_steam_scan_steamapps
 *   requires:   dir_path != NULL; out != NULL when max_games > 0.
 *   ensures:    validates dir_path against '..' traversal, scans with O_NOFOLLOW
 *               and kira_huge_alloc (no 4 MiB cap), and sorts by appid.
 *   terminates: bounded by directory entries and max_games.
 *   effects:    reads filesystem; writes out[0..count).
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
 * Contract: kira_steam_build_launch_cmd
 *   requires:   game, proton_path, compatdata_root, out_cmd != NULL; cmd_sz > 0.
 *   ensures:    validates paths/installdir against traversal/control bytes,
 *               escapes shell metacharacters inside double quotes, and keeps
 *               stack frame bounded well below 64 KiB.
 *   terminates: bounded by KIRA_STEAM_MAX_PATH.
 *   effects:    temporary heap/hugepage scratch allocation; mutates out_cmd.
 */
int kira_steam_build_launch_cmd(const kira_steam_game_t *game,
                                const char *proton_path,
                                const char *compatdata_root,
                                char *out_cmd,
                                size_t cmd_sz);

/*
 * Build a structured, shell-free Proton launch descriptor with execve-ready
 * argv/envp arrays and openat2(RESOLVE_NO_SYMLINKS) FD-pinned descriptors.
 *
 * Contract: kira_steam_build_launch_desc
 *   requires:   game, proton_path, compatdata_root, out_desc != NULL.
 *   ensures:    validates paths, populates out_desc->argv/envp, and pins
 *               proton_dir_fd, proton_bin_fd, compatdata_fd, and game_dir_fd
 *               with openat2(RESOLVE_NO_SYMLINKS) (fail-closed on symlinks).
 *   terminates: bounded by KIRA_STEAM_MAX_PATH and 4 open/stat sequences.
 *   effects:    opens pinned file descriptors and mutates *out_desc.
 */
int kira_steam_build_launch_desc(const kira_steam_game_t *game,
                                 const char *proton_path,
                                 const char *compatdata_root,
                                 kira_steam_launch_desc_t *out_desc);

/*
 * Close all open file descriptors in `desc` and reset fields to safe defaults.
 *
 * Contract: kira_steam_launch_desc_close
 *   requires:   desc may be NULL or a valid kira_steam_launch_desc_t pointer.
 *   ensures:    closes any FD >= 0, resets all FDs to -1, and clears argv/envp.
 *   terminates: O(1).
 *   effects:    closes open file descriptors and mutates *desc.
 */
void kira_steam_launch_desc_close(kira_steam_launch_desc_t *desc);

/*
 * Returns true if `game` is non-NULL and has STATE_FULLY_INSTALLED (bit 4) set.
 *
 * Contract: kira_steam_is_fully_installed
 *   requires:   game may be NULL or a valid kira_steam_game_t pointer.
 *   ensures:    returns true iff game != NULL, appid != 0, and bit 4 is set.
 *   terminates: O(1).
 *   effects:    none (pure read-only predicate).
 */
bool kira_steam_is_fully_installed(const kira_steam_game_t *game);

/*
 * Safely escape `src` for inclusion inside POSIX double quotes ("...").
 * Escapes `"`, `\`, `$`, and `` ` ``, and rejects ASCII control characters.
 *
 * Contract: kira_steam_shell_escape
 *   requires:   src != NULL, dst != NULL, dst_sz > 0.
 *   ensures:    rejects control/non-ASCII bytes; escapes '"', '\\', '$', '`'.
 *   terminates: bounded by strlen(src).
 *   effects:    mutates dst[0..dst_sz) only.
 */
int kira_steam_shell_escape(const char *src, char *dst, size_t dst_sz);

/*
 * Validate a Steam AppID string: must be a non-empty ASCII decimal integer
 * in [1, UINT32_MAX].
 *
 * Contract: kira_steam_compat_validate_appid_str
 *   requires:   appid_str != NULL (or returns KIRA_STEAM_ERR_ARGS).
 *   ensures:    accepts [1, UINT32_MAX] decimal integers; writes *out_appid if non-NULL.
 *   terminates: bounded by strlen(appid_str).
 *   effects:    mutates *out_appid on success when non-NULL.
 */
int kira_steam_compat_validate_appid_str(const char *appid_str,
                                         uint32_t *out_appid);

/*
 * Validate a Steam compatdata/Proton prefix path against traversal (`..`),
 * backslashes, ASCII control chars (< 0x20), DEL/non-ASCII (>= 0x7F),
 * and oversized length (>= KIRA_STEAM_MAX_PATH).
 *
 * Contract: kira_steam_compat_validate_prefix_path
 *   requires:   prefix_path != NULL && prefix_path[0] != '\0'.
 *   ensures:    rejects '..' traversal, control/non-ASCII/backslash bytes, and
 *               paths >= KIRA_STEAM_MAX_PATH.
 *   terminates: bounded by strlen(prefix_path).
 *   effects:    none (pure read-only validation).
 */
int kira_steam_compat_validate_prefix_path(const char *prefix_path);

/*
 * Verify that a Steam compatdata / Proton / Wine prefix directory at
 * `prefix_path` is hardened (0700, non-symlink, no dosdevices/z: exposure).
 *
 * Contract: kira_steam_compat_prefix_hardened_ok
 *   requires:   prefix_path != NULL.
 *   ensures:    returns true iff prefix_path is an O_NOFOLLOW 0700 directory
 *               without dosdevices/z: or pfx/dosdevices/z: exposure.
 *   terminates: O(1) filesystem checks.
 *   effects:    read-only open/fstat/fstatat calls.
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
 *
 * Contract: kira_steam_resolve_compat_verdict
 *   requires:   out != NULL; ac is a valid kira_anticheat_t enumerator.
 *   ensures:    populates deterministic verdict with launchable=0 for
 *               KIRA_AC_KERNEL_ONLY or missing Linux anticheat runtime.
 *   terminates: O(1).
 *   effects:    mutates *out only.
 */
int kira_steam_resolve_compat_verdict(kira_anticheat_t ac,
                                      int has_linux_ac_so,
                                      int has_ntsync,
                                      kira_compat_verdict_t *out);

/*
 * Arena-backed handle for kira_vdf_library_list_t (49.51 KiB).
 * Prevents callers from placing kira_vdf_library_list_t on the stack and
 * approaching >= 64 KiB stack frames.
 */
typedef struct {
    void   *list_ptr;      /* Arena-allocated kira_vdf_library_list_t */
    size_t  mapped_len;    /* > 0 iff mmap-backed via kira_huge_alloc_tier */
    bool    hugepage_hint; /* true iff MADV_HUGEPAGE advisory succeeded */
} kira_steam_library_arena_t;

/*
 * Allocate a zero-initialized kira_vdf_library_list_t in a HugePage-backed
 * arena so callers avoid a 49.51 KiB stack allocation.
 *
 * Contract: kira_steam_library_arena_alloc
 *   requires:   arena != NULL.
 *   ensures:    zero-initializes *arena and sets arena->list_ptr to a zeroed
 *               kira_vdf_library_list_t buffer on KIRA_STEAM_OK.
 *   terminates: O(1) allocation.
 *   effects:    allocates arena memory via kira_huge_alloc_tier; mutates *arena.
 */
int kira_steam_library_arena_alloc(kira_steam_library_arena_t *arena);

/*
 * Release an arena-allocated kira_vdf_library_list_t and reset *arena.
 *
 * Contract: kira_steam_library_arena_free
 *   requires:   arena may be NULL or a valid kira_steam_library_arena_t pointer.
 *   ensures:    frees arena->list_ptr if non-NULL and zero-resets *arena.
 *   terminates: O(1).
 *   effects:    releases arena memory; mutates *arena.
 */
void kira_steam_library_arena_free(kira_steam_library_arena_t *arena);

/*
 * Return the underlying kira_vdf_library_list_t pointer (or NULL if uninitialized).
 *
 * Contract: kira_steam_library_arena_ptr
 *   requires:   arena may be NULL or a valid kira_steam_library_arena_t pointer.
 *   ensures:    returns arena->list_ptr if arena != NULL, else NULL.
 *   terminates: O(1).
 *   effects:    none (pure read-only accessor).
 */
void *kira_steam_library_arena_ptr(const kira_steam_library_arena_t *arena);

/*
 * Run built-in self-test covering HugePage advise, launch command shrinking,
 * structured argv/envp launch descriptor, and openat2(RESOLVE_NO_SYMLINKS).
 *
 * Contract: kira_steam_compat_selftest
 *   requires:   none.
 *   ensures:    returns KIRA_STEAM_OK iff all internal hardening checks pass.
 *   terminates: bounded by temp directory setup, test checks, and cleanup.
 *   effects:    creates and removes temporary directory under /tmp.
 */
int kira_steam_compat_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_STEAM_COMPAT_H */
