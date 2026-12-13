#ifndef KIRA_APPS_H
#define KIRA_APPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_APPS_MAX_ENTRIES     256U
#define KIRA_APPS_ID_MAX           96U
#define KIRA_APPS_NAME_MAX        128U
#define KIRA_APPS_EXEC_MAX        256U
#define KIRA_APPS_ICON_MAX        128U
#define KIRA_APPS_CATEGORIES_MAX  192U
#define KIRA_APPS_COMMENT_MAX     192U
#define KIRA_APPS_PATH_MAX        512U
#define KIRA_APPS_MAX_FILE_SIZE   (64U * 1024U)

typedef enum {
    KIRA_APP_SOURCE_DESKTOP = 0, /* Parsed from FreeDesktop .desktop file */
    KIRA_APP_SOURCE_KIRA    = 1  /* Built-in or .kira native app entry */
} kira_app_source_t;

typedef enum {
    KIRA_APPS_OK              =  0,
    KIRA_APPS_ERR_INVALID_ARG = -1,
    KIRA_APPS_ERR_IO          = -2,
    KIRA_APPS_ERR_PARSE       = -3,
    KIRA_APPS_ERR_FULL        = -4,
    KIRA_APPS_ERR_NOT_FOUND   = -5,
    KIRA_APPS_ERR_OVERFLOW    = -6
} kira_apps_err_t;

typedef struct {
    char              id[KIRA_APPS_ID_MAX];
    char              name[KIRA_APPS_NAME_MAX];
    char              exec_cmd[KIRA_APPS_EXEC_MAX];
    char              icon[KIRA_APPS_ICON_MAX];
    char              categories[KIRA_APPS_CATEGORIES_MAX];
    char              comment[KIRA_APPS_COMMENT_MAX];
    char              source_path[KIRA_APPS_PATH_MAX];
    kira_app_source_t source;
    bool              no_display;
    bool              hidden;
    bool              terminal;
    uint32_t          launch_count;
} kira_app_entry_t;

typedef struct {
    kira_app_entry_t entries[KIRA_APPS_MAX_ENTRIES];
    size_t           count;
} kira_app_registry_t;

typedef struct {
    size_t                  index;
    const kira_app_entry_t *entry;
    int32_t                 score;
} kira_app_search_hit_t;

typedef struct {
    bool include_no_display; /* If false (default), excludes NoDisplay/Hidden apps */
} kira_app_search_opts_t;

/* Initializes or clears an app registry. */
void kira_apps_registry_init(kira_app_registry_t *reg);

/* Initializes a single app entry to safe defaults. */
void kira_apps_entry_init(kira_app_entry_t *entry);

/* Parses a FreeDesktop .desktop (or .kira INI-format) buffer into an entry.
 * Requires a [Desktop Entry] (or [Kira App]) section with non-empty Name= and Exec=.
 * Entries whose Type= is explicitly set to something other than "Application" are rejected. */
int kira_apps_parse_desktop_buffer(const char *buf,
                                   size_t buf_len,
                                   const char *fallback_id,
                                   kira_app_entry_t *out);

/* Loads and parses a single .desktop or .kira file from disk. */
int kira_apps_parse_desktop_file(const char *path, kira_app_entry_t *out);

/* Registers (or updates by matching id) an app entry in the registry. */
int kira_apps_register(kira_app_registry_t *reg, const kira_app_entry_t *entry);

/* Convenience helper to register a built-in .kira application. */
int kira_apps_register_builtin(kira_app_registry_t *reg,
                               const char *id,
                               const char *name,
                               const char *exec_cmd,
                               const char *icon,
                               const char *categories,
                               const char *comment,
                               bool no_display);

/* Registers the default set of built-in KiraOS .kira applications. */
int kira_apps_register_defaults(kira_app_registry_t *reg);

/* Scans a directory for *.desktop and *.kira files and registers valid entries.
 * If out_loaded is non-NULL, stores the number of entries successfully loaded.
 * Unparseable or non-Application files are skipped without aborting the scan. */
int kira_apps_scan_dir(kira_app_registry_t *reg, const char *dir_path, size_t *out_loaded);

/* Looks up a registered app by exact id (case-sensitive). Returns NULL if not found. */
const kira_app_entry_t *kira_apps_find_by_id(const kira_app_registry_t *reg, const char *id);

/* Increments the launch counter for an app id to boost Spotlight frecency ranking. */
int kira_apps_record_launch(kira_app_registry_t *reg, const char *id);

/* Performs fast case-insensitive substring and fuzzy search for KiraOS Spotlight.
 * Results are ranked by descending relevance score (ties broken by launch_count, then name).
 * An empty or whitespace-only query returns all visible apps ordered by launch_count then name.
 * Returns the number of hits written to out_hits (up to max_hits), or a negative kira_apps_err_t. */
int kira_apps_search(const kira_app_registry_t *reg,
                     const char *query,
                     const kira_app_search_opts_t *opts,
                     kira_app_search_hit_t *out_hits,
                     size_t max_hits);

/* Filters visible apps by FreeDesktop category token (case-insensitive, semicolon-delimited).
 * Returns the number of matches written to out_hits (up to max_hits), or negative error. */
int kira_apps_filter_category(const kira_app_registry_t *reg,
                              const char *category,
                              kira_app_search_hit_t *out_hits,
                              size_t max_hits);

/* Formats a launchable command from Exec= by stripping FreeDesktop field codes
 * (%f, %F, %u, %U, %d, %D, %n, %N, %i, %c, %k, %v, %m) and unescaping %% -> %. */
int kira_apps_format_exec(const char *exec_raw, char *out_cmd, size_t out_cap);

/* Returns a human-readable error message for a kira_apps_err_t code. */
const char *kira_apps_strerror(int err);

#endif /* KIRA_APPS_H */
