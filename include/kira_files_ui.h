#ifndef KIRA_FILES_UI_H
#define KIRA_FILES_UI_H

/*
 * KiraOS v1.1.0 — Interactive KiraFiles Browser View Model
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 * Provides:
 *   - Live POSIX directory loading (opendir / readdir / lstat / stat)
 *   - Deterministic sorting by NAME, SIZE, or MTIME with ascending/descending
 *     order and directories-first grouping
 *   - Hidden-file filtering (dotfiles) and case-insensitive substring search
 *   - Interactive cursor navigation (up, down, move, top, bottom, enter, parent)
 *     with automatic viewport scroll clamping and parent-return selection memory
 *   - Path normalization and structured breadcrumb splitting/navigation
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_FILES_UI_VERSION          "1.1.0"

#define KIRA_FILES_UI_PATH_MAX         1024U
#define KIRA_FILES_UI_NAME_MAX         256U
#define KIRA_FILES_UI_MAX_BREADCRUMBS  64U
#define KIRA_FILES_UI_FILTER_MAX       128U
#define KIRA_FILES_UI_DEFAULT_VIEWPORT 20U

typedef enum kira_files_ui_err {
    KIRA_FILES_UI_OK            = 0,
    KIRA_FILES_UI_ERR_INVALID   = -1,
    KIRA_FILES_UI_ERR_NOMEM     = -2,
    KIRA_FILES_UI_ERR_IO        = -3,
    KIRA_FILES_UI_ERR_NOT_FOUND = -4,
    KIRA_FILES_UI_ERR_NOT_DIR   = -5,
    KIRA_FILES_UI_ERR_EMPTY     = -6,
    KIRA_FILES_UI_ERR_AT_ROOT   = -7,
    KIRA_FILES_UI_ERR_RANGE     = -8
} kira_files_ui_err_t;

typedef enum kira_files_sort_mode {
    KIRA_FILES_SORT_NAME  = 0,
    KIRA_FILES_SORT_SIZE  = 1,
    KIRA_FILES_SORT_MTIME = 2
} kira_files_sort_mode_t;

typedef enum kira_files_entry_type {
    KIRA_FILES_ENTRY_OTHER   = 0,
    KIRA_FILES_ENTRY_FILE    = 1,
    KIRA_FILES_ENTRY_DIR     = 2,
    KIRA_FILES_ENTRY_SYMLINK = 3
} kira_files_entry_type_t;

typedef struct kira_files_entry {
    char                    name[KIRA_FILES_UI_NAME_MAX];
    char                    full_path[KIRA_FILES_UI_PATH_MAX];
    kira_files_entry_type_t type;
    uint64_t                size;
    int64_t                 mtime;
    uint32_t                mode;
    bool                    is_dir;
    bool                    is_hidden;
    bool                    is_symlink;
    bool                    is_executable;
} kira_files_entry_t;

typedef struct kira_files_breadcrumb {
    char label[KIRA_FILES_UI_NAME_MAX];
    char full_path[KIRA_FILES_UI_PATH_MAX];
} kira_files_breadcrumb_t;

typedef struct kira_files_ui {
    char                    current_path[KIRA_FILES_UI_PATH_MAX];
    kira_files_entry_t     *entries;
    size_t                  entry_count;
    size_t                  entry_capacity;

    size_t                  cursor;
    size_t                  scroll_offset;
    size_t                  viewport_rows;

    kira_files_sort_mode_t  sort_mode;
    bool                    sort_descending;
    bool                    dirs_first;
    bool                    show_hidden;
    char                    filter[KIRA_FILES_UI_FILTER_MAX];

    kira_files_breadcrumb_t breadcrumbs[KIRA_FILES_UI_MAX_BREADCRUMBS];
    size_t                  breadcrumb_count;

    size_t                  dir_count;
    size_t                  file_count;
    size_t                  hidden_skipped;
    uint64_t                total_bytes;
} kira_files_ui_t;

/* Lifecycle */
kira_files_ui_err_t kira_files_ui_init(kira_files_ui_t *ui, const char *initial_path);
void                kira_files_ui_destroy(kira_files_ui_t *ui);

/* Directory loading & refresh */
kira_files_ui_err_t kira_files_ui_open(kira_files_ui_t *ui, const char *path);
kira_files_ui_err_t kira_files_ui_refresh(kira_files_ui_t *ui);

/* Sorting & filtering */
kira_files_ui_err_t kira_files_ui_set_sort(kira_files_ui_t *ui,
                                           kira_files_sort_mode_t mode,
                                           bool descending,
                                           bool dirs_first);
kira_files_ui_err_t kira_files_ui_set_show_hidden(kira_files_ui_t *ui, bool show_hidden);
kira_files_ui_err_t kira_files_ui_toggle_hidden(kira_files_ui_t *ui);
kira_files_ui_err_t kira_files_ui_set_filter(kira_files_ui_t *ui, const char *query);

/* Cursor & viewport navigation */
kira_files_ui_err_t kira_files_ui_set_viewport(kira_files_ui_t *ui, size_t rows);
kira_files_ui_err_t kira_files_ui_cursor_up(kira_files_ui_t *ui);
kira_files_ui_err_t kira_files_ui_cursor_down(kira_files_ui_t *ui);
kira_files_ui_err_t kira_files_ui_cursor_move(kira_files_ui_t *ui, int64_t delta);
kira_files_ui_err_t kira_files_ui_cursor_top(kira_files_ui_t *ui);
kira_files_ui_err_t kira_files_ui_cursor_bottom(kira_files_ui_t *ui);
kira_files_ui_err_t kira_files_ui_select_index(kira_files_ui_t *ui, size_t index);
kira_files_ui_err_t kira_files_ui_select_name(kira_files_ui_t *ui, const char *name);

const kira_files_entry_t *kira_files_ui_selected(const kira_files_ui_t *ui);

/* Directory traversal */
kira_files_ui_err_t kira_files_ui_enter(kira_files_ui_t *ui,
                                        char *out_activated_file,
                                        size_t out_cap);
kira_files_ui_err_t kira_files_ui_parent(kira_files_ui_t *ui);
kira_files_ui_err_t kira_files_ui_open_breadcrumb(kira_files_ui_t *ui, size_t index);

/* Path, breadcrumb & formatting helpers */
kira_files_ui_err_t kira_files_ui_normalize_path(const char *path,
                                                 char *out_path,
                                                 size_t out_cap);
size_t              kira_files_ui_split_breadcrumbs(const char *path,
                                                    kira_files_breadcrumb_t *out_crumbs,
                                                    size_t max_crumbs);
void                kira_files_ui_format_size(uint64_t bytes,
                                              char *out_buf,
                                              size_t out_cap);
const char         *kira_files_ui_sort_name(kira_files_sort_mode_t mode);
const char         *kira_files_ui_strerror(kira_files_ui_err_t err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FILES_UI_H */
