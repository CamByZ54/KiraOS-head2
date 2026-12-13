#define _POSIX_C_SOURCE 200809L

#include "kira_files_ui.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* -------------------------------------------------------------------------- */
/* Internal string & path helpers                                             */
/* -------------------------------------------------------------------------- */

static void kira_strlcpy(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static bool kira_join_path(const char *dir, const char *name, char *out, size_t out_cap) {
    if (!dir || !name || !out || out_cap == 0U) {
        return false;
    }
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);
    bool need_slash = (dlen > 0U && dir[dlen - 1U] != '/');
    size_t total = dlen + (need_slash ? 1U : 0U) + nlen;
    if (total >= out_cap) {
        return false;
    }
    memcpy(out, dir, dlen);
    size_t pos = dlen;
    if (need_slash) {
        out[pos++] = '/';
    }
    memcpy(out + pos, name, nlen);
    out[pos + nlen] = '\0';
    return true;
}

static int kira_ascii_casecmp(const char *a, const char *b) {
    while (*a && *b) {
        unsigned char ca = (unsigned char)tolower((unsigned char)*a);
        unsigned char cb = (unsigned char)tolower((unsigned char)*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        ++a;
        ++b;
    }
    return (int)(unsigned char)tolower((unsigned char)*a) -
           (int)(unsigned char)tolower((unsigned char)*b);
}

static bool kira_ascii_contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') {
        return true;
    }
    if (!haystack) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h != '\0'; ++h) {
        size_t i = 0U;
        while (i < nlen && h[i] != '\0' &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static void kira_clamp_viewport(kira_files_ui_t *ui) {
    if (!ui) {
        return;
    }
    if (ui->entry_count == 0U) {
        ui->cursor = 0U;
        ui->scroll_offset = 0U;
        return;
    }
    if (ui->cursor >= ui->entry_count) {
        ui->cursor = ui->entry_count - 1U;
    }
    size_t rows = (ui->viewport_rows > 0U) ? ui->viewport_rows : 1U;
    if (ui->cursor < ui->scroll_offset) {
        ui->scroll_offset = ui->cursor;
    } else if (ui->cursor >= ui->scroll_offset + rows) {
        ui->scroll_offset = ui->cursor - rows + 1U;
    }
    if (ui->entry_count <= rows) {
        ui->scroll_offset = 0U;
    } else {
        size_t max_scroll = ui->entry_count - rows;
        if (ui->scroll_offset > max_scroll) {
            ui->scroll_offset = max_scroll;
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Deterministic thread-safe mergesort                                        */
/* -------------------------------------------------------------------------- */

typedef struct kira_sort_cfg {
    kira_files_sort_mode_t mode;
    bool                   descending;
    bool                   dirs_first;
} kira_sort_cfg_t;

static int kira_compare_entries(const kira_files_entry_t *a,
                                const kira_files_entry_t *b,
                                const kira_sort_cfg_t *cfg) {
    if (cfg->dirs_first && a->is_dir != b->is_dir) {
        return a->is_dir ? -1 : 1;
    }

    int cmp = 0;
    switch (cfg->mode) {
        case KIRA_FILES_SORT_SIZE:
            if (a->size < b->size) {
                cmp = -1;
            } else if (a->size > b->size) {
                cmp = 1;
            }
            break;
        case KIRA_FILES_SORT_MTIME:
            if (a->mtime < b->mtime) {
                cmp = -1;
            } else if (a->mtime > b->mtime) {
                cmp = 1;
            }
            break;
        case KIRA_FILES_SORT_NAME:
        default:
            cmp = kira_ascii_casecmp(a->name, b->name);
            if (cmp == 0) {
                cmp = strcmp(a->name, b->name);
            }
            break;
    }

    if (cmp != 0) {
        return cfg->descending ? -cmp : cmp;
    }

    /* Deterministic name tie-breaker (always ascending) */
    cmp = kira_ascii_casecmp(a->name, b->name);
    if (cmp != 0) {
        return cmp;
    }
    return strcmp(a->name, b->name);
}

static void kira_mergesort_rec(kira_files_entry_t *arr,
                               kira_files_entry_t *tmp,
                               size_t left,
                               size_t right,
                               const kira_sort_cfg_t *cfg) {
    if (right - left <= 1U) {
        return;
    }
    size_t mid = left + (right - left) / 2U;
    kira_mergesort_rec(arr, tmp, left, mid, cfg);
    kira_mergesort_rec(arr, tmp, mid, right, cfg);

    size_t i = left;
    size_t j = mid;
    size_t k = left;
    while (i < mid && j < right) {
        if (kira_compare_entries(&arr[i], &arr[j], cfg) <= 0) {
            tmp[k++] = arr[i++];
        } else {
            tmp[k++] = arr[j++];
        }
    }
    while (i < mid) {
        tmp[k++] = arr[i++];
    }
    while (j < right) {
        tmp[k++] = arr[j++];
    }
    memcpy(arr + left, tmp + left, (right - left) * sizeof(kira_files_entry_t));
}

static kira_files_ui_err_t kira_sort_entries(kira_files_ui_t *ui) {
    if (!ui || ui->entry_count <= 1U) {
        return KIRA_FILES_UI_OK;
    }
    kira_files_entry_t *tmp =
        (kira_files_entry_t *)malloc(ui->entry_count * sizeof(kira_files_entry_t));
    if (!tmp) {
        return KIRA_FILES_UI_ERR_NOMEM;
    }
    kira_sort_cfg_t cfg = {
        .mode       = ui->sort_mode,
        .descending = ui->sort_descending,
        .dirs_first = ui->dirs_first
    };
    kira_mergesort_rec(ui->entries, tmp, 0U, ui->entry_count, &cfg);
    free(tmp);
    return KIRA_FILES_UI_OK;
}

/* -------------------------------------------------------------------------- */
/* Path normalization & breadcrumbs                                           */
/* -------------------------------------------------------------------------- */

kira_files_ui_err_t kira_files_ui_normalize_path(const char *path,
                                                 char *out_path,
                                                 size_t out_cap) {
    if (!path || path[0] == '\0' || !out_path || out_cap < 2U) {
        return KIRA_FILES_UI_ERR_INVALID;
    }

    const char *seg_ptrs[KIRA_FILES_UI_MAX_BREADCRUMBS];
    size_t seg_lens[KIRA_FILES_UI_MAX_BREADCRUMBS];
    size_t depth = 0U;
    bool is_abs = (path[0] == '/');

    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        size_t len = (size_t)(p - start);
        if (len == 1U && start[0] == '.') {
            continue;
        }
        if (len == 2U && start[0] == '.' && start[1] == '.') {
            if (depth > 0U && !(seg_lens[depth - 1U] == 2U &&
                                seg_ptrs[depth - 1U][0] == '.' &&
                                seg_ptrs[depth - 1U][1] == '.')) {
                --depth;
            } else if (!is_abs) {
                if (depth >= KIRA_FILES_UI_MAX_BREADCRUMBS) {
                    return KIRA_FILES_UI_ERR_RANGE;
                }
                seg_ptrs[depth] = start;
                seg_lens[depth] = len;
                ++depth;
            }
            continue;
        }
        if (depth >= KIRA_FILES_UI_MAX_BREADCRUMBS) {
            return KIRA_FILES_UI_ERR_RANGE;
        }
        seg_ptrs[depth] = start;
        seg_lens[depth] = len;
        ++depth;
    }

    size_t pos = 0U;
    if (is_abs) {
        out_path[pos++] = '/';
        out_path[pos] = '\0';
        if (depth == 0U) {
            return KIRA_FILES_UI_OK;
        }
    } else if (depth == 0U) {
        out_path[0] = '.';
        out_path[1] = '\0';
        return KIRA_FILES_UI_OK;
    }

    for (size_t i = 0U; i < depth; ++i) {
        size_t need_sep = (pos > 0U && out_path[pos - 1U] != '/') ? 1U : 0U;
        if (pos + need_sep + seg_lens[i] >= out_cap) {
            return KIRA_FILES_UI_ERR_RANGE;
        }
        if (need_sep) {
            out_path[pos++] = '/';
        }
        memcpy(out_path + pos, seg_ptrs[i], seg_lens[i]);
        pos += seg_lens[i];
        out_path[pos] = '\0';
    }
    return KIRA_FILES_UI_OK;
}

size_t kira_files_ui_split_breadcrumbs(const char *path,
                                       kira_files_breadcrumb_t *out_crumbs,
                                       size_t max_crumbs) {
    if (!path || path[0] == '\0' || !out_crumbs || max_crumbs == 0U) {
        return 0U;
    }

    char norm[KIRA_FILES_UI_PATH_MAX];
    if (kira_files_ui_normalize_path(path, norm, sizeof(norm)) != KIRA_FILES_UI_OK) {
        return 0U;
    }

    size_t count = 0U;
    bool is_abs = (norm[0] == '/');
    char accum[KIRA_FILES_UI_PATH_MAX];
    accum[0] = '\0';

    if (is_abs) {
        kira_strlcpy(out_crumbs[count].label, sizeof(out_crumbs[count].label), "/");
        kira_strlcpy(out_crumbs[count].full_path, sizeof(out_crumbs[count].full_path), "/");
        kira_strlcpy(accum, sizeof(accum), "/");
        ++count;
        if (norm[1] == '\0') {
            return count;
        }
    }

    const char *p = is_abs ? (norm + 1) : norm;
    while (*p != '\0' && count < max_crumbs) {
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        size_t len = (size_t)(p - start);
        if (len > 0U) {
            char seg[KIRA_FILES_UI_NAME_MAX];
            size_t copy_len = (len < sizeof(seg) - 1U) ? len : (sizeof(seg) - 1U);
            memcpy(seg, start, copy_len);
            seg[copy_len] = '\0';

            if (accum[0] == '\0') {
                kira_strlcpy(accum, sizeof(accum), seg);
            } else {
                char next_accum[KIRA_FILES_UI_PATH_MAX];
                if (!kira_join_path(accum, seg, next_accum, sizeof(next_accum))) {
                    break;
                }
                kira_strlcpy(accum, sizeof(accum), next_accum);
            }

            kira_strlcpy(out_crumbs[count].label, sizeof(out_crumbs[count].label), seg);
            kira_strlcpy(out_crumbs[count].full_path, sizeof(out_crumbs[count].full_path), accum);
            ++count;
        }
        if (*p == '/') {
            ++p;
        }
    }
    return count;
}

/* -------------------------------------------------------------------------- */
/* Internal directory loading                                                 */
/* -------------------------------------------------------------------------- */

static kira_files_ui_err_t kira_resolve_abs_path(const char *path,
                                                 char *out_abs,
                                                 size_t out_cap) {
    if (!path || path[0] == '\0' || !out_abs || out_cap < 2U) {
        return KIRA_FILES_UI_ERR_INVALID;
    }

    if (path[0] == '/') {
        return kira_files_ui_normalize_path(path, out_abs, out_cap);
    }

    char cwd[KIRA_FILES_UI_PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) {
        return KIRA_FILES_UI_ERR_IO;
    }
    char joined[KIRA_FILES_UI_PATH_MAX];
    if (!kira_join_path(cwd, path, joined, sizeof(joined))) {
        return KIRA_FILES_UI_ERR_RANGE;
    }
    return kira_files_ui_normalize_path(joined, out_abs, out_cap);
}

static kira_files_ui_err_t kira_load_directory(kira_files_ui_t *ui,
                                               const char *target_path,
                                               const char *select_after_name) {
    if (!ui || !target_path || target_path[0] == '\0') {
        return KIRA_FILES_UI_ERR_INVALID;
    }

    char norm[KIRA_FILES_UI_PATH_MAX];
    kira_files_ui_err_t err = kira_resolve_abs_path(target_path, norm, sizeof(norm));
    if (err != KIRA_FILES_UI_OK) {
        return err;
    }

    struct stat dir_st;
    if (stat(norm, &dir_st) != 0) {
        return (errno == ENOENT) ? KIRA_FILES_UI_ERR_NOT_FOUND : KIRA_FILES_UI_ERR_IO;
    }
    if (!S_ISDIR(dir_st.st_mode)) {
        return KIRA_FILES_UI_ERR_NOT_DIR;
    }

    DIR *dp = opendir(norm);
    if (!dp) {
        if (errno == ENOENT) {
            return KIRA_FILES_UI_ERR_NOT_FOUND;
        }
        if (errno == ENOTDIR) {
            return KIRA_FILES_UI_ERR_NOT_DIR;
        }
        return KIRA_FILES_UI_ERR_IO;
    }

    kira_files_entry_t *new_entries = NULL;
    size_t new_count = 0U;
    size_t new_cap = 0U;
    size_t dir_count = 0U;
    size_t file_count = 0U;
    size_t hidden_skipped = 0U;
    uint64_t total_bytes = 0U;

    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        const char *name = de->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            continue;
        }

        bool is_hidden = (name[0] == '.');
        if (is_hidden && !ui->show_hidden) {
            ++hidden_skipped;
            continue;
        }

        if (ui->filter[0] != '\0' && !kira_ascii_contains_ci(name, ui->filter)) {
            continue;
        }

        char full_path[KIRA_FILES_UI_PATH_MAX];
        if (!kira_join_path(norm, name, full_path, sizeof(full_path))) {
            continue;
        }

        struct stat lst;
        if (lstat(full_path, &lst) != 0) {
            continue;
        }

        bool is_symlink = S_ISLNK(lst.st_mode);
        struct stat st = lst;
        bool stat_ok = true;
        if (is_symlink) {
            if (stat(full_path, &st) != 0) {
                /* Broken symlink: keep lstat info */
                st = lst;
                stat_ok = false;
            }
        }

        if (new_count == new_cap) {
            size_t next_cap = (new_cap == 0U) ? 32U : (new_cap * 2U);
            kira_files_entry_t *grown = (kira_files_entry_t *)realloc(
                new_entries, next_cap * sizeof(kira_files_entry_t));
            if (!grown) {
                free(new_entries);
                closedir(dp);
                return KIRA_FILES_UI_ERR_NOMEM;
            }
            new_entries = grown;
            new_cap = next_cap;
        }

        kira_files_entry_t *e = &new_entries[new_count++];
        memset(e, 0, sizeof(*e));
        kira_strlcpy(e->name, sizeof(e->name), name);
        kira_strlcpy(e->full_path, sizeof(e->full_path), full_path);
        e->is_hidden  = is_hidden;
        e->is_symlink = is_symlink;
        e->mode       = (uint32_t)st.st_mode;
        e->size       = (st.st_size > 0) ? (uint64_t)st.st_size : 0U;
        e->mtime      = (int64_t)st.st_mtime;

        if (stat_ok && S_ISDIR(st.st_mode)) {
            e->is_dir = true;
            e->type   = is_symlink ? KIRA_FILES_ENTRY_SYMLINK : KIRA_FILES_ENTRY_DIR;
            ++dir_count;
        } else if (is_symlink) {
            e->is_dir = false;
            e->type   = KIRA_FILES_ENTRY_SYMLINK;
            ++file_count;
            total_bytes += e->size;
        } else if (S_ISREG(st.st_mode)) {
            e->is_dir = false;
            e->type   = KIRA_FILES_ENTRY_FILE;
            e->is_executable = ((st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0);
            ++file_count;
            total_bytes += e->size;
        } else {
            e->is_dir = false;
            e->type   = KIRA_FILES_ENTRY_OTHER;
        }
    }
    closedir(dp);

    /* Commit newly loaded state */
    free(ui->entries);
    ui->entries        = new_entries;
    ui->entry_count    = new_count;
    ui->entry_capacity = new_cap;
    ui->dir_count      = dir_count;
    ui->file_count     = file_count;
    ui->hidden_skipped = hidden_skipped;
    ui->total_bytes    = total_bytes;
    kira_strlcpy(ui->current_path, sizeof(ui->current_path), norm);
    ui->breadcrumb_count = kira_files_ui_split_breadcrumbs(
        ui->current_path, ui->breadcrumbs, KIRA_FILES_UI_MAX_BREADCRUMBS);

    err = kira_sort_entries(ui);
    if (err != KIRA_FILES_UI_OK) {
        return err;
    }

    ui->cursor = 0U;
    ui->scroll_offset = 0U;
    if (select_after_name && select_after_name[0] != '\0') {
        (void)kira_files_ui_select_name(ui, select_after_name);
    }
    kira_clamp_viewport(ui);
    return KIRA_FILES_UI_OK;
}

/* -------------------------------------------------------------------------- */
/* Public API implementation                                                  */
/* -------------------------------------------------------------------------- */

kira_files_ui_err_t kira_files_ui_init(kira_files_ui_t *ui, const char *initial_path) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    memset(ui, 0, sizeof(*ui));
    ui->viewport_rows   = KIRA_FILES_UI_DEFAULT_VIEWPORT;
    ui->sort_mode       = KIRA_FILES_SORT_NAME;
    ui->sort_descending = false;
    ui->dirs_first      = true;
    ui->show_hidden     = false;

    if (initial_path && initial_path[0] != '\0') {
        return kira_files_ui_open(ui, initial_path);
    }
    return KIRA_FILES_UI_OK;
}

void kira_files_ui_destroy(kira_files_ui_t *ui) {
    if (!ui) {
        return;
    }
    free(ui->entries);
    memset(ui, 0, sizeof(*ui));
}

kira_files_ui_err_t kira_files_ui_open(kira_files_ui_t *ui, const char *path) {
    return kira_load_directory(ui, path, NULL);
}

kira_files_ui_err_t kira_files_ui_refresh(kira_files_ui_t *ui) {
    if (!ui || ui->current_path[0] == '\0') {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    char prev_name[KIRA_FILES_UI_NAME_MAX];
    prev_name[0] = '\0';
    const kira_files_entry_t *sel = kira_files_ui_selected(ui);
    if (sel) {
        kira_strlcpy(prev_name, sizeof(prev_name), sel->name);
    }
    char path_copy[KIRA_FILES_UI_PATH_MAX];
    kira_strlcpy(path_copy, sizeof(path_copy), ui->current_path);
    return kira_load_directory(ui, path_copy, prev_name[0] ? prev_name : NULL);
}

kira_files_ui_err_t kira_files_ui_set_sort(kira_files_ui_t *ui,
                                           kira_files_sort_mode_t mode,
                                           bool descending,
                                           bool dirs_first) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    if (mode != KIRA_FILES_SORT_NAME &&
        mode != KIRA_FILES_SORT_SIZE &&
        mode != KIRA_FILES_SORT_MTIME) {
        return KIRA_FILES_UI_ERR_INVALID;
    }

    char prev_name[KIRA_FILES_UI_NAME_MAX];
    prev_name[0] = '\0';
    const kira_files_entry_t *sel = kira_files_ui_selected(ui);
    if (sel) {
        kira_strlcpy(prev_name, sizeof(prev_name), sel->name);
    }

    ui->sort_mode       = mode;
    ui->sort_descending = descending;
    ui->dirs_first      = dirs_first;

    kira_files_ui_err_t err = kira_sort_entries(ui);
    if (err != KIRA_FILES_UI_OK) {
        return err;
    }
    if (prev_name[0] != '\0') {
        (void)kira_files_ui_select_name(ui, prev_name);
    }
    kira_clamp_viewport(ui);
    return KIRA_FILES_UI_OK;
}

kira_files_ui_err_t kira_files_ui_set_show_hidden(kira_files_ui_t *ui, bool show_hidden) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    if (ui->show_hidden == show_hidden) {
        return KIRA_FILES_UI_OK;
    }
    ui->show_hidden = show_hidden;
    if (ui->current_path[0] == '\0') {
        return KIRA_FILES_UI_OK;
    }
    return kira_files_ui_refresh(ui);
}

kira_files_ui_err_t kira_files_ui_toggle_hidden(kira_files_ui_t *ui) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    return kira_files_ui_set_show_hidden(ui, !ui->show_hidden);
}

kira_files_ui_err_t kira_files_ui_set_filter(kira_files_ui_t *ui, const char *query) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    kira_strlcpy(ui->filter, sizeof(ui->filter), query ? query : "");
    if (ui->current_path[0] == '\0') {
        return KIRA_FILES_UI_OK;
    }
    return kira_files_ui_refresh(ui);
}

kira_files_ui_err_t kira_files_ui_set_viewport(kira_files_ui_t *ui, size_t rows) {
    if (!ui || rows == 0U) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    ui->viewport_rows = rows;
    kira_clamp_viewport(ui);
    return KIRA_FILES_UI_OK;
}

kira_files_ui_err_t kira_files_ui_cursor_up(kira_files_ui_t *ui) {
    return kira_files_ui_cursor_move(ui, -1);
}

kira_files_ui_err_t kira_files_ui_cursor_down(kira_files_ui_t *ui) {
    return kira_files_ui_cursor_move(ui, 1);
}

kira_files_ui_err_t kira_files_ui_cursor_move(kira_files_ui_t *ui, int64_t delta) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    if (ui->entry_count == 0U) {
        return KIRA_FILES_UI_ERR_EMPTY;
    }
    if (delta < 0) {
        uint64_t step = (uint64_t)(-(delta + 1)) + 1U;
        if (step >= ui->cursor) {
            ui->cursor = 0U;
        } else {
            ui->cursor -= (size_t)step;
        }
    } else if (delta > 0) {
        uint64_t step = (uint64_t)delta;
        if (step >= ui->entry_count - 1U - ui->cursor) {
            ui->cursor = ui->entry_count - 1U;
        } else {
            ui->cursor += (size_t)step;
        }
    }
    kira_clamp_viewport(ui);
    return KIRA_FILES_UI_OK;
}

kira_files_ui_err_t kira_files_ui_cursor_top(kira_files_ui_t *ui) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    if (ui->entry_count == 0U) {
        return KIRA_FILES_UI_ERR_EMPTY;
    }
    ui->cursor = 0U;
    kira_clamp_viewport(ui);
    return KIRA_FILES_UI_OK;
}

kira_files_ui_err_t kira_files_ui_cursor_bottom(kira_files_ui_t *ui) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    if (ui->entry_count == 0U) {
        return KIRA_FILES_UI_ERR_EMPTY;
    }
    ui->cursor = ui->entry_count - 1U;
    kira_clamp_viewport(ui);
    return KIRA_FILES_UI_OK;
}

kira_files_ui_err_t kira_files_ui_select_index(kira_files_ui_t *ui, size_t index) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    if (ui->entry_count == 0U) {
        return KIRA_FILES_UI_ERR_EMPTY;
    }
    if (index >= ui->entry_count) {
        return KIRA_FILES_UI_ERR_RANGE;
    }
    ui->cursor = index;
    kira_clamp_viewport(ui);
    return KIRA_FILES_UI_OK;
}

kira_files_ui_err_t kira_files_ui_select_name(kira_files_ui_t *ui, const char *name) {
    if (!ui || !name || name[0] == '\0') {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    for (size_t i = 0U; i < ui->entry_count; ++i) {
        if (strcmp(ui->entries[i].name, name) == 0) {
            ui->cursor = i;
            kira_clamp_viewport(ui);
            return KIRA_FILES_UI_OK;
        }
    }
    return KIRA_FILES_UI_ERR_NOT_FOUND;
}

const kira_files_entry_t *kira_files_ui_selected(const kira_files_ui_t *ui) {
    if (!ui || ui->entry_count == 0U || ui->cursor >= ui->entry_count) {
        return NULL;
    }
    return &ui->entries[ui->cursor];
}

kira_files_ui_err_t kira_files_ui_enter(kira_files_ui_t *ui,
                                        char *out_activated_file,
                                        size_t out_cap) {
    if (out_activated_file && out_cap > 0U) {
        out_activated_file[0] = '\0';
    }
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    const kira_files_entry_t *sel = kira_files_ui_selected(ui);
    if (!sel) {
        return KIRA_FILES_UI_ERR_EMPTY;
    }

    char target[KIRA_FILES_UI_PATH_MAX];
    kira_strlcpy(target, sizeof(target), sel->full_path);

    if (!sel->is_dir) {
        if (out_activated_file && out_cap > 0U) {
            kira_strlcpy(out_activated_file, out_cap, target);
        }
        return KIRA_FILES_UI_ERR_NOT_DIR;
    }
    return kira_load_directory(ui, target, NULL);
}

kira_files_ui_err_t kira_files_ui_parent(kira_files_ui_t *ui) {
    if (!ui || ui->current_path[0] == '\0') {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    if (strcmp(ui->current_path, "/") == 0) {
        return KIRA_FILES_UI_ERR_AT_ROOT;
    }

    const char *slash = strrchr(ui->current_path, '/');
    if (!slash) {
        return KIRA_FILES_UI_ERR_AT_ROOT;
    }

    char child_name[KIRA_FILES_UI_NAME_MAX];
    kira_strlcpy(child_name, sizeof(child_name), slash + 1);

    char parent_path[KIRA_FILES_UI_PATH_MAX];
    if (slash == ui->current_path) {
        kira_strlcpy(parent_path, sizeof(parent_path), "/");
    } else {
        size_t plen = (size_t)(slash - ui->current_path);
        if (plen >= sizeof(parent_path)) {
            plen = sizeof(parent_path) - 1U;
        }
        memcpy(parent_path, ui->current_path, plen);
        parent_path[plen] = '\0';
    }

    return kira_load_directory(ui, parent_path, child_name);
}

kira_files_ui_err_t kira_files_ui_open_breadcrumb(kira_files_ui_t *ui, size_t index) {
    if (!ui) {
        return KIRA_FILES_UI_ERR_INVALID;
    }
    if (index >= ui->breadcrumb_count) {
        return KIRA_FILES_UI_ERR_RANGE;
    }
    char target[KIRA_FILES_UI_PATH_MAX];
    kira_strlcpy(target, sizeof(target), ui->breadcrumbs[index].full_path);
    return kira_load_directory(ui, target, NULL);
}

void kira_files_ui_format_size(uint64_t bytes, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0U) {
        return;
    }
    static const char *units[] = {"B", "KB", "MB", "GB", "TB"};
    if (bytes < 1024U) {
        (void)snprintf(out_buf, out_cap, "%llu B", (unsigned long long)bytes);
        return;
    }
    uint64_t whole = bytes;
    uint64_t rem = 0U;
    size_t u = 0U;
    while (whole >= 1024U && u < 4U) {
        rem = whole % 1024U;
        whole /= 1024U;
        ++u;
    }
    uint64_t tenths = (rem * 10U + 512U) / 1024U;
    if (tenths >= 10U) {
        ++whole;
        tenths = 0U;
    }
    (void)snprintf(out_buf, out_cap, "%llu.%llu %s",
                   (unsigned long long)whole,
                   (unsigned long long)tenths,
                   units[u]);
}

const char *kira_files_ui_sort_name(kira_files_sort_mode_t mode) {
    switch (mode) {
        case KIRA_FILES_SORT_NAME:  return "NAME";
        case KIRA_FILES_SORT_SIZE:  return "SIZE";
        case KIRA_FILES_SORT_MTIME: return "MTIME";
        default:                    return "UNKNOWN";
    }
}

const char *kira_files_ui_strerror(kira_files_ui_err_t err) {
    switch (err) {
        case KIRA_FILES_UI_OK:            return "OK";
        case KIRA_FILES_UI_ERR_INVALID:   return "Invalid argument";
        case KIRA_FILES_UI_ERR_NOMEM:     return "Out of memory";
        case KIRA_FILES_UI_ERR_IO:        return "I/O error";
        case KIRA_FILES_UI_ERR_NOT_FOUND: return "Path not found";
        case KIRA_FILES_UI_ERR_NOT_DIR:   return "Not a directory";
        case KIRA_FILES_UI_ERR_EMPTY:     return "Directory is empty";
        case KIRA_FILES_UI_ERR_AT_ROOT:   return "Already at filesystem root";
        case KIRA_FILES_UI_ERR_RANGE:     return "Index or path out of range";
        default:                          return "Unknown error";
    }
}
