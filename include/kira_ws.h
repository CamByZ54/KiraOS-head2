#ifndef KIRA_WS_H
#define KIRA_WS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.2.0 Multi-Workspace / Virtual Desktop Manager
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Capabilities:
 *   - Up to 8 named virtual workspaces (defaults: Main, Gaming, Dev, Media)
 *   - Dynamic workspace creation, renaming, swapping, and safe removal with
 *     deterministic window migration
 *   - Per-workspace window ID assignment with unique window tracking
 *   - Sticky windows visible across all workspaces without duplication
 *   - Active workspace switching (by index, by name, next/prev with optional
 *     wrap-around, and last-visited toggle)
 *   - Cross-workspace window movement (with optional follow & focus)
 *   - Per-workspace MRU focus memory and status-bar summary formatting
 */

#define KIRA_WS_MAX_WORKSPACES   8U
#define KIRA_WS_MAX_WINDOWS      256U
#define KIRA_WS_NAME_MAX         32U
#define KIRA_WS_INVALID_WIN_ID   0U
#define KIRA_WS_INVALID_INDEX    ((size_t)-1)

/* Status / error codes */
#define KIRA_WS_OK               0
#define KIRA_WS_ERR_ARGS        -1
#define KIRA_WS_ERR_FULL        -2
#define KIRA_WS_ERR_NOT_FOUND   -3
#define KIRA_WS_ERR_EXISTS      -4
#define KIRA_WS_ERR_RANGE       -5
#define KIRA_WS_ERR_STATE       -6

typedef struct {
    char     name[KIRA_WS_NAME_MAX];
    uint32_t focused_win_id;    /* Last focused window on this workspace (0 = none) */
    uint32_t assigned_count;    /* Number of windows whose home is this workspace */
} kira_ws_info_t;

typedef struct {
    uint32_t win_id;            /* Unique non-zero window identifier */
    size_t   workspace_idx;     /* Home workspace index [0..ws_count-1] */
    bool     sticky;            /* True if visible on all workspaces */
    bool     urgent;            /* Optional attention/urgency hint */
    uint64_t focus_seq;         /* Monotonic focus order for MRU fallback */
} kira_ws_window_t;

typedef struct {
    size_t   workspace_count;
    size_t   active_idx;
    size_t   prev_active_idx;
    size_t   total_windows;
    size_t   sticky_windows;
    size_t   active_visible_windows;
    uint64_t switch_count;
} kira_ws_stats_t;

typedef struct {
    kira_ws_info_t   workspaces[KIRA_WS_MAX_WORKSPACES];
    size_t           ws_count;
    size_t           active_idx;
    size_t           prev_active_idx;
    kira_ws_window_t windows[KIRA_WS_MAX_WINDOWS];
    size_t           win_count;
    uint64_t         focus_counter;
    uint64_t         switch_count;
} kira_ws_mgr_t;

/* ------------------------------------------------------------------------- */
/* Lifecycle & Workspace Management                                          */
/* ------------------------------------------------------------------------- */

/* Initialize manager with 4 default workspaces: Main, Gaming, Dev, Media. */
int kira_ws_init(kira_ws_mgr_t *mgr);

/* Initialize an empty manager with 0 workspaces. */
int kira_ws_init_empty(kira_ws_mgr_t *mgr);

/* Create a new named workspace at the end (up to KIRA_WS_MAX_WORKSPACES). */
int kira_ws_create(kira_ws_mgr_t *mgr, const char *name, size_t *out_idx);

/* Rename an existing workspace by index. Rejects empty or duplicate names. */
int kira_ws_rename(kira_ws_mgr_t *mgr, size_t ws_idx, const char *new_name);

/*
 * Destroy a workspace by index.
 * Cannot destroy the last remaining workspace (returns KIRA_WS_ERR_STATE).
 * Windows assigned to ws_idx are migrated to fallback_idx (or index 0 if
 * fallback_idx == KIRA_WS_INVALID_INDEX; if ws_idx == 0, migrates to new 0).
 */
int kira_ws_destroy(kira_ws_mgr_t *mgr, size_t ws_idx, size_t fallback_idx);

/* Swap two workspaces (updating window home indices and active indices). */
int kira_ws_swap(kira_ws_mgr_t *mgr, size_t idx_a, size_t idx_b);

/* Query workspace metadata and lookup. */
size_t      kira_ws_count(const kira_ws_mgr_t *mgr);
size_t      kira_ws_find_by_name(const kira_ws_mgr_t *mgr, const char *name);
int         kira_ws_get_info(const kira_ws_mgr_t *mgr, size_t ws_idx,
                             kira_ws_info_t *out_info);
const char *kira_ws_get_name(const kira_ws_mgr_t *mgr, size_t ws_idx);

/* ------------------------------------------------------------------------- */
/* Active Workspace Switching                                                */
/* ------------------------------------------------------------------------- */

int         kira_ws_switch(kira_ws_mgr_t *mgr, size_t ws_idx);
int         kira_ws_switch_by_name(kira_ws_mgr_t *mgr, const char *name);
int         kira_ws_switch_next(kira_ws_mgr_t *mgr, bool wrap);
int         kira_ws_switch_prev(kira_ws_mgr_t *mgr, bool wrap);
int         kira_ws_switch_last(kira_ws_mgr_t *mgr);

size_t      kira_ws_get_active(const kira_ws_mgr_t *mgr);
size_t      kira_ws_get_prev_active(const kira_ws_mgr_t *mgr);
const char *kira_ws_get_active_name(const kira_ws_mgr_t *mgr);

/* ------------------------------------------------------------------------- */
/* Window Assignment, Sticky State & Cross-Workspace Movement                */
/* ------------------------------------------------------------------------- */

/* Assign a new unique non-zero window ID to a specific workspace. */
int  kira_ws_window_add(kira_ws_mgr_t *mgr, uint32_t win_id, size_t ws_idx);

/* Assign a new unique non-zero window ID to the currently active workspace. */
int  kira_ws_window_add_active(kira_ws_mgr_t *mgr, uint32_t win_id);

/* Remove a window from the manager and update per-workspace focus state. */
int  kira_ws_window_remove(kira_ws_mgr_t *mgr, uint32_t win_id);

/* Move a window to target_ws_idx (updating focus on the source workspace). */
int  kira_ws_window_move(kira_ws_mgr_t *mgr, uint32_t win_id,
                         size_t target_ws_idx);

/* Move a window to the named workspace. */
int  kira_ws_window_move_by_name(kira_ws_mgr_t *mgr, uint32_t win_id,
                                 const char *target_ws_name);

/* Move a window to target_ws_idx, switch to target_ws_idx, and focus it. */
int  kira_ws_window_move_and_follow(kira_ws_mgr_t *mgr, uint32_t win_id,
                                    size_t target_ws_idx);

/* Set or clear sticky flag (visible on all workspaces). */
int  kira_ws_window_set_sticky(kira_ws_mgr_t *mgr, uint32_t win_id,
                               bool sticky);

/* Set or clear urgency/attention flag on a window. */
int  kira_ws_window_set_urgent(kira_ws_mgr_t *mgr, uint32_t win_id,
                               bool urgent);

/* Focus a window on the currently active workspace (must be visible on it). */
int  kira_ws_window_focus(kira_ws_mgr_t *mgr, uint32_t win_id);

/* Window queries */
bool     kira_ws_window_exists(const kira_ws_mgr_t *mgr, uint32_t win_id);
bool     kira_ws_window_is_sticky(const kira_ws_mgr_t *mgr, uint32_t win_id);
bool     kira_ws_window_is_visible(const kira_ws_mgr_t *mgr, uint32_t win_id);
bool     kira_ws_window_is_visible_on(const kira_ws_mgr_t *mgr,
                                      uint32_t win_id, size_t ws_idx);
int      kira_ws_window_get(const kira_ws_mgr_t *mgr, uint32_t win_id,
                            kira_ws_window_t *out_win);
int      kira_ws_window_get_workspace(const kira_ws_mgr_t *mgr,
                                      uint32_t win_id, size_t *out_ws_idx);
uint32_t kira_ws_get_focused_window(const kira_ws_mgr_t *mgr, size_t ws_idx);

/* ------------------------------------------------------------------------- */
/* Window Listing, Stats & Status Formatting                                 */
/* ------------------------------------------------------------------------- */

/*
 * List all windows visible on ws_idx (windows assigned to ws_idx plus all
 * sticky windows, deduplicated). Writes up to max_ids into out_ids and sets
 * *out_count to the total number of visible windows (even if max_ids is smaller).
 */
int kira_ws_get_visible_windows(const kira_ws_mgr_t *mgr, size_t ws_idx,
                                uint32_t *out_ids, size_t max_ids,
                                size_t *out_count);

/* List windows whose home workspace is ws_idx. */
int kira_ws_get_assigned_windows(const kira_ws_mgr_t *mgr, size_t ws_idx,
                                 uint32_t *out_ids, size_t max_ids,
                                 size_t *out_count);

/* List all sticky windows across the manager. */
int kira_ws_get_sticky_windows(const kira_ws_mgr_t *mgr, uint32_t *out_ids,
                               size_t max_ids, size_t *out_count);

/* Check if any window assigned to ws_idx has the urgent flag set. */
bool kira_ws_has_urgent(const kira_ws_mgr_t *mgr, size_t ws_idx);

/* Collect manager-wide statistics. */
int kira_ws_get_stats(const kira_ws_mgr_t *mgr, kira_ws_stats_t *out_stats);

/*
 * Format a compact workspace bar summary, e.g.:
 * "[1:Main* (2)] [2:Gaming (1)] [3:Dev (0)] [4:Media (1)]"
 * Returns number of characters written (excluding NUL), or negative error code.
 */
int kira_ws_format_summary(const kira_ws_mgr_t *mgr, char *buf,
                           size_t buf_size);

#endif /* KIRA_WS_H */
