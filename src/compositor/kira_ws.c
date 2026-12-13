#include "kira_ws.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Internal helpers                                                          */
/* ------------------------------------------------------------------------- */

static void copy_name(char dst[KIRA_WS_NAME_MAX], const char *src) {
    size_t len = strlen(src);
    if (len >= KIRA_WS_NAME_MAX) {
        len = KIRA_WS_NAME_MAX - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static bool is_valid_name(const char *name) {
    return (name != NULL && name[0] != '\0');
}

static size_t find_window_slot(const kira_ws_mgr_t *mgr, uint32_t win_id) {
    if (mgr == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_INVALID_INDEX;
    }
    for (size_t i = 0; i < mgr->win_count; i++) {
        if (mgr->windows[i].win_id == win_id) {
            return i;
        }
    }
    return KIRA_WS_INVALID_INDEX;
}

static bool window_visible_on_ws(const kira_ws_window_t *w, size_t ws_idx) {
    return (w->sticky || w->workspace_idx == ws_idx);
}

static void refresh_workspace_focus(kira_ws_mgr_t *mgr, size_t ws_idx) {
    if (ws_idx >= mgr->ws_count) {
        return;
    }

    uint32_t cur = mgr->workspaces[ws_idx].focused_win_id;
    if (cur != KIRA_WS_INVALID_WIN_ID) {
        size_t slot = find_window_slot(mgr, cur);
        if (slot != KIRA_WS_INVALID_INDEX &&
            window_visible_on_ws(&mgr->windows[slot], ws_idx)) {
            return;
        }
    }

    /* Fall back to most recently focused window visible on ws_idx. */
    uint32_t best_id = KIRA_WS_INVALID_WIN_ID;
    uint64_t best_seq = 0U;
    for (size_t i = 0; i < mgr->win_count; i++) {
        const kira_ws_window_t *w = &mgr->windows[i];
        if (!window_visible_on_ws(w, ws_idx)) {
            continue;
        }
        if (best_id == KIRA_WS_INVALID_WIN_ID || w->focus_seq > best_seq) {
            best_id = w->win_id;
            best_seq = w->focus_seq;
        }
    }
    mgr->workspaces[ws_idx].focused_win_id = best_id;
}

static void recompute_assigned_counts(kira_ws_mgr_t *mgr) {
    for (size_t i = 0; i < mgr->ws_count; i++) {
        mgr->workspaces[i].assigned_count = 0U;
    }
    for (size_t i = 0; i < mgr->win_count; i++) {
        size_t idx = mgr->windows[i].workspace_idx;
        if (idx < mgr->ws_count) {
            mgr->workspaces[idx].assigned_count++;
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Lifecycle & Workspace Management                                          */
/* ------------------------------------------------------------------------- */

int kira_ws_init_empty(kira_ws_mgr_t *mgr) {
    if (mgr == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    memset(mgr, 0, sizeof(*mgr));
    mgr->active_idx = KIRA_WS_INVALID_INDEX;
    mgr->prev_active_idx = KIRA_WS_INVALID_INDEX;
    return KIRA_WS_OK;
}

int kira_ws_init(kira_ws_mgr_t *mgr) {
    static const char *const k_defaults[4] = {
        "Main", "Gaming", "Dev", "Media"
    };

    int rc = kira_ws_init_empty(mgr);
    if (rc != KIRA_WS_OK) {
        return rc;
    }
    for (size_t i = 0; i < 4U; i++) {
        rc = kira_ws_create(mgr, k_defaults[i], NULL);
        if (rc != KIRA_WS_OK) {
            return rc;
        }
    }
    mgr->active_idx = 0U;
    mgr->prev_active_idx = 0U;
    return KIRA_WS_OK;
}

int kira_ws_create(kira_ws_mgr_t *mgr, const char *name, size_t *out_idx) {
    if (mgr == NULL || !is_valid_name(name)) {
        return KIRA_WS_ERR_ARGS;
    }
    if (mgr->ws_count >= KIRA_WS_MAX_WORKSPACES) {
        return KIRA_WS_ERR_FULL;
    }
    if (kira_ws_find_by_name(mgr, name) != KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_EXISTS;
    }

    size_t idx = mgr->ws_count;
    memset(&mgr->workspaces[idx], 0, sizeof(mgr->workspaces[idx]));
    copy_name(mgr->workspaces[idx].name, name);
    mgr->workspaces[idx].focused_win_id = KIRA_WS_INVALID_WIN_ID;
    mgr->workspaces[idx].assigned_count = 0U;
    mgr->ws_count++;

    if (mgr->ws_count == 1U) {
        mgr->active_idx = 0U;
        mgr->prev_active_idx = 0U;
    }
    refresh_workspace_focus(mgr, idx);

    if (out_idx != NULL) {
        *out_idx = idx;
    }
    return KIRA_WS_OK;
}

int kira_ws_rename(kira_ws_mgr_t *mgr, size_t ws_idx, const char *new_name) {
    if (mgr == NULL || !is_valid_name(new_name)) {
        return KIRA_WS_ERR_ARGS;
    }
    if (ws_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    size_t existing = kira_ws_find_by_name(mgr, new_name);
    if (existing != KIRA_WS_INVALID_INDEX && existing != ws_idx) {
        return KIRA_WS_ERR_EXISTS;
    }

    copy_name(mgr->workspaces[ws_idx].name, new_name);
    return KIRA_WS_OK;
}

int kira_ws_destroy(kira_ws_mgr_t *mgr, size_t ws_idx, size_t fallback_idx) {
    if (mgr == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (ws_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    if (mgr->ws_count <= 1U) {
        return KIRA_WS_ERR_STATE;
    }

    /* Resolve fallback workspace before shifting indices. */
    size_t resolved_fb = fallback_idx;
    if (resolved_fb == KIRA_WS_INVALID_INDEX) {
        resolved_fb = (ws_idx == 0U) ? 1U : 0U;
    } else if (resolved_fb >= mgr->ws_count || resolved_fb == ws_idx) {
        return KIRA_WS_ERR_ARGS;
    }

    /* Compute post-shift index for the fallback workspace. */
    size_t new_fb = (resolved_fb > ws_idx) ? (resolved_fb - 1U) : resolved_fb;

    /* Migrate windows assigned to ws_idx and adjust shifted indices. */
    for (size_t i = 0; i < mgr->win_count; i++) {
        if (mgr->windows[i].workspace_idx == ws_idx) {
            mgr->windows[i].workspace_idx = new_fb;
        } else if (mgr->windows[i].workspace_idx > ws_idx) {
            mgr->windows[i].workspace_idx--;
        }
    }

    /* Compact workspaces array. */
    for (size_t i = ws_idx; i + 1U < mgr->ws_count; i++) {
        mgr->workspaces[i] = mgr->workspaces[i + 1U];
    }
    mgr->ws_count--;
    memset(&mgr->workspaces[mgr->ws_count], 0,
           sizeof(mgr->workspaces[mgr->ws_count]));

    /* Update active_idx and prev_active_idx. */
    if (mgr->active_idx == ws_idx) {
        mgr->active_idx = new_fb;
    } else if (mgr->active_idx > ws_idx) {
        mgr->active_idx--;
    }

    if (mgr->prev_active_idx == ws_idx) {
        mgr->prev_active_idx = mgr->active_idx;
    } else if (mgr->prev_active_idx > ws_idx) {
        mgr->prev_active_idx--;
    }

    recompute_assigned_counts(mgr);
    for (size_t i = 0; i < mgr->ws_count; i++) {
        refresh_workspace_focus(mgr, i);
    }
    return KIRA_WS_OK;
}

int kira_ws_swap(kira_ws_mgr_t *mgr, size_t idx_a, size_t idx_b) {
    if (mgr == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (idx_a >= mgr->ws_count || idx_b >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    if (idx_a == idx_b) {
        return KIRA_WS_OK;
    }

    kira_ws_info_t tmp = mgr->workspaces[idx_a];
    mgr->workspaces[idx_a] = mgr->workspaces[idx_b];
    mgr->workspaces[idx_b] = tmp;

    for (size_t i = 0; i < mgr->win_count; i++) {
        if (mgr->windows[i].workspace_idx == idx_a) {
            mgr->windows[i].workspace_idx = idx_b;
        } else if (mgr->windows[i].workspace_idx == idx_b) {
            mgr->windows[i].workspace_idx = idx_a;
        }
    }

    if (mgr->active_idx == idx_a) {
        mgr->active_idx = idx_b;
    } else if (mgr->active_idx == idx_b) {
        mgr->active_idx = idx_a;
    }

    if (mgr->prev_active_idx == idx_a) {
        mgr->prev_active_idx = idx_b;
    } else if (mgr->prev_active_idx == idx_b) {
        mgr->prev_active_idx = idx_a;
    }

    return KIRA_WS_OK;
}

size_t kira_ws_count(const kira_ws_mgr_t *mgr) {
    if (mgr == NULL) {
        return 0U;
    }
    return mgr->ws_count;
}

size_t kira_ws_find_by_name(const kira_ws_mgr_t *mgr, const char *name) {
    if (mgr == NULL || !is_valid_name(name)) {
        return KIRA_WS_INVALID_INDEX;
    }
    for (size_t i = 0; i < mgr->ws_count; i++) {
        if (strcmp(mgr->workspaces[i].name, name) == 0) {
            return i;
        }
    }
    return KIRA_WS_INVALID_INDEX;
}

int kira_ws_get_info(const kira_ws_mgr_t *mgr, size_t ws_idx,
                     kira_ws_info_t *out_info) {
    if (mgr == NULL || out_info == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (ws_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    *out_info = mgr->workspaces[ws_idx];
    return KIRA_WS_OK;
}

const char *kira_ws_get_name(const kira_ws_mgr_t *mgr, size_t ws_idx) {
    if (mgr == NULL || ws_idx >= mgr->ws_count) {
        return NULL;
    }
    return mgr->workspaces[ws_idx].name;
}

/* ------------------------------------------------------------------------- */
/* Active Workspace Switching                                                */
/* ------------------------------------------------------------------------- */

int kira_ws_switch(kira_ws_mgr_t *mgr, size_t ws_idx) {
    if (mgr == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (mgr->ws_count == 0U) {
        return KIRA_WS_ERR_STATE;
    }
    if (ws_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    if (ws_idx == mgr->active_idx) {
        return KIRA_WS_OK;
    }

    mgr->prev_active_idx = mgr->active_idx;
    mgr->active_idx = ws_idx;
    mgr->switch_count++;
    refresh_workspace_focus(mgr, ws_idx);
    return KIRA_WS_OK;
}

int kira_ws_switch_by_name(kira_ws_mgr_t *mgr, const char *name) {
    if (mgr == NULL || !is_valid_name(name)) {
        return KIRA_WS_ERR_ARGS;
    }
    size_t idx = kira_ws_find_by_name(mgr, name);
    if (idx == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }
    return kira_ws_switch(mgr, idx);
}

int kira_ws_switch_next(kira_ws_mgr_t *mgr, bool wrap) {
    if (mgr == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (mgr->ws_count == 0U) {
        return KIRA_WS_ERR_STATE;
    }
    if (mgr->active_idx + 1U < mgr->ws_count) {
        return kira_ws_switch(mgr, mgr->active_idx + 1U);
    }
    if (wrap) {
        return kira_ws_switch(mgr, 0U);
    }
    return KIRA_WS_OK;
}

int kira_ws_switch_prev(kira_ws_mgr_t *mgr, bool wrap) {
    if (mgr == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (mgr->ws_count == 0U) {
        return KIRA_WS_ERR_STATE;
    }
    if (mgr->active_idx > 0U) {
        return kira_ws_switch(mgr, mgr->active_idx - 1U);
    }
    if (wrap) {
        return kira_ws_switch(mgr, mgr->ws_count - 1U);
    }
    return KIRA_WS_OK;
}

int kira_ws_switch_last(kira_ws_mgr_t *mgr) {
    if (mgr == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (mgr->ws_count == 0U || mgr->prev_active_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_STATE;
    }
    return kira_ws_switch(mgr, mgr->prev_active_idx);
}

size_t kira_ws_get_active(const kira_ws_mgr_t *mgr) {
    if (mgr == NULL || mgr->ws_count == 0U) {
        return KIRA_WS_INVALID_INDEX;
    }
    return mgr->active_idx;
}

size_t kira_ws_get_prev_active(const kira_ws_mgr_t *mgr) {
    if (mgr == NULL || mgr->ws_count == 0U) {
        return KIRA_WS_INVALID_INDEX;
    }
    return mgr->prev_active_idx;
}

const char *kira_ws_get_active_name(const kira_ws_mgr_t *mgr) {
    if (mgr == NULL || mgr->ws_count == 0U ||
        mgr->active_idx >= mgr->ws_count) {
        return NULL;
    }
    return mgr->workspaces[mgr->active_idx].name;
}

/* ------------------------------------------------------------------------- */
/* Window Assignment, Sticky State & Cross-Workspace Movement                */
/* ------------------------------------------------------------------------- */

int kira_ws_window_add(kira_ws_mgr_t *mgr, uint32_t win_id, size_t ws_idx) {
    if (mgr == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    if (ws_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    if (find_window_slot(mgr, win_id) != KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_EXISTS;
    }
    if (mgr->win_count >= KIRA_WS_MAX_WINDOWS) {
        return KIRA_WS_ERR_FULL;
    }

    mgr->focus_counter++;
    kira_ws_window_t *w = &mgr->windows[mgr->win_count++];
    w->win_id = win_id;
    w->workspace_idx = ws_idx;
    w->sticky = false;
    w->urgent = false;
    w->focus_seq = mgr->focus_counter;

    mgr->workspaces[ws_idx].assigned_count++;
    mgr->workspaces[ws_idx].focused_win_id = win_id;
    return KIRA_WS_OK;
}

int kira_ws_window_add_active(kira_ws_mgr_t *mgr, uint32_t win_id) {
    if (mgr == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    if (mgr->ws_count == 0U || mgr->active_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_STATE;
    }
    return kira_ws_window_add(mgr, win_id, mgr->active_idx);
}

int kira_ws_window_remove(kira_ws_mgr_t *mgr, uint32_t win_id) {
    if (mgr == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }

    size_t old_ws = mgr->windows[slot].workspace_idx;
    bool was_sticky = mgr->windows[slot].sticky;

    for (size_t i = slot; i + 1U < mgr->win_count; i++) {
        mgr->windows[i] = mgr->windows[i + 1U];
    }
    mgr->win_count--;
    memset(&mgr->windows[mgr->win_count], 0,
           sizeof(mgr->windows[mgr->win_count]));

    if (old_ws < mgr->ws_count && mgr->workspaces[old_ws].assigned_count > 0U) {
        mgr->workspaces[old_ws].assigned_count--;
    }

    if (was_sticky) {
        for (size_t i = 0; i < mgr->ws_count; i++) {
            if (mgr->workspaces[i].focused_win_id == win_id) {
                mgr->workspaces[i].focused_win_id = KIRA_WS_INVALID_WIN_ID;
                refresh_workspace_focus(mgr, i);
            }
        }
    } else if (old_ws < mgr->ws_count &&
               mgr->workspaces[old_ws].focused_win_id == win_id) {
        mgr->workspaces[old_ws].focused_win_id = KIRA_WS_INVALID_WIN_ID;
        refresh_workspace_focus(mgr, old_ws);
    }

    return KIRA_WS_OK;
}

int kira_ws_window_move(kira_ws_mgr_t *mgr, uint32_t win_id,
                        size_t target_ws_idx) {
    if (mgr == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    if (target_ws_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }

    size_t old_ws = mgr->windows[slot].workspace_idx;
    if (old_ws == target_ws_idx) {
        return KIRA_WS_OK;
    }

    mgr->windows[slot].workspace_idx = target_ws_idx;
    if (old_ws < mgr->ws_count && mgr->workspaces[old_ws].assigned_count > 0U) {
        mgr->workspaces[old_ws].assigned_count--;
    }
    mgr->workspaces[target_ws_idx].assigned_count++;

    if (!mgr->windows[slot].sticky &&
        mgr->workspaces[old_ws].focused_win_id == win_id) {
        mgr->workspaces[old_ws].focused_win_id = KIRA_WS_INVALID_WIN_ID;
        refresh_workspace_focus(mgr, old_ws);
    }
    if (mgr->workspaces[target_ws_idx].focused_win_id ==
        KIRA_WS_INVALID_WIN_ID) {
        mgr->workspaces[target_ws_idx].focused_win_id = win_id;
    }

    return KIRA_WS_OK;
}

int kira_ws_window_move_by_name(kira_ws_mgr_t *mgr, uint32_t win_id,
                                const char *target_ws_name) {
    if (mgr == NULL || !is_valid_name(target_ws_name)) {
        return KIRA_WS_ERR_ARGS;
    }
    size_t idx = kira_ws_find_by_name(mgr, target_ws_name);
    if (idx == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }
    return kira_ws_window_move(mgr, win_id, idx);
}

int kira_ws_window_move_and_follow(kira_ws_mgr_t *mgr, uint32_t win_id,
                                   size_t target_ws_idx) {
    int rc = kira_ws_window_move(mgr, win_id, target_ws_idx);
    if (rc != KIRA_WS_OK) {
        return rc;
    }
    rc = kira_ws_switch(mgr, target_ws_idx);
    if (rc != KIRA_WS_OK) {
        return rc;
    }
    return kira_ws_window_focus(mgr, win_id);
}

int kira_ws_window_set_sticky(kira_ws_mgr_t *mgr, uint32_t win_id,
                              bool sticky) {
    if (mgr == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }

    bool prev = mgr->windows[slot].sticky;
    if (prev == sticky) {
        return KIRA_WS_OK;
    }

    mgr->windows[slot].sticky = sticky;
    if (!sticky) {
        /* Window is no longer visible on workspaces other than its home. */
        size_t home = mgr->windows[slot].workspace_idx;
        for (size_t i = 0; i < mgr->ws_count; i++) {
            if (i != home && mgr->workspaces[i].focused_win_id == win_id) {
                mgr->workspaces[i].focused_win_id = KIRA_WS_INVALID_WIN_ID;
                refresh_workspace_focus(mgr, i);
            }
        }
    } else {
        /* If another workspace had no focused window, sticky window can fill it. */
        for (size_t i = 0; i < mgr->ws_count; i++) {
            if (mgr->workspaces[i].focused_win_id == KIRA_WS_INVALID_WIN_ID) {
                mgr->workspaces[i].focused_win_id = win_id;
            }
        }
    }
    return KIRA_WS_OK;
}

int kira_ws_window_set_urgent(kira_ws_mgr_t *mgr, uint32_t win_id,
                              bool urgent) {
    if (mgr == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }
    mgr->windows[slot].urgent = urgent;
    return KIRA_WS_OK;
}

int kira_ws_window_focus(kira_ws_mgr_t *mgr, uint32_t win_id) {
    if (mgr == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    if (mgr->ws_count == 0U || mgr->active_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_STATE;
    }
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }
    if (!window_visible_on_ws(&mgr->windows[slot], mgr->active_idx)) {
        return KIRA_WS_ERR_STATE;
    }

    mgr->focus_counter++;
    mgr->windows[slot].focus_seq = mgr->focus_counter;
    mgr->windows[slot].urgent = false;
    mgr->workspaces[mgr->active_idx].focused_win_id = win_id;
    return KIRA_WS_OK;
}

bool kira_ws_window_exists(const kira_ws_mgr_t *mgr, uint32_t win_id) {
    return (find_window_slot(mgr, win_id) != KIRA_WS_INVALID_INDEX);
}

bool kira_ws_window_is_sticky(const kira_ws_mgr_t *mgr, uint32_t win_id) {
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return false;
    }
    return mgr->windows[slot].sticky;
}

bool kira_ws_window_is_visible(const kira_ws_mgr_t *mgr, uint32_t win_id) {
    if (mgr == NULL || mgr->ws_count == 0U ||
        mgr->active_idx >= mgr->ws_count) {
        return false;
    }
    return kira_ws_window_is_visible_on(mgr, win_id, mgr->active_idx);
}

bool kira_ws_window_is_visible_on(const kira_ws_mgr_t *mgr, uint32_t win_id,
                                  size_t ws_idx) {
    if (mgr == NULL || ws_idx >= mgr->ws_count) {
        return false;
    }
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return false;
    }
    return window_visible_on_ws(&mgr->windows[slot], ws_idx);
}

int kira_ws_window_get(const kira_ws_mgr_t *mgr, uint32_t win_id,
                       kira_ws_window_t *out_win) {
    if (mgr == NULL || out_win == NULL || win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }
    *out_win = mgr->windows[slot];
    return KIRA_WS_OK;
}

int kira_ws_window_get_workspace(const kira_ws_mgr_t *mgr, uint32_t win_id,
                                 size_t *out_ws_idx) {
    if (mgr == NULL || out_ws_idx == NULL ||
        win_id == KIRA_WS_INVALID_WIN_ID) {
        return KIRA_WS_ERR_ARGS;
    }
    size_t slot = find_window_slot(mgr, win_id);
    if (slot == KIRA_WS_INVALID_INDEX) {
        return KIRA_WS_ERR_NOT_FOUND;
    }
    *out_ws_idx = mgr->windows[slot].workspace_idx;
    return KIRA_WS_OK;
}

uint32_t kira_ws_get_focused_window(const kira_ws_mgr_t *mgr, size_t ws_idx) {
    if (mgr == NULL || ws_idx >= mgr->ws_count) {
        return KIRA_WS_INVALID_WIN_ID;
    }
    return mgr->workspaces[ws_idx].focused_win_id;
}

/* ------------------------------------------------------------------------- */
/* Window Listing, Stats & Status Formatting                                 */
/* ------------------------------------------------------------------------- */

int kira_ws_get_visible_windows(const kira_ws_mgr_t *mgr, size_t ws_idx,
                                uint32_t *out_ids, size_t max_ids,
                                size_t *out_count) {
    if (mgr == NULL || out_count == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (ws_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    if (max_ids > 0U && out_ids == NULL) {
        return KIRA_WS_ERR_ARGS;
    }

    size_t total = 0U;
    for (size_t i = 0; i < mgr->win_count; i++) {
        if (window_visible_on_ws(&mgr->windows[i], ws_idx)) {
            if (total < max_ids) {
                out_ids[total] = mgr->windows[i].win_id;
            }
            total++;
        }
    }
    *out_count = total;
    return KIRA_WS_OK;
}

int kira_ws_get_assigned_windows(const kira_ws_mgr_t *mgr, size_t ws_idx,
                                 uint32_t *out_ids, size_t max_ids,
                                 size_t *out_count) {
    if (mgr == NULL || out_count == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (ws_idx >= mgr->ws_count) {
        return KIRA_WS_ERR_RANGE;
    }
    if (max_ids > 0U && out_ids == NULL) {
        return KIRA_WS_ERR_ARGS;
    }

    size_t total = 0U;
    for (size_t i = 0; i < mgr->win_count; i++) {
        if (mgr->windows[i].workspace_idx == ws_idx) {
            if (total < max_ids) {
                out_ids[total] = mgr->windows[i].win_id;
            }
            total++;
        }
    }
    *out_count = total;
    return KIRA_WS_OK;
}

int kira_ws_get_sticky_windows(const kira_ws_mgr_t *mgr, uint32_t *out_ids,
                               size_t max_ids, size_t *out_count) {
    if (mgr == NULL || out_count == NULL) {
        return KIRA_WS_ERR_ARGS;
    }
    if (max_ids > 0U && out_ids == NULL) {
        return KIRA_WS_ERR_ARGS;
    }

    size_t total = 0U;
    for (size_t i = 0; i < mgr->win_count; i++) {
        if (mgr->windows[i].sticky) {
            if (total < max_ids) {
                out_ids[total] = mgr->windows[i].win_id;
            }
            total++;
        }
    }
    *out_count = total;
    return KIRA_WS_OK;
}

bool kira_ws_has_urgent(const kira_ws_mgr_t *mgr, size_t ws_idx) {
    if (mgr == NULL || ws_idx >= mgr->ws_count) {
        return false;
    }
    for (size_t i = 0; i < mgr->win_count; i++) {
        if (mgr->windows[i].workspace_idx == ws_idx && mgr->windows[i].urgent) {
            return true;
        }
    }
    return false;
}

int kira_ws_get_stats(const kira_ws_mgr_t *mgr, kira_ws_stats_t *out_stats) {
    if (mgr == NULL || out_stats == NULL) {
        return KIRA_WS_ERR_ARGS;
    }

    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->workspace_count = mgr->ws_count;
    out_stats->active_idx = mgr->active_idx;
    out_stats->prev_active_idx = mgr->prev_active_idx;
    out_stats->total_windows = mgr->win_count;
    out_stats->switch_count = mgr->switch_count;

    size_t sticky_cnt = 0U;
    size_t active_vis = 0U;
    for (size_t i = 0; i < mgr->win_count; i++) {
        if (mgr->windows[i].sticky) {
            sticky_cnt++;
        }
        if (mgr->ws_count > 0U && mgr->active_idx < mgr->ws_count &&
            window_visible_on_ws(&mgr->windows[i], mgr->active_idx)) {
            active_vis++;
        }
    }
    out_stats->sticky_windows = sticky_cnt;
    out_stats->active_visible_windows = active_vis;
    return KIRA_WS_OK;
}

int kira_ws_format_summary(const kira_ws_mgr_t *mgr, char *buf,
                           size_t buf_size) {
    if (mgr == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_WS_ERR_ARGS;
    }

    buf[0] = '\0';
    size_t pos = 0U;

    for (size_t i = 0; i < mgr->ws_count; i++) {
        size_t vis_count = 0U;
        (void)kira_ws_get_visible_windows(mgr, i, NULL, 0U, &vis_count);

        const char *active_mark = (i == mgr->active_idx) ? "*" : "";
        const char *urgent_mark = kira_ws_has_urgent(mgr, i) ? "!" : "";
        const char *sep = (i > 0U) ? " " : "";

        int n = snprintf(buf + pos, buf_size - pos, "%s[%zu:%s%s%s (%zu)]",
                         sep, i + 1U, mgr->workspaces[i].name, active_mark,
                         urgent_mark, vis_count);
        if (n < 0) {
            return KIRA_WS_ERR_STATE;
        }
        if ((size_t)n >= buf_size - pos) {
            pos = buf_size - 1U;
            buf[pos] = '\0';
            break;
        }
        pos += (size_t)n;
    }

    return (int)pos;
}
