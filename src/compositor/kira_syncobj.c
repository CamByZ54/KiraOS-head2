#include "kira_syncobj.h"

#include <string.h>

static kira_syncobj_slot_t *find_slot(kira_syncobj_table_t *tbl,
                                      uint32_t surface_id,
                                      bool create) {
    kira_syncobj_slot_t *free_slot = NULL;
    for (uint32_t i = 0; i < KIRA_SYNCOBJ_MAX_SLOTS; ++i) {
        if (tbl->slots[i].active) {
            if (tbl->slots[i].surface_id == surface_id) {
                return &tbl->slots[i];
            }
        } else if (free_slot == NULL) {
            free_slot = &tbl->slots[i];
        }
    }
    if (!create || free_slot == NULL) {
        return NULL;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->surface_id = surface_id;
    free_slot->acquire_fd = -1;
    free_slot->release_fd = -1;
    free_slot->active = true;
    tbl->active_count++;
    return free_slot;
}

void kira_syncobj_init(kira_syncobj_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
    for (uint32_t i = 0; i < KIRA_SYNCOBJ_MAX_SLOTS; ++i) {
        tbl->slots[i].acquire_fd = -1;
        tbl->slots[i].release_fd = -1;
    }
}

kira_syncobj_err_t kira_syncobj_set_acquire(kira_syncobj_table_t *tbl,
                                            uint32_t surface_id,
                                            int32_t timeline_fd,
                                            uint64_t point) {
    if (tbl == NULL || surface_id == 0u || timeline_fd < 0) {
        return KIRA_SYNCOBJ_ERR_INVALID;
    }
    if (point == 0u) {
        return KIRA_SYNCOBJ_ERR_ZERO_POINT;
    }
    kira_syncobj_slot_t *slot = find_slot(tbl, surface_id, true);
    if (slot == NULL) {
        return KIRA_SYNCOBJ_ERR_FULL;
    }
    if (slot->last_signaled_acquire != 0u && point <= slot->last_signaled_acquire) {
        return KIRA_SYNCOBJ_ERR_NON_MONOTONIC;
    }
    slot->acquire_fd = timeline_fd;
    slot->acquire_point = point;
    slot->has_acquire = true;
    return KIRA_SYNCOBJ_OK;
}

kira_syncobj_err_t kira_syncobj_set_release(kira_syncobj_table_t *tbl,
                                            uint32_t surface_id,
                                            int32_t timeline_fd,
                                            uint64_t point) {
    if (tbl == NULL || surface_id == 0u || timeline_fd < 0) {
        return KIRA_SYNCOBJ_ERR_INVALID;
    }
    if (point == 0u) {
        return KIRA_SYNCOBJ_ERR_ZERO_POINT;
    }
    kira_syncobj_slot_t *slot = find_slot(tbl, surface_id, true);
    if (slot == NULL) {
        return KIRA_SYNCOBJ_ERR_FULL;
    }
    if (slot->last_signaled_release != 0u && point <= slot->last_signaled_release) {
        return KIRA_SYNCOBJ_ERR_NON_MONOTONIC;
    }
    slot->release_fd = timeline_fd;
    slot->release_point = point;
    slot->has_release = true;
    return KIRA_SYNCOBJ_OK;
}

kira_syncobj_err_t kira_syncobj_validate_commit(kira_syncobj_table_t *tbl,
                                                uint32_t surface_id,
                                                bool has_dmabuf) {
    if (tbl == NULL || surface_id == 0u) {
        return KIRA_SYNCOBJ_ERR_INVALID;
    }
    kira_syncobj_slot_t *slot = find_slot(tbl, surface_id, false);
    if (slot == NULL) {
        return has_dmabuf ? KIRA_SYNCOBJ_ERR_NOT_FOUND : KIRA_SYNCOBJ_OK;
    }
    if (!has_dmabuf) {
        if (slot->has_acquire || slot->has_release) {
            tbl->commits_rejected++;
            return KIRA_SYNCOBJ_ERR_INVALID;
        }
        return KIRA_SYNCOBJ_OK;
    }
    if (!slot->has_acquire || !slot->has_release) {
        tbl->commits_rejected++;
        return KIRA_SYNCOBJ_ERR_MISSING_POINTS;
    }
    /* Per wp_linux_drm_syncobj_v1: acquire & release on same timeline with
     * release_point <= acquire_point would deadlock client/compositor. */
    if (slot->acquire_fd == slot->release_fd &&
        slot->release_point <= slot->acquire_point) {
        tbl->commits_rejected++;
        return KIRA_SYNCOBJ_ERR_SAME_TIMELINE;
    }
    tbl->commits_ok++;
    return KIRA_SYNCOBJ_OK;
}

kira_syncobj_err_t kira_syncobj_mark_presented(kira_syncobj_table_t *tbl,
                                               uint32_t surface_id) {
    if (tbl == NULL || surface_id == 0u) {
        return KIRA_SYNCOBJ_ERR_INVALID;
    }
    kira_syncobj_slot_t *slot = find_slot(tbl, surface_id, false);
    if (slot == NULL) {
        return KIRA_SYNCOBJ_ERR_NOT_FOUND;
    }
    if (slot->has_acquire) {
        slot->last_signaled_acquire = slot->acquire_point;
        slot->has_acquire = false;
    }
    if (slot->has_release) {
        slot->last_signaled_release = slot->release_point;
        slot->has_release = false;
    }
    return KIRA_SYNCOBJ_OK;
}

kira_syncobj_err_t kira_syncobj_remove_surface(kira_syncobj_table_t *tbl,
                                               uint32_t surface_id) {
    if (tbl == NULL || surface_id == 0u) {
        return KIRA_SYNCOBJ_ERR_INVALID;
    }
    kira_syncobj_slot_t *slot = find_slot(tbl, surface_id, false);
    if (slot == NULL) {
        return KIRA_SYNCOBJ_ERR_NOT_FOUND;
    }
    memset(slot, 0, sizeof(*slot));
    slot->acquire_fd = -1;
    slot->release_fd = -1;
    if (tbl->active_count > 0u) {
        tbl->active_count--;
    }
    return KIRA_SYNCOBJ_OK;
}

int kira_syncobj_selftest(void) {
    kira_syncobj_table_t tbl;
    kira_syncobj_init(&tbl);
    if (kira_syncobj_set_acquire(&tbl, 1u, 10, 0u) != KIRA_SYNCOBJ_ERR_ZERO_POINT) {
        return -1;
    }
    if (kira_syncobj_set_acquire(&tbl, 1u, 10, 5u) != KIRA_SYNCOBJ_OK) {
        return -2;
    }
    if (kira_syncobj_validate_commit(&tbl, 1u, true) != KIRA_SYNCOBJ_ERR_MISSING_POINTS) {
        return -3;
    }
    if (kira_syncobj_set_release(&tbl, 1u, 10, 5u) != KIRA_SYNCOBJ_OK) {
        return -4;
    }
    if (kira_syncobj_validate_commit(&tbl, 1u, true) != KIRA_SYNCOBJ_ERR_SAME_TIMELINE) {
        return -5;
    }
    if (kira_syncobj_set_release(&tbl, 1u, 10, 6u) != KIRA_SYNCOBJ_OK) {
        return -6;
    }
    if (kira_syncobj_validate_commit(&tbl, 1u, true) != KIRA_SYNCOBJ_OK) {
        return -7;
    }
    if (kira_syncobj_mark_presented(&tbl, 1u) != KIRA_SYNCOBJ_OK) {
        return -8;
    }
    if (kira_syncobj_set_acquire(&tbl, 1u, 10, 5u) != KIRA_SYNCOBJ_ERR_NON_MONOTONIC) {
        return -9;
    }
    if (kira_syncobj_remove_surface(&tbl, 1u) != KIRA_SYNCOBJ_OK) {
        return -10;
    }
    return 0;
}
