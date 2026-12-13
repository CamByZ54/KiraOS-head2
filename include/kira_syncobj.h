#ifndef KIRA_SYNCOBJ_H
#define KIRA_SYNCOBJ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N126 Kira-SyncObj: Wayland wp_linux_drm_syncobj_v1 explicit timeline sync
 * and iOS CAMetalLayer dma-buf frame acquire/release point state machine.
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#define KIRA_SYNCOBJ_MAX_SLOTS 16u

typedef enum {
    KIRA_SYNCOBJ_OK = 0,
    KIRA_SYNCOBJ_ERR_INVALID = -1,
    KIRA_SYNCOBJ_ERR_ZERO_POINT = -2,
    KIRA_SYNCOBJ_ERR_NON_MONOTONIC = -3,
    KIRA_SYNCOBJ_ERR_SAME_TIMELINE = -4,
    KIRA_SYNCOBJ_ERR_FULL = -5,
    KIRA_SYNCOBJ_ERR_NOT_FOUND = -6,
    KIRA_SYNCOBJ_ERR_MISSING_POINTS = -7
} kira_syncobj_err_t;

typedef struct {
    uint32_t surface_id;
    int32_t  acquire_fd;
    uint64_t acquire_point;
    int32_t  release_fd;
    uint64_t release_point;
    uint64_t last_signaled_acquire;
    uint64_t last_signaled_release;
    bool     has_acquire;
    bool     has_release;
    bool     active;
} kira_syncobj_slot_t;

typedef struct {
    kira_syncobj_slot_t slots[KIRA_SYNCOBJ_MAX_SLOTS];
    uint32_t            active_count;
    uint32_t            commits_ok;
    uint32_t            commits_rejected;
} kira_syncobj_table_t;

void kira_syncobj_init(kira_syncobj_table_t *tbl);
kira_syncobj_err_t kira_syncobj_set_acquire(kira_syncobj_table_t *tbl,
                                            uint32_t surface_id,
                                            int32_t timeline_fd,
                                            uint64_t point);
kira_syncobj_err_t kira_syncobj_set_release(kira_syncobj_table_t *tbl,
                                            uint32_t surface_id,
                                            int32_t timeline_fd,
                                            uint64_t point);
kira_syncobj_err_t kira_syncobj_validate_commit(kira_syncobj_table_t *tbl,
                                                uint32_t surface_id,
                                                bool has_dmabuf);
kira_syncobj_err_t kira_syncobj_mark_presented(kira_syncobj_table_t *tbl,
                                               uint32_t surface_id);
kira_syncobj_err_t kira_syncobj_remove_surface(kira_syncobj_table_t *tbl,
                                               uint32_t surface_id);
int kira_syncobj_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SYNCOBJ_H */
