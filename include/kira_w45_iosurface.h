#ifndef KIRA_W45_IOSURFACE_H
#define KIRA_W45_IOSURFACE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Module N185: Kira-WindowServerIOSurface (Wave 45 Team 2 T2-1) */

#define KIRA_IOSURF_MAX_SURFACES    16u
#define KIRA_IOSURF_MAX_PLANES      4u
#define KIRA_IOSURF_MAX_DIM         16384u
#define KIRA_IOSURF_STRIDE_ALIGN    64u
#define KIRA_IOSURF_MAX_PLANE_BYTES (2147483648ULL) /* 2 GiB cap per plane */

enum kira_w45_iosurf_err {
    KIRA_IOSURF_OK          = 0,
    KIRA_IOSURF_ERR_INVAL   = -1,
    KIRA_IOSURF_ERR_NOMEM   = -2,
    KIRA_IOSURF_ERR_NOENT   = -3,
    KIRA_IOSURF_ERR_PERM    = -4,
    KIRA_IOSURF_ERR_STATE   = -5,
    KIRA_IOSURF_ERR_OVERFLOW = -6,
    KIRA_IOSURF_ERR_ALIGN   = -7,
    KIRA_IOSURF_ERR_BOUNDS  = -8
};

typedef enum kira_w45_iosurf_fence_state {
    KIRA_IOSURF_FENCE_IDLE     = 0,
    KIRA_IOSURF_FENCE_ACQUIRED = 1,
    KIRA_IOSURF_FENCE_RELEASED = 2
} kira_w45_iosurf_fence_state_t;

typedef struct kira_w45_iosurf_rect {
    uint32_t x;
    uint32_t y;
    uint32_t w;
    uint32_t h;
} kira_w45_iosurf_rect_t;

typedef struct kira_w45_iosurf_plane {
    uint32_t stride;
    uint32_t height;
    uint64_t offset;
    uint64_t byte_size;
    bool     active;
} kira_w45_iosurf_plane_t;

typedef struct kira_w45_iosurf_entry {
    uint32_t                      handle;
    uint32_t                      owner_pid;
    uint32_t                      width;
    uint32_t                      height;
    uint32_t                      bpp;
    uint32_t                      bytes_per_pixel;
    uint32_t                      plane_count;
    uint64_t                      generation;
    uint64_t                      acquire_fence;
    uint64_t                      release_fence;
    uint64_t                      total_bytes;
    kira_w45_iosurf_fence_state_t fence_state;
    kira_w45_iosurf_rect_t        damage;
    bool                          has_damage;
    bool                          in_use;
    kira_w45_iosurf_plane_t       planes[KIRA_IOSURF_MAX_PLANES];
} kira_w45_iosurf_entry_t;

typedef struct kira_w45_iosurf_registry {
    uint32_t                active_count;
    uint32_t                slot_seq[KIRA_IOSURF_MAX_SURFACES];
    uint64_t                global_gen;
    bool                    initialized;
    kira_w45_iosurf_entry_t entries[KIRA_IOSURF_MAX_SURFACES];
} kira_w45_iosurf_registry_t;

int kira_w45_iosurf_init(kira_w45_iosurf_registry_t *reg);

int kira_w45_iosurf_create(kira_w45_iosurf_registry_t *reg,
                           uint32_t owner_pid,
                           uint32_t width,
                           uint32_t height,
                           uint32_t bpp,
                           uint32_t *out_handle);

int kira_w45_iosurf_set_plane(kira_w45_iosurf_registry_t *reg,
                              uint32_t handle,
                              uint32_t caller_pid,
                              uint32_t plane_idx,
                              uint32_t stride,
                              uint32_t height,
                              uint64_t offset);

int kira_w45_iosurf_lock(kira_w45_iosurf_registry_t *reg,
                         uint32_t handle,
                         uint32_t caller_pid,
                         uint64_t *out_gen);

int kira_w45_iosurf_unlock(kira_w45_iosurf_registry_t *reg,
                           uint32_t handle,
                           uint32_t caller_pid,
                           uint32_t dmg_x,
                           uint32_t dmg_y,
                           uint32_t dmg_w,
                           uint32_t dmg_h);

int kira_w45_iosurf_consume_damage(kira_w45_iosurf_registry_t *reg,
                                   uint32_t handle,
                                   uint32_t caller_pid,
                                   kira_w45_iosurf_rect_t *out_rect,
                                   bool *out_has_damage);

int kira_w45_iosurf_destroy(kira_w45_iosurf_registry_t *reg,
                            uint32_t handle,
                            uint32_t caller_pid);

int kira_w45_iosurf_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_IOSURFACE_H */
