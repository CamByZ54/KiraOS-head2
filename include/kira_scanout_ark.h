#ifndef KIRA_SCANOUT_ARK_H
#define KIRA_SCANOUT_ARK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_wl_fifo_lock.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Wave 29 T2 (Kira-ScanoutArk)
 * Pure C11, zero external libraries, zero dynamic heap allocation.
 * ========================================================================= */

#define KIRA_ARK_MAX_LEASES        32U
#define KIRA_ARK_UI_LEASE_MS       250U
#define KIRA_ARK_GAME_LEASE_MS     1000U
#define KIRA_ARK_MAX_STRIKES       3U
#define KIRA_ARK_WEDGE_WINDOW_MS   60000U
#define KIRA_ARK_MAX_RESETS_WINDOW 3U
#define KIRA_ARK_LKG_MAGIC         0x4B41524BU

typedef enum {
    KIRA_ARK_HW_ACTIVE = 0,
    KIRA_ARK_CPU_SURVIVAL = 1,
    KIRA_ARK_REPROMOTING = 2,
    KIRA_ARK_PINNED_SW = 3
} kira_ark_mode_t;

typedef struct {
    uint32_t magic;
    uint32_t crtc_id;
    uint32_t plane_id;
    uint32_t connector_id;
    uint32_t width;
    uint32_t height;
    uint32_t refresh_mhz;
    uint32_t fb_format;
    uint64_t fb_modifier;
    uint64_t mode_crc32c;
    uint8_t mode_blob[192];
    uint32_t valid;
    uint32_t reserved[3];
} kira_ark_lkg_blueprint_t;

_Static_assert(sizeof(kira_ark_lkg_blueprint_t) == 256U,
               "LKG blueprint must be 256B");

typedef struct {
    uint32_t surface_id;
    int client_pidfd;
    uint32_t syncobj_handle;
    uint64_t deadline_mono_ms;
    uint8_t strikes;
    bool is_gaming;
    bool quarantined;
} kira_ark_fence_lease_t;

uint64_t kira_ark_crc32c(const void *data, size_t len);

int kira_ark_lkg_save(kira_ark_lkg_blueprint_t *bp,
                      uint32_t crtc,
                      uint32_t plane,
                      uint32_t conn,
                      uint32_t w,
                      uint32_t h,
                      uint32_t refresh_mhz,
                      uint32_t fmt,
                      uint64_t mod,
                      const uint8_t *blob,
                      size_t blob_len);

bool kira_ark_lkg_verify(const kira_ark_lkg_blueprint_t *bp);

int kira_ark_poll_fence_lease(kira_ark_fence_lease_t *lease,
                              bool signaled,
                              uint64_t now_ms);

int kira_ark_enter_survival(kira_ark_mode_t *mode,
                            const kira_slock_ctx_t *slock,
                            bool *blank_only);

int kira_ark_record_wedge_event(uint64_t reset_ring[3],
                                uint8_t *ring_len,
                                uint64_t now_ms,
                                kira_ark_mode_t *mode);

int kira_scanout_ark_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SCANOUT_ARK_H */
