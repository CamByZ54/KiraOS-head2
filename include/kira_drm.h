#ifndef KIRA_DRM_H
#define KIRA_DRM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int      fd;
    uint32_t conn_id;
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t handle;
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint64_t size;
    uint32_t *pixels;
    bool     active;
} kira_drm_display_t;

/* Opens /dev/dri/card0, negotiates active connector mode, and maps a DRM/KMS dumb buffer. */
int  kira_drm_open(kira_drm_display_t *disp, const char *dev_path);
void kira_drm_close(kira_drm_display_t *disp);

/*
 * RFC-W22-T2 (N9): On-Demand Dumb-Buffer DRM Recovery Splash & Guilty Client Quarantine.
 * Strictly on-demand dumb-buffer recovery only — zero continuous shadow mirroring.
 */
#define KIRA_DRM_RECOVERY_MIN_WIDTH  320u
#define KIRA_DRM_RECOVERY_MIN_HEIGHT 240u
#define KIRA_DRM_RECOVERY_MAX_WIDTH  7680u
#define KIRA_DRM_RECOVERY_MAX_HEIGHT 4320u

typedef struct {
    int32_t  guilty_pid;
    uint32_t recovery_count;
    uint8_t  quarantined;
    char     reason[64];
} kira_drm_recovery_t;

int kira_drm_present_recovery_splash(int32_t guilty_pid, const char *reason,
                                     uint32_t width, uint32_t height,
                                     kira_drm_recovery_t *out);

#endif
