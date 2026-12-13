/*
 * kira_drm.c — KiraOS Direct Linux DRM/KMS Dumb-Buffer Display Backend
 * Talks directly to /dev/dri/card0..7 via standard Linux UAPI DRM ioctls with
 * zero libdrm-dev, zero X11, zero GNOME, and zero Wayland bloat.
 */
#define _GNU_SOURCE
#include "kira_drm.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

/* Self-contained Linux UAPI DRM/KMS ABI definitions (frozen kernel ABI) */
#define KIRA_DRM_IOCTL_BASE 'd'
#define KIRA_DRM_IOWR(nr, type) _IOWR(KIRA_DRM_IOCTL_BASE, (nr), type)
#define KIRA_DRM_MAX_CARDS 8

struct kira_drm_mode_card_res {
    uint64_t fb_id_ptr;
    uint64_t crtc_id_ptr;
    uint64_t connector_id_ptr;
    uint64_t encoder_id_ptr;
    uint32_t count_fbs;
    uint32_t count_crtcs;
    uint32_t count_connectors;
    uint32_t count_encoders;
    uint32_t min_width;
    uint32_t max_width;
    uint32_t min_height;
    uint32_t max_height;
};

struct kira_drm_mode_modeinfo {
    uint32_t clock;
    uint16_t hdisplay, hsync_start, hsync_end, htotal, hskew;
    uint16_t vdisplay, vsync_start, vsync_end, vtotal, vscan;
    uint32_t vrefresh;
    uint32_t flags;
    uint32_t type;
    char name[32];
};

struct kira_drm_mode_crtc {
    uint64_t set_connectors_ptr;
    uint32_t count_connectors;
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t x;
    uint32_t y;
    uint32_t gamma_size;
    uint32_t mode_valid;
    struct kira_drm_mode_modeinfo mode;
};

struct kira_drm_mode_get_connector {
    uint64_t encoders_ptr;
    uint64_t modes_ptr;
    uint64_t props_ptr;
    uint64_t prop_values_ptr;
    uint32_t count_modes;
    uint32_t count_props;
    uint32_t count_encoders;
    uint32_t encoder_id;
    uint32_t connector_id;
    uint32_t connector_type;
    uint32_t connector_type_id;
    uint32_t connection;
    uint32_t mm_width;
    uint32_t mm_height;
    uint32_t subpixel;
    uint32_t pad;
};

struct kira_drm_mode_fb_cmd {
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint32_t bpp;
    uint32_t depth;
    uint32_t handle;
};

struct kira_drm_mode_create_dumb {
    uint32_t height;
    uint32_t width;
    uint32_t bpp;
    uint32_t flags;
    uint32_t handle;
    uint32_t pitch;
    uint64_t size;
};

struct kira_drm_mode_map_dumb {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
};

struct kira_drm_mode_destroy_dumb {
    uint32_t handle;
};

#define KIRA_DRM_IOCTL_MODE_GETRESOURCES KIRA_DRM_IOWR(0xA0, struct kira_drm_mode_card_res)
#define KIRA_DRM_IOCTL_MODE_SETCRTC      KIRA_DRM_IOWR(0xA2, struct kira_drm_mode_crtc)
#define KIRA_DRM_IOCTL_MODE_GETCONNECTOR KIRA_DRM_IOWR(0xA7, struct kira_drm_mode_get_connector)
#define KIRA_DRM_IOCTL_MODE_ADDFB        KIRA_DRM_IOWR(0xAE, struct kira_drm_mode_fb_cmd)
#define KIRA_DRM_IOCTL_MODE_RMFB         KIRA_DRM_IOWR(0xAF, uint32_t)
#define KIRA_DRM_IOCTL_MODE_CREATE_DUMB  KIRA_DRM_IOWR(0xB2, struct kira_drm_mode_create_dumb)
#define KIRA_DRM_IOCTL_MODE_MAP_DUMB     KIRA_DRM_IOWR(0xB3, struct kira_drm_mode_map_dumb)
#define KIRA_DRM_IOCTL_MODE_DESTROY_DUMB KIRA_DRM_IOWR(0xB4, struct kira_drm_mode_destroy_dumb)

static void kira_drm_cleanup_resources(int fd, void *map, uint64_t size,
                                       uint32_t fb_id, uint32_t handle) {
    if (map && map != MAP_FAILED && size > 0) {
        munmap(map, (size_t)size);
    }
    if (fd >= 0) {
        if (fb_id != 0) {
            uint32_t rm_fb = fb_id;
            (void)ioctl(fd, KIRA_DRM_IOCTL_MODE_RMFB, &rm_fb);
        }
        if (handle != 0) {
            struct kira_drm_mode_destroy_dumb dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.handle = handle;
            (void)ioctl(fd, KIRA_DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
        }
        close(fd);
    }
}

/*
 * Probes an open DRM fd for a valid CRTC + connected connector + display mode.
 * Sets *out_active_enc = true if the connector already has a bound encoder/CRTC.
 * Returns 0 on success, or negative error code (-2..-4) if no usable output exists.
 */
static int kira_drm_probe_connector(int fd,
                                    uint32_t *out_conn,
                                    uint32_t *out_crtc,
                                    struct kira_drm_mode_modeinfo *out_mode,
                                    bool *out_active_enc) {
    struct kira_drm_mode_card_res res;
    memset(&res, 0, sizeof(res));
    if (ioctl(fd, KIRA_DRM_IOCTL_MODE_GETRESOURCES, &res) != 0 ||
        res.count_connectors == 0 || res.count_crtcs == 0) {
        return -2;
    }

    uint32_t conns[16], crtcs[16];
    memset(conns, 0, sizeof(conns));
    memset(crtcs, 0, sizeof(crtcs));
    if (res.count_connectors > 16) res.count_connectors = 16;
    if (res.count_crtcs > 16) res.count_crtcs = 16;
    res.connector_id_ptr = (uint64_t)(uintptr_t)conns;
    res.crtc_id_ptr      = (uint64_t)(uintptr_t)crtcs;
    res.fb_id_ptr        = 0;
    res.encoder_id_ptr   = 0;
    res.count_fbs        = 0;
    res.count_encoders   = 0;
    if (ioctl(fd, KIRA_DRM_IOCTL_MODE_GETRESOURCES, &res) != 0) {
        return -3;
    }

    struct kira_drm_mode_modeinfo chosen_mode;
    memset(&chosen_mode, 0, sizeof(chosen_mode));
    uint32_t chosen_conn = 0;
    bool active_enc = false;

    for (uint32_t i = 0; i < res.count_connectors; i++) {
        struct kira_drm_mode_get_connector conn;
        memset(&conn, 0, sizeof(conn));
        conn.connector_id = conns[i];
        if (ioctl(fd, KIRA_DRM_IOCTL_MODE_GETCONNECTOR, &conn) != 0) continue;
        if (conn.connection != 1 /* DRM_MODE_CONNECTED */ || conn.count_modes == 0) continue;

        struct kira_drm_mode_modeinfo modes[32];
        uint32_t nmodes = (conn.count_modes > 32) ? 32 : conn.count_modes;
        memset(modes, 0, sizeof(modes));
        conn.modes_ptr       = (uint64_t)(uintptr_t)modes;
        conn.count_modes     = nmodes;
        conn.props_ptr       = 0; conn.prop_values_ptr = 0; conn.count_props = 0;
        conn.encoders_ptr    = 0; conn.count_encoders  = 0;
        if (ioctl(fd, KIRA_DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0 &&
            nmodes > 0 && modes[0].hdisplay > 0 && modes[0].vdisplay > 0) {
            if (conn.encoder_id != 0) {
                chosen_mode = modes[0];
                chosen_conn = conns[i];
                active_enc = true;
                break;
            }
            if (chosen_conn == 0) {
                chosen_mode = modes[0];
                chosen_conn = conns[i];
            }
        }
    }

    if (chosen_conn == 0 || chosen_mode.hdisplay == 0 || chosen_mode.vdisplay == 0) {
        return -4;
    }

    *out_conn = chosen_conn;
    *out_crtc = crtcs[0];
    *out_mode = chosen_mode;
    if (out_active_enc) *out_active_enc = active_enc;
    return 0;
}

int kira_drm_open(kira_drm_display_t *disp, const char *dev_path) {
    if (!disp) return -1;
    memset(disp, 0, sizeof(*disp));
    disp->fd = -1;

    int fd = -1;
    uint32_t chosen_conn = 0;
    uint32_t chosen_crtc = 0;
    struct kira_drm_mode_modeinfo chosen_mode;
    memset(&chosen_mode, 0, sizeof(chosen_mode));

    if (dev_path && dev_path[0] != '\0') {
        fd = open(dev_path, O_RDWR | O_CLOEXEC);
        if (fd < 0) return -1;
        int prc = kira_drm_probe_connector(fd, &chosen_conn, &chosen_crtc, &chosen_mode, NULL);
        if (prc != 0) {
            close(fd);
            return prc;
        }
    } else {
        /*
         * Multi-card DRM scan (/dev/dri/card0..card7):
         * 1) Prefer a real KMS card with an active CRTC+connector (encoder_id != 0).
         * 2) Otherwise prefer the first KMS card with a connected connector + CRTC.
         * 3) Otherwise fall back to the first openable card (returning its probe error cleanly),
         *    or return -1 cleanly on headless CI/sandboxes where no DRM card exists.
         */
        int connected_fd = -1;
        uint32_t connected_conn = 0;
        uint32_t connected_crtc = 0;
        struct kira_drm_mode_modeinfo connected_mode;
        memset(&connected_mode, 0, sizeof(connected_mode));

        int fallback_fd = -1;
        int fallback_err = -1;

        for (int card_idx = 0; card_idx < KIRA_DRM_MAX_CARDS; card_idx++) {
            char path[32];
            snprintf(path, sizeof(path), "/dev/dri/card%d", card_idx);
            int cfd = open(path, O_RDWR | O_CLOEXEC);
            if (cfd < 0) continue;

            uint32_t c_conn = 0;
            uint32_t c_crtc = 0;
            struct kira_drm_mode_modeinfo c_mode;
            memset(&c_mode, 0, sizeof(c_mode));
            bool c_active = false;

            int prc = kira_drm_probe_connector(cfd, &c_conn, &c_crtc, &c_mode, &c_active);
            if (prc == 0) {
                if (c_active) {
                    if (connected_fd >= 0) {
                        close(connected_fd);
                        connected_fd = -1;
                    }
                    if (fallback_fd >= 0) {
                        close(fallback_fd);
                        fallback_fd = -1;
                    }
                    fd = cfd;
                    chosen_conn = c_conn;
                    chosen_crtc = c_crtc;
                    chosen_mode = c_mode;
                    break;
                }
                if (connected_fd < 0) {
                    connected_fd = cfd;
                    connected_conn = c_conn;
                    connected_crtc = c_crtc;
                    connected_mode = c_mode;
                } else {
                    close(cfd);
                }
            } else {
                if (fallback_fd < 0) {
                    fallback_fd = cfd;
                    fallback_err = prc;
                } else {
                    close(cfd);
                }
            }
        }

        if (fd < 0) {
            if (connected_fd >= 0) {
                if (fallback_fd >= 0) close(fallback_fd);
                fd = connected_fd;
                chosen_conn = connected_conn;
                chosen_crtc = connected_crtc;
                chosen_mode = connected_mode;
            } else if (fallback_fd >= 0) {
                close(fallback_fd);
                return fallback_err;
            } else {
                return -1;
            }
        }
    }

    struct kira_drm_mode_create_dumb creq;
    memset(&creq, 0, sizeof(creq));
    creq.width  = chosen_mode.hdisplay;
    creq.height = chosen_mode.vdisplay;
    creq.bpp    = 32;
    if (ioctl(fd, KIRA_DRM_IOCTL_MODE_CREATE_DUMB, &creq) != 0) {
        close(fd);
        return -5;
    }

    struct kira_drm_mode_fb_cmd fb_cmd;
    memset(&fb_cmd, 0, sizeof(fb_cmd));
    fb_cmd.width  = creq.width;
    fb_cmd.height = creq.height;
    fb_cmd.pitch  = creq.pitch;
    fb_cmd.bpp    = 32;
    fb_cmd.depth  = 24;
    fb_cmd.handle = creq.handle;
    if (ioctl(fd, KIRA_DRM_IOCTL_MODE_ADDFB, &fb_cmd) != 0) {
        kira_drm_cleanup_resources(fd, NULL, 0, 0, creq.handle);
        return -6;
    }

    struct kira_drm_mode_map_dumb mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.handle = creq.handle;
    if (ioctl(fd, KIRA_DRM_IOCTL_MODE_MAP_DUMB, &mreq) != 0) {
        kira_drm_cleanup_resources(fd, NULL, 0, fb_cmd.fb_id, creq.handle);
        return -7;
    }

    void *map = mmap(NULL, (size_t)creq.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)mreq.offset);
    if (map == MAP_FAILED) {
        kira_drm_cleanup_resources(fd, NULL, 0, fb_cmd.fb_id, creq.handle);
        return -8;
    }

    struct kira_drm_mode_crtc crtc;
    memset(&crtc, 0, sizeof(crtc));
    crtc.crtc_id            = chosen_crtc;
    crtc.fb_id              = fb_cmd.fb_id;
    crtc.set_connectors_ptr = (uint64_t)(uintptr_t)&chosen_conn;
    crtc.count_connectors   = 1;
    crtc.mode_valid         = 1;
    crtc.mode               = chosen_mode;
    if (ioctl(fd, KIRA_DRM_IOCTL_MODE_SETCRTC, &crtc) < 0) {
        kira_drm_cleanup_resources(fd, map, creq.size, fb_cmd.fb_id, creq.handle);
        return -9;
    }

    disp->fd      = fd;
    disp->conn_id = chosen_conn;
    disp->crtc_id = chosen_crtc;
    disp->fb_id   = fb_cmd.fb_id;
    disp->handle  = creq.handle;
    disp->width   = creq.width;
    disp->height  = creq.height;
    disp->pitch   = creq.pitch;
    disp->size    = creq.size;
    disp->pixels  = (uint32_t *)map;
    disp->active  = true;
    return 0;
}

void kira_drm_close(kira_drm_display_t *disp) {
    if (!disp || !disp->active) return;
    kira_drm_cleanup_resources(disp->fd, disp->pixels, disp->size,
                               disp->fb_id, disp->handle);
    memset(disp, 0, sizeof(*disp));
    disp->fd = -1;
}

/*
 * RFC-W22-T2 (N9): On-Demand Dumb-Buffer DRM Recovery Splash & Guilty Client Quarantine.
 * Strictly on-demand — zero continuous shadow mirroring or persistent backing buffer.
 */
int kira_drm_present_recovery_splash(int32_t guilty_pid, const char *reason,
                                     uint32_t width, uint32_t height,
                                     kira_drm_recovery_t *out) {
    if (!out) {
        return -1;
    }
    if (width < KIRA_DRM_RECOVERY_MIN_WIDTH || width > KIRA_DRM_RECOVERY_MAX_WIDTH ||
        height < KIRA_DRM_RECOVERY_MIN_HEIGHT || height > KIRA_DRM_RECOVERY_MAX_HEIGHT) {
        return -1;
    }

    out->guilty_pid  = guilty_pid;
    out->quarantined = (guilty_pid > 0) ? 1u : 0u;
    if (out->recovery_count < UINT32_MAX) {
        out->recovery_count++;
    }

    memset(out->reason, 0, sizeof(out->reason));
    if (reason) {
        size_t dst = 0;
        const size_t max_len = sizeof(out->reason) - 1u;
        for (size_t i = 0; reason[i] != '\0' && dst < max_len; i++) {
            unsigned char ch = (unsigned char)reason[i];
            if (ch < 0x20u || ch == 0x7Fu) {
                continue;
            }
            out->reason[dst++] = (char)ch;
        }
        out->reason[dst] = '\0';
    }

    return 0;
}
