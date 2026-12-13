/*
 * kira_w42_t2_bridge.c — Wave 42 Team 2 Live Compositor Bridge
 * Eliminates selftest-only theater by dispatching AluminiumShell layout,
 * Folio occlusion culling, and Signpost telemetry formatting through a
 * unified live compositor frame path.
 *
 * Pure ISO C11, 0 B static .bss, zero malloc, zero libm, GCC 15 clean.
 */

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "kira_w42_t2_bridge.h"

int kira_w42_comp_init(kira_w42_comp_state_t *st,
                       uint32_t fb_w,
                       uint32_t fb_h,
                       uint32_t ram_mb,
                       uint32_t cpu_cores) {
    if (st == NULL || fb_w == 0u || fb_h == 0u ||
        fb_w > (uint32_t)INT32_MAX || fb_h > (uint32_t)INT32_MAX) {
        return -1;
    }

    memset(st, 0, sizeof(*st));

    if (kira_aluminium_shell_compute_layout(fb_w, fb_h, ram_mb, cpu_cores,
                                            &st->layout) != 0) {
        return -2;
    }

    if (kira_folio_init(&st->folio, st->layout.work_area.x, st->layout.work_area.y, st->layout.work_area.w, st->layout.work_area.h) != 0) {
        return -3;
    }

    kira_signpost_init(&st->ring, 16667u);
    st->frame_seq = 0u;

    return 0;
}

int kira_w42_comp_register_window(kira_w42_comp_state_t *st,
                                  uint32_t id,
                                  int32_t x,
                                  int32_t y,
                                  int32_t w,
                                  int32_t h,
                                  uint16_t z_order,
                                  uint8_t opaque) {
    if (st == NULL || w <= 0 || h <= 0) {
        return -1;
    }

    int rc = kira_folio_pin_surface(&st->folio, id, x, y, w, h, z_order, opaque);
    if (rc != 0) {
        return (rc < 0) ? rc : -2;
    }

    return 0;
}

int kira_w42_comp_commit_frame(kira_w42_comp_state_t *st,
                               uint32_t frame_us,
                               char *topbar_buf,
                               size_t topbar_buf_sz) {
    if (st == NULL) {
        return -1;
    }
    if ((topbar_buf == NULL && topbar_buf_sz > 0u) ||
        (topbar_buf != NULL && topbar_buf_sz == 0u)) {
        return -1;
    }

    uint32_t visible_count = kira_folio_cull_occluded(&st->folio);
    kira_signpost_record(&st->ring, st->frame_seq, frame_us, (uint16_t)visible_count, 0u);

    kira_signpost_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    kira_signpost_compute_stats(&st->ring, &stats);

    st->frame_seq++;

    if (topbar_buf != NULL && topbar_buf_sz > 0u) {
        int fmt_rc = (int)kira_signpost_format_status(&stats, topbar_buf,
                                                      topbar_buf_sz);
        if (fmt_rc < 0) {
            return -3;
        }
    }

    return 0;
}

int kira_w42_t2_selftest(void) {
    if (kira_aluminium_shell_selftest() != 0) {
        return -1;
    }
    if (kira_folio_selftest() != 0) {
        return -2;
    }
    if (kira_signpost_ring_selftest() != 0) {
        return -3;
    }

    uint32_t rim_argb = kira_aluminium_shell_specular_rim(0xFF1E222Au, 96u);
    if (rim_argb == 0u) {
        return -4;
    }

    kira_w42_comp_state_t st;
    if (kira_w42_comp_init(&st, 1920u, 1080u, 8192u, 4u) != 0) {
        return -5;
    }

    /* Register 4 windows: wallpaper, occluded app, occluding foreground, HUD */
    if (kira_w42_comp_register_window(&st, 1u, 0, 0, 1920, 1080, 0u, 1u) != 0) {
        return -6;
    }
    if (kira_w42_comp_register_window(&st, 2u, 200, 150, 600, 400, 1u, 1u) != 0) {
        return -7;
    }
    if (kira_w42_comp_register_window(&st, 3u, 180, 120, 800, 600, 2u, 1u) != 0) {
        return -8;
    }
    if (kira_w42_comp_register_window(&st, 4u, 1400, 40, 480, 300, 3u, 0u) != 0) {
        return -9;
    }

    char topbar_status[128];
    memset(topbar_status, 0, sizeof(topbar_status));

    if (kira_w42_comp_commit_frame(&st, 6400u, topbar_status,
                                   sizeof(topbar_status)) != 0) {
        return -10;
    }
    if (st.frame_seq != 1u) {
        return -11;
    }
    if (topbar_status[0] == '\0') {
        return -12;
    }

    return 0;
}
