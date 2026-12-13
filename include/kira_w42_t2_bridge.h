#ifndef KIRA_W42_T2_BRIDGE_H
#define KIRA_W42_T2_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#include "kira_aluminium_shell.h"
#include "kira_folio_pin.h"
#include "kira_signpost_ring.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Wave 42 Team 2 Live Compositor Bridge.
 * Wires AluminiumShell layout/rim shading, Folio surface pinning & occlusion
 * culling, and Signpost frame-telemetry ring into a single caller-owned state
 * (0 B static .bss, zero heap allocations, pure ISO C11).
 */
typedef struct {
    kira_alu_layout_t layout;
    kira_folio_ctx_t folio;
    kira_signpost_ring_t ring;
    uint32_t frame_seq;
} kira_w42_comp_state_t;

int kira_w42_comp_init(kira_w42_comp_state_t *st,
                       uint32_t fb_w,
                       uint32_t fb_h,
                       uint32_t ram_mb,
                       uint32_t cpu_cores);

int kira_w42_comp_register_window(kira_w42_comp_state_t *st,
                                  uint32_t id,
                                  int32_t x,
                                  int32_t y,
                                  int32_t w,
                                  int32_t h,
                                  uint16_t z_order,
                                  uint8_t opaque);

int kira_w42_comp_commit_frame(kira_w42_comp_state_t *st,
                               uint32_t frame_us,
                               char *topbar_buf,
                               size_t topbar_buf_sz);

int kira_w42_t2_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W42_T2_BRIDGE_H */
