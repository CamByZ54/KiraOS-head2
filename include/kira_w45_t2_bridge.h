#ifndef KIRA_W45_T2_BRIDGE_H
#define KIRA_W45_T2_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Wave 45 Team 2 Unified Compositor Bridge (KiraOS v0.1.0-alpha)
 * Pure ISO C11, zero static .bss, zero heap allocations.
 *
 * Aggregates selftest, structured JSON status, and framebuffer HUD badge
 * reporting across the four Wave 45 Team 2 subsystems:
 *   1. IOSurface zero-copy buffer sharing  (kira_w45_iosurf_selftest)
 *   2. CoreAudio HAL low-latency bridge    (kira_w45_cahal_selftest)
 *   3. Continuity handoff/clipboard daemon (kira_w45_cont_selftest)
 *   4. Android input multiplexer           (kira_w45_inmux_selftest)
 */

/* Run all four Wave 45 Team 2 selftests unconditionally.
 * Returns 0 iff all four pass, -1 otherwise. */
int kira_w45_t2_run_selftest(void);

/* Run all four Wave 45 Team 2 selftests and serialize status JSON into buf.
 * Returns 0 on success when all four pass; -1 if buf == NULL, cap < 16,
 * the output was truncated, or any module failed. */
int kira_w45_t2_status_json(char *buf, size_t cap);

/* Write a compact top-bar HUD status badge string into buf:
 *   "W45: IOSurf+CAHAL+Cont+InMux OK" when all four modules pass, or
 *   "W45: DEGRADED" if any module fails.
 * Returns 0 on successful formatting without truncation, -1 on error. */
int kira_w45_t2_hud_badge(char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_T2_BRIDGE_H */
