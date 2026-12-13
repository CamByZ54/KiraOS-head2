#ifndef KIRA_T2_COMP_WIRING_H
#define KIRA_T2_COMP_WIRING_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Wave 37 + Wave 39 Team 2 live compositor wiring bridge.
 * Keeps all Team 2 compositor modules LIVE in build/kira-compositor
 * under -Wl,--gc-sections and verifies them via --selftest-t2.
 */
int kira_compositor_w39_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T2_COMP_WIRING_H */
