#ifndef KIRA_T3_W42_WIRING_H
#define KIRA_T3_W42_WIRING_H

/*
 * KiraOS v0.1.0-alpha — Team 3 Wave 42 Live Runtime Wiring Bridge
 *
 * Bridges all 6 Wave 42 Team 3 runtime modules (abins, fault_bridge,
 * uring_netpipe, waydroid_art16, cros_mvm, dyld4_fixups) into build/kira-run
 * so every module is live-tested and retained under -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, zero libm.
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Run all 6 Wave 42 Team 3 selftests (0 = PASS, negative on first failure). */
int kira_run_w42_selftest(void);

/*
 * Run all 6 Wave 42 Team 3 selftests and format compact JSON status into buf.
 * Returns 0 on success, -1 on invalid arguments, -2 on formatting/truncation error.
 */
int kira_run_w42_status_json(char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T3_W42_WIRING_H */
