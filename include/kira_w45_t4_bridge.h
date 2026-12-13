#ifndef KIRA_W45_T4_BRIDGE_H
#define KIRA_W45_T4_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Run all Wave 45 Team 4 module selftests:
 *   - kira_w45_mla_selftest()
 *   - kira_w45_mxfp4_selftest()
 *   - kira_w45_camel_selftest()
 *   - kira_w45_apple_mcp_selftest()
 *
 * Returns 0 if and only if all 4 selftests return 0; otherwise returns -1.
 */
int kira_w45_t4_run_selftest(void);

/**
 * Execute all Wave 45 Team 4 selftests and write a compact JSON status object
 * into `buf` (up to `cap` bytes including the NUL terminator).
 *
 * Format:
 * {"wave":45,"team":4,"modules":4,"mla_cache":true,"mxfp4_kernels":true,
 *  "camel_taint":true,"apple_ai_mcp":true,"all_ok":true}
 *
 * Returns 0 on success, or -1 if `buf` is NULL or `cap` is insufficient.
 */
int kira_w45_t4_status_json(char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_T4_BRIDGE_H */
