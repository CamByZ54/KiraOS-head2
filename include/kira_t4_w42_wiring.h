#ifndef KIRA_T4_W42_WIRING_H
#define KIRA_T4_W42_WIRING_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Run all Wave 42 Team 4 subsystem selftests and log PASS/FAIL summary.
 * Returns 0 if all 4 selftests pass, or a non-zero bitmask on failure. */
int kira_ai_w42_selftest(void);

/* Run all Wave 42 Team 4 subsystem selftests and write deterministic JSON
 * status into buf (up to cap bytes, NUL-terminated).
 * Returns 0 on success, or -1 if buf is NULL, cap is 0, or output truncates. */
int kira_ai_w42_status_json(char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T4_W42_WIRING_H */
