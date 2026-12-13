#ifndef KIRA_T4_AI_WIRING_H
#define KIRA_T4_AI_WIRING_H

/*
 * KiraOS v0.1.0-alpha — Team 4 Wave 36/37 + Wave 39 Live AI Wiring Bridge
 *
 * Keeps both Wave 39 Team 4 AI modules (U7 kira_ctx_compact, U6 kira_barge_ux)
 * and all 5 un-ghosted Wave 36/37 AI modules (kira_mcp_pin, kira_turbo_kv,
 * kira_lora_mux, kira_filtered_rag, kira_rundown) 100% live in build/kira-ai
 * under -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, < 4 KiB stack frames.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Run Wave 39 Team 4 selftests + Wave 36/37 AI smoke checks (0 = PASS). */
int kira_t4_ai_w39_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T4_AI_WIRING_H */
