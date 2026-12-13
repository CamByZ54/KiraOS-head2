#ifndef KIRA_T3_RUN_WIRING_H
#define KIRA_T3_RUN_WIRING_H

/*
 * KiraOS v0.1.0-alpha — Team 3 Wave 37 + Wave 39 Live Runtime Wiring Bridge
 *
 * Keeps all 5 Wave 39 Team 3 runtime modules (kira_art16_gate, kira_trie_bind,
 * kira_mesh_icb, kira_scene_fsm, kira_mach_guard) and all 7 Wave 37 runtime
 * modules (kira_argbuf_vk, kira_obj_table, kira_proto_vm, kira_fast_acl,
 * kira_gpu_ioctl, kira_mach_bridge, kira_rundown) 100% live in build/kira-run
 * under -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Run Wave 39 Team 3 selftests + Wave 37 runtime smoke checks (0 = PASS). */
int kira_run_w39_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T3_RUN_WIRING_H */
