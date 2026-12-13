/* SPDX-License-Identifier: MIT
 * KiraOS v0.1.0-alpha — N170 Kira-WaydroidART
 * 16 KiB-Page-Aware Waydroid + Android ART Runtime Guard
 *
 * Pure ISO C11, 0 B static .bss (all state in caller-owned kira_wart_ctx_t),
 * zero heap allocations, zero libm dependencies.
 */

#ifndef KIRA_WAYDROID_ART_H
#define KIRA_WAYDROID_ART_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 16 KiB Android 15-17 page alignment constants */
#define KIRA_WART_PAGE_16K            16384u
#define KIRA_WART_PAGE_16K_MASK       (KIRA_WART_PAGE_16K - 1u)

/* Host RAM budget tiers and cgroupv2 slice identity */
#define KIRA_WART_MIN_HOST_RAM_MIB    2048u
#define KIRA_WART_SLICE_2G_HIGH_MIB   896u
#define KIRA_WART_SLICE_2G_MAX_MIB    1024u
#define KIRA_WART_SLICE_4G_HIGH_MIB   1792u
#define KIRA_WART_SLICE_4G_MAX_MIB    2048u
#define KIRA_WART_SLICE_8G_HIGH_MIB   3584u
#define KIRA_WART_SLICE_8G_MAX_MIB    4096u
#define KIRA_WART_SLICE_NAME          "kira-android.slice"

/* Recoverable linear dmabuf fallback (DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_LINEAR) */
#define KIRA_WART_DRM_FMT_XRGB8888    0x34325258u
#define KIRA_WART_DRM_MOD_LINEAR      0ULL

/* cgroup.freeze idle threshold in milliseconds */
#define KIRA_WART_FREEZE_IDLE_MS      15000u

/* Bounds for static/stack parsing */
#define KIRA_WART_MAX_PHNUM           128u
#define KIRA_WART_MAX_PATH_LEN        256u

/* Return codes (>= 0 non-fatal/recoverable, < 0 hard error) */
typedef enum {
    KIRA_WART_FALLBACK_LINEAR      =  1,
    KIRA_WART_OK                   =  0,
    KIRA_WART_ERR_ARG              = -1,
    KIRA_WART_ERR_BUDGET           = -2,
    KIRA_WART_ERR_BINDER_NODE      = -3,
    KIRA_WART_ERR_BINDER_CTRL_LEAK = -4,
    KIRA_WART_ERR_BAD_ELF          = -5,
    KIRA_WART_ERR_ELF_LOAD_ALIGN   = -6,
    KIRA_WART_ERR_ELF_RELRO_ALIGN  = -7
} kira_wart_rc_t;

/* Caller-owned runtime context (0 B static .bss) */
typedef struct {
    uint32_t host_ram_mib;
    uint32_t slice_mem_high_mib;
    uint32_t slice_mem_max_mib;
    char     slice_name[32];
    bool     initialized;
    bool     binderfs_isolated;
    bool     elf16k_audited;
    bool     frozen;
    uint32_t dmabuf_fallbacks;
    uint32_t elf_audits_passed;
    uint32_t elf_audits_failed;
} kira_wart_ctx_t;

/* Private binderfs mount and pivot_root isolation descriptor */
typedef struct {
    const char *mount_root;
    const char *binder_node;
    const char *hwbinder_node;
    const char *vndbinder_node;
    bool        private_mount_ns;
    bool        parent_control_unmounted;
    bool        unmounted_before_pivot;
} kira_wart_binderfs_cfg_t;

/* ELF64 16 KiB pre-dex2oat audit report */
typedef struct {
    uint32_t pt_load_count;
    uint64_t min_load_align;
    bool     has_relro;
    uint64_t relro_end;
    bool     pt_load_ok;
    bool     relro_ok;
    bool     dex2oat_ready;
} kira_wart_elf16k_report_t;

/* Wayland zwp_linux_dmabuf_feedback_v1 advertised tranche entry */
typedef struct {
    uint32_t drm_format;
    uint64_t modifier;
    uint32_t flags;
} kira_wart_dmabuf_tranche_t;

/* dmabuf validation outcome (never requests Wayland disconnect on fallback) */
typedef struct {
    uint32_t resolved_format;
    uint64_t resolved_modifier;
    bool     exact_match;
    bool     used_linear_fallback;
    bool     disconnect_wayland;
} kira_wart_dmabuf_decision_t;

/*
 * Initializes caller-owned kira_wart_ctx_t and selects the kira-android.slice
 * cgroupv2 memory budget from host RAM:
 *   - 2048 MiB host (2048..4095) ->  896 MiB MemoryHigh / 1024 MiB MemoryMax
 *   - 4096 MiB host (4096..8191) -> 1792 MiB MemoryHigh / 2048 MiB MemoryMax
 *   - >= 8192 MiB host           -> 3584 MiB MemoryHigh / 4096 MiB MemoryMax
 *   - < 2048 MiB host            -> KIRA_WART_ERR_BUDGET
 */
kira_wart_rc_t kira_wart_init(kira_wart_ctx_t *ctx, uint32_t host_ram_mib);

/*
 * Verifies private binderfs isolation for Waydroid container startup:
 *   - Private mount namespace enabled
 *   - Dedicated mount_root strictly under "/dev/binderfs/" (no traversal)
 *   - Distinct private binder, hwbinder, and vndbinder nodes under mount_root
 *   - Parent binder-control unmounted strictly BEFORE pivot_root to close UAF races
 */
kira_wart_rc_t kira_wart_verify_binderfs_isolation(
    kira_wart_ctx_t *ctx,
    const kira_wart_binderfs_cfg_t *cfg);

/*
 * Audits an in-memory ELF64 little-endian binary ahead of ART dex2oat:
 *   - Every PT_LOAD segment has power-of-two p_align >= KIRA_WART_PAGE_16K (16384u)
 *     and (p_offset % 16384u) == (p_vaddr % 16384u)
 *   - Any PT_GNU_RELRO segment satisfies (p_vaddr + p_memsz) % 16384u == 0u
 */
kira_wart_rc_t kira_wart_audit_elf16k(kira_wart_ctx_t *ctx,
                                      const uint8_t *elf_buf,
                                      size_t elf_len,
                                      kira_wart_elf16k_report_t *out_report);

/*
 * Validates a requested (drm_format, modifier) against advertised dmabuf tranches.
 *   - Exact match -> returns KIRA_WART_OK with requested format/modifier
 *   - Unsupported modifier/pair -> returns KIRA_WART_FALLBACK_LINEAR with recoverable
 *     DRM_FORMAT_XRGB8888 (0x34325258u), modifier 0 (linear), disconnect_wayland = false
 */
kira_wart_rc_t kira_wart_validate_dmabuf(
    kira_wart_ctx_t *ctx,
    const kira_wart_dmabuf_tranche_t *tranches,
    size_t tranche_count,
    uint32_t drm_format,
    uint64_t modifier,
    kira_wart_dmabuf_decision_t *out);

/*
 * Evaluates cgroup.freeze policy for kira-android.slice.
 * Returns true when idle_ms >= 15000 ms OR ai_inference_active is true.
 */
bool kira_wart_should_freeze(kira_wart_ctx_t *ctx,
                             uint64_t idle_ms,
                             bool ai_inference_active);

/*
 * Built-in self-test covering RAM budgets, binderfs isolation, ELF 16 KiB audit,
 * dmabuf linear fallback, and cgroup.freeze triggers. Returns 0 on PASS.
 */
int kira_wart_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYDROID_ART_H */
