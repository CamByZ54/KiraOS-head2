#ifndef KIRA_PROTO_VM_H
#define KIRA_PROTO_VM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N132 Kira-ProtoVM: Per-Capsule Virtual Address Descriptor (VAD) Tracker
 *
 * Clean-room memory management & working-set policy tracker inspired by
 * NT VAD trees + prototype PTEs, Darwin XNU vm_map + iOS Jetsam bands,
 * and Linux MGLRU / PSI proactive reclaim:
 *   - Fixed <= 64 VAD regions per capsule, 0 B static BSS, zero heap
 *   - Strict W^X enforcement across ELF, PE, and Mach-O mappings
 *   - Interval overlap rejection and null-page / overflow protection
 *   - 4 KiB and 16 KiB (iOS / Apple Silicon / Android 16K) page alignment
 *   - Copy-on-Write (CoW) shared-section accounting (shared vs private dirty)
 *   - Jetsam / MGLRU pressure-band classification (NORMAL / WARN / CRITICAL)
 *     and MADV_COLD / MADV_PAGEOUT hint recommendations
 */

#define KIRA_PVM_MAX_REGIONS      64u
#define KIRA_PVM_PAGE_4K          4096u
#define KIRA_PVM_PAGE_16K         16384u

/* Protection bits (strict W^X: WRITE and EXEC may never be combined) */
#define KIRA_PVM_PROT_NONE        0u
#define KIRA_PVM_PROT_READ        (1u << 0)
#define KIRA_PVM_PROT_WRITE       (1u << 1)
#define KIRA_PVM_PROT_EXEC        (1u << 2)
#define KIRA_PVM_PROT_VALID_MASK  0x07u

/* Mapping flags */
#define KIRA_PVM_FLAG_NONE        0u
#define KIRA_PVM_FLAG_PRIVATE     (1u << 0)
#define KIRA_PVM_FLAG_SHARED      (1u << 1)
#define KIRA_PVM_FLAG_COW         (1u << 2)
#define KIRA_PVM_FLAG_SEALED      (1u << 3)
#define KIRA_PVM_FLAG_IOS_16K     (1u << 4)
#define KIRA_PVM_FLAG_PINNED      (1u << 5)
#define KIRA_PVM_FLAG_COLD_CAND   (1u << 6)
#define KIRA_PVM_FLAG_VALID_MASK  0x7Fu

typedef enum {
    KIRA_PVM_ABI_NONE  = 0u,
    KIRA_PVM_ABI_ELF   = 1u,
    KIRA_PVM_ABI_PE    = 2u,
    KIRA_PVM_ABI_MACHO = 3u,
    KIRA_PVM_ABI_ANON  = 4u
} kira_pvm_abi_t;

typedef enum {
    KIRA_PVM_PRESSURE_NORMAL   = 0u,
    KIRA_PVM_PRESSURE_WARN     = 1u,
    KIRA_PVM_PRESSURE_CRITICAL = 2u
} kira_pvm_pressure_t;

typedef enum {
    KIRA_PVM_ADVICE_NONE    = 0u,
    KIRA_PVM_ADVICE_COLD    = 1u, /* MADV_COLD */
    KIRA_PVM_ADVICE_PAGEOUT = 2u  /* MADV_PAGEOUT */
} kira_pvm_advice_t;

typedef enum {
    KIRA_PVM_OK               =  0,
    KIRA_PVM_ERR_INVALID      = -1,
    KIRA_PVM_ERR_FULL         = -2,
    KIRA_PVM_ERR_OVERLAP      = -3,
    KIRA_PVM_ERR_WX_VIOLATION = -4,
    KIRA_PVM_ERR_ALIGN        = -5,
    KIRA_PVM_ERR_NOT_FOUND    = -6,
    KIRA_PVM_ERR_SEALED       = -7,
    KIRA_PVM_ERR_NO_COW       = -8,
    KIRA_PVM_ERR_RANGE        = -9,
    KIRA_PVM_ERR_OVERFLOW     = -10
} kira_pvm_err_t;

typedef struct {
    uint64_t       base;
    uint64_t       size;
    uint64_t       section_id;
    uint64_t       shared_bytes;
    uint64_t       private_dirty_bytes;
    uint32_t       prot;
    uint32_t       flags;
    uint32_t       cow_faults;
    kira_pvm_abi_t abi;
    bool           active;
} kira_pvm_vad_t;

typedef struct {
    uint64_t          base;
    uint64_t          size;
    uint64_t          reclaimable_bytes;
    kira_pvm_advice_t advice;
} kira_pvm_hint_t;

typedef struct {
    uint32_t active_regions;
    uint64_t total_mapped_bytes;
    uint64_t total_shared_bytes;
    uint64_t total_private_dirty_bytes;
    uint32_t total_cow_faults;
    uint32_t wx_violations_blocked;
    uint32_t overlap_rejects;
} kira_pvm_stats_t;

typedef struct {
    kira_pvm_vad_t regions[KIRA_PVM_MAX_REGIONS];
    uint32_t       page_size;
    uint32_t       active_regions;
    uint64_t       total_mapped_bytes;
    uint64_t       total_shared_bytes;
    uint64_t       total_private_dirty_bytes;
    uint32_t       total_cow_faults;
    uint32_t       wx_violations_blocked;
    uint32_t       overlap_rejects;
} kira_proto_vm_t;

/* Initialize per-capsule VAD tracker with host page size (4 KiB or 16 KiB). */
kira_pvm_err_t kira_pvm_init(kira_proto_vm_t *vm, uint32_t page_size);

/*
 * Map a virtual address region [base, base + size).
 * Enforces W^X, page alignment (4K or 16K for iOS/Mach-O), null-page guard,
 * overflow check, and non-overlapping intervals.
 */
kira_pvm_err_t kira_pvm_map(kira_proto_vm_t *vm,
                            uint64_t base,
                            uint64_t size,
                            uint32_t prot,
                            uint32_t flags,
                            kira_pvm_abi_t abi,
                            uint64_t section_id);

/* Unmap an existing region by exact base address (rejects SEALED regions). */
kira_pvm_err_t kira_pvm_unmap(kira_proto_vm_t *vm, uint64_t base);

/* Change protection on a region by exact base address (enforces W^X and SEALED). */
kira_pvm_err_t kira_pvm_mprotect(kira_proto_vm_t *vm, uint64_t base, uint32_t new_prot);

/* Look up the VAD containing addr (returns NULL if unmapped). */
const kira_pvm_vad_t *kira_pvm_find(const kira_proto_vm_t *vm, uint64_t addr);

/*
 * Record a copy-on-write fault of fault_pages starting at fault_addr.
 * Transitions bytes from shared_bytes -> private_dirty_bytes while preserving
 * shared_bytes + private_dirty_bytes == region->size.
 */
kira_pvm_err_t kira_pvm_cow_fault(kira_proto_vm_t *vm,
                                  uint64_t fault_addr,
                                  uint64_t fault_pages);

/*
 * Classify Jetsam / MGLRU host memory pressure band from host RAM usage %
 * and Linux PSI basis points (10000 bp = 100.00%).
 */
kira_pvm_pressure_t kira_pvm_classify_pressure(uint32_t ram_used_pct,
                                               uint32_t psi_some_bp,
                                               uint32_t psi_full_bp);

/*
 * Emit MADV_COLD / MADV_PAGEOUT hint recommendations for active regions
 * under the specified pressure band. Pinned regions are never advised.
 */
kira_pvm_err_t kira_pvm_recommend_hints(const kira_proto_vm_t *vm,
                                        kira_pvm_pressure_t band,
                                        kira_pvm_hint_t *out_hints,
                                        size_t max_hints,
                                        size_t *out_count);

/* Snapshot capsule VAD and CoW accounting statistics. */
kira_pvm_err_t kira_pvm_get_stats(const kira_proto_vm_t *vm, kira_pvm_stats_t *out_stats);

/* Built-in selftest (returns 0 on pass, negative error code on failure). */
int kira_proto_vm_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROTO_VM_H */
