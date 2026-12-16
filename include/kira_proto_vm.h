#ifndef KIRA_PROTO_VM_H
#define KIRA_PROTO_VM_H

#include "kira_hugepage.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-ProtoVM: Per-Capsule Virtual Address Descriptor (VAD) Tracker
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

_Static_assert(sizeof(kira_proto_vm_t) < 65536u,
               "kira_proto_vm_t must remain < 64 KiB on stack");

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

/* ============================================================================
 * Layer-3 Chained 2 MiB HugePage Guest VM Arena, mTHP Tiering, One-Shot GUARD,
 * Two-Phase RESERVE/COMMIT, and 0-Float INT8 Fault-Storm Anomaly Scorer
 * (0 B static .bss; no 4 MiB cap; <= 256 B stack descriptor)
 * ============================================================================ */

#define KIRA_L3_PVM_FLAG_RESERVE   (1u << 7)
#define KIRA_L3_PVM_FLAG_COMMIT    (1u << 8)
#define KIRA_L3_PVM_FLAG_GUARD     (1u << 9)
#define KIRA_L3_PVM_FLAG_MTHP_64K  (1u << 10)
#define KIRA_L3_PVM_FLAG_MTHP_512K (1u << 11)
#define KIRA_L3_PVM_FLAG_LARGE_2M  (1u << 12)
#define KIRA_L3_PVM_VALID_FLAGS    0x1FFFu

typedef struct {
    uint64_t base;                /* 8 */
    uint64_t size;                /* 16 */
    uint64_t committed_bytes;     /* 24 */
    uint64_t shared_bytes;        /* 32 */
    uint64_t private_dirty_bytes; /* 40 */
    uint32_t prot;                /* 44 */
    uint32_t flags;               /* 48 */
    uint32_t cow_faults;          /* 52 */
    uint32_t guard_trips;         /* 56 */
    uint8_t  abi;                 /* 57 */
    uint8_t  tier;                /* 58: kira_huge_tier_t */
    uint8_t  active;              /* 59 */
    uint8_t  pad[5];              /* 64 */
} kira_l3_pvm_vad_t;

_Static_assert(sizeof(kira_l3_pvm_vad_t) == 64u,
               "kira_l3_pvm_vad_t must be exactly 64 B");

/* Opaque 2 MiB HugePage-backed arena node (never stack-allocated by callers). */
typedef struct kira_l3_pvm_arena kira_l3_pvm_arena_t;

typedef struct {
    kira_l3_pvm_arena_t *head;
    uint64_t             total_mapped_bytes;
    uint64_t             total_committed_bytes;
    uint64_t             total_shared_bytes;
    uint64_t             total_private_dirty_bytes;
    uint32_t             arena_count;
    uint32_t             active_vads;
    uint32_t             page_size;
    uint32_t             wx_violations;
    uint32_t             overlap_rejects;
    uint32_t             guard_trips;
    uint32_t             fault_burst;
} kira_l3_pvm_t;

_Static_assert(sizeof(kira_l3_pvm_t) <= 256u,
               "kira_l3_pvm_t must remain <= 256 B on stack");

/*
 * Contract:
 *   requires:   l3 != NULL and page_size is KIRA_PVM_PAGE_4K or KIRA_PVM_PAGE_16K.
 *   ensures:    allocates initial 2 MiB HugePage VAD arena via kira_huge_alloc_tier
 *               (validated by kira_huge_truss_buf_valid) and initializes *l3
 *               (<= 256 B descriptor, no 4 MiB cap).
 *   terminates: always (O(1)).
 *   effects:    allocates 2 MiB HugePage arena and writes *l3.
 */
kira_pvm_err_t kira_l3_pvm_init(kira_l3_pvm_t *l3, uint32_t page_size);

/*
 * Contract:
 *   requires:   l3 == NULL or points to an initialized kira_l3_pvm_t.
 *   ensures:    frees all chained 2 MiB HugePage arenas and zeroes *l3; no-op if l3 == NULL.
 *   terminates: always (O(arena_count)).
 *   effects:    unmaps all arenas and clears *l3.
 */
void kira_l3_pvm_destroy(kira_l3_pvm_t *l3);

/*
 * Contract:
 *   requires:   l3 != NULL (initialized), base > 0, size > 0, valid prot/flags/abi,
 *               SHARED and PRIVATE mutually exclusive.
 *   ensures:    enforces W^X, mTHP/base alignment, non-overlap across all chained arenas,
 *               and overflow-safe byte accounting; inserts sorted VAD for O(log N) lookup,
 *               chaining a new 2 MiB HugePage arena if all existing arenas are full.
 *   terminates: always (bounded by active arenas and KIRA_L3_PVM_VADS_PER_ARENA).
 *   effects:    mutates *l3 and arena VADs; may chain a new 2 MiB HugePage arena.
 */
kira_pvm_err_t kira_l3_pvm_map(kira_l3_pvm_t *l3,
                               uint64_t base,
                               uint64_t size,
                               uint32_t prot,
                               uint32_t flags,
                               kira_pvm_abi_t abi);

/*
 * Contract:
 *   requires:   l3 != NULL (initialized) and base > 0.
 *   ensures:    if an active non-sealed VAD with v->base == base exists, removes it
 *               preserving sorted arena order, decrements active_vads and byte totals
 *               without underflow, and returns KIRA_PVM_OK; returns KIRA_PVM_ERR_SEALED
 *               if sealed, or KIRA_PVM_ERR_NOT_FOUND if absent.
 *   terminates: always (O(arena_count * KIRA_L3_PVM_VADS_PER_ARENA)).
 *   effects:    mutates *l3 and owning arena VAD array.
 */
kira_pvm_err_t kira_l3_pvm_unmap(kira_l3_pvm_t *l3, uint64_t base);

/*
 * Contract:
 *   requires:   l3 != NULL (initialized), base > 0, (new_prot & ~KIRA_PVM_PROT_VALID_MASK) == 0.
 *   ensures:    enforces W^X (recording wx_violations on failure) and SEALED protection;
 *               updates v->prot = new_prot on KIRA_PVM_OK.
 *   terminates: always (O(arena_count * log N)).
 *   effects:    mutates *l3 and target VAD protection.
 */
kira_pvm_err_t kira_l3_pvm_mprotect(kira_l3_pvm_t *l3, uint64_t base, uint32_t new_prot);

/*
 * Contract:
 *   requires:   l3 == NULL or valid kira_l3_pvm_t; addr is any uint64_t.
 *   ensures:    returns const pointer to active VAD containing addr in [base, base + size)
 *               via O(log N) per-arena binary search, or NULL if unmapped/invalid.
 *   terminates: always (O(arena_count * log N)).
 *   effects:    none (read-only).
 */
const kira_l3_pvm_vad_t *kira_l3_pvm_find(const kira_l3_pvm_t *l3, uint64_t addr);

/*
 * Contract:
 *   requires:   l3 != NULL, fault_addr > 0, fault_bytes > 0.
 *   ensures:    O(log N) locates VAD; if GUARD is set, clears GUARD (one-shot trap),
 *               increments guard_trips, and returns KIRA_PVM_ERR_RANGE; if RESERVE-only,
 *               commits demand-zero pages; if COW+WRITE, privatizes shared->private_dirty.
 *   terminates: always (O(arena_count * log N)).
 *   effects:    mutates VAD state, l3 totals, and fault telemetry.
 */
kira_pvm_err_t kira_l3_pvm_fault(kira_l3_pvm_t *l3,
                                 uint64_t fault_addr,
                                 uint64_t fault_bytes);

/*
 * Contract (0-float INT8 fault-storm anomaly scorer):
 *   requires:   l3 == NULL or valid kira_l3_pvm_t; ram_used_pct in [0, 100].
 *   ensures:    returns deterministic INT8 score in [0, 127]; fails closed (127) on NULL/invalid.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    none (pure).
 */
int8_t kira_pvm_anomaly_score_i8(const kira_l3_pvm_t *l3, uint32_t ram_used_pct);

/* Built-in selftest (returns 0 on pass, negative error code on failure). */
int kira_proto_vm_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROTO_VM_H */
