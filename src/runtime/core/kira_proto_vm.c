#if !defined(_DEFAULT_SOURCE) && defined(__linux__)
#define _DEFAULT_SOURCE 1
#endif
#include "kira_proto_vm.h"
#include "kira_hugepage.h"

#include <string.h>

/*
 * Truss contract:
 *   requires:   abi is any kira_pvm_abi_t value.
 *   ensures:    returns true iff abi is one of ELF, PE, MACHO, or ANON.
 *   terminates: always (O(1), branch-free/short-circuit).
 *   effects:    none (pure).
 */
static bool is_valid_abi(kira_pvm_abi_t abi) {
    return abi == KIRA_PVM_ABI_ELF ||
           abi == KIRA_PVM_ABI_PE ||
           abi == KIRA_PVM_ABI_MACHO ||
           abi == KIRA_PVM_ABI_ANON;
}

/*
 * Truss contract:
 *   requires:   ps is any uint32_t page size candidate.
 *   ensures:    returns true iff ps == KIRA_PVM_PAGE_4K or ps == KIRA_PVM_PAGE_16K.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool is_valid_page_size(uint32_t ps) {
    return ps == KIRA_PVM_PAGE_4K || ps == KIRA_PVM_PAGE_16K;
}

/*
 * Truss contract:
 *   requires:   prot is a protection bitmask.
 *   ensures:    returns true iff both WRITE and EXEC bits are simultaneously set.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool violates_wx(uint32_t prot) {
    return (prot & (KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC)) ==
           (KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC);
}

/*
 * Truss contract:
 *   requires:   vm == NULL or points to a valid kira_proto_vm_t.
 *   ensures:    returns KIRA_PVM_PAGE_16K when vm is NULL, vm->page_size is 16 KiB,
 *               KIRA_PVM_FLAG_IOS_16K is set, or abi == KIRA_PVM_ABI_MACHO;
 *               otherwise returns vm->page_size (or KIRA_PVM_PAGE_4K if invalid).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static uint32_t required_alignment(const kira_proto_vm_t *vm,
                                   uint32_t flags,
                                   kira_pvm_abi_t abi) {
    if (vm == NULL) {
        return KIRA_PVM_PAGE_16K;
    }
    if (vm->page_size == KIRA_PVM_PAGE_16K ||
        (flags & KIRA_PVM_FLAG_IOS_16K) != 0u ||
        abi == KIRA_PVM_ABI_MACHO) {
        return KIRA_PVM_PAGE_16K;
    }
    return is_valid_page_size(vm->page_size) ? vm->page_size : KIRA_PVM_PAGE_4K;
}

/*
 * Truss contract:
 *   requires:   a_start <= a_end and b_start <= b_end (half-open intervals).
 *   ensures:    returns true iff [a_start, a_end) and [b_start, b_end) intersect.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool intervals_overlap(uint64_t a_start, uint64_t a_end,
                              uint64_t b_start, uint64_t b_end) {
    return (a_start < b_end) && (b_start < a_end);
}

/*
 * Truss contract:
 *   requires:   vm != NULL and is_valid_page_size(page_size).
 *   ensures:    on KIRA_PVM_OK, *vm is zero-initialized with vm->page_size == page_size;
 *               on KIRA_PVM_ERR_INVALID, *vm is unmodified.
 *   terminates: always (O(1) bounded memset).
 *   effects:    writes *vm on success.
 */
kira_pvm_err_t kira_pvm_init(kira_proto_vm_t *vm, uint32_t page_size) {
    if (vm == NULL || !is_valid_page_size(page_size)) {
        return KIRA_PVM_ERR_INVALID;
    }
    memset(vm, 0, sizeof(*vm));
    vm->page_size = page_size;
    return KIRA_PVM_OK;
}

/*
 * Truss contract:
 *   requires:   vm != NULL, initialized with valid page_size; base > 0; size > 0;
 *               is_valid_abi(abi); valid prot/flags; SHARED and PRIVATE mutually exclusive.
 *   ensures:    enforces W^X, uint64 address bounds, page alignment, non-overlap across
 *               <= KIRA_PVM_MAX_REGIONS, and overflow-safe byte accounting; inserts one
 *               active VAD slot on KIRA_PVM_OK.
 *   terminates: always (bounded loop of KIRA_PVM_MAX_REGIONS iterations).
 *   effects:    reads/writes *vm.
 */
kira_pvm_err_t kira_pvm_map(kira_proto_vm_t *vm,
                            uint64_t base,
                            uint64_t size,
                            uint32_t prot,
                            uint32_t flags,
                            kira_pvm_abi_t abi,
                            uint64_t section_id) {
    if (vm == NULL || !is_valid_page_size(vm->page_size) ||
        base == 0u || size == 0u || !is_valid_abi(abi) ||
        (prot & ~KIRA_PVM_PROT_VALID_MASK) != 0u ||
        (flags & ~KIRA_PVM_FLAG_VALID_MASK) != 0u) {
        return KIRA_PVM_ERR_INVALID;
    }

    if ((flags & KIRA_PVM_FLAG_SHARED) != 0u && (flags & KIRA_PVM_FLAG_PRIVATE) != 0u) {
        return KIRA_PVM_ERR_INVALID;
    }

    if (violates_wx(prot)) {
        if (vm->wx_violations_blocked < UINT32_MAX) {
            vm->wx_violations_blocked++;
        }
        return KIRA_PVM_ERR_WX_VIOLATION;
    }

    if (base > UINT64_MAX - size) {
        return KIRA_PVM_ERR_OVERFLOW;
    }

    uint32_t align = required_alignment(vm, flags, abi);
    uint64_t align_mask = (uint64_t)align - 1u;
    if ((base & align_mask) != 0u || (size & align_mask) != 0u) {
        return KIRA_PVM_ERR_ALIGN;
    }

    uint64_t new_end = base + size;
    int32_t free_slot = -1;
    uint32_t seen_active = 0u;

    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        const kira_pvm_vad_t *r = &vm->regions[i];
        if (r->active) {
            if (r->size == 0u || r->base > UINT64_MAX - r->size) {
                return KIRA_PVM_ERR_OVERFLOW;
            }
            uint64_t r_end = r->base + r->size;
            if (intervals_overlap(base, new_end, r->base, r_end)) {
                if (vm->overlap_rejects < UINT32_MAX) {
                    vm->overlap_rejects++;
                }
                return KIRA_PVM_ERR_OVERLAP;
            }
            seen_active++;
            if (free_slot >= 0 && seen_active >= vm->active_regions) {
                break;
            }
        } else if (free_slot < 0) {
            free_slot = (int32_t)i;
            if (seen_active >= vm->active_regions) {
                break;
            }
        }
    }

    if (free_slot < 0 || vm->active_regions >= KIRA_PVM_MAX_REGIONS) {
        return KIRA_PVM_ERR_FULL;
    }

    uint64_t shared_bytes = 0u;
    uint64_t private_dirty = 0u;
    if ((flags & (KIRA_PVM_FLAG_SHARED | KIRA_PVM_FLAG_COW)) != 0u) {
        shared_bytes = size;
    } else if ((prot & KIRA_PVM_PROT_WRITE) != 0u) {
        private_dirty = size;
    }

    if (vm->total_mapped_bytes > UINT64_MAX - size ||
        vm->total_shared_bytes > UINT64_MAX - shared_bytes ||
        vm->total_private_dirty_bytes > UINT64_MAX - private_dirty) {
        return KIRA_PVM_ERR_OVERFLOW;
    }

    kira_pvm_vad_t *dst = &vm->regions[(uint32_t)free_slot];
    memset(dst, 0, sizeof(*dst));
    dst->base                = base;
    dst->size                = size;
    dst->section_id          = section_id;
    dst->shared_bytes        = shared_bytes;
    dst->private_dirty_bytes = private_dirty;
    dst->prot                = prot;
    dst->flags               = flags;
    dst->cow_faults          = 0u;
    dst->abi                 = abi;
    dst->active              = true;

    vm->active_regions++;
    vm->total_mapped_bytes        += size;
    vm->total_shared_bytes        += shared_bytes;
    vm->total_private_dirty_bytes += private_dirty;
    return KIRA_PVM_OK;
}

/*
 * Truss contract:
 *   requires:   vm != NULL and base > 0.
 *   ensures:    if an active non-sealed region with r->base == base exists, clears it,
 *               decrements active_regions and byte totals (without underflow), and
 *               returns KIRA_PVM_OK; returns KIRA_PVM_ERR_SEALED if sealed, or
 *               KIRA_PVM_ERR_NOT_FOUND if absent.
 *   terminates: always (bounded loop of KIRA_PVM_MAX_REGIONS iterations).
 *   effects:    reads/writes *vm.
 */
kira_pvm_err_t kira_pvm_unmap(kira_proto_vm_t *vm, uint64_t base) {
    if (vm == NULL || base == 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    if (vm->active_regions == 0u) {
        return KIRA_PVM_ERR_NOT_FOUND;
    }
    uint32_t seen_active = 0u;
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        kira_pvm_vad_t *r = &vm->regions[i];
        if (!r->active) {
            continue;
        }
        seen_active++;
        if (r->base == base) {
            if ((r->flags & KIRA_PVM_FLAG_SEALED) != 0u) {
                return KIRA_PVM_ERR_SEALED;
            }
            vm->total_mapped_bytes = (vm->total_mapped_bytes >= r->size)
                                         ? (vm->total_mapped_bytes - r->size)
                                         : 0u;
            vm->total_shared_bytes = (vm->total_shared_bytes >= r->shared_bytes)
                                         ? (vm->total_shared_bytes - r->shared_bytes)
                                         : 0u;
            vm->total_private_dirty_bytes = (vm->total_private_dirty_bytes >= r->private_dirty_bytes)
                                                ? (vm->total_private_dirty_bytes - r->private_dirty_bytes)
                                                : 0u;
            if (vm->active_regions > 0u) {
                vm->active_regions--;
            }
            memset(r, 0, sizeof(*r));
            return KIRA_PVM_OK;
        }
        if (seen_active >= vm->active_regions) {
            break;
        }
    }
    return KIRA_PVM_ERR_NOT_FOUND;
}

/*
 * Truss contract:
 *   requires:   vm != NULL, base > 0, (new_prot & ~KIRA_PVM_PROT_VALID_MASK) == 0.
 *   ensures:    enforces W^X (recording wx_violations_blocked on failure) and SEALED
 *               protection; updates r->prot = new_prot on KIRA_PVM_OK.
 *   terminates: always (bounded loop of KIRA_PVM_MAX_REGIONS iterations).
 *   effects:    reads/writes *vm.
 */
kira_pvm_err_t kira_pvm_mprotect(kira_proto_vm_t *vm, uint64_t base, uint32_t new_prot) {
    if (vm == NULL || base == 0u || (new_prot & ~KIRA_PVM_PROT_VALID_MASK) != 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    if (violates_wx(new_prot)) {
        if (vm->wx_violations_blocked < UINT32_MAX) {
            vm->wx_violations_blocked++;
        }
        return KIRA_PVM_ERR_WX_VIOLATION;
    }
    if (vm->active_regions == 0u) {
        return KIRA_PVM_ERR_NOT_FOUND;
    }
    uint32_t seen_active = 0u;
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        kira_pvm_vad_t *r = &vm->regions[i];
        if (!r->active) {
            continue;
        }
        seen_active++;
        if (r->base == base) {
            if ((r->flags & KIRA_PVM_FLAG_SEALED) != 0u) {
                return KIRA_PVM_ERR_SEALED;
            }
            r->prot = new_prot;
            return KIRA_PVM_OK;
        }
        if (seen_active >= vm->active_regions) {
            break;
        }
    }
    return KIRA_PVM_ERR_NOT_FOUND;
}

/*
 * Truss contract:
 *   requires:   vm == NULL or points to a valid kira_proto_vm_t; addr is any uint64_t.
 *   ensures:    returns pointer to the active VAD containing addr in [base, base + size)
 *               without uint64 wraparound, or NULL if vm is NULL, addr == 0, or unmapped.
 *   terminates: always (bounded loop of KIRA_PVM_MAX_REGIONS iterations).
 *   effects:    none (read-only).
 */
const kira_pvm_vad_t *kira_pvm_find(const kira_proto_vm_t *vm, uint64_t addr) {
    if (vm == NULL || addr == 0u || vm->active_regions == 0u) {
        return NULL;
    }
    uint32_t seen_active = 0u;
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        const kira_pvm_vad_t *r = &vm->regions[i];
        if (!r->active) {
            continue;
        }
        seen_active++;
        if (r->size > 0u && r->base <= UINT64_MAX - r->size &&
            addr >= r->base && (addr - r->base) < r->size) {
            return r;
        }
        if (seen_active >= vm->active_regions) {
            break;
        }
    }
    return NULL;
}

/*
 * Truss contract:
 *   requires:   vm != NULL, is_valid_page_size(vm->page_size), fault_addr > 0, fault_pages > 0.
 *   ensures:    locates active VAD containing fault_addr; requires FLAG_COW and PROT_WRITE;
 *               transitions up to r->shared_bytes to private_dirty_bytes safely.
 *   terminates: always (bounded loop of KIRA_PVM_MAX_REGIONS iterations).
 *   effects:    reads/writes *vm.
 */
kira_pvm_err_t kira_pvm_cow_fault(kira_proto_vm_t *vm,
                                  uint64_t fault_addr,
                                  uint64_t fault_pages) {
    if (vm == NULL || !is_valid_page_size(vm->page_size) ||
        fault_addr == 0u || fault_pages == 0u) {
        return KIRA_PVM_ERR_INVALID;
    }

    if (vm->active_regions == 0u) {
        return KIRA_PVM_ERR_NOT_FOUND;
    }
    uint32_t seen_active = 0u;
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        kira_pvm_vad_t *r = &vm->regions[i];
        if (!r->active) {
            continue;
        }
        seen_active++;
        if (r->size == 0u || r->base > UINT64_MAX - r->size ||
            fault_addr < r->base || (fault_addr - r->base) >= r->size) {
            if (seen_active >= vm->active_regions) {
                break;
            }
            continue;
        }
        if ((r->flags & KIRA_PVM_FLAG_COW) == 0u || (r->prot & KIRA_PVM_PROT_WRITE) == 0u) {
            return KIRA_PVM_ERR_NO_COW;
        }

        uint32_t eff_page = required_alignment(vm, r->flags, r->abi);
        if (eff_page == 0u || fault_pages > UINT64_MAX / (uint64_t)eff_page) {
            return KIRA_PVM_ERR_OVERFLOW;
        }
        uint64_t delta = fault_pages * (uint64_t)eff_page;
        uint64_t r_end = r->base + r->size;
        if (fault_addr > r_end || delta > (r_end - fault_addr)) {
            return KIRA_PVM_ERR_RANGE;
        }

        uint64_t newly_private = (delta > r->shared_bytes) ? r->shared_bytes : delta;
        if (r->private_dirty_bytes > UINT64_MAX - newly_private ||
            vm->total_private_dirty_bytes > UINT64_MAX - newly_private) {
            return KIRA_PVM_ERR_OVERFLOW;
        }
        r->shared_bytes        -= newly_private;
        r->private_dirty_bytes += newly_private;
        vm->total_shared_bytes  = (vm->total_shared_bytes >= newly_private)
                                      ? (vm->total_shared_bytes - newly_private)
                                      : 0u;
        vm->total_private_dirty_bytes += newly_private;
        if (r->cow_faults < UINT32_MAX) {
            r->cow_faults++;
        }
        if (vm->total_cow_faults < UINT32_MAX) {
            vm->total_cow_faults++;
        }
        return KIRA_PVM_OK;
    }
    return KIRA_PVM_ERR_NOT_FOUND;
}

/*
 * Truss contract:
 *   requires:   ram_used_pct, psi_some_bp, psi_full_bp are host telemetry scalars.
 *   ensures:    returns CRITICAL if ram>=90% or psi_full>=1000bp or psi_some>=5000bp;
 *               else WARN if ram>=80% or psi_some>=1500bp or psi_full>=200bp; else NORMAL.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
kira_pvm_pressure_t kira_pvm_classify_pressure(uint32_t ram_used_pct,
                                               uint32_t psi_some_bp,
                                               uint32_t psi_full_bp) {
    if (ram_used_pct >= 90u || psi_full_bp >= 1000u || psi_some_bp >= 5000u) {
        return KIRA_PVM_PRESSURE_CRITICAL;
    }
    if (ram_used_pct >= 80u || psi_some_bp >= 1500u || psi_full_bp >= 200u) {
        return KIRA_PVM_PRESSURE_WARN;
    }
    return KIRA_PVM_PRESSURE_NORMAL;
}

/*
 * Truss contract:
 *   requires:   vm != NULL, out_count != NULL, (max_hints == 0 || out_hints != NULL),
 *               and band in {NORMAL, WARN, CRITICAL}.
 *   ensures:    sets *out_count to total eligible (non-pinned) hints; writes up to
 *               max_hints entries into out_hints without out-of-bounds access.
 *   terminates: always (bounded loop of KIRA_PVM_MAX_REGIONS iterations).
 *   effects:    writes *out_count and up to max_hints elements of out_hints[].
 */
kira_pvm_err_t kira_pvm_recommend_hints(const kira_proto_vm_t *vm,
                                        kira_pvm_pressure_t band,
                                        kira_pvm_hint_t *out_hints,
                                        size_t max_hints,
                                        size_t *out_count) {
    if (vm == NULL || out_count == NULL || (max_hints > 0u && out_hints == NULL)) {
        return KIRA_PVM_ERR_INVALID;
    }
    if (band != KIRA_PVM_PRESSURE_NORMAL &&
        band != KIRA_PVM_PRESSURE_WARN &&
        band != KIRA_PVM_PRESSURE_CRITICAL) {
        return KIRA_PVM_ERR_INVALID;
    }

    *out_count = 0u;
    if (band == KIRA_PVM_PRESSURE_NORMAL || vm->active_regions == 0u) {
        return KIRA_PVM_OK;
    }

    size_t emitted = 0u;
    uint32_t seen_active = 0u;
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        const kira_pvm_vad_t *r = &vm->regions[i];
        if (!r->active) {
            continue;
        }
        seen_active++;
        if ((r->flags & KIRA_PVM_FLAG_PINNED) != 0u) {
            if (seen_active >= vm->active_regions) {
                break;
            }
            continue;
        }

        kira_pvm_advice_t advice = KIRA_PVM_ADVICE_NONE;
        uint64_t reclaimable = 0u;
        bool is_cold = (r->flags & KIRA_PVM_FLAG_COLD_CAND) != 0u;
        bool is_exec = (r->prot & KIRA_PVM_PROT_EXEC) != 0u;

        if (band == KIRA_PVM_PRESSURE_WARN) {
            if (is_cold) {
                advice = KIRA_PVM_ADVICE_COLD;
                reclaimable = r->size;
            } else if (!is_exec && r->shared_bytes > 0u) {
                advice = KIRA_PVM_ADVICE_COLD;
                reclaimable = (r->shared_bytes <= r->size) ? r->shared_bytes : r->size;
            }
        } else {
            if (is_cold || !is_exec) {
                advice = KIRA_PVM_ADVICE_PAGEOUT;
                reclaimable = r->size;
            } else {
                advice = KIRA_PVM_ADVICE_COLD;
                reclaimable = (r->shared_bytes > 0u && r->shared_bytes <= r->size)
                                  ? r->shared_bytes
                                  : r->size;
            }
        }

        if (advice != KIRA_PVM_ADVICE_NONE) {
            if (emitted < max_hints) {
                out_hints[emitted].base              = r->base;
                out_hints[emitted].size              = r->size;
                out_hints[emitted].reclaimable_bytes = reclaimable;
                out_hints[emitted].advice            = advice;
            }
            emitted++;
        }
        if (seen_active >= vm->active_regions) {
            break;
        }
    }

    *out_count = emitted;
    return KIRA_PVM_OK;
}

/*
 * Truss contract:
 *   requires:   vm != NULL and out_stats != NULL.
 *   ensures:    copies aggregate VAD and CoW counters from *vm into *out_stats.
 *   terminates: always (O(1)).
 *   effects:    writes *out_stats.
 */
kira_pvm_err_t kira_pvm_get_stats(const kira_proto_vm_t *vm, kira_pvm_stats_t *out_stats) {
    if (vm == NULL || out_stats == NULL) {
        return KIRA_PVM_ERR_INVALID;
    }
    out_stats->active_regions            = vm->active_regions;
    out_stats->total_mapped_bytes        = vm->total_mapped_bytes;
    out_stats->total_shared_bytes        = vm->total_shared_bytes;
    out_stats->total_private_dirty_bytes = vm->total_private_dirty_bytes;
    out_stats->total_cow_faults          = vm->total_cow_faults;
    out_stats->wx_violations_blocked     = vm->wx_violations_blocked;
    out_stats->overlap_rejects           = vm->overlap_rejects;
    return KIRA_PVM_OK;
}

/* ============================================================================
 * Layer-3 Chained 2 MiB HugePage Guest VM Arena, mTHP Tiering, One-Shot GUARD,
 * Two-Phase RESERVE/COMMIT, and 0-Float INT8 Fault-Storm Anomaly Scorer
 * (0 B static .bss; no 4 MiB cap; <= 256 B stack descriptor)
 * ============================================================================ */

#define KIRA_L3_PVM_VADS_PER_ARENA 32760u /* 32,760 * 64 B = 2,096,640 B (< 2 MiB) */

struct kira_l3_pvm_arena {
    kira_l3_pvm_vad_t          vads[KIRA_L3_PVM_VADS_PER_ARENA];
    struct kira_l3_pvm_arena  *next;
    kira_huge_buf_t            backing;
    uint32_t                   count;
    uint32_t                   reserved;
};

_Static_assert(sizeof(kira_l3_pvm_arena_t) <= KIRA_HUGEPAGE_SIZE,
               "kira_l3_pvm_arena_t must fit inside a single 2 MiB HugePage");

/*
 * Contract (0-float INT8 fault-storm anomaly scorer):
 *   requires:   l3 == NULL or valid kira_l3_pvm_t; ram_used_pct in [0, 100].
 *   ensures:    returns deterministic INT8 score in [0, 127]; fails closed (127) on NULL/invalid.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    none (pure).
 */
int8_t kira_pvm_anomaly_score_i8(const kira_l3_pvm_t *l3, uint32_t ram_used_pct) {
    if (l3 == NULL || ram_used_pct > 100u) {
        return 127;
    }
    uint32_t wx_pts    = (l3->wx_violations > 4u ? 4u : l3->wx_violations) * 16u;
    uint32_t ovl_pts   = (l3->overlap_rejects > 4u ? 4u : l3->overlap_rejects) * 10u;
    uint32_t guard_pts = (l3->guard_trips > 4u ? 4u : l3->guard_trips) * 8u;
    uint32_t burst_pts = (l3->fault_burst > 8u ? 8u : l3->fault_burst) * 4u;
    uint32_t mem_pts   = (ram_used_pct >= 90u) ? 24u : ((ram_used_pct >= 80u) ? 12u : 0u);
    uint32_t total     = wx_pts + ovl_pts + guard_pts + burst_pts + mem_pts;
    if (total > 127u) {
        total = 127u;
    }
    return (int8_t)total;
}

/*
 * Contract:
 *   requires:   flags is a KIRA_L3_PVM_* bitmask; size > 0.
 *   ensures:    returns highest requested/applicable mTHP tier (64K, 512K, 2M, or NONE).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_huge_tier_t kira_l3_pvm_select_tier(uint32_t flags, uint64_t size) {
    if ((flags & KIRA_L3_PVM_FLAG_LARGE_2M) != 0u) {
        return KIRA_HUGE_TIER_2M;
    }
    if ((flags & KIRA_L3_PVM_FLAG_MTHP_512K) != 0u) {
        return KIRA_HUGE_TIER_512K;
    }
    if ((flags & KIRA_L3_PVM_FLAG_MTHP_64K) != 0u) {
        return KIRA_HUGE_TIER_64K;
    }
    return kira_huge_select_tier((size_t)(size > SIZE_MAX ? SIZE_MAX : size));
}

/*
 * Contract:
 *   requires:   l3 == NULL or points to an initialized kira_l3_pvm_t.
 *   ensures:    frees all chained 2 MiB HugePage arenas and zeroes *l3; no-op if l3 == NULL.
 *   terminates: always (O(arena_count)).
 *   effects:    unmaps all arenas and clears *l3.
 */
void kira_l3_pvm_destroy(kira_l3_pvm_t *l3) {
    if (l3 == NULL) {
        return;
    }
    kira_l3_pvm_arena_t *cur = l3->head;
    while (cur != NULL) {
        kira_l3_pvm_arena_t *next = cur->next;
        kira_huge_buf_t backing = cur->backing;
        kira_huge_free(&backing);
        cur = next;
    }
    memset(l3, 0, sizeof(*l3));
}

/*
 * Contract:
 *   requires:   l3 != NULL and page_size is KIRA_PVM_PAGE_4K or KIRA_PVM_PAGE_16K.
 *   ensures:    allocates initial 2 MiB HugePage VAD arena via kira_huge_alloc_tier
 *               (validated by kira_huge_truss_buf_valid) and initializes *l3
 *               (<= 256 B descriptor, no 4 MiB cap).
 *   terminates: always (O(1)).
 *   effects:    allocates 2 MiB HugePage arena and writes *l3.
 */
kira_pvm_err_t kira_l3_pvm_init(kira_l3_pvm_t *l3, uint32_t page_size) {
    if (l3 == NULL || !is_valid_page_size(page_size)) {
        return KIRA_PVM_ERR_INVALID;
    }
    memset(l3, 0, sizeof(*l3));
    l3->page_size = page_size;

    kira_huge_buf_t buf = {0};
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &buf) ||
        !kira_huge_truss_buf_valid(&buf, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&buf);
        return KIRA_PVM_ERR_FULL;
    }
    kira_l3_pvm_arena_t *arena = (kira_l3_pvm_arena_t *)buf.ptr;
    arena->backing = buf;
    arena->next = NULL;
    arena->count = 0u;
    l3->head = arena;
    l3->arena_count = 1u;
    return KIRA_PVM_OK;
}

/*
 * Contract:
 *   requires:   arena != NULL, arena->count <= KIRA_L3_PVM_VADS_PER_ARENA.
 *   ensures:    O(log N) binary search over sorted VADs in arena for addr in [base, base + size).
 *   terminates: always (O(log KIRA_L3_PVM_VADS_PER_ARENA)).
 *   effects:    none (pure read-only).
 */
static kira_l3_pvm_vad_t *kira_l3_arena_bsearch(kira_l3_pvm_arena_t *arena, uint64_t addr) {
    if (arena == NULL || arena->count == 0u || arena->count > KIRA_L3_PVM_VADS_PER_ARENA) {
        return NULL;
    }
    uint32_t lo = 0u;
    uint32_t hi = arena->count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        kira_l3_pvm_vad_t *v = &arena->vads[mid];
        if (addr < v->base) {
            hi = mid;
        } else if (v->size > 0u && v->base <= UINT64_MAX - v->size &&
                   (addr - v->base) < v->size) {
            return v;
        } else {
            lo = mid + 1u;
        }
    }
    return NULL;
}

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
                               kira_pvm_abi_t abi) {
    if (l3 == NULL || !is_valid_page_size(l3->page_size) || base == 0u || size == 0u ||
        !is_valid_abi(abi) || (prot & ~KIRA_PVM_PROT_VALID_MASK) != 0u ||
        (flags & ~KIRA_L3_PVM_VALID_FLAGS) != 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    if ((flags & KIRA_PVM_FLAG_SHARED) != 0u && (flags & KIRA_PVM_FLAG_PRIVATE) != 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    if (violates_wx(prot)) {
        if (l3->wx_violations < UINT32_MAX) {
            l3->wx_violations++;
        }
        return KIRA_PVM_ERR_WX_VIOLATION;
    }
    if (base > UINT64_MAX - size) {
        return KIRA_PVM_ERR_OVERFLOW;
    }

    kira_huge_tier_t tier = kira_l3_pvm_select_tier(flags, size);
    size_t tier_align = kira_huge_tier_bytes(tier);
    uint64_t align = (tier_align > l3->page_size) ? (uint64_t)tier_align : (uint64_t)l3->page_size;
    if ((flags & KIRA_PVM_FLAG_IOS_16K) != 0u || abi == KIRA_PVM_ABI_MACHO) {
        if (align < KIRA_PVM_PAGE_16K) {
            align = KIRA_PVM_PAGE_16K;
        }
    }
    if ((base & (align - 1u)) != 0u || (size & (align - 1u)) != 0u) {
        return KIRA_PVM_ERR_ALIGN;
    }

    uint64_t new_end = base + size;
    kira_l3_pvm_arena_t *target = NULL;
    uint32_t target_pos = 0u;
    for (kira_l3_pvm_arena_t *a = l3->head; a != NULL; a = a->next) {
        if (a->count > KIRA_L3_PVM_VADS_PER_ARENA) {
            return KIRA_PVM_ERR_INVALID;
        }
        uint32_t lo = 0u;
        uint32_t hi = a->count;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2u;
            if (a->vads[mid].base < base) {
                lo = mid + 1u;
            } else {
                hi = mid;
            }
        }
        if (lo > 0u) {
            const kira_l3_pvm_vad_t *prev = &a->vads[lo - 1u];
            if (prev->size == 0u || prev->base > UINT64_MAX - prev->size) {
                return KIRA_PVM_ERR_OVERFLOW;
            }
            if (intervals_overlap(base, new_end, prev->base, prev->base + prev->size)) {
                if (l3->overlap_rejects < UINT32_MAX) {
                    l3->overlap_rejects++;
                }
                return KIRA_PVM_ERR_OVERLAP;
            }
        }
        if (lo < a->count) {
            const kira_l3_pvm_vad_t *cur = &a->vads[lo];
            if (cur->size == 0u || cur->base > UINT64_MAX - cur->size) {
                return KIRA_PVM_ERR_OVERFLOW;
            }
            if (intervals_overlap(base, new_end, cur->base, cur->base + cur->size)) {
                if (l3->overlap_rejects < UINT32_MAX) {
                    l3->overlap_rejects++;
                }
                return KIRA_PVM_ERR_OVERLAP;
            }
        }
        if (target == NULL && a->count < KIRA_L3_PVM_VADS_PER_ARENA) {
            target = a;
            target_pos = lo;
        }
    }

    bool is_reserve_only = ((flags & KIRA_L3_PVM_FLAG_RESERVE) != 0u) &&
                           ((flags & KIRA_L3_PVM_FLAG_COMMIT) == 0u);
    uint64_t committed = is_reserve_only ? 0u : size;
    uint64_t shared = (!is_reserve_only && (flags & (KIRA_PVM_FLAG_SHARED | KIRA_PVM_FLAG_COW)) != 0u)
                          ? size
                          : 0u;
    uint64_t priv_dirty = (!is_reserve_only && shared == 0u && (prot & KIRA_PVM_PROT_WRITE) != 0u)
                              ? size
                              : 0u;

    if (l3->total_mapped_bytes > UINT64_MAX - size ||
        l3->total_committed_bytes > UINT64_MAX - committed ||
        l3->total_shared_bytes > UINT64_MAX - shared ||
        l3->total_private_dirty_bytes > UINT64_MAX - priv_dirty) {
        return KIRA_PVM_ERR_OVERFLOW;
    }

    if (target == NULL) {
        kira_huge_buf_t buf = {0};
        if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &buf) ||
            !kira_huge_truss_buf_valid(&buf, KIRA_HUGEPAGE_SIZE)) {
            kira_huge_free(&buf);
            return KIRA_PVM_ERR_FULL;
        }
        target = (kira_l3_pvm_arena_t *)buf.ptr;
        target->backing = buf;
        target->next = l3->head;
        target->count = 0u;
        l3->head = target;
        if (l3->arena_count < UINT32_MAX) {
            l3->arena_count++;
        }
        target_pos = 0u;
    }

    /* Shift right from target_pos to preserve sorted order */
    uint32_t pos = target_pos;
    if (pos < target->count) {
        memmove(&target->vads[pos + 1u], &target->vads[pos],
                (size_t)(target->count - pos) * sizeof(target->vads[0]));
    }

    kira_l3_pvm_vad_t *v = &target->vads[pos];
    memset(v, 0, sizeof(*v));
    v->base                = base;
    v->size                = size;
    v->committed_bytes     = committed;
    v->shared_bytes        = shared;
    v->private_dirty_bytes = priv_dirty;
    v->prot                = prot;
    v->flags               = flags;
    v->abi                 = (uint8_t)abi;
    v->tier                = (uint8_t)tier;
    v->active              = 1u;
    target->count++;

    if (l3->active_vads < UINT32_MAX) {
        l3->active_vads++;
    }
    l3->total_mapped_bytes        += size;
    l3->total_committed_bytes     += committed;
    l3->total_shared_bytes        += shared;
    l3->total_private_dirty_bytes += priv_dirty;
    return KIRA_PVM_OK;
}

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
kira_pvm_err_t kira_l3_pvm_unmap(kira_l3_pvm_t *l3, uint64_t base) {
    if (l3 == NULL || !is_valid_page_size(l3->page_size) || base == 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    for (kira_l3_pvm_arena_t *a = l3->head; a != NULL; a = a->next) {
        if (a->count > KIRA_L3_PVM_VADS_PER_ARENA) {
            return KIRA_PVM_ERR_INVALID;
        }
        uint32_t lo = 0u;
        uint32_t hi = a->count;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2u;
            kira_l3_pvm_vad_t *v = &a->vads[mid];
            if (base < v->base) {
                hi = mid;
            } else if (base > v->base) {
                lo = mid + 1u;
            } else {
                if ((v->flags & KIRA_PVM_FLAG_SEALED) != 0u) {
                    return KIRA_PVM_ERR_SEALED;
                }
                l3->total_mapped_bytes = (l3->total_mapped_bytes >= v->size)
                                             ? (l3->total_mapped_bytes - v->size)
                                             : 0u;
                l3->total_committed_bytes = (l3->total_committed_bytes >= v->committed_bytes)
                                                ? (l3->total_committed_bytes - v->committed_bytes)
                                                : 0u;
                l3->total_shared_bytes = (l3->total_shared_bytes >= v->shared_bytes)
                                             ? (l3->total_shared_bytes - v->shared_bytes)
                                             : 0u;
                l3->total_private_dirty_bytes =
                    (l3->total_private_dirty_bytes >= v->private_dirty_bytes)
                        ? (l3->total_private_dirty_bytes - v->private_dirty_bytes)
                        : 0u;
                if (l3->active_vads > 0u) {
                    l3->active_vads--;
                }
                if (mid + 1u < a->count) {
                    memmove(&a->vads[mid], &a->vads[mid + 1u],
                            (size_t)(a->count - (mid + 1u)) * sizeof(a->vads[0]));
                }
                a->count--;
                memset(&a->vads[a->count], 0, sizeof(a->vads[0]));
                return KIRA_PVM_OK;
            }
        }
    }
    return KIRA_PVM_ERR_NOT_FOUND;
}

/*
 * Contract:
 *   requires:   l3 != NULL (initialized), base > 0, (new_prot & ~KIRA_PVM_PROT_VALID_MASK) == 0.
 *   ensures:    enforces W^X (recording wx_violations on failure) and SEALED protection;
 *               updates v->prot = new_prot on KIRA_PVM_OK.
 *   terminates: always (O(arena_count * log N)).
 *   effects:    mutates *l3 and target VAD protection.
 */
kira_pvm_err_t kira_l3_pvm_mprotect(kira_l3_pvm_t *l3, uint64_t base, uint32_t new_prot) {
    if (l3 == NULL || !is_valid_page_size(l3->page_size) || base == 0u ||
        (new_prot & ~KIRA_PVM_PROT_VALID_MASK) != 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    if (violates_wx(new_prot)) {
        if (l3->wx_violations < UINT32_MAX) {
            l3->wx_violations++;
        }
        return KIRA_PVM_ERR_WX_VIOLATION;
    }
    for (kira_l3_pvm_arena_t *a = l3->head; a != NULL; a = a->next) {
        if (a->count > KIRA_L3_PVM_VADS_PER_ARENA) {
            return KIRA_PVM_ERR_INVALID;
        }
        uint32_t lo = 0u;
        uint32_t hi = a->count;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2u;
            kira_l3_pvm_vad_t *v = &a->vads[mid];
            if (base < v->base) {
                hi = mid;
            } else if (base > v->base) {
                lo = mid + 1u;
            } else {
                if ((v->flags & KIRA_PVM_FLAG_SEALED) != 0u) {
                    return KIRA_PVM_ERR_SEALED;
                }
                v->prot = new_prot;
                return KIRA_PVM_OK;
            }
        }
    }
    return KIRA_PVM_ERR_NOT_FOUND;
}

/*
 * Contract:
 *   requires:   l3 == NULL or valid kira_l3_pvm_t; addr is any uint64_t.
 *   ensures:    returns const pointer to active VAD containing addr in [base, base + size)
 *               via O(log N) per-arena binary search, or NULL if unmapped/invalid.
 *   terminates: always (O(arena_count * log N)).
 *   effects:    none (read-only).
 */
const kira_l3_pvm_vad_t *kira_l3_pvm_find(const kira_l3_pvm_t *l3, uint64_t addr) {
    if (l3 == NULL || addr == 0u || l3->active_vads == 0u) {
        return NULL;
    }
    for (kira_l3_pvm_arena_t *a = l3->head; a != NULL; a = a->next) {
        const kira_l3_pvm_vad_t *v = kira_l3_arena_bsearch(a, addr);
        if (v != NULL) {
            return v;
        }
    }
    return NULL;
}

/*
 * Contract (one-shot GUARD + demand-zero RESERVE->COMMIT + CoW fault):
 *   requires:   l3 != NULL, fault_addr > 0, fault_bytes > 0.
 *   ensures:    O(log N) locates VAD; if GUARD is set, clears GUARD (one-shot trap),
 *               increments guard_trips, and returns KIRA_PVM_ERR_RANGE; if RESERVE-only,
 *               commits demand-zero pages; if COW, privatizes shared->private_dirty
 *               preserving shared + private_dirty == committed.
 *   terminates: always (O(arena_count * log N)).
 *   effects:    mutates VAD state, l3 totals, and fault telemetry.
 */
kira_pvm_err_t kira_l3_pvm_fault(kira_l3_pvm_t *l3,
                                 uint64_t fault_addr,
                                 uint64_t fault_bytes) {
    if (l3 == NULL || fault_addr == 0u || fault_bytes == 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    if (l3->fault_burst < UINT32_MAX) {
        l3->fault_burst++;
    }
    kira_l3_pvm_vad_t *v = NULL;
    for (kira_l3_pvm_arena_t *a = l3->head; a != NULL; a = a->next) {
        v = kira_l3_arena_bsearch(a, fault_addr);
        if (v != NULL) {
            break;
        }
    }
    if (v == NULL) {
        return KIRA_PVM_ERR_NOT_FOUND;
    }
    if (v->size == 0u || v->base > UINT64_MAX - v->size) {
        return KIRA_PVM_ERR_OVERFLOW;
    }

    /* One-shot PAGE_GUARD trap: clears GUARD bit and reports single guard fault */
    if ((v->flags & KIRA_L3_PVM_FLAG_GUARD) != 0u) {
        v->flags &= ~KIRA_L3_PVM_FLAG_GUARD;
        if (v->guard_trips < UINT32_MAX) {
            v->guard_trips++;
        }
        if (l3->guard_trips < UINT32_MAX) {
            l3->guard_trips++;
        }
        return KIRA_PVM_ERR_RANGE;
    }

    uint64_t v_end = v->base + v->size;
    if (fault_addr > v_end || fault_bytes > (v_end - fault_addr)) {
        return KIRA_PVM_ERR_RANGE;
    }

    /* Demand-zero RESERVE -> COMMIT transition */
    if ((v->flags & KIRA_L3_PVM_FLAG_RESERVE) != 0u &&
        (v->flags & KIRA_L3_PVM_FLAG_COMMIT) == 0u) {
        if (v->committed_bytes > v->size) {
            return KIRA_PVM_ERR_OVERFLOW;
        }
        uint64_t add_commit = (fault_bytes > (v->size - v->committed_bytes))
                                  ? (v->size - v->committed_bytes)
                                  : fault_bytes;
        if (v->committed_bytes > UINT64_MAX - add_commit ||
            l3->total_committed_bytes > UINT64_MAX - add_commit) {
            return KIRA_PVM_ERR_OVERFLOW;
        }
        if ((v->flags & (KIRA_PVM_FLAG_SHARED | KIRA_PVM_FLAG_COW)) != 0u) {
            if (v->shared_bytes > UINT64_MAX - add_commit ||
                l3->total_shared_bytes > UINT64_MAX - add_commit) {
                return KIRA_PVM_ERR_OVERFLOW;
            }
            v->shared_bytes += add_commit;
            l3->total_shared_bytes += add_commit;
        } else if ((v->prot & KIRA_PVM_PROT_WRITE) != 0u) {
            if (v->private_dirty_bytes > UINT64_MAX - add_commit ||
                l3->total_private_dirty_bytes > UINT64_MAX - add_commit) {
                return KIRA_PVM_ERR_OVERFLOW;
            }
            v->private_dirty_bytes += add_commit;
            l3->total_private_dirty_bytes += add_commit;
        }
        v->committed_bytes += add_commit;
        l3->total_committed_bytes += add_commit;
        if (v->committed_bytes == v->size) {
            v->flags = (v->flags & ~KIRA_L3_PVM_FLAG_RESERVE) | KIRA_L3_PVM_FLAG_COMMIT;
        }
        return KIRA_PVM_OK;
    }

    if ((v->flags & KIRA_PVM_FLAG_COW) != 0u && (v->prot & KIRA_PVM_PROT_WRITE) != 0u) {
        uint64_t newly_priv = (fault_bytes > v->shared_bytes) ? v->shared_bytes : fault_bytes;
        if (v->private_dirty_bytes > UINT64_MAX - newly_priv ||
            l3->total_private_dirty_bytes > UINT64_MAX - newly_priv) {
            return KIRA_PVM_ERR_OVERFLOW;
        }
        v->shared_bytes -= newly_priv;
        v->private_dirty_bytes += newly_priv;
        l3->total_shared_bytes = (l3->total_shared_bytes >= newly_priv)
                                     ? (l3->total_shared_bytes - newly_priv)
                                     : 0u;
        l3->total_private_dirty_bytes += newly_priv;
        if (v->cow_faults < UINT32_MAX) {
            v->cow_faults++;
        }
        return KIRA_PVM_OK;
    }
    return KIRA_PVM_ERR_NO_COW;
}

/*
 * Contract:
 *   requires:   none (self-contained stack-allocated VM, < 64 KiB stack frame).
 *   ensures:    returns 0 if all W^X, alignment, overlap, CoW, Jetsam, and Layer-3
 *               2 MiB HugePage arena / mTHP / GUARD / RESERVE->COMMIT / INT8 checks pass.
 *   terminates: always (fixed finite sequence of checks).
 *   effects:    none outside local stack frame and temporary HugePage arenas freed before return.
 */
static int kira_pvm_l3_proof_selftest(void);

int kira_proto_vm_selftest(void) {
    kira_proto_vm_t vm;
    if (kira_pvm_init(&vm, KIRA_PVM_PAGE_16K) != KIRA_PVM_OK) {
        return -1;
    }
    if (kira_pvm_map(&vm, 0x100000u, 0x10000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC,
                     KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_MACHO, 0u) != KIRA_PVM_ERR_WX_VIOLATION) {
        return -2;
    }
    if (kira_pvm_map(&vm, 0x101000u, 0x4000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_EXEC,
                     KIRA_PVM_FLAG_SHARED, KIRA_PVM_ABI_MACHO, 1u) != KIRA_PVM_ERR_ALIGN) {
        return -3;
    }
    if (kira_pvm_map(&vm, 0x100000u, 0x10000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_EXEC,
                     KIRA_PVM_FLAG_SHARED | KIRA_PVM_FLAG_SEALED,
                     KIRA_PVM_ABI_MACHO, 0xA1u) != KIRA_PVM_OK) {
        return -4;
    }
    if (kira_pvm_map(&vm, 0x108000u, 0x10000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                     KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_MACHO, 0u) != KIRA_PVM_ERR_OVERLAP) {
        return -5;
    }
    if (kira_pvm_map(&vm, 0x110000u, 0x10000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                     KIRA_PVM_FLAG_COW | KIRA_PVM_FLAG_COLD_CAND,
                     KIRA_PVM_ABI_MACHO, 0xA2u) != KIRA_PVM_OK) {
        return -6;
    }
    if (kira_pvm_cow_fault(&vm, 0x110000u, 1u) != KIRA_PVM_OK) {
        return -7;
    }
    if (vm.total_private_dirty_bytes != KIRA_PVM_PAGE_16K ||
        vm.total_shared_bytes != (0x20000u - KIRA_PVM_PAGE_16K)) {
        return -8;
    }
    kira_pvm_pressure_t band = kira_pvm_classify_pressure(92u, 2000u, 1200u);
    if (band != KIRA_PVM_PRESSURE_CRITICAL) {
        return -9;
    }
    kira_pvm_hint_t hints[8];
    size_t count = 0u;
    if (kira_pvm_recommend_hints(&vm, band, hints, 8u, &count) != KIRA_PVM_OK || count != 2u) {
        return -10;
    }

    /* Layer-3 2 MiB HugePage arena + mTHP + one-shot GUARD + RESERVE->COMMIT + INT8 scorer */
    kira_l3_pvm_t l3;
    if (kira_l3_pvm_init(&l3, KIRA_PVM_PAGE_4K) != KIRA_PVM_OK) {
        return -11;
    }
    /* Map 2 MiB HugePage CoW region with one-shot GUARD + RESERVE */
    if (kira_l3_pvm_map(&l3, 0x2000000ULL, KIRA_MTHP_2M_SIZE,
                        KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                        KIRA_L3_PVM_FLAG_RESERVE | KIRA_L3_PVM_FLAG_GUARD |
                        KIRA_L3_PVM_FLAG_LARGE_2M | KIRA_PVM_FLAG_COW,
                        KIRA_PVM_ABI_ELF) != KIRA_PVM_OK) {
        kira_l3_pvm_destroy(&l3);
        return -12;
    }
    if (kira_l3_pvm_find(&l3, 0x2000100ULL) == NULL) {
        kira_l3_pvm_destroy(&l3);
        return -13;
    }
    /* First fault trips one-shot GUARD */
    if (kira_l3_pvm_fault(&l3, 0x2000000ULL, KIRA_MTHP_64K_SIZE) != KIRA_PVM_ERR_RANGE ||
        l3.guard_trips != 1u) {
        kira_l3_pvm_destroy(&l3);
        return -14;
    }
    /* Second fault commits 64 KiB mTHP demand-zero */
    if (kira_l3_pvm_fault(&l3, 0x2000000ULL, KIRA_MTHP_64K_SIZE) != KIRA_PVM_OK ||
        l3.total_committed_bytes != KIRA_MTHP_64K_SIZE) {
        kira_l3_pvm_destroy(&l3);
        return -15;
    }
    /* mprotect W^X enforcement and unmap cleanup */
    if (kira_l3_pvm_mprotect(&l3, 0x2000000ULL,
                             KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC) != KIRA_PVM_ERR_WX_VIOLATION ||
        kira_l3_pvm_mprotect(&l3, 0x2000000ULL, KIRA_PVM_PROT_READ) != KIRA_PVM_OK) {
        kira_l3_pvm_destroy(&l3);
        return -16;
    }
    /* 0-float INT8 fault-storm anomaly score is bounded in [0, 127] */
    int8_t score = kira_pvm_anomaly_score_i8(&l3, 50u);
    if (score <= 0 || kira_pvm_anomaly_score_i8(NULL, 0u) != 127) {
        kira_l3_pvm_destroy(&l3);
        return -17;
    }
    if (kira_l3_pvm_unmap(&l3, 0x2000000ULL) != KIRA_PVM_OK ||
        l3.active_vads != 0u || l3.total_mapped_bytes != 0u ||
        kira_l3_pvm_find(&l3, 0x2000100ULL) != NULL) {
        kira_l3_pvm_destroy(&l3);
        return -18;
    }
    kira_l3_pvm_destroy(&l3);
    return kira_pvm_l3_proof_selftest();
}

/* =========================================================================
 * P2: Deterministic Replayable Proof/Contract Record (kira_l3_proof_rec_t)
 * ========================================================================= */

#define KIRA_PVM_L3_PROOF_MAGIC   0x4B4C3350u /* "KL3P" */
#define KIRA_PVM_L3_PROOF_VERSION 1u
#define KIRA_PVM_L3_LANE_ID       2u

typedef struct kira_l3_proof_rec {
    uint32_t magic;
    uint16_t version;
    uint16_t lane_id;
    uint32_t op_count;
    uint32_t policy_flags;
    int32_t  last_status;
    int8_t   anomaly_score_i8;
    uint8_t  sealed;
    uint8_t  wx_enforced;
    uint8_t  hugepage_active;
    uint64_t state_digest;
    uint64_t prev_chain_digest;
    uint64_t proof_chain_digest;
} kira_l3_proof_rec_t;

_Static_assert(sizeof(kira_l3_proof_rec_t) == 48u,
               "kira_l3_proof_rec_t must be compact 48-byte proof record");

/*
 * Compute 64-bit FNV-1a digest over data[0..len-1] starting from seed.
 *
 * Contract:
 *   requires:   data == NULL || data[0..len-1] is readable.
 *   ensures:    Returns deterministic 64-bit FNV-1a hash (seed if data == NULL).
 *   terminates: Always terminates in O(len) time.
 *   effects:    Pure read-only computation; no side effects.
 */
static uint64_t kira_pvm_fnv1a64(uint64_t seed, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = (seed == 0ULL) ? 0xcbf29ce484222325ULL : seed;
    for (size_t i = 0u; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/*
 * Contract: kira_pvm_l3_proof_emit
 *   requires:   l3 != NULL, out_rec != NULL.
 *   ensures:    zero-initializes *out_rec, computes deterministic state_digest
 *               over active_vads/mapped/committed/guard_trips and chains
 *               proof_chain_digest, returning KIRA_PVM_OK; returns
 *               KIRA_PVM_ERR_INVALID on NULL.
 *   terminates: always (O(1)).
 *   effects:    mutates *out_rec only; zero heap allocation, zero syscalls.
 */
static int kira_pvm_l3_proof_emit(const kira_l3_pvm_t *l3,
                                  int8_t anomaly_score_i8,
                                  uint64_t prev_chain_digest,
                                  kira_l3_proof_rec_t *out_rec) {
    if (l3 == NULL || out_rec == NULL) {
        return KIRA_PVM_ERR_INVALID;
    }
    memset(out_rec, 0, sizeof(*out_rec));
    out_rec->magic = KIRA_PVM_L3_PROOF_MAGIC;
    out_rec->version = KIRA_PVM_L3_PROOF_VERSION;
    out_rec->lane_id = KIRA_PVM_L3_LANE_ID;
    out_rec->op_count = (uint32_t)l3->active_vads;
    out_rec->policy_flags = l3->page_size;
    out_rec->last_status = KIRA_PVM_OK;
    out_rec->anomaly_score_i8 = anomaly_score_i8;
    out_rec->sealed = 0u;
    out_rec->wx_enforced = 1u;
    out_rec->hugepage_active = (uint8_t)(l3->arena_count > 0u ? 1u : 0u);

    uint64_t sdig = 0xcbf29ce484222325ULL;
    sdig = kira_pvm_fnv1a64(sdig, &l3->active_vads, sizeof(l3->active_vads));
    sdig = kira_pvm_fnv1a64(sdig, &l3->total_mapped_bytes, sizeof(l3->total_mapped_bytes));
    sdig = kira_pvm_fnv1a64(sdig, &l3->total_committed_bytes, sizeof(l3->total_committed_bytes));
    sdig = kira_pvm_fnv1a64(sdig, &l3->guard_trips, sizeof(l3->guard_trips));
    out_rec->state_digest = sdig;
    out_rec->prev_chain_digest = prev_chain_digest;
    out_rec->proof_chain_digest = kira_pvm_fnv1a64(
        0ULL, out_rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));
    return KIRA_PVM_OK;
}

/*
 * Contract: kira_pvm_l3_proof_verify
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff rec != NULL, magic/version/lane match,
 *               wx_enforced == 1, anomaly_score_i8 < 64, and recomputed
 *               proof_chain_digest matches rec->proof_chain_digest.
 *   terminates: always (O(1) constant-time).
 *   effects:    none (pure read-only verification).
 */
static bool kira_pvm_l3_proof_verify(const kira_l3_proof_rec_t *rec) {
    if (rec == NULL ||
        rec->magic != KIRA_PVM_L3_PROOF_MAGIC ||
        rec->version != KIRA_PVM_L3_PROOF_VERSION ||
        rec->lane_id != KIRA_PVM_L3_LANE_ID ||
        rec->wx_enforced != 1u ||
        rec->anomaly_score_i8 >= 64) {
        return false;
    }
    uint64_t expected = kira_pvm_fnv1a64(
        0ULL, rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));
    return (expected ^ rec->proof_chain_digest) == 0ULL;
}

/*
 * Contract: kira_pvm_l3_proof_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff ProtoVM proof emission, verification, and tamper
 *               rejection all succeed.
 *   terminates: always (O(1)).
 *   effects:    allocates and frees stack-local kira_l3_pvm_t.
 */
static int kira_pvm_l3_proof_selftest(void) {
    kira_l3_pvm_t l3;
    kira_l3_proof_rec_t rec;
    if (kira_l3_pvm_init(&l3, KIRA_PVM_PAGE_4K) != KIRA_PVM_OK) {
        return -1;
    }
    if (kira_pvm_l3_proof_emit(&l3, 0, 0ULL, &rec) != KIRA_PVM_OK ||
        !kira_pvm_l3_proof_verify(&rec)) {
        kira_l3_pvm_destroy(&l3);
        return -2;
    }
    rec.state_digest ^= 1ULL;
    if (kira_pvm_l3_proof_verify(&rec) || kira_pvm_l3_proof_verify(NULL)) {
        kira_l3_pvm_destroy(&l3);
        return -3;
    }
    kira_l3_pvm_destroy(&l3);
    return 0;
}
