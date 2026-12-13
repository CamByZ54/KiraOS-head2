#include "kira_proto_vm.h"

#include <string.h>

static bool is_valid_abi(kira_pvm_abi_t abi) {
    return abi == KIRA_PVM_ABI_ELF ||
           abi == KIRA_PVM_ABI_PE ||
           abi == KIRA_PVM_ABI_MACHO ||
           abi == KIRA_PVM_ABI_ANON;
}

static bool is_valid_page_size(uint32_t ps) {
    return ps == KIRA_PVM_PAGE_4K || ps == KIRA_PVM_PAGE_16K;
}

static bool violates_wx(uint32_t prot) {
    return (prot & (KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC)) ==
           (KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC);
}

static uint32_t required_alignment(const kira_proto_vm_t *vm,
                                   uint32_t flags,
                                   kira_pvm_abi_t abi) {
    if (vm->page_size == KIRA_PVM_PAGE_16K ||
        (flags & KIRA_PVM_FLAG_IOS_16K) != 0u ||
        abi == KIRA_PVM_ABI_MACHO) {
        return KIRA_PVM_PAGE_16K;
    }
    return vm->page_size;
}

static bool intervals_overlap(uint64_t a_start, uint64_t a_end,
                              uint64_t b_start, uint64_t b_end) {
    return (a_start < b_end) && (b_start < a_end);
}

kira_pvm_err_t kira_pvm_init(kira_proto_vm_t *vm, uint32_t page_size) {
    if (vm == NULL || !is_valid_page_size(page_size)) {
        return KIRA_PVM_ERR_INVALID;
    }
    memset(vm, 0, sizeof(*vm));
    vm->page_size = page_size;
    return KIRA_PVM_OK;
}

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

    /* Cannot simultaneously be SHARED and PRIVATE */
    if ((flags & KIRA_PVM_FLAG_SHARED) != 0u && (flags & KIRA_PVM_FLAG_PRIVATE) != 0u) {
        return KIRA_PVM_ERR_INVALID;
    }

    /* Strict W^X enforcement across ELF / PE / Mach-O / anonymous mappings */
    if (violates_wx(prot)) {
        vm->wx_violations_blocked++;
        return KIRA_PVM_ERR_WX_VIOLATION;
    }

    /* Address arithmetic overflow guard */
    if (base > UINT64_MAX - size) {
        return KIRA_PVM_ERR_OVERFLOW;
    }

    /* Page alignment check (4 KiB standard, 16 KiB for iOS / Mach-O / 16K host) */
    uint32_t align = required_alignment(vm, flags, abi);
    uint64_t align_mask = (uint64_t)align - 1u;
    if ((base & align_mask) != 0u || (size & align_mask) != 0u) {
        return KIRA_PVM_ERR_ALIGN;
    }

    uint64_t new_end = base + size;
    int32_t free_slot = -1;

    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        const kira_pvm_vad_t *r = &vm->regions[i];
        if (r->active) {
            uint64_t r_end = r->base + r->size;
            if (intervals_overlap(base, new_end, r->base, r_end)) {
                vm->overlap_rejects++;
                return KIRA_PVM_ERR_OVERLAP;
            }
        } else if (free_slot < 0) {
            free_slot = (int32_t)i;
        }
    }

    if (free_slot < 0) {
        return KIRA_PVM_ERR_FULL;
    }

    /* Compute initial shared vs private-dirty accounting */
    uint64_t shared_bytes = 0u;
    uint64_t private_dirty = 0u;
    if ((flags & (KIRA_PVM_FLAG_SHARED | KIRA_PVM_FLAG_COW)) != 0u) {
        shared_bytes = size;
    } else if ((prot & KIRA_PVM_PROT_WRITE) != 0u) {
        private_dirty = size;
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

kira_pvm_err_t kira_pvm_unmap(kira_proto_vm_t *vm, uint64_t base) {
    if (vm == NULL || base == 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        kira_pvm_vad_t *r = &vm->regions[i];
        if (r->active && r->base == base) {
            if ((r->flags & KIRA_PVM_FLAG_SEALED) != 0u) {
                return KIRA_PVM_ERR_SEALED;
            }
            vm->total_mapped_bytes        -= r->size;
            vm->total_shared_bytes        -= r->shared_bytes;
            vm->total_private_dirty_bytes -= r->private_dirty_bytes;
            if (vm->active_regions > 0u) {
                vm->active_regions--;
            }
            memset(r, 0, sizeof(*r));
            return KIRA_PVM_OK;
        }
    }
    return KIRA_PVM_ERR_NOT_FOUND;
}

kira_pvm_err_t kira_pvm_mprotect(kira_proto_vm_t *vm, uint64_t base, uint32_t new_prot) {
    if (vm == NULL || base == 0u || (new_prot & ~KIRA_PVM_PROT_VALID_MASK) != 0u) {
        return KIRA_PVM_ERR_INVALID;
    }
    if (violates_wx(new_prot)) {
        vm->wx_violations_blocked++;
        return KIRA_PVM_ERR_WX_VIOLATION;
    }
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        kira_pvm_vad_t *r = &vm->regions[i];
        if (r->active && r->base == base) {
            if ((r->flags & KIRA_PVM_FLAG_SEALED) != 0u) {
                return KIRA_PVM_ERR_SEALED;
            }
            r->prot = new_prot;
            return KIRA_PVM_OK;
        }
    }
    return KIRA_PVM_ERR_NOT_FOUND;
}

const kira_pvm_vad_t *kira_pvm_find(const kira_proto_vm_t *vm, uint64_t addr) {
    if (vm == NULL || addr == 0u) {
        return NULL;
    }
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        const kira_pvm_vad_t *r = &vm->regions[i];
        if (r->active && addr >= r->base && addr < (r->base + r->size)) {
            return r;
        }
    }
    return NULL;
}

kira_pvm_err_t kira_pvm_cow_fault(kira_proto_vm_t *vm,
                                  uint64_t fault_addr,
                                  uint64_t fault_pages) {
    if (vm == NULL || !is_valid_page_size(vm->page_size) ||
        fault_addr == 0u || fault_pages == 0u) {
        return KIRA_PVM_ERR_INVALID;
    }

    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        kira_pvm_vad_t *r = &vm->regions[i];
        if (!r->active || fault_addr < r->base || fault_addr >= (r->base + r->size)) {
            continue;
        }
        if ((r->flags & KIRA_PVM_FLAG_COW) == 0u || (r->prot & KIRA_PVM_PROT_WRITE) == 0u) {
            return KIRA_PVM_ERR_NO_COW;
        }

        uint32_t eff_page = required_alignment(vm, r->flags, r->abi);
        if (fault_pages > UINT64_MAX / (uint64_t)eff_page) {
            return KIRA_PVM_ERR_OVERFLOW;
        }
        uint64_t delta = fault_pages * (uint64_t)eff_page;
        uint64_t r_end = r->base + r->size;
        if (fault_addr > r_end || delta > (r_end - fault_addr)) {
            return KIRA_PVM_ERR_RANGE;
        }

        /* Cap newly privatized bytes to remaining shared prototype bytes */
        uint64_t newly_private = (delta > r->shared_bytes) ? r->shared_bytes : delta;
        r->shared_bytes               -= newly_private;
        r->private_dirty_bytes        += newly_private;
        vm->total_shared_bytes        -= newly_private;
        vm->total_private_dirty_bytes += newly_private;
        r->cow_faults++;
        vm->total_cow_faults++;
        return KIRA_PVM_OK;
    }
    return KIRA_PVM_ERR_NOT_FOUND;
}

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
    if (band == KIRA_PVM_PRESSURE_NORMAL) {
        return KIRA_PVM_OK;
    }

    size_t emitted = 0u;
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        const kira_pvm_vad_t *r = &vm->regions[i];
        if (!r->active || (r->flags & KIRA_PVM_FLAG_PINNED) != 0u) {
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
                reclaimable = r->shared_bytes;
            }
        } else { /* KIRA_PVM_PRESSURE_CRITICAL */
            if (is_cold || !is_exec) {
                advice = KIRA_PVM_ADVICE_PAGEOUT;
                reclaimable = r->size;
            } else {
                advice = KIRA_PVM_ADVICE_COLD;
                reclaimable = r->shared_bytes > 0u ? r->shared_bytes : r->size;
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
    }

    *out_count = emitted;
    return KIRA_PVM_OK;
}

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

int kira_proto_vm_selftest(void) {
    kira_proto_vm_t vm;
    if (kira_pvm_init(&vm, KIRA_PVM_PAGE_16K) != KIRA_PVM_OK) {
        return -1;
    }
    /* W^X violation must be rejected */
    if (kira_pvm_map(&vm, 0x100000u, 0x10000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC,
                     KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_MACHO, 0u) != KIRA_PVM_ERR_WX_VIOLATION) {
        return -2;
    }
    /* 4 KiB misaligned mapping on 16 KiB iOS VM must be rejected */
    if (kira_pvm_map(&vm, 0x101000u, 0x4000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_EXEC,
                     KIRA_PVM_FLAG_SHARED, KIRA_PVM_ABI_MACHO, 1u) != KIRA_PVM_ERR_ALIGN) {
        return -3;
    }
    /* Valid 16 KiB Mach-O __TEXT (RX, sealed) + __DATA (RW, CoW) */
    if (kira_pvm_map(&vm, 0x100000u, 0x10000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_EXEC,
                     KIRA_PVM_FLAG_SHARED | KIRA_PVM_FLAG_SEALED,
                     KIRA_PVM_ABI_MACHO, 0xA1u) != KIRA_PVM_OK) {
        return -4;
    }
    /* Overlapping region must be rejected */
    if (kira_pvm_map(&vm, 0x108000u, 0x10000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                     KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_MACHO, 0u) != KIRA_PVM_ERR_OVERLAP) {
        return -5;
    }
    /* Adjacent CoW data section */
    if (kira_pvm_map(&vm, 0x110000u, 0x10000u,
                     KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                     KIRA_PVM_FLAG_COW | KIRA_PVM_FLAG_COLD_CAND,
                     KIRA_PVM_ABI_MACHO, 0xA2u) != KIRA_PVM_OK) {
        return -6;
    }
    /* CoW fault on 1 page (16 KiB) transitions shared -> private dirty */
    if (kira_pvm_cow_fault(&vm, 0x110000u, 1u) != KIRA_PVM_OK) {
        return -7;
    }
    if (vm.total_private_dirty_bytes != KIRA_PVM_PAGE_16K ||
        vm.total_shared_bytes != (0x20000u - KIRA_PVM_PAGE_16K)) {
        return -8;
    }
    /* Jetsam/MGLRU pressure band hints */
    kira_pvm_pressure_t band = kira_pvm_classify_pressure(92u, 2000u, 1200u);
    if (band != KIRA_PVM_PRESSURE_CRITICAL) {
        return -9;
    }
    kira_pvm_hint_t hints[8];
    size_t count = 0u;
    if (kira_pvm_recommend_hints(&vm, band, hints, 8u, &count) != KIRA_PVM_OK || count != 2u) {
        return -10;
    }
    return 0;
}
