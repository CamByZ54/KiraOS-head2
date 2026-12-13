/*
 * KiraOS Freestanding Bitmap PMM (4 KiB + 2 MiB) and 4-Level 2 MiB Huge-Page VMM
 * Enforces strict W^X on every leaf mapping (Write + Execute simultaneously rejected).
 */

#include "kira_vmm.h"

static void zero_pt_page(kira_pt_page_t *page) {
    for (uint32_t i = 0; i < 512U; i++) {
        page->entries[i] = 0ULL;
    }
}

void kira_pmm_init(kira_pmm_t *pmm, uint64_t base_4k, uint32_t count_4k,
                   uint64_t base_2m, uint32_t count_2m) {
    if (pmm == NULL) {
        return;
    }
    if (count_4k > KIRA_PMM_MAX_4K_FRAMES) {
        count_4k = KIRA_PMM_MAX_4K_FRAMES;
    }
    if (count_2m > KIRA_PMM_MAX_2M_FRAMES) {
        count_2m = KIRA_PMM_MAX_2M_FRAMES;
    }
    pmm->base_4k_phys = base_4k & KIRA_PAGE_MASK_4K;
    pmm->total_4k = count_4k;
    pmm->free_4k = count_4k;
    for (uint32_t i = 0; i < (KIRA_PMM_MAX_4K_FRAMES / 64U); i++) {
        pmm->bitmap_4k[i] = 0ULL;
    }

    pmm->base_2m_phys = base_2m & KIRA_PAGE_MASK_2M;
    pmm->total_2m = count_2m;
    pmm->free_2m = count_2m;
    pmm->bitmap_2m = 0ULL;
}

int kira_pmm_alloc_4k(kira_pmm_t *pmm, uint64_t *out_phys) {
    if (pmm == NULL || out_phys == NULL) {
        return KIRA_VMM_ERR_INVAL;
    }
    if (pmm->free_4k == 0U) {
        return KIRA_VMM_ERR_NOMEM;
    }
    for (uint32_t i = 0; i < pmm->total_4k; i++) {
        uint32_t word = i / 64U;
        uint32_t bit = i % 64U;
        if ((pmm->bitmap_4k[word] & (1ULL << bit)) == 0ULL) {
            pmm->bitmap_4k[word] |= (1ULL << bit);
            pmm->free_4k--;
            *out_phys = pmm->base_4k_phys + ((uint64_t)i * KIRA_PAGE_SIZE_4K);
            return KIRA_VMM_OK;
        }
    }
    return KIRA_VMM_ERR_NOMEM;
}

int kira_pmm_free_4k(kira_pmm_t *pmm, uint64_t phys) {
    if (pmm == NULL) {
        return KIRA_VMM_ERR_INVAL;
    }
    if ((phys & (KIRA_PAGE_SIZE_4K - 1ULL)) != 0ULL || phys < pmm->base_4k_phys) {
        return KIRA_VMM_ERR_ALIGN;
    }
    uint64_t idx = (phys - pmm->base_4k_phys) / KIRA_PAGE_SIZE_4K;
    if (idx >= pmm->total_4k) {
        return KIRA_VMM_ERR_NOTFOUND;
    }
    uint32_t word = (uint32_t)(idx / 64U);
    uint32_t bit = (uint32_t)(idx % 64U);
    if ((pmm->bitmap_4k[word] & (1ULL << bit)) == 0ULL) {
        return KIRA_VMM_ERR_INVAL; /* Double-free rejected */
    }
    pmm->bitmap_4k[word] &= ~(1ULL << bit);
    pmm->free_4k++;
    return KIRA_VMM_OK;
}

int kira_pmm_alloc_2m(kira_pmm_t *pmm, uint64_t *out_phys) {
    if (pmm == NULL || out_phys == NULL) {
        return KIRA_VMM_ERR_INVAL;
    }
    if (pmm->free_2m == 0U) {
        return KIRA_VMM_ERR_NOMEM;
    }
    for (uint32_t i = 0; i < pmm->total_2m; i++) {
        if ((pmm->bitmap_2m & (1ULL << i)) == 0ULL) {
            pmm->bitmap_2m |= (1ULL << i);
            pmm->free_2m--;
            *out_phys = pmm->base_2m_phys + ((uint64_t)i * KIRA_PAGE_SIZE_2M);
            return KIRA_VMM_OK;
        }
    }
    return KIRA_VMM_ERR_NOMEM;
}

int kira_pmm_free_2m(kira_pmm_t *pmm, uint64_t phys) {
    if (pmm == NULL) {
        return KIRA_VMM_ERR_INVAL;
    }
    if ((phys & (KIRA_PAGE_SIZE_2M - 1ULL)) != 0ULL || phys < pmm->base_2m_phys) {
        return KIRA_VMM_ERR_ALIGN;
    }
    uint64_t idx = (phys - pmm->base_2m_phys) / KIRA_PAGE_SIZE_2M;
    if (idx >= pmm->total_2m) {
        return KIRA_VMM_ERR_NOTFOUND;
    }
    if ((pmm->bitmap_2m & (1ULL << idx)) == 0ULL) {
        return KIRA_VMM_ERR_INVAL; /* Double-free rejected */
    }
    pmm->bitmap_2m &= ~(1ULL << idx);
    pmm->free_2m++;
    return KIRA_VMM_OK;
}

static uint64_t vmm_table_addr(const kira_vmm_space_t *space, uint32_t idx) {
    return ((uint64_t)(uintptr_t)&space->tables[idx]) & KIRA_PTE_ADDR_MASK;
}

static kira_pt_page_t *vmm_lookup_table(kira_vmm_space_t *space, uint64_t entry) {
    uint64_t base = vmm_table_addr(space, 0U);
    uint64_t target = entry & KIRA_PTE_ADDR_MASK;
    if (target < base) {
        return NULL;
    }
    uint64_t diff = target - base;
    if ((diff % sizeof(kira_pt_page_t)) != 0ULL) {
        return NULL;
    }
    uint64_t idx = diff / sizeof(kira_pt_page_t);
    if (idx >= space->used_tables) {
        return NULL;
    }
    return &space->tables[idx];
}

static const kira_pt_page_t *vmm_lookup_table_const(const kira_vmm_space_t *space, uint64_t entry) {
    uint64_t base = vmm_table_addr(space, 0U);
    uint64_t target = entry & KIRA_PTE_ADDR_MASK;
    if (target < base) {
        return NULL;
    }
    uint64_t diff = target - base;
    if ((diff % sizeof(kira_pt_page_t)) != 0ULL) {
        return NULL;
    }
    uint64_t idx = diff / sizeof(kira_pt_page_t);
    if (idx >= space->used_tables) {
        return NULL;
    }
    return &space->tables[idx];
}

static int vmm_alloc_table(kira_vmm_space_t *space, uint32_t *out_idx) {
    if (space->used_tables >= KIRA_VMM_MAX_TABLES) {
        return KIRA_VMM_ERR_NOMEM;
    }
    uint32_t idx = space->used_tables++;
    zero_pt_page(&space->tables[idx]);
    *out_idx = idx;
    return KIRA_VMM_OK;
}

int kira_vmm_init(kira_vmm_space_t *space) {
    if (space == NULL) {
        return KIRA_VMM_ERR_INVAL;
    }
    space->used_tables = 0U;
    space->pml4_index = 0U;
    space->mapped_2m_count = 0U;
    return vmm_alloc_table(space, &space->pml4_index);
}

int kira_vmm_map_2m(kira_vmm_space_t *space, uint64_t vaddr,
                    uint64_t paddr, uint32_t prot) {
    if (space == NULL || space->used_tables == 0U) {
        return KIRA_VMM_ERR_INVAL;
    }
    if ((vaddr & (KIRA_PAGE_SIZE_2M - 1ULL)) != 0ULL ||
        (paddr & (KIRA_PAGE_SIZE_2M - 1ULL)) != 0ULL) {
        return KIRA_VMM_ERR_ALIGN;
    }
    /* Strict W^X: reject simultaneous Write + Execute */
    if ((prot & KIRA_VMM_PROT_WRITE) != 0U && (prot & KIRA_VMM_PROT_EXEC) != 0U) {
        return KIRA_VMM_ERR_WX;
    }
    if ((prot & (KIRA_VMM_PROT_READ | KIRA_VMM_PROT_WRITE | KIRA_VMM_PROT_EXEC)) == 0U) {
        return KIRA_VMM_ERR_INVAL;
    }

    uint64_t pml4_i = (vaddr >> 39) & 0x1FFULL;
    uint64_t pdpt_i = (vaddr >> 30) & 0x1FFULL;
    uint64_t pd_i   = (vaddr >> 21) & 0x1FFULL;

    kira_pt_page_t *pml4 = &space->tables[space->pml4_index];
    kira_pt_page_t *pdpt = NULL;
    uint64_t inter_flags = KIRA_PTE_PRESENT | KIRA_PTE_WRITE;
    if ((prot & KIRA_VMM_PROT_USER) != 0U) {
        inter_flags |= KIRA_PTE_USER;
    }

    if ((pml4->entries[pml4_i] & KIRA_PTE_PRESENT) == 0ULL) {
        uint32_t idx = 0U;
        int rc = vmm_alloc_table(space, &idx);
        if (rc != KIRA_VMM_OK) {
            return rc;
        }
        pml4->entries[pml4_i] = vmm_table_addr(space, idx) | inter_flags;
        pdpt = &space->tables[idx];
    } else {
        if ((prot & KIRA_VMM_PROT_USER) != 0U) {
            pml4->entries[pml4_i] |= KIRA_PTE_USER;
        }
        pdpt = vmm_lookup_table(space, pml4->entries[pml4_i]);
        if (pdpt == NULL) {
            return KIRA_VMM_ERR_INVAL;
        }
    }

    kira_pt_page_t *pd = NULL;
    if ((pdpt->entries[pdpt_i] & KIRA_PTE_PRESENT) == 0ULL) {
        uint32_t idx = 0U;
        int rc = vmm_alloc_table(space, &idx);
        if (rc != KIRA_VMM_OK) {
            return rc;
        }
        pdpt->entries[pdpt_i] = vmm_table_addr(space, idx) | inter_flags;
        pd = &space->tables[idx];
    } else {
        if ((prot & KIRA_VMM_PROT_USER) != 0U) {
            pdpt->entries[pdpt_i] |= KIRA_PTE_USER;
        }
        pd = vmm_lookup_table(space, pdpt->entries[pdpt_i]);
        if (pd == NULL) {
            return KIRA_VMM_ERR_INVAL;
        }
    }

    if ((pd->entries[pd_i] & KIRA_PTE_PRESENT) != 0ULL) {
        return KIRA_VMM_ERR_EXISTS;
    }

    uint64_t leaf = (paddr & KIRA_PTE_ADDR_MASK) | KIRA_PTE_PRESENT | KIRA_PTE_HUGE_2M;
    if ((prot & KIRA_VMM_PROT_WRITE) != 0U) {
        leaf |= KIRA_PTE_WRITE;
    }
    if ((prot & KIRA_VMM_PROT_EXEC) == 0U) {
        leaf |= KIRA_PTE_NX;
    }
    if ((prot & KIRA_VMM_PROT_USER) != 0U) {
        leaf |= KIRA_PTE_USER;
    }

    pd->entries[pd_i] = leaf;
    space->mapped_2m_count++;
    return KIRA_VMM_OK;
}

int kira_vmm_unmap_2m(kira_vmm_space_t *space, uint64_t vaddr) {
    if (space == NULL || space->used_tables == 0U) {
        return KIRA_VMM_ERR_INVAL;
    }
    if ((vaddr & (KIRA_PAGE_SIZE_2M - 1ULL)) != 0ULL) {
        return KIRA_VMM_ERR_ALIGN;
    }
    uint64_t pml4_i = (vaddr >> 39) & 0x1FFULL;
    uint64_t pdpt_i = (vaddr >> 30) & 0x1FFULL;
    uint64_t pd_i   = (vaddr >> 21) & 0x1FFULL;

    kira_pt_page_t *pml4 = &space->tables[space->pml4_index];
    if ((pml4->entries[pml4_i] & KIRA_PTE_PRESENT) == 0ULL) {
        return KIRA_VMM_ERR_NOTFOUND;
    }
    kira_pt_page_t *pdpt = vmm_lookup_table(space, pml4->entries[pml4_i]);
    if (pdpt == NULL || (pdpt->entries[pdpt_i] & KIRA_PTE_PRESENT) == 0ULL) {
        return KIRA_VMM_ERR_NOTFOUND;
    }
    kira_pt_page_t *pd = vmm_lookup_table(space, pdpt->entries[pdpt_i]);
    if (pd == NULL || (pd->entries[pd_i] & KIRA_PTE_PRESENT) == 0ULL) {
        return KIRA_VMM_ERR_NOTFOUND;
    }

    pd->entries[pd_i] = 0ULL;
    if (space->mapped_2m_count > 0U) {
        space->mapped_2m_count--;
    }
    return KIRA_VMM_OK;
}

int kira_vmm_translate(const kira_vmm_space_t *space, uint64_t vaddr,
                       uint64_t *out_paddr, uint64_t *out_pte) {
    if (space == NULL || space->used_tables == 0U) {
        return KIRA_VMM_ERR_INVAL;
    }
    uint64_t pml4_i = (vaddr >> 39) & 0x1FFULL;
    uint64_t pdpt_i = (vaddr >> 30) & 0x1FFULL;
    uint64_t pd_i   = (vaddr >> 21) & 0x1FFULL;

    const kira_pt_page_t *pml4 = &space->tables[space->pml4_index];
    if ((pml4->entries[pml4_i] & KIRA_PTE_PRESENT) == 0ULL) {
        return KIRA_VMM_ERR_NOTFOUND;
    }
    const kira_pt_page_t *pdpt = vmm_lookup_table_const(space, pml4->entries[pml4_i]);
    if (pdpt == NULL || (pdpt->entries[pdpt_i] & KIRA_PTE_PRESENT) == 0ULL) {
        return KIRA_VMM_ERR_NOTFOUND;
    }
    const kira_pt_page_t *pd = vmm_lookup_table_const(space, pdpt->entries[pdpt_i]);
    if (pd == NULL || (pd->entries[pd_i] & KIRA_PTE_PRESENT) == 0ULL) {
        return KIRA_VMM_ERR_NOTFOUND;
    }

    uint64_t pte = pd->entries[pd_i];
    if ((pte & KIRA_PTE_HUGE_2M) == 0ULL) {
        return KIRA_VMM_ERR_INVAL;
    }
    if (out_paddr != NULL) {
        *out_paddr = (pte & KIRA_PTE_ADDR_MASK) | (vaddr & (KIRA_PAGE_SIZE_2M - 1ULL));
    }
    if (out_pte != NULL) {
        *out_pte = pte;
    }
    return KIRA_VMM_OK;
}

int kira_vmm_audit_wx(const kira_vmm_space_t *space) {
    if (space == NULL || space->used_tables == 0U) {
        return KIRA_VMM_ERR_INVAL;
    }
    const kira_pt_page_t *pml4 = &space->tables[space->pml4_index];
    for (uint32_t i = 0; i < 512U; i++) {
        if ((pml4->entries[i] & KIRA_PTE_PRESENT) == 0ULL) {
            continue;
        }
        const kira_pt_page_t *pdpt = vmm_lookup_table_const(space, pml4->entries[i]);
        if (pdpt == NULL) {
            continue;
        }
        for (uint32_t j = 0; j < 512U; j++) {
            if ((pdpt->entries[j] & KIRA_PTE_PRESENT) == 0ULL) {
                continue;
            }
            const kira_pt_page_t *pd = vmm_lookup_table_const(space, pdpt->entries[j]);
            if (pd == NULL) {
                continue;
            }
            for (uint32_t k = 0; k < 512U; k++) {
                uint64_t pte = pd->entries[k];
                if ((pte & KIRA_PTE_PRESENT) == 0ULL) {
                    continue;
                }
                bool writable = (pte & KIRA_PTE_WRITE) != 0ULL;
                bool executable = (pte & KIRA_PTE_NX) == 0ULL;
                if (writable && executable) {
                    return KIRA_VMM_ERR_WX;
                }
            }
        }
    }
    return KIRA_VMM_OK;
}
