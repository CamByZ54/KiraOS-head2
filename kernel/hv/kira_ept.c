/*
 * KiraOS Freestanding 4-Level EPT 2 MiB Huge-Page Guest Isolation
 * Enforces strict W^X, rejects GPA overlaps and 2 MiB window conflicts,
 * and encodes MMIO trap regions for hypervisor interception.
 */

#include "kira_ept.h"

static void zero_ept_page(kira_ept_page_t *page) {
    for (uint32_t i = 0; i < 512U; i++) {
        page->entries[i] = 0ULL;
    }
}

static uint64_t ept_table_addr(const kira_ept_ctx_t *ctx, uint32_t idx) {
    return ((uint64_t)(uintptr_t)&ctx->tables[idx]) & KIRA_EPT_ADDR_MASK;
}

static kira_ept_page_t *ept_lookup_table(kira_ept_ctx_t *ctx, uint64_t entry) {
    uint64_t base = ept_table_addr(ctx, 0U);
    uint64_t target = entry & KIRA_EPT_ADDR_MASK;
    if (target < base) {
        return NULL;
    }
    uint64_t diff = target - base;
    if ((diff % sizeof(kira_ept_page_t)) != 0ULL) {
        return NULL;
    }
    uint64_t idx = diff / sizeof(kira_ept_page_t);
    if (idx >= ctx->used_tables) {
        return NULL;
    }
    return &ctx->tables[idx];
}

static const kira_ept_page_t *ept_lookup_table_const(const kira_ept_ctx_t *ctx, uint64_t entry) {
    uint64_t base = ept_table_addr(ctx, 0U);
    uint64_t target = entry & KIRA_EPT_ADDR_MASK;
    if (target < base) {
        return NULL;
    }
    uint64_t diff = target - base;
    if ((diff % sizeof(kira_ept_page_t)) != 0ULL) {
        return NULL;
    }
    uint64_t idx = diff / sizeof(kira_ept_page_t);
    if (idx >= ctx->used_tables) {
        return NULL;
    }
    return &ctx->tables[idx];
}

static int ept_alloc_table(kira_ept_ctx_t *ctx, uint32_t *out_idx) {
    if (ctx->used_tables >= KIRA_EPT_MAX_TABLES) {
        return KIRA_EPT_ERR_NOMEM;
    }
    uint32_t idx = ctx->used_tables++;
    zero_ept_page(&ctx->tables[idx]);
    *out_idx = idx;
    return KIRA_EPT_OK;
}

int kira_ept_init(kira_ept_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_EPT_ERR_INVAL;
    }
    ctx->used_tables = 0U;
    ctx->pml4_index = 0U;
    ctx->region_count = 0U;
    ctx->invept_count = 0ULL;
    for (uint32_t i = 0; i < KIRA_EPT_MAX_REGIONS; i++) {
        ctx->regions[i].active = false;
        ctx->regions[i].gpa_start = 0ULL;
        ctx->regions[i].hpa_start = 0ULL;
        ctx->regions[i].size_bytes = 0ULL;
        ctx->regions[i].flags = 0U;
    }
    int rc = ept_alloc_table(ctx, &ctx->pml4_index);
    if (rc != KIRA_EPT_OK) {
        return rc;
    }
    /* EPTP: WB memory type (6) | 4-level page walk length - 1 (3 << 3) */
    ctx->eptp = ept_table_addr(ctx, ctx->pml4_index) | (3ULL << 3) | 6ULL;
    return KIRA_EPT_OK;
}

static bool ranges_overlap(uint64_t a_start, uint64_t a_size,
                           uint64_t b_start, uint64_t b_size) {
    if (a_size == 0ULL || b_size == 0ULL) {
        return false;
    }
    uint64_t a_end = a_start + a_size;
    uint64_t b_end = b_start + b_size;
    return (a_start < b_end) && (b_start < a_end);
}

static bool has_region_conflict(const kira_ept_ctx_t *ctx, uint64_t gpa, uint64_t size) {
    /* Also check 2 MiB aligned window conflict */
    uint64_t win_start = gpa & KIRA_EPT_MASK_2M;
    uint64_t win_end = (gpa + size + KIRA_EPT_PAGE_2M - 1ULL) & KIRA_EPT_MASK_2M;
    uint64_t win_size = win_end - win_start;

    for (uint32_t i = 0; i < KIRA_EPT_MAX_REGIONS; i++) {
        if (!ctx->regions[i].active) {
            continue;
        }
        uint64_t r_start = ctx->regions[i].gpa_start & KIRA_EPT_MASK_2M;
        uint64_t r_end = (ctx->regions[i].gpa_start + ctx->regions[i].size_bytes +
                          KIRA_EPT_PAGE_2M - 1ULL) & KIRA_EPT_MASK_2M;
        if (ranges_overlap(win_start, win_size, r_start, r_end - r_start)) {
            return true;
        }
    }
    return false;
}

static int ept_map_single_2m(kira_ept_ctx_t *ctx, uint64_t gpa, uint64_t hpa, uint32_t flags) {
    uint64_t pml4_i = (gpa >> 39) & 0x1FFULL;
    uint64_t pdpt_i = (gpa >> 30) & 0x1FFULL;
    uint64_t pd_i   = (gpa >> 21) & 0x1FFULL;

    uint64_t inter = KIRA_EPT_READ | KIRA_EPT_WRITE | KIRA_EPT_EXEC;
    kira_ept_page_t *pml4 = &ctx->tables[ctx->pml4_index];
    kira_ept_page_t *pdpt = NULL;

    if ((pml4->entries[pml4_i] & KIRA_EPT_READ) == 0ULL) {
        uint32_t idx = 0U;
        int rc = ept_alloc_table(ctx, &idx);
        if (rc != KIRA_EPT_OK) {
            return rc;
        }
        pml4->entries[pml4_i] = ept_table_addr(ctx, idx) | inter;
        pdpt = &ctx->tables[idx];
    } else {
        pdpt = ept_lookup_table(ctx, pml4->entries[pml4_i]);
        if (pdpt == NULL) {
            return KIRA_EPT_ERR_INVAL;
        }
    }

    kira_ept_page_t *pd = NULL;
    if ((pdpt->entries[pdpt_i] & KIRA_EPT_READ) == 0ULL) {
        uint32_t idx = 0U;
        int rc = ept_alloc_table(ctx, &idx);
        if (rc != KIRA_EPT_OK) {
            return rc;
        }
        pdpt->entries[pdpt_i] = ept_table_addr(ctx, idx) | inter;
        pd = &ctx->tables[idx];
    } else {
        pd = ept_lookup_table(ctx, pdpt->entries[pdpt_i]);
        if (pd == NULL) {
            return KIRA_EPT_ERR_INVAL;
        }
    }

    if (pd->entries[pd_i] != 0ULL) {
        return KIRA_EPT_ERR_OVERLAP;
    }

    uint64_t leaf = (hpa & KIRA_EPT_ADDR_MASK) | KIRA_EPT_LARGE_2M | KIRA_EPT_MEMTYPE_WB;
    if ((flags & KIRA_EPT_PROT_R) != 0U) {
        leaf |= KIRA_EPT_READ;
    }
    if ((flags & KIRA_EPT_PROT_W) != 0U) {
        leaf |= KIRA_EPT_WRITE;
    }
    if ((flags & KIRA_EPT_PROT_X) != 0U) {
        leaf |= KIRA_EPT_EXEC;
    }
    pd->entries[pd_i] = leaf;
    return KIRA_EPT_OK;
}

int kira_ept_map_2m(kira_ept_ctx_t *ctx, uint64_t gpa, uint64_t hpa,
                    uint64_t size_bytes, uint32_t flags) {
    if (ctx == NULL || ctx->used_tables == 0U || size_bytes == 0ULL) {
        return KIRA_EPT_ERR_INVAL;
    }
    if ((gpa & (KIRA_EPT_PAGE_2M - 1ULL)) != 0ULL ||
        (hpa & (KIRA_EPT_PAGE_2M - 1ULL)) != 0ULL ||
        (size_bytes & (KIRA_EPT_PAGE_2M - 1ULL)) != 0ULL) {
        return KIRA_EPT_ERR_ALIGN;
    }
    if (gpa > UINT64_MAX - size_bytes || hpa > UINT64_MAX - size_bytes) {
        return KIRA_EPT_ERR_INVAL;
    }
    /* Strict W^X: reject Write + Execute */
    if ((flags & KIRA_EPT_PROT_W) != 0U && (flags & KIRA_EPT_PROT_X) != 0U) {
        return KIRA_EPT_ERR_WX;
    }
    if ((flags & (KIRA_EPT_PROT_R | KIRA_EPT_PROT_W | KIRA_EPT_PROT_X)) == 0U) {
        return KIRA_EPT_ERR_INVAL;
    }
    if (has_region_conflict(ctx, gpa, size_bytes)) {
        return KIRA_EPT_ERR_OVERLAP;
    }

    int slot = -1;
    for (uint32_t i = 0; i < KIRA_EPT_MAX_REGIONS; i++) {
        if (!ctx->regions[i].active) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        return KIRA_EPT_ERR_NOMEM;
    }

    uint64_t pages = size_bytes / KIRA_EPT_PAGE_2M;
    for (uint64_t p = 0; p < pages; p++) {
        int rc = ept_map_single_2m(ctx, gpa + p * KIRA_EPT_PAGE_2M,
                                   hpa + p * KIRA_EPT_PAGE_2M, flags);
        if (rc != KIRA_EPT_OK) {
            for (uint64_t u = 0; u < p; u++) {
                (void)kira_ept_unmap_2m(ctx, gpa + u * KIRA_EPT_PAGE_2M);
            }
            return rc;
        }
    }

    ctx->regions[slot].gpa_start = gpa;
    ctx->regions[slot].hpa_start = hpa;
    ctx->regions[slot].size_bytes = size_bytes;
    ctx->regions[slot].flags = flags;
    ctx->regions[slot].active = true;
    ctx->region_count++;
    kira_ept_invept(ctx);
    return KIRA_EPT_OK;
}

int kira_ept_map_mmio_trap(kira_ept_ctx_t *ctx, uint64_t gpa, uint64_t size_bytes) {
    if (ctx == NULL || size_bytes == 0ULL) {
        return KIRA_EPT_ERR_INVAL;
    }
    if ((gpa & (KIRA_EPT_PAGE_2M - 1ULL)) != 0ULL ||
        (size_bytes & (KIRA_EPT_PAGE_2M - 1ULL)) != 0ULL) {
        return KIRA_EPT_ERR_ALIGN;
    }
    if (gpa > UINT64_MAX - size_bytes) {
        return KIRA_EPT_ERR_INVAL;
    }
    if (has_region_conflict(ctx, gpa, size_bytes)) {
        return KIRA_EPT_ERR_OVERLAP;
    }

    for (uint32_t i = 0; i < KIRA_EPT_MAX_REGIONS; i++) {
        if (!ctx->regions[i].active) {
            ctx->regions[i].gpa_start = gpa;
            ctx->regions[i].hpa_start = 0ULL;
            ctx->regions[i].size_bytes = size_bytes;
            ctx->regions[i].flags = KIRA_EPT_FLAG_MMIO_TRAP;
            ctx->regions[i].active = true;
            ctx->region_count++;
            kira_ept_invept(ctx);
            return KIRA_EPT_OK;
        }
    }
    return KIRA_EPT_ERR_NOMEM;
}

int kira_ept_unmap_2m(kira_ept_ctx_t *ctx, uint64_t gpa) {
    if (ctx == NULL || ctx->used_tables == 0U) {
        return KIRA_EPT_ERR_INVAL;
    }
    if ((gpa & (KIRA_EPT_PAGE_2M - 1ULL)) != 0ULL) {
        return KIRA_EPT_ERR_ALIGN;
    }
    uint64_t pml4_i = (gpa >> 39) & 0x1FFULL;
    uint64_t pdpt_i = (gpa >> 30) & 0x1FFULL;
    uint64_t pd_i   = (gpa >> 21) & 0x1FFULL;

    kira_ept_page_t *pml4 = &ctx->tables[ctx->pml4_index];
    if ((pml4->entries[pml4_i] & KIRA_EPT_READ) == 0ULL) {
        return KIRA_EPT_ERR_NOTFOUND;
    }
    kira_ept_page_t *pdpt = ept_lookup_table(ctx, pml4->entries[pml4_i]);
    if (pdpt == NULL || (pdpt->entries[pdpt_i] & KIRA_EPT_READ) == 0ULL) {
        return KIRA_EPT_ERR_NOTFOUND;
    }
    kira_ept_page_t *pd = ept_lookup_table(ctx, pdpt->entries[pdpt_i]);
    if (pd == NULL || pd->entries[pd_i] == 0ULL) {
        return KIRA_EPT_ERR_NOTFOUND;
    }
    pd->entries[pd_i] = 0ULL;
    for (uint32_t i = 0; i < KIRA_EPT_MAX_REGIONS; i++) {
        if (ctx->regions[i].active && ctx->regions[i].gpa_start == gpa &&
            ctx->regions[i].size_bytes == KIRA_EPT_PAGE_2M) {
            ctx->regions[i].active = false;
            if (ctx->region_count > 0U) {
                ctx->region_count--;
            }
            break;
        }
    }
    kira_ept_invept(ctx);
    return KIRA_EPT_OK;
}

int kira_ept_translate(const kira_ept_ctx_t *ctx, uint64_t gpa,
                       uint64_t *out_hpa, uint64_t *out_entry, bool *out_is_mmio) {
    if (ctx == NULL || ctx->used_tables == 0U) {
        return KIRA_EPT_ERR_INVAL;
    }
    if (out_is_mmio != NULL) {
        *out_is_mmio = false;
    }
    for (uint32_t i = 0; i < KIRA_EPT_MAX_REGIONS; i++) {
        if (ctx->regions[i].active &&
            (ctx->regions[i].flags & KIRA_EPT_FLAG_MMIO_TRAP) != 0U &&
            gpa >= ctx->regions[i].gpa_start &&
            gpa < ctx->regions[i].gpa_start + ctx->regions[i].size_bytes) {
            if (out_is_mmio != NULL) {
                *out_is_mmio = true;
            }
            if (out_hpa != NULL) {
                *out_hpa = 0ULL;
            }
            if (out_entry != NULL) {
                *out_entry = 0ULL;
            }
            return KIRA_EPT_OK;
        }
    }

    uint64_t pml4_i = (gpa >> 39) & 0x1FFULL;
    uint64_t pdpt_i = (gpa >> 30) & 0x1FFULL;
    uint64_t pd_i   = (gpa >> 21) & 0x1FFULL;

    const kira_ept_page_t *pml4 = &ctx->tables[ctx->pml4_index];
    if ((pml4->entries[pml4_i] & KIRA_EPT_READ) == 0ULL) {
        return KIRA_EPT_ERR_NOTFOUND;
    }
    const kira_ept_page_t *pdpt = ept_lookup_table_const(ctx, pml4->entries[pml4_i]);
    if (pdpt == NULL || (pdpt->entries[pdpt_i] & KIRA_EPT_READ) == 0ULL) {
        return KIRA_EPT_ERR_NOTFOUND;
    }
    const kira_ept_page_t *pd = ept_lookup_table_const(ctx, pdpt->entries[pdpt_i]);
    if (pd == NULL || pd->entries[pd_i] == 0ULL) {
        return KIRA_EPT_ERR_NOTFOUND;
    }

    uint64_t e = pd->entries[pd_i];
    if ((e & KIRA_EPT_LARGE_2M) == 0ULL) {
        return KIRA_EPT_ERR_INVAL;
    }
    if (out_hpa != NULL) {
        *out_hpa = (e & KIRA_EPT_ADDR_MASK) | (gpa & (KIRA_EPT_PAGE_2M - 1ULL));
    }
    if (out_entry != NULL) {
        *out_entry = e;
    }
    return KIRA_EPT_OK;
}

int kira_ept_audit_wx(const kira_ept_ctx_t *ctx) {
    if (ctx == NULL || ctx->used_tables == 0U) {
        return KIRA_EPT_ERR_INVAL;
    }
    const kira_ept_page_t *pml4 = &ctx->tables[ctx->pml4_index];
    for (uint32_t i = 0; i < 512U; i++) {
        if ((pml4->entries[i] & KIRA_EPT_READ) == 0ULL) {
            continue;
        }
        const kira_ept_page_t *pdpt = ept_lookup_table_const(ctx, pml4->entries[i]);
        if (pdpt == NULL) {
            continue;
        }
        for (uint32_t j = 0; j < 512U; j++) {
            if ((pdpt->entries[j] & KIRA_EPT_READ) == 0ULL) {
                continue;
            }
            const kira_ept_page_t *pd = ept_lookup_table_const(ctx, pdpt->entries[j]);
            if (pd == NULL) {
                continue;
            }
            for (uint32_t k = 0; k < 512U; k++) {
                uint64_t e = pd->entries[k];
                if (e == 0ULL) {
                    continue;
                }
                if ((e & KIRA_EPT_WRITE) != 0ULL && (e & KIRA_EPT_EXEC) != 0ULL) {
                    return KIRA_EPT_ERR_WX;
                }
            }
        }
    }
    return KIRA_EPT_OK;
}

void kira_ept_invept(kira_ept_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->invept_count++;
}

void kira_ept_destroy(kira_ept_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    for (uint32_t i = 0; i < ctx->used_tables && i < KIRA_EPT_MAX_TABLES; i++) {
        zero_ept_page(&ctx->tables[i]);
    }
    for (uint32_t i = 0; i < KIRA_EPT_MAX_REGIONS; i++) {
        ctx->regions[i].active = false;
    }
    ctx->used_tables = 0U;
    ctx->region_count = 0U;
    ctx->eptp = 0ULL;
    kira_ept_invept(ctx);
}
