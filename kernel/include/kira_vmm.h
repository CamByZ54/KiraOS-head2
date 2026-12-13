#ifndef KIRA_KERNEL_VMM_H
#define KIRA_KERNEL_VMM_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define KIRA_PAGE_SIZE_4K       0x1000ULL
#define KIRA_PAGE_SIZE_2M       0x200000ULL
#define KIRA_PAGE_MASK_4K       (~(KIRA_PAGE_SIZE_4K - 1ULL))
#define KIRA_PAGE_MASK_2M       (~(KIRA_PAGE_SIZE_2M - 1ULL))

/* x86-64 Page Table Entry Flags */
#define KIRA_PTE_PRESENT        (1ULL << 0)
#define KIRA_PTE_WRITE          (1ULL << 1)
#define KIRA_PTE_USER           (1ULL << 2)
#define KIRA_PTE_PWT            (1ULL << 3)
#define KIRA_PTE_PCD            (1ULL << 4)
#define KIRA_PTE_ACCESSED       (1ULL << 5)
#define KIRA_PTE_DIRTY          (1ULL << 6)
#define KIRA_PTE_HUGE_2M        (1ULL << 7)   /* PD PS bit */
#define KIRA_PTE_GLOBAL         (1ULL << 8)
#define KIRA_PTE_NX             (1ULL << 63)  /* No-Execute */
#define KIRA_PTE_ADDR_MASK      0x000FFFFFFFFFF000ULL

/* Abstract mapping permissions (strict W^X enforced) */
#define KIRA_VMM_PROT_READ      (1U << 0)
#define KIRA_VMM_PROT_WRITE     (1U << 1)
#define KIRA_VMM_PROT_EXEC      (1U << 2)
#define KIRA_VMM_PROT_USER      (1U << 3)

/* Error codes */
#define KIRA_VMM_OK              0
#define KIRA_VMM_ERR_INVAL      -1
#define KIRA_VMM_ERR_ALIGN      -2
#define KIRA_VMM_ERR_WX         -3
#define KIRA_VMM_ERR_NOMEM      -4
#define KIRA_VMM_ERR_EXISTS     -5
#define KIRA_VMM_ERR_NOTFOUND   -6

/* Static PMM pool: manages up to 64 MiB in 2 MiB huge pages (32 huge frames)
 * and 1 MiB in 4 KiB base pages (256 frames) without dynamic heap. */
#define KIRA_PMM_MAX_2M_FRAMES  32U
#define KIRA_PMM_MAX_4K_FRAMES  256U

typedef struct {
    uint64_t base_4k_phys;
    uint32_t total_4k;
    uint32_t free_4k;
    uint64_t bitmap_4k[KIRA_PMM_MAX_4K_FRAMES / 64U];

    uint64_t base_2m_phys;
    uint32_t total_2m;
    uint32_t free_2m;
    uint64_t bitmap_2m;
} kira_pmm_t;

/* Fixed-size static page-table pool for freestanding 4-level 2 MiB VMM */
#define KIRA_VMM_MAX_TABLES     16U

typedef struct __attribute__((aligned(4096))) {
    uint64_t entries[512];
} kira_pt_page_t;

typedef struct {
    kira_pt_page_t tables[KIRA_VMM_MAX_TABLES];
    uint32_t used_tables;
    uint32_t pml4_index;
    uint32_t mapped_2m_count;
} kira_vmm_space_t;

void     kira_pmm_init(kira_pmm_t *pmm, uint64_t base_4k, uint32_t count_4k,
                       uint64_t base_2m, uint32_t count_2m);
int      kira_pmm_alloc_4k(kira_pmm_t *pmm, uint64_t *out_phys);
int      kira_pmm_free_4k(kira_pmm_t *pmm, uint64_t phys);
int      kira_pmm_alloc_2m(kira_pmm_t *pmm, uint64_t *out_phys);
int      kira_pmm_free_2m(kira_pmm_t *pmm, uint64_t phys);

int      kira_vmm_init(kira_vmm_space_t *space);
int      kira_vmm_map_2m(kira_vmm_space_t *space, uint64_t vaddr,
                         uint64_t paddr, uint32_t prot);
int      kira_vmm_unmap_2m(kira_vmm_space_t *space, uint64_t vaddr);
int      kira_vmm_translate(const kira_vmm_space_t *space, uint64_t vaddr,
                            uint64_t *out_paddr, uint64_t *out_pte);
/* Returns 0 if every present 2 MiB leaf strictly obeys W^X, else KIRA_VMM_ERR_WX */
int      kira_vmm_audit_wx(const kira_vmm_space_t *space);

#endif /* KIRA_KERNEL_VMM_H */
