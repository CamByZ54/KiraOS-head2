#ifndef KIRA_KERNEL_EPT_H
#define KIRA_KERNEL_EPT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define KIRA_EPT_PAGE_2M        0x200000ULL
#define KIRA_EPT_MASK_2M        (~(KIRA_EPT_PAGE_2M - 1ULL))

/* Intel VT-x EPT Entry Bits */
#define KIRA_EPT_READ           (1ULL << 0)
#define KIRA_EPT_WRITE          (1ULL << 1)
#define KIRA_EPT_EXEC           (1ULL << 2)
#define KIRA_EPT_MEMTYPE_WB     (6ULL << 3)
#define KIRA_EPT_MEMTYPE_UC     (0ULL << 3)
#define KIRA_EPT_LARGE_2M       (1ULL << 7)
#define KIRA_EPT_ADDR_MASK      0x000FFFFFFFFFF000ULL

/* EPT mapping flags */
#define KIRA_EPT_PROT_R         (1U << 0)
#define KIRA_EPT_PROT_W         (1U << 1)
#define KIRA_EPT_PROT_X         (1U << 2)
#define KIRA_EPT_FLAG_MMIO_TRAP (1U << 3)

/* Error codes */
#define KIRA_EPT_OK              0
#define KIRA_EPT_ERR_INVAL      -1
#define KIRA_EPT_ERR_ALIGN      -2
#define KIRA_EPT_ERR_WX         -3
#define KIRA_EPT_ERR_OVERLAP    -4
#define KIRA_EPT_ERR_NOMEM      -5
#define KIRA_EPT_ERR_NOTFOUND   -6

#define KIRA_EPT_MAX_TABLES     16U
#define KIRA_EPT_MAX_REGIONS    32U

typedef struct __attribute__((aligned(4096))) {
    uint64_t entries[512];
} kira_ept_page_t;

typedef struct {
    uint64_t gpa_start;
    uint64_t hpa_start;
    uint64_t size_bytes;
    uint32_t flags;
    bool     active;
} kira_ept_region_t;

typedef struct {
    kira_ept_page_t   tables[KIRA_EPT_MAX_TABLES];
    uint32_t          used_tables;
    uint32_t          pml4_index;
    kira_ept_region_t regions[KIRA_EPT_MAX_REGIONS];
    uint32_t          region_count;
    uint64_t          invept_count;
    uint64_t          eptp;
} kira_ept_ctx_t;

int  kira_ept_init(kira_ept_ctx_t *ctx);
int  kira_ept_map_2m(kira_ept_ctx_t *ctx, uint64_t gpa, uint64_t hpa,
                     uint64_t size_bytes, uint32_t flags);
int  kira_ept_map_mmio_trap(kira_ept_ctx_t *ctx, uint64_t gpa, uint64_t size_bytes);
int  kira_ept_unmap_2m(kira_ept_ctx_t *ctx, uint64_t gpa);
int  kira_ept_translate(const kira_ept_ctx_t *ctx, uint64_t gpa,
                        uint64_t *out_hpa, uint64_t *out_entry, bool *out_is_mmio);
int  kira_ept_audit_wx(const kira_ept_ctx_t *ctx);
void kira_ept_invept(kira_ept_ctx_t *ctx);
void kira_ept_destroy(kira_ept_ctx_t *ctx);

#endif /* KIRA_KERNEL_EPT_H */
