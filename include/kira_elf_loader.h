#ifndef KIRA_ELF_LOADER_H
#define KIRA_ELF_LOADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.9.0 Userspace ELF64 PT_LOAD Segment Mapper &
 * Linux x86_64 Initial Process Stack (argc/argv/envp/auxv) Builder.
 *
 * Pure C11, self-contained, zero external dependencies.
 * All public identifiers are prefixed with kira_elr_ / KIRA_ELR_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Page & ABI alignment constants */
#define KIRA_ELR_PAGE_SIZE          4096ULL
#define KIRA_ELR_PAGE_MASK          (KIRA_ELR_PAGE_SIZE - 1ULL)
#define KIRA_ELR_STACK_ALIGN        16ULL
#define KIRA_ELR_MAX_SEGMENTS       64U
#define KIRA_ELR_MAX_ARGV           1024U
#define KIRA_ELR_MAX_ENVP           1024U
#define KIRA_ELR_MAX_AUXV           128U
#define KIRA_ELR_RANDOM_SIZE        16U

/* Status / error codes */
#define KIRA_ELR_OK                  0
#define KIRA_ELR_ERR_ARGS           -1
#define KIRA_ELR_ERR_NO_LOAD        -2
#define KIRA_ELR_ERR_MALFORMED      -3
#define KIRA_ELR_ERR_ALIGN          -4
#define KIRA_ELR_ERR_OVERFLOW       -5
#define KIRA_ELR_ERR_OVERLAP        -6
#define KIRA_ELR_ERR_TOO_MANY       -7
#define KIRA_ELR_ERR_STACK_OVERFLOW -8
#define KIRA_ELR_ERR_BOUNDS         -9
#define KIRA_ELR_ERR_WX            -10
#define KIRA_ELR_ERR_EXEC_STACK    -11
#define KIRA_ELR_ERR_NOMEM         -12

/* ELF64 Program Header types */
#define KIRA_ELR_PT_NULL            0x00000000U
#define KIRA_ELR_PT_LOAD            0x00000001U
#define KIRA_ELR_PT_DYNAMIC         0x00000002U
#define KIRA_ELR_PT_INTERP          0x00000003U
#define KIRA_ELR_PT_NOTE            0x00000004U
#define KIRA_ELR_PT_PHDR            0x00000006U
#define KIRA_ELR_PT_TLS             0x00000007U
#define KIRA_ELR_PT_GNU_STACK       0x6474E551U
#define KIRA_ELR_PT_GNU_RELRO       0x6474E552U

/* ELF64 Program Header p_flags bits */
#define KIRA_ELR_PF_X               0x1U
#define KIRA_ELR_PF_W               0x2U
#define KIRA_ELR_PF_R               0x4U

/* POSIX-compatible memory protection flags (PROT_*) */
#define KIRA_ELR_PROT_NONE          0x0U
#define KIRA_ELR_PROT_READ          0x1U
#define KIRA_ELR_PROT_WRITE         0x2U
#define KIRA_ELR_PROT_EXEC          0x4U

/* Standard Linux x86_64 Auxiliary Vector (auxv) types */
#define KIRA_ELR_AT_NULL             0ULL
#define KIRA_ELR_AT_IGNORE           1ULL
#define KIRA_ELR_AT_EXECFD           2ULL
#define KIRA_ELR_AT_PHDR             3ULL
#define KIRA_ELR_AT_PHENT            4ULL
#define KIRA_ELR_AT_PHNUM            5ULL
#define KIRA_ELR_AT_PAGESZ           6ULL
#define KIRA_ELR_AT_BASE             7ULL
#define KIRA_ELR_AT_FLAGS            8ULL
#define KIRA_ELR_AT_ENTRY            9ULL
#define KIRA_ELR_AT_NOTELF          10ULL
#define KIRA_ELR_AT_UID             11ULL
#define KIRA_ELR_AT_EUID            12ULL
#define KIRA_ELR_AT_GID             13ULL
#define KIRA_ELR_AT_EGID            14ULL
#define KIRA_ELR_AT_PLATFORM        15ULL
#define KIRA_ELR_AT_HWCAP           16ULL
#define KIRA_ELR_AT_CLKTCK          17ULL
#define KIRA_ELR_AT_SECURE          23ULL
#define KIRA_ELR_AT_RANDOM          25ULL
#define KIRA_ELR_AT_EXECFN          31ULL
#define KIRA_ELR_AT_SYSINFO_EHDR    33ULL

/* Standard ELF64 Program Header (Elf64_Phdr) */
typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} kira_elr_phdr_t;

/* Planned 4096-byte page-aligned mapping for a single PT_LOAD segment */
typedef struct {
    uint64_t map_vaddr;        /* 4096-byte page-aligned mapping start vaddr */
    uint64_t map_size;         /* 4096-byte page-aligned mapping length */
    uint64_t vaddr;            /* Exact runtime vaddr (pie_base + p_vaddr) */
    uint64_t file_offset;      /* 4096-byte page-aligned file offset */
    uint64_t raw_file_offset;  /* Original p_offset from program header */
    uint64_t page_offset;      /* Intra-page offset (vaddr & 0xFFF) */
    uint64_t copy_bytes;       /* File-backed bytes to copy (p_filesz) */
    uint64_t bss_zero_start;   /* Runtime vaddr where zero-filled BSS begins */
    uint64_t bss_zero_len;     /* Number of BSS bytes to zero (p_memsz - p_filesz) */
    uint32_t prot_flags;       /* KIRA_ELR_PROT_READ | WRITE | EXEC */
    uint32_t phdr_index;       /* Source index in input phdrs[] */
} kira_elr_seg_map_t;

/* Complete PT_LOAD mapping plan for an ELF64 image */
typedef struct {
    kira_elr_seg_map_t segments[KIRA_ELR_MAX_SEGMENTS];
    size_t             count;
    uint64_t           pie_base;
    uint64_t           min_vaddr;       /* Lowest page-aligned map_vaddr */
    uint64_t           max_vaddr;       /* Highest page-aligned map end */
    uint64_t           total_span;      /* max_vaddr - min_vaddr */
    bool               has_wx_segment;  /* True if any segment is both W and X */
} kira_elr_plan_t;

/* Auxiliary vector entry (Elf64_auxv_t) */
typedef struct {
    uint64_t a_type;
    uint64_t a_val;
} kira_elr_auxv_t;

/* Real ELF64 execution arena backed by kira_huge_alloc (2 MiB MADV_HUGEPAGE) */
typedef struct {
    uint8_t *base;            /* Mapped arena host pointer */
    size_t   arena_size;      /* Usable byte span (>= plan->total_span) */
    size_t   mapped_len;      /* Underlying mmap length (> 0 iff mmap-backed) */
    uint64_t base_vaddr;      /* Lowest mapped virtual address (plan->min_vaddr) */
    uint64_t end_vaddr;       /* End virtual address (base_vaddr + arena_size) */
    bool     hugepage_hint;   /* True iff 2 MiB MADV_HUGEPAGE advisory succeeded */
    bool     wx_enforced;     /* True iff W^X validation passed before mapping */
} kira_elr_arena_t;

/*
 * Convert ELF p_flags (PF_R/PF_W/PF_X) to POSIX PROT_* bitmask
 * (KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC).
 */
uint32_t kira_elr_prot_from_pflags(uint32_t p_flags);

/*
 * Compute a validated, 4096-byte page-aligned mapping plan for all PT_LOAD
 * segments in phdrs[0..phnum-1] relocated by pie_base (0 for ET_EXEC).
 * Rejects malformed headers, misaligned vaddr/offset congruence, integer
 * overflows, and overlapping mapped virtual page ranges.
 */
int kira_elr_plan_segments(const kira_elr_phdr_t *phdrs,
                           size_t phnum,
                           uint64_t pie_base,
                           kira_elr_plan_t *plan);

/*
 * Materialize a validated PT_LOAD mapping plan into a linear userspace memory
 * buffer representing [mem_base_vaddr, mem_base_vaddr + mem_sz): copies
 * file-backed bytes from elf_buf and zeroes full mapped pages + BSS regions.
 */
int kira_elr_apply_segments(const kira_elr_plan_t *plan,
                            const uint8_t *elf_buf,
                            size_t elf_sz,
                            uint8_t *mem_buf,
                            size_t mem_sz,
                            uint64_t mem_base_vaddr);

/*
 * Build a 16-byte aligned Linux x86_64 System V ABI initial process stack
 * inside stack_buf[0..stack_sz-1], representing virtual addresses
 * [stack_top_vaddr - stack_sz, stack_top_vaddr).
 *
 * Writes (from low address *out_sp upward):
 *   - uint64_t argc
 *   - uint64_t argv[0..argc-1], NULL
 *   - uint64_t envp[0..envc-1], NULL
 *   - Elf64_auxv_t auxv[0..n-1], {AT_NULL, 0}
 *   - alignment padding (0 or 8 bytes)
 *   - optional 16-byte AT_RANDOM payload (auto-allocated if AT_RANDOM has a_val == 0)
 *   - NUL-terminated argv and envp string area
 *
 * Guarantees (*out_sp % 16) == 0 on success.
 */
int kira_elr_build_stack(uint8_t *stack_buf,
                         size_t stack_sz,
                         uint64_t stack_top_vaddr,
                         const char *const *argv,
                         const char *const *envp,
                         const kira_elr_auxv_t *auxv,
                         size_t auxv_count,
                         uint64_t *out_sp);

/*
 * Validate ELF64 program headers for PT_LOAD W^X (rejecting PF_W | PF_X),
 * p_filesz <= p_memsz, overflow-safe p_vaddr + p_memsz, and non-executable
 * PT_GNU_STACK enforcement.
 */
int kira_elr_validate_wx_phdrs(const kira_elr_phdr_t *phdrs, size_t phnum);

/*
 * Map a W^X-validated ELF64 execution arena using kira_huge_alloc (2 MiB
 * MADV_HUGEPAGE when prefer_hugepage is true or total_span >= 2 MiB, with
 * no 4 MiB cap). If phdrs == NULL && phnum == 0, program headers are parsed
 * directly from elf_buf[0..elf_sz-1].
 */
int kira_elr_map_elf_arena(const uint8_t *elf_buf,
                           size_t elf_sz,
                           const kira_elr_phdr_t *phdrs,
                           size_t phnum,
                           uint64_t pie_base,
                           bool prefer_hugepage,
                           kira_elr_arena_t *arena,
                           kira_elr_plan_t *out_plan);

/* Release an execution arena mapped by kira_elr_map_elf_arena(). */
void kira_elr_unmap_arena(kira_elr_arena_t *arena);

/* Run in-place ELF64 W^X and program-header safety self-test (0 on pass). */
int kira_elf_wx_selftest(void);

/* Human-readable error string for KIRA_ELR_* return codes. */
const char *kira_elr_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_LOADER_H */
