#ifndef KIRA_ELF_LOADER_H
#define KIRA_ELF_LOADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Userspace ELF64 PT_LOAD Segment Mapper, ASLR/PIE Base Calculator,
 * Auxiliary Vector Builder & Linux x86_64 Initial Process Stack Builder.
 *
 * Pure ISO C11, self-contained, zero external dependencies.
 * All public identifiers are prefixed with kira_elr_ / KIRA_ELR_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Page, hugepage & ABI alignment constants */
#define KIRA_ELR_PAGE_SIZE          4096ULL
#define KIRA_ELR_PAGE_MASK          (KIRA_ELR_PAGE_SIZE - 1ULL)
#define KIRA_ELR_STACK_ALIGN        16ULL
#define KIRA_ELR_MAX_SEGMENTS       64U
#define KIRA_ELR_MAX_ARGV           1024U
#define KIRA_ELR_MAX_ENVP           1024U
#define KIRA_ELR_MAX_AUXV           128U
#define KIRA_ELR_RANDOM_SIZE        16U
#define KIRA_ELR_ASLR_MIN_DEFAULT   0x0000555555600000ULL
#define KIRA_ELR_ASLR_MAX_DEFAULT   0x00007FFF00000000ULL
#define KIRA_ELR_USER_ADDR_MAX      0x00007FFFFFFFFFFFULL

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

/* ELF64 Header e_type values */
#define KIRA_ELR_ET_NONE            0U
#define KIRA_ELR_ET_REL             1U
#define KIRA_ELR_ET_EXEC            2U
#define KIRA_ELR_ET_DYN             3U
#define KIRA_ELR_ET_CORE            4U

/* ELF64 Header e_machine values */
#define KIRA_ELR_EM_NONE            0U
#define KIRA_ELR_EM_X86_64          62U
#define KIRA_ELR_EM_AARCH64         183U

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

/* Decoded ELF64 File Header (Elf64_Ehdr) */
typedef struct {
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} kira_elr_ehdr_t;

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
 *
 * Contract:
 *   requires:   Any 32-bit p_flags value.
 *   ensures:    Returns bitwise OR of KIRA_ELR_PROT_{READ,WRITE,EXEC} matching
 *               p_flags (or KIRA_ELR_PROT_NONE when none are set).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
uint32_t kira_elr_prot_from_pflags(uint32_t p_flags);

/*
 * Parse and validate a little-endian ELF64 file header (Ehdr) and program
 * header table bounds from elf_buf[0..elf_sz-1].
 *
 * Contract:
 *   requires:   elf_buf == NULL || elf_buf[0..elf_sz-1] is readable;
 *               out_ehdr == NULL || out_ehdr is writable.
 *   ensures:    On KIRA_ELR_OK, *out_ehdr holds decoded fields, ELF64/LSB/EV_CURRENT
 *               and ET_EXEC/ET_DYN checks pass, e_ehsize == 64, e_phoff >= 64 when
 *               e_phnum > 0, and program/section header tables fit within elf_sz.
 *               On error, *out_ehdr is zeroed when non-NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_ehdr only; no I/O or dynamic allocation.
 */
int kira_elr_parse_ehdr(const uint8_t *elf_buf,
                        size_t elf_sz,
                        kira_elr_ehdr_t *out_ehdr);

/*
 * Extract and validate the canonical absolute PT_INTERP interpreter path
 * from elf_buf[0..elf_sz-1], if present.
 *
 * Contract:
 *   requires:   elf_buf == NULL || elf_buf[0..elf_sz-1] is readable;
 *               out_path == NULL || out_path[0..out_cap-1] is writable;
 *               out_has_interp == NULL || out_has_interp is writable.
 *   ensures:    On KIRA_ELR_OK, *out_has_interp is true iff a single valid
 *               PT_INTERP exists (and its NUL-terminated canonical path is
 *               copied into out_path[0..out_cap-1]); if no PT_INTERP exists,
 *               *out_has_interp is false and out_path[0] = '\0' when out_cap > 0.
 *   terminates: Always terminates in O(e_phnum + interp_len) time.
 *   effects:    Mutates *out_has_interp and out_path[0..out_cap-1] only.
 */
int kira_elr_extract_interp(const uint8_t *elf_buf,
                            size_t elf_sz,
                            char *out_path,
                            size_t out_cap,
                            bool *out_has_interp);

/*
 * Compute an aligned, overflow-safe PIE/ASLR load base for ET_DYN (or 0 for
 * ET_EXEC) within [aslr_min, aslr_max) for an image of size total_span.
 *
 * Contract:
 *   requires:   out_base != NULL is writable.
 *   ensures:    On KIRA_ELR_OK: for ET_EXEC sets *out_base = 0; for ET_DYN sets
 *               *out_base aligned to eff_align (default 4096, power-of-two >= 4096)
 *               within [aligned_min, aligned_max - aligned_span].
 *               On error, *out_base = 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_base; may read /dev/urandom when enable_aslr is true.
 */
int kira_elr_compute_pie_base(uint16_t e_type,
                              uint64_t total_span,
                              uint64_t align,
                              uint64_t aslr_min,
                              uint64_t aslr_max,
                              bool enable_aslr,
                              uint64_t *out_base);

/*
 * Compute a validated, 4096-byte page-aligned mapping plan for all PT_LOAD
 * segments in phdrs[0..phnum-1] relocated by pie_base (0 for ET_EXEC).
 * Rejects malformed headers, misaligned vaddr/offset congruence, integer
 * overflows, and overlapping mapped virtual page ranges.
 *
 * Contract:
 *   requires:   plan == NULL || plan is writable;
 *               phdrs == NULL || phdrs[0..phnum-1] is readable.
 *   ensures:    On KIRA_ELR_OK, *plan contains 1..KIRA_ELR_MAX_SEGMENTS
 *               non-overlapping 4096-byte page-aligned PT_LOAD mappings.
 *               On any error, *plan is zeroed when non-NULL.
 *   terminates: Always terminates in O(phnum * KIRA_ELR_MAX_SEGMENTS) time.
 *   effects:    Mutates only *plan; no dynamic allocation or I/O.
 */
int kira_elr_plan_segments(const kira_elr_phdr_t *phdrs,
                           size_t phnum,
                           uint64_t pie_base,
                           kira_elr_plan_t *plan);

/*
 * Materialize a validated PT_LOAD mapping plan into a linear userspace memory
 * buffer representing [mem_base_vaddr, mem_base_vaddr + mem_sz): copies
 * file-backed bytes from elf_buf and zeroes full mapped pages + BSS regions.
 *
 * Contract:
 *   requires:   plan == NULL || readable; elf_buf == NULL || elf_buf[0..elf_sz-1]
 *               is readable; mem_buf == NULL || mem_buf[0..mem_sz-1] is writable.
 *   ensures:    Rejects W^X, misalignment, overflow, bounds, or overlap errors
 *               before mutating mem_buf; on KIRA_ELR_OK, copies file bytes and
 *               zeroes padding/BSS across all planned segments.
 *   terminates: Always terminates in O(plan->count^2 + mem_sz) time.
 *   effects:    Mutates mem_buf[0..mem_sz-1] only after all validation passes.
 */
int kira_elr_apply_segments(const kira_elr_plan_t *plan,
                            const uint8_t *elf_buf,
                            size_t elf_sz,
                            uint8_t *mem_buf,
                            size_t mem_sz,
                            uint64_t mem_base_vaddr);

/*
 * Construct a standard Linux x86_64 auxiliary vector (AT_PHDR, AT_PHENT,
 * AT_PHNUM, AT_PAGESZ, AT_BASE, AT_FLAGS, AT_ENTRY, AT_CLKTCK, AT_SECURE,
 * AT_RANDOM, AT_EXECFN, AT_NULL) from validated Ehdr and mapping plan.
 *
 * Contract:
 *   requires:   ehdr != NULL and plan != NULL are readable; out_auxv != NULL
 *               has capacity for auxv_cap entries; out_count != NULL is writable.
 *   ensures:    On KIRA_ELR_OK, populates 12 standard auxv entries ending in
 *               AT_NULL and writes 12 to *out_count. On error, *out_count = 0.
 *   terminates: Always terminates in O(plan->count) time.
 *   effects:    Mutates out_auxv[0..auxv_cap-1] and *out_count only.
 */
int kira_elr_build_default_auxv(const kira_elr_ehdr_t *ehdr,
                                const kira_elr_plan_t *plan,
                                uint64_t interp_base,
                                bool is_secure,
                                kira_elr_auxv_t *out_auxv,
                                size_t auxv_cap,
                                size_t *out_count);

/*
 * Build a 16-byte aligned Linux x86_64 System V ABI initial process stack
 * inside stack_buf[0..stack_sz-1], representing virtual addresses
 * [stack_top_vaddr - stack_sz, stack_top_vaddr).
 *
 * Contract:
 *   requires:   stack_buf != NULL implies stack_buf[0..stack_sz-1] is writable;
 *               out_sp != NULL is writable; argv/envp/auxv readable when non-NULL.
 *   ensures:    On KIRA_ELR_OK, (*out_sp % 16) == 0, *out_sp >= stack_top_vaddr - stack_sz,
 *               and argc/argv/envp/auxv/AT_RANDOM/AT_EXECFN/AT_NULL are laid out
 *               within [stack_top_vaddr - stack_sz, stack_top_vaddr).
 *   terminates: Always terminates in O(argc + envc + auxv_count) time.
 *   effects:    Mutates stack_buf and *out_sp; may read /dev/urandom for AT_RANDOM.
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
 *
 * Contract:
 *   requires:   phdrs == NULL || phdrs[0..phnum-1] is readable.
 *   ensures:    Returns KIRA_ELR_OK iff phdrs != NULL, 1 <= phnum <= 65535,
 *               at least one PT_LOAD exists, no PT_LOAD has PF_W | PF_X,
 *               no PT_GNU_STACK has PF_X, and arithmetic/size checks pass.
 *   terminates: Always terminates in O(phnum) time.
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
int kira_elr_validate_wx_phdrs(const kira_elr_phdr_t *phdrs, size_t phnum);

/*
 * Map a W^X-validated ELF64 execution arena using kira_huge_alloc (2 MiB
 * MADV_HUGEPAGE when prefer_hugepage is true or total_span >= 2 MiB, with
 * no 4 MiB cap). If phdrs == NULL && phnum == 0, program headers are parsed
 * directly from elf_buf[0..elf_sz-1].
 *
 * Contract:
 *   requires:   arena != NULL is writable; elf_buf == NULL || elf_buf[0..elf_sz-1]
 *               is readable; phdrs == NULL || phdrs[0..phnum-1] is readable;
 *               out_plan == NULL || out_plan is writable.
 *   ensures:    On KIRA_ELR_OK, validates W^X, PT_GNU_STACK, ELF64/PT_INTERP,
 *               and INT8 phdr anomaly guard; maps and materializes segments into
 *               *arena with wx_enforced == true. On error, *arena is zeroed.
 *   terminates: Always terminates in O(phnum^2 + arena_size) time.
 *   effects:    Allocates via kira_huge_alloc and mutates *arena (and *out_plan).
 */
int kira_elr_map_elf_arena(const uint8_t *elf_buf,
                           size_t elf_sz,
                           const kira_elr_phdr_t *phdrs,
                           size_t phnum,
                           uint64_t pie_base,
                           bool prefer_hugepage,
                           kira_elr_arena_t *arena,
                           kira_elr_plan_t *out_plan);

/*
 * Enforce per-segment W^X memory protections (PROT_READ/WRITE/EXEC) on an
 * mmap-backed execution arena via mprotect().
 *
 * Contract:
 *   requires:   arena != NULL and plan != NULL are readable; arena->base != NULL.
 *   ensures:    Rejects any W|X, misaligned, overflowing, out-of-bounds, or
 *               overlapping segment before applying mprotect() per segment.
 *   terminates: Always terminates in O(plan->count^2) time.
 *   effects:    Updates virtual memory page protections on arena->base when mmap-backed.
 */
int kira_elr_protect_arena(const kira_elr_arena_t *arena,
                           const kira_elr_plan_t *plan);

/*
 * Release an execution arena mapped by kira_elr_map_elf_arena().
 *
 * Contract:
 *   requires:   arena == NULL || arena is writable and initialized.
 *   ensures:    Frees underlying allocation when arena != NULL and zeroes *arena.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Unmaps/frees arena->base and zeroes *arena.
 */
void kira_elr_unmap_arena(kira_elr_arena_t *arena);

/*
 * Run in-place ELF64 W^X and program-header safety self-test (0 on pass).
 *
 * Contract:
 *   requires:   None.
 *   ensures:    Returns 0 iff all self-test checks pass; otherwise negative step id.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Temporarily allocates and frees test arenas.
 */
int kira_elf_wx_selftest(void);

/*
 * Human-readable error string for KIRA_ELR_* return codes.
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_elr_strerror(int err);

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(kira_elr_phdr_t) == 56U,
               "kira_elr_phdr_t must match 56-byte Elf64_Phdr ABI layout");
_Static_assert(sizeof(kira_elr_auxv_t) == 16U,
               "kira_elr_auxv_t must match 16-byte Elf64_auxv_t ABI layout");
_Static_assert((KIRA_ELR_STACK_ALIGN & (KIRA_ELR_STACK_ALIGN - 1ULL)) == 0ULL &&
               KIRA_ELR_STACK_ALIGN >= 16ULL,
               "KIRA_ELR_STACK_ALIGN must be a power of two >= 16");
_Static_assert((KIRA_ELR_MAX_ARGV + KIRA_ELR_MAX_ENVP) * sizeof(uint64_t) < 65536U,
               "Stack pointer arrays in kira_elr_build_stack must remain < 64 KiB");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_LOADER_H */
