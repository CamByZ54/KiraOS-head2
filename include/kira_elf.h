#ifndef KIRA_ELF_H
#define KIRA_ELF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.0.0 ELF64 Binary & Program Header Inspector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses ELF64 binaries (little-endian and big-endian) with strict bounds
 * checking: validates ELF64 ident and file header, extracts machine/type/entry
 * point, inspects program headers (PT_LOAD, PT_INTERP, PT_DYNAMIC, PT_GNU_STACK,
 * PT_GNU_RELRO, etc.), extracts the dynamic interpreter path, parses PT_DYNAMIC
 * flags, and detects PIE, NX stack, RELRO, and W+X segment mitigations.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_ELF_OK                 0
#define KIRA_ELF_ERR_ARGS          -1
#define KIRA_ELF_ERR_TRUNCATED     -2
#define KIRA_ELF_ERR_MAGIC         -3
#define KIRA_ELF_ERR_CLASS         -4
#define KIRA_ELF_ERR_DATA          -5
#define KIRA_ELF_ERR_VERSION       -6
#define KIRA_ELF_ERR_HEADER        -7
#define KIRA_ELF_ERR_PHDR_TABLE    -8
#define KIRA_ELF_ERR_PHDR_BOUNDS   -9
#define KIRA_ELF_ERR_SEG_BOUNDS   -10
#define KIRA_ELF_ERR_SEG_INVALID  -11
#define KIRA_ELF_ERR_INTERP       -12
#define KIRA_ELF_ERR_SHDR_BOUNDS  -13
#define KIRA_ELF_ERR_IO           -14
#define KIRA_ELF_ERR_TOO_LARGE    -15

/* Structural sizes */
#define KIRA_ELF_EI_NIDENT         16U
#define KIRA_ELF_EHDR_SIZE         64U
#define KIRA_ELF_PHDR_SIZE         56U
#define KIRA_ELF_SHDR_SIZE         64U
#define KIRA_ELF_DYN_SIZE          16U

/* Limits */
#define KIRA_ELF_MAX_PHDRS         64U
#define KIRA_ELF_MAX_INTERP       256U
#define KIRA_ELF_MAX_FILE_SIZE  (64U * 1024U * 1024U) /* 64 MiB */

/* e_ident indices */
#define KIRA_ELF_EI_MAG0            0U
#define KIRA_ELF_EI_MAG1            1U
#define KIRA_ELF_EI_MAG2            2U
#define KIRA_ELF_EI_MAG3            3U
#define KIRA_ELF_EI_CLASS           4U
#define KIRA_ELF_EI_DATA            5U
#define KIRA_ELF_EI_VERSION         6U
#define KIRA_ELF_EI_OSABI           7U
#define KIRA_ELF_EI_ABIVERSION      8U

/* e_ident values */
#define KIRA_ELF_CLASSNONE          0U
#define KIRA_ELF_CLASS32            1U
#define KIRA_ELF_CLASS64            2U

#define KIRA_ELF_DATANONE           0U
#define KIRA_ELF_DATA2LSB           1U
#define KIRA_ELF_DATA2MSB           2U

#define KIRA_ELF_EV_NONE            0U
#define KIRA_ELF_EV_CURRENT         1U

/* e_type values */
#define KIRA_ELF_ET_NONE            0U
#define KIRA_ELF_ET_REL             1U
#define KIRA_ELF_ET_EXEC            2U
#define KIRA_ELF_ET_DYN             3U
#define KIRA_ELF_ET_CORE            4U

/* Common e_machine values */
#define KIRA_ELF_EM_NONE            0U
#define KIRA_ELF_EM_386             3U
#define KIRA_ELF_EM_MIPS            8U
#define KIRA_ELF_EM_PPC            20U
#define KIRA_ELF_EM_PPC64          21U
#define KIRA_ELF_EM_S390           22U
#define KIRA_ELF_EM_ARM            40U
#define KIRA_ELF_EM_X86_64         62U
#define KIRA_ELF_EM_AARCH64       183U
#define KIRA_ELF_EM_RISCV         243U
#define KIRA_ELF_EM_LOONGARCH     258U

/* Program header p_type values */
#define KIRA_ELF_PT_NULL            0x00000000U
#define KIRA_ELF_PT_LOAD            0x00000001U
#define KIRA_ELF_PT_DYNAMIC         0x00000002U
#define KIRA_ELF_PT_INTERP          0x00000003U
#define KIRA_ELF_PT_NOTE            0x00000004U
#define KIRA_ELF_PT_SHLIB           0x00000005U
#define KIRA_ELF_PT_PHDR            0x00000006U
#define KIRA_ELF_PT_TLS             0x00000007U
#define KIRA_ELF_PT_GNU_EH_FRAME    0x6474E550U
#define KIRA_ELF_PT_GNU_STACK       0x6474E551U
#define KIRA_ELF_PT_GNU_RELRO       0x6474E552U
#define KIRA_ELF_PT_GNU_PROPERTY    0x6474E553U

/* Program header p_flags bits */
#define KIRA_ELF_PF_X               0x1U
#define KIRA_ELF_PF_W               0x2U
#define KIRA_ELF_PF_R               0x4U

/* Dynamic section d_tag values */
#define KIRA_ELF_DT_NULL            0ULL
#define KIRA_ELF_DT_NEEDED          1ULL
#define KIRA_ELF_DT_BIND_NOW       24ULL
#define KIRA_ELF_DT_FLAGS          30ULL
#define KIRA_ELF_DT_FLAGS_1        0x6FFFFFFBULL

/* Dynamic flag bits */
#define KIRA_ELF_DF_BIND_NOW        0x00000008ULL
#define KIRA_ELF_DF_1_NOW           0x00000001ULL
#define KIRA_ELF_DF_1_PIE           0x08000000ULL

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} kira_elf_phdr_t;

typedef struct {
    /* Ident fields */
    uint8_t  ei_class;
    uint8_t  ei_data;
    uint8_t  ei_version;
    uint8_t  ei_osabi;
    uint8_t  ei_abiversion;
    bool     is_big_endian;

    /* ELF64 Header */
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

    /* Program headers (first KIRA_ELF_MAX_PHDRS stored) */
    kira_elf_phdr_t phdrs[KIRA_ELF_MAX_PHDRS];
    size_t          stored_phdr_count;

    /* Segment summaries */
    size_t   load_count;
    uint64_t total_load_filesz;
    uint64_t total_load_memsz;
    bool     has_phdr;
    bool     has_interp;
    bool     has_dynamic;
    bool     has_gnu_stack;
    bool     has_gnu_relro;

    /* Interpreter path (from PT_INTERP) */
    char     interp[KIRA_ELF_MAX_INTERP];

    /* Dynamic segment metadata (from PT_DYNAMIC) */
    uint64_t dynamic_offset;
    uint64_t dynamic_vaddr;
    uint64_t dynamic_filesz;
    size_t   needed_count;
    uint64_t dt_flags;
    uint64_t dt_flags_1;
    bool     has_bind_now;

    /* Security / binary property detection */
    uint32_t stack_flags;
    bool     nx_stack;       /* PT_GNU_STACK present and PF_X clear */
    bool     is_pie;         /* ET_DYN executable (PT_INTERP, DF_1_PIE, or e_entry != 0) */
    bool     is_shared_lib;  /* ET_DYN and !is_pie */
    bool     full_relro;     /* PT_GNU_RELRO + BIND_NOW */
    bool     has_wx_segment; /* Any PT_LOAD with both PF_W and PF_X */

    /* Input size */
    size_t   file_size;
} kira_elf_info_t;

/* Parse an ELF64 binary from an in-memory buffer with strict bounds checking. */
int kira_elf_parse(const uint8_t *data, size_t len, kira_elf_info_t *out);

/* Read a file from disk (up to KIRA_ELF_MAX_FILE_SIZE) and parse as ELF64. */
int kira_elf_parse_file(const char *path, kira_elf_info_t *out);

/* Find the next stored program header with matching p_type starting at start_index. */
const kira_elf_phdr_t *kira_elf_find_phdr(const kira_elf_info_t *info,
                                          uint32_t p_type,
                                          size_t start_index,
                                          size_t *out_index);

/* Format p_flags into a 3-char "RWX" string (e.g. "R-X", "RW-") + NUL. */
void kira_elf_format_flags(uint32_t p_flags, char out[4]);

/* Human-readable string helpers. */
const char *kira_elf_type_name(uint16_t e_type);
const char *kira_elf_machine_name(uint16_t e_machine);
const char *kira_elf_ptype_name(uint32_t p_type);
const char *kira_elf_strerror(int err);

/* 16 KiB page-size compatibility gate report (K5c KiraElf16kGate) */
typedef struct {
    bool     is_elf64;
    bool     load_16k_aligned;
    bool     relro_16k_safe;
    uint32_t pt_load_count;
    uint32_t min_load_align;
    int      err_code;
} kira_elf_16k_report_t;

/* Check ELF64 16 KiB page-size compatibility (PT_LOAD alignment and PT_GNU_RELRO safety). */
int kira_elf_check_16k_compat_buf(const uint8_t *buf, size_t len, kira_elf_16k_report_t *out);
int kira_elf_check_16k_compat_fd(int fd, kira_elf_16k_report_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_H */
