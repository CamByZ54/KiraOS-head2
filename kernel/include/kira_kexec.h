#ifndef KIRA_KERNEL_KEXEC_H
#define KIRA_KERNEL_KEXEC_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "kira_vmm.h"

/* ELF64 identification and header constants */
#define KIRA_ELF_MAGIC0            0x7FU
#define KIRA_ELF_MAGIC1            0x45U /* 'E' */
#define KIRA_ELF_MAGIC2            0x4CU /* 'L' */
#define KIRA_ELF_MAGIC3            0x46U /* 'F' */

#define KIRA_ELFCLASS64            2U
#define KIRA_ELFDATA2LSB           1U
#define KIRA_EV_CURRENT            1U

#define KIRA_ET_EXEC               2U
#define KIRA_ET_DYN                3U
#define KIRA_EM_X86_64             62U

#define KIRA_PT_NULL               0U
#define KIRA_PT_LOAD               1U

#define KIRA_PF_X                  (1U << 0)
#define KIRA_PF_W                  (1U << 1)
#define KIRA_PF_R                  (1U << 2)

#define KIRA_ELF64_EHDR_SIZE       64U
#define KIRA_ELF64_PHDR_SIZE       56U

/* Canonical x86-64 lower-half (user-space) virtual address ceiling */
#define KIRA_KEXEC_USER_LIMIT      0x0000800000000000ULL

/* Bounded freestanding table limits */
#define KIRA_KEXEC_MAX_PHDRS       64U
#define KIRA_KEXEC_MAX_LOAD_SEGS   16U

/* Validation and mapping status codes */
#define KIRA_KEXEC_OK               0
#define KIRA_KEXEC_ERR_INVAL       -1
#define KIRA_KEXEC_ERR_TRUNCATED   -2
#define KIRA_KEXEC_ERR_MAGIC       -3
#define KIRA_KEXEC_ERR_CLASS       -4
#define KIRA_KEXEC_ERR_ARCH        -5
#define KIRA_KEXEC_ERR_TYPE        -6
#define KIRA_KEXEC_ERR_PHDR        -7
#define KIRA_KEXEC_ERR_WX          -8
#define KIRA_KEXEC_ERR_KERNEL_ADDR -9
#define KIRA_KEXEC_ERR_OVERFLOW    -10
#define KIRA_KEXEC_ERR_BOUNDS      -11
#define KIRA_KEXEC_ERR_EMPTY       -12
#define KIRA_KEXEC_ERR_OVERLAP     -13
#define KIRA_KEXEC_ERR_MAP         -14
#define KIRA_KEXEC_ERR_NOMEM       -15

typedef struct {
    uint64_t vaddr;
    uint64_t memsz;
    uint64_t filesz;
    uint64_t offset;
    uint64_t align;
    uint32_t elf_flags;
    uint32_t vmm_prot;
} kira_kexec_segment_t;

typedef struct {
    uint64_t             entry_vaddr;
    uint16_t             elf_type;
    uint16_t             phdr_count;
    uint32_t             load_seg_count;
    kira_kexec_segment_t segments[KIRA_KEXEC_MAX_LOAD_SEGS];
} kira_kexec_image_info_t;

typedef struct {
    uint64_t entry_vaddr;
    uint32_t mapped_segments;
    uint32_t mapped_pages_2m;
    bool     wx_audit_ok;
} kira_kexec_map_result_t;

/*
 * Validates an ELF64 x86-64 user-guest image buffer in freestanding mode.
 * Rejects non-ELF64, non-x86_64, truncated headers/tables, RWE PT_LOAD
 * segments, kernel-half virtual address overlap, address/size overflow,
 * zero-size or out-of-bounds segments, and overlapping 2 MiB page ranges.
 */
int kira_kexec_validate_elf64(const uint8_t *image, size_t image_len,
                              kira_kexec_image_info_t *out_info);

/*
 * Validates an ELF64 user-guest image and maps every PT_LOAD segment into
 * the provided VMM address space using 2 MiB physical frames from pmm.
 * Enforces strict W^X permissions and verifies kira_vmm_audit_wx(vmm) == KIRA_VMM_OK.
 * Rolls back all partial mappings and frame allocations on any failure.
 */
int kira_kexec_map_guest(kira_vmm_space_t *vmm, kira_pmm_t *pmm,
                         const uint8_t *image, size_t image_len,
                         kira_kexec_map_result_t *out_result);

#endif /* KIRA_KERNEL_KEXEC_H */
