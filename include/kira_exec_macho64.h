#ifndef KIRA_EXEC_MACHO64_H
#define KIRA_EXEC_MACHO64_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Mach-O 64-bit magic and CPU types */
#define KIRA_MACHO64_MAGIC          0xFEEDFACFU
#define KIRA_MACHO64_CPU_ARCH_ABI64 0x01000000U
#define KIRA_MACHO64_CPU_TYPE_X86_64 (0x00000007U | KIRA_MACHO64_CPU_ARCH_ABI64)
#define KIRA_MACHO64_CPU_TYPE_ARM64  (0x0000000CU | KIRA_MACHO64_CPU_ARCH_ABI64)

/* Mach-O load command constants */
#define KIRA_MACHO64_LC_REQ_DYLD    0x80000000U
#define KIRA_MACHO64_LC_SEGMENT_64  0x00000019U
#define KIRA_MACHO64_LC_LOAD_DYLIB  0x0000000CU
#define KIRA_MACHO64_LC_MAIN        (0x00000028U | KIRA_MACHO64_LC_REQ_DYLD)

/* Mach-O VM protection flags */
#define KIRA_MACHO64_VM_PROT_NONE    0x0U
#define KIRA_MACHO64_VM_PROT_READ    0x1U
#define KIRA_MACHO64_VM_PROT_WRITE   0x2U
#define KIRA_MACHO64_VM_PROT_EXECUTE 0x4U
#define KIRA_MACHO64_VM_PROT_MASK    0x7U

/* Loader bounds */
#define KIRA_MACHO64_MAX_SEGMENTS    16U
#define KIRA_MACHO64_MAX_DYLIBS      16U
#define KIRA_MACHO64_MAX_NCMDS       256U
#define KIRA_MACHO64_DYLIB_PATH_MAX  128U

/* Error codes */
typedef enum kira_exec_macho64_status {
    KIRA_MACHO64_OK = 0,
    KIRA_MACHO64_ERR_INVALID_ARG = -1,
    KIRA_MACHO64_ERR_BAD_MAGIC = -2,
    KIRA_MACHO64_ERR_UNSUPPORTED_CPU = -3,
    KIRA_MACHO64_ERR_TRUNCATED = -4,
    KIRA_MACHO64_ERR_BAD_LOAD_CMD = -5,
    KIRA_MACHO64_ERR_WX_VIOLATION = -6,
    KIRA_MACHO64_ERR_BAD_PAGEZERO = -7,
    KIRA_MACHO64_ERR_BAD_SEGMENT = -8,
    KIRA_MACHO64_ERR_BAD_ENTRY = -9,
    KIRA_MACHO64_ERR_BAD_DYLIB = -10,
    KIRA_MACHO64_ERR_LIMIT = -11,
    KIRA_MACHO64_ERR_MMAP = -12,
    KIRA_MACHO64_ERR_MPROTECT = -13,
    KIRA_MACHO64_ERR_ARCH_MISMATCH = -14,
    KIRA_MACHO64_ERR_NO_ENTRY = -15
} kira_exec_macho64_status_t;

/* On-disk Mach-O 64-bit header (32 bytes) */
typedef struct kira_macho64_header {
    uint32_t magic;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
} kira_macho64_header_t;

/* Generic Mach-O load command header (8 bytes) */
typedef struct kira_macho64_load_cmd {
    uint32_t cmd;
    uint32_t cmdsize;
} kira_macho64_load_cmd_t;

/* LC_SEGMENT_64 load command (72 bytes) */
typedef struct kira_macho64_segment_cmd {
    uint32_t cmd;
    uint32_t cmdsize;
    char     segname[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t maxprot;
    uint32_t initprot;
    uint32_t nsects;
    uint32_t flags;
} kira_macho64_segment_cmd_t;

/* Mach-O 64-bit section header (80 bytes) */
typedef struct kira_macho64_section {
    char     sectname[16];
    char     segname[16];
    uint64_t addr;
    uint64_t size;
    uint32_t offset;
    uint32_t align;
    uint32_t reloff;
    uint32_t nreloc;
    uint32_t flags;
    uint32_t reserved1;
    uint32_t reserved2;
    uint32_t reserved3;
} kira_macho64_section_t;

/* LC_MAIN entry point command (24 bytes) */
typedef struct kira_macho64_entry_point_cmd {
    uint32_t cmd;
    uint32_t cmdsize;
    uint64_t entryoff;
    uint64_t stacksize;
} kira_macho64_entry_point_cmd_t;

/* LC_LOAD_DYLIB command header (24 bytes) */
typedef struct kira_macho64_dylib_cmd {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t name_offset;
    uint32_t timestamp;
    uint32_t current_version;
    uint32_t compatibility_version;
} kira_macho64_dylib_cmd_t;

/* Live mapped segment descriptor */
typedef struct kira_exec_macho64_segment {
    char     segname[17];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t initprot;
    uint32_t maxprot;
    void    *mapped_base;
    size_t   mapped_size;
    bool     is_mapped;
} kira_exec_macho64_segment_t;

/* Loaded Mach-O 64-bit image handle */
typedef struct kira_exec_macho64_image {
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t flags;
    uint32_t segment_count;
    kira_exec_macho64_segment_t segments[KIRA_MACHO64_MAX_SEGMENTS];
    uint32_t dylib_count;
    char     dylibs[KIRA_MACHO64_MAX_DYLIBS][KIRA_MACHO64_DYLIB_PATH_MAX];
    bool     has_pagezero;
    bool     has_main;
    uint64_t entryoff;
    uint64_t stacksize;
    void    *entry_addr;
    bool     loaded;
} kira_exec_macho64_image_t;

/*
 * Parse, strictly validate (W^X, __PAGEZERO, bounds), and map a 64-bit Mach-O
 * image from an in-memory buffer into live executable/data memory using
 * mmap() and mprotect().
 */
int kira_exec_macho64_load(const uint8_t *buf,
                           size_t len,
                           kira_exec_macho64_image_t *out_img);

/*
 * Invoke the loaded Mach-O image's LC_MAIN entry point on the host CPU.
 * Passes arg0 in the platform's first integer argument register and writes
 * the integer return value to *out_result (if non-NULL).
 */
int kira_exec_macho64_run(const kira_exec_macho64_image_t *img,
                          int64_t arg0,
                          int64_t *out_result);

/*
 * Unmap all live memory segments via munmap() and reset the image structure.
 */
void kira_exec_macho64_unload(kira_exec_macho64_image_t *img);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EXEC_MACHO64_H */
