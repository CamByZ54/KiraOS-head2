#ifndef KIRA_EXEC_PE64_H
#define KIRA_EXEC_PE64_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Live PE32+ (Windows x64) Image Loader & Win64-to-SysV ABI Runtime
 *
 * Maps validated PE32+ images into host virtual memory using mmap() and
 * transitions section protections with mprotect() under a strict W^X policy
 * (no page may ever be simultaneously writable and executable).
 * Supports DIR64 base relocations, IAT resolution against built-in Win32
 * stubs, and live Win64 ABI entry-point execution.
 */

/* PE32+ format constants */
#define KIRA_PE64_DOS_MAGIC                0x5A4DU     /* "MZ" */
#define KIRA_PE64_PE_SIGNATURE             0x00004550U /* "PE\0\0" */
#define KIRA_PE64_MACHINE_AMD64            0x8664U     /* x86_64 */
#define KIRA_PE64_OPT_MAGIC_PE32PLUS       0x020BU     /* PE32+ */

/* Section characteristics */
#define KIRA_PE64_SCN_CNT_CODE             0x00000020U
#define KIRA_PE64_SCN_CNT_INITIALIZED_DATA 0x00000040U
#define KIRA_PE64_SCN_CNT_UNINIT_DATA      0x00000080U
#define KIRA_PE64_SCN_MEM_EXECUTE          0x20000000U
#define KIRA_PE64_SCN_MEM_READ             0x40000000U
#define KIRA_PE64_SCN_MEM_WRITE            0x80000000U

/* Optional header data directory indices */
#define KIRA_PE64_DIR_EXPORT               0U
#define KIRA_PE64_DIR_IMPORT               1U
#define KIRA_PE64_DIR_BASERELOC            5U
#define KIRA_PE64_DIR_IAT                  12U
#define KIRA_PE64_MAX_DATA_DIRS            16U

/* Base relocation types */
#define KIRA_PE64_REL_BASED_ABSOLUTE       0U
#define KIRA_PE64_REL_BASED_DIR64          10U

/* Loader safety limits */
#define KIRA_PE64_MAX_SECTIONS             64U
#define KIRA_PE64_MAX_IMAGE_SIZE           (256U * 1024U * 1024U)
#define KIRA_PE64_MAX_IMPORTS              4096U

typedef enum {
    KIRA_PE64_OK                   =  0,
    KIRA_PE64_ERR_INVALID_ARG      = -1,
    KIRA_PE64_ERR_TRUNCATED        = -2,
    KIRA_PE64_ERR_BAD_DOS_MAGIC    = -3,
    KIRA_PE64_ERR_BAD_LFANEW       = -4,
    KIRA_PE64_ERR_BAD_PE_SIG       = -5,
    KIRA_PE64_ERR_BAD_MACHINE      = -6,
    KIRA_PE64_ERR_BAD_OPT_MAGIC    = -7,
    KIRA_PE64_ERR_BAD_SECTIONS     = -8,
    KIRA_PE64_ERR_WX_VIOLATION     = -9,
    KIRA_PE64_ERR_BOUNDS           = -10,
    KIRA_PE64_ERR_RELOC            = -11,
    KIRA_PE64_ERR_IMPORT           = -12,
    KIRA_PE64_ERR_MMAP             = -13,
    KIRA_PE64_ERR_MPROTECT         = -14,
    KIRA_PE64_ERR_NO_ENTRY         = -15,
    KIRA_PE64_ERR_UNSUPPORTED_ARCH = -16
} kira_pe64_status_t;

typedef struct {
    char     name[9];
    uint32_t virtual_address;
    uint32_t virtual_size;
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t characteristics;
    int      mmap_prot;
} kira_pe64_section_t;

typedef struct {
    void                *base;
    size_t               mapped_size;
    uint64_t             preferred_base;
    uint32_t             size_of_image;
    uint32_t             size_of_headers;
    uint32_t             entry_rva;
    uint32_t             section_alignment;
    uint16_t             subsystem;
    uint16_t             dll_characteristics;
    uint16_t             section_count;
    kira_pe64_section_t  sections[KIRA_PE64_MAX_SECTIONS];
    uint32_t             relocs_applied;
    uint32_t             imports_resolved;
    uint64_t             proof_digest;
    bool                 mseal_applied;
    bool                 hugepage_advised;
    bool                 loaded;
} kira_pe64_image_t;

/*
 * Validate and load a PE32+ image buffer into W^X-enforced mmap() memory,
 * apply DIR64 base relocations, resolve built-in IAT imports, and apply final
 * per-section mprotect() permissions.
 */
kira_pe64_status_t kira_exec_pe64_load(const uint8_t *pe_bytes,
                                       size_t pe_len,
                                       kira_pe64_image_t *out_img);

/*
 * Resolve a Win64 import (case-insensitive DLL name, exact function name)
 * against the built-in Win64-to-SysV ABI stub table.
 */
kira_pe64_status_t kira_exec_pe64_resolve_import(const char *dll_name,
                                                 const char *func_name,
                                                 uint64_t *out_addr);

/*
 * Invoke the loaded PE32+ image entry point using the Microsoft x64 ABI
 * (RCX, RDX, R8, R9 + 32-byte shadow space). Traps ExitProcess() cleanly
 * without terminating the host process.
 */
kira_pe64_status_t kira_exec_pe64_call_entry(const kira_pe64_image_t *img,
                                             uint64_t arg0,
                                             uint64_t arg1,
                                             uint64_t arg2,
                                             uint64_t arg3,
                                             uint64_t *out_return_value);

/*
 * Unmap a loaded PE32+ image with munmap() and clear the descriptor.
 */
void kira_exec_pe64_unload(kira_pe64_image_t *img);

/*
 * Return a human-readable static string for a kira_pe64_status_t code.
 */
const char *kira_exec_pe64_strerror(kira_pe64_status_t status);

#endif /* KIRA_EXEC_PE64_H */
