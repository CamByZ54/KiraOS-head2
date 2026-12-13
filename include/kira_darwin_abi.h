#ifndef KIRA_DARWIN_ABI_H
#define KIRA_DARWIN_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Wave 33 Team 3B - Clean-Room Darwin ABI & Mach-O Validation Module
 * Pure C11, zero external libraries beyond libc, 0 B BSS.
 *
 * Provides:
 *   1. Static const 36-entry Darwin BSD/Mach syscall LUT -> Linux x86_64 numbers.
 *   2. Linux Syscall User Dispatch (SUD) selector descriptor & trap evaluator.
 *   3. Bounds-checked Mach-O LC_RPATH and LC_DYLD_CHAINED_FIXUPS validators.
 *   4. Built-in self-test (`kira_darwin_abi_selftest`).
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_DARWIN_OK                    0
#define KIRA_DARWIN_ERR_ARGS             -1
#define KIRA_DARWIN_ERR_UNKNOWN_SYSCALL  -2
#define KIRA_DARWIN_ERR_BOUNDS           -3
#define KIRA_DARWIN_ERR_OVERFLOW         -4
#define KIRA_DARWIN_ERR_INVALID_CMD      -5
#define KIRA_DARWIN_ERR_BAD_RPATH        -6
#define KIRA_DARWIN_ERR_BAD_FIXUPS       -7
#define KIRA_DARWIN_ERR_INVALID_SUD      -8

/* Darwin syscall class encodings (bits 24..31) */
#define KIRA_DARWIN_CLASS_MASK           0xFF000000U
#define KIRA_DARWIN_NR_MASK              0x00FFFFFFU
#define KIRA_DARWIN_CLASS_MACH           0x01000000U
#define KIRA_DARWIN_CLASS_BSD            0x02000000U
#define KIRA_DARWIN_CLASS_MDEP           0x03000000U

/* Syscall translation flags */
#define KIRA_DARWIN_SC_DIRECT            0x0000U /* Direct 1:1 Linux syscall */
#define KIRA_DARWIN_SC_FLAGS_SHIM        0x0001U /* Requires flag bitmask translation */
#define KIRA_DARWIN_SC_STRUCT_SHIM       0x0002U /* Requires struct layout translation */
#define KIRA_DARWIN_SC_RET_PAIR          0x0004U /* Returns value pair in registers */
#define KIRA_DARWIN_SC_EMULATED          0x0008U /* Emulated via Linux equivalent/shim */
#define KIRA_DARWIN_SC_MACH              0x0010U /* Mach trap (class 0x01000000) */

/* Fixed LUT size */
#define KIRA_DARWIN_SYSCALL_LUT_COUNT    36U

/* Static LUT entry mapping a Darwin BSD/Mach syscall to Linux x86_64 */
typedef struct {
    uint32_t    darwin_nr;  /* Class-qualified Darwin syscall number */
    int32_t     linux_nr;   /* Linux x86_64 syscall number */
    uint16_t    flags;      /* KIRA_DARWIN_SC_* bitmask */
    uint16_t    arg_count;  /* Expected argument count (0..6) */
    const char *name;       /* Canonical syscall name */
} kira_darwin_syscall_map_t;

/* Linux Syscall User Dispatch (PR_SET_SYSCALL_USER_DISPATCH) constants */
#define KIRA_SUD_PR_SET_SYSCALL_USER_DISPATCH 59U
#define KIRA_SUD_MODE_OFF                     0U
#define KIRA_SUD_MODE_ON                      1U
#define KIRA_SUD_FILTER_ALLOW                 0U
#define KIRA_SUD_FILTER_BLOCK                 1U

/* Linux Syscall User Dispatch (SUD) selector descriptor */
typedef struct {
    uintptr_t         excl_start;   /* Start of native Linux exclusion window */
    size_t            excl_len;     /* Byte length of exclusion window */
    volatile uint8_t *selector;     /* Pointer to 1-byte ALLOW/BLOCK selector */
    uint8_t           mode;         /* KIRA_SUD_MODE_OFF or KIRA_SUD_MODE_ON */
    uint8_t           reserved[7];
} kira_sud_region_t;

/* Mach-O load command identifiers */
#define KIRA_DARWIN_LC_RPATH                 0x8000001CU
#define KIRA_DARWIN_LC_DYLD_CHAINED_FIXUPS   0x80000034U

/* Structural bounds for Mach-O load command validation */
#define KIRA_DARWIN_RPATH_MIN_CMDSIZE        12U
#define KIRA_DARWIN_RPATH_MAX_CMDSIZE        4096U
#define KIRA_DARWIN_RPATH_MAX_LEN            256U
#define KIRA_DARWIN_LINKEDIT_CMDSIZE         16U
#define KIRA_DARWIN_FIXUPS_HDR_SIZE          28U
#define KIRA_DARWIN_FIXUPS_MAX_SEGMENTS      64U

/* Validated LC_RPATH result */
typedef struct {
    uint32_t cmdsize;
    uint32_t path_offset;
    uint32_t path_len;
    bool     is_relative_token; /* Starts with @loader_path, @executable_path, or @rpath */
    char     path[KIRA_DARWIN_RPATH_MAX_LEN];
} kira_darwin_rpath_info_t;

/* Validated LC_DYLD_CHAINED_FIXUPS header summary */
typedef struct {
    uint32_t dataoff;
    uint32_t datasize;
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
    uint32_t seg_count;
} kira_darwin_fixups_info_t;

/* Syscall LUT queries */
size_t kira_darwin_syscall_lut_count(void);
const kira_darwin_syscall_map_t *kira_darwin_syscall_lut_at(size_t index);
const kira_darwin_syscall_map_t *kira_darwin_syscall_lookup(uint32_t darwin_nr);
int kira_darwin_syscall_translate(uint32_t darwin_nr,
                                  int32_t *out_linux_nr,
                                  uint16_t *out_flags);

/* Linux Syscall User Dispatch (SUD) descriptor helpers */
int kira_sud_region_init(kira_sud_region_t *reg,
                         uintptr_t excl_start,
                         size_t excl_len,
                         volatile uint8_t *selector);
int kira_sud_region_validate(const kira_sud_region_t *reg);
int kira_sud_set_selector(kira_sud_region_t *reg, uint8_t filter_state);
bool kira_sud_should_trap(const kira_sud_region_t *reg, uintptr_t rip);

/* Mach-O LC_RPATH & LC_DYLD_CHAINED_FIXUPS bounds-checked validators */
int kira_darwin_validate_lc_rpath(const uint8_t *cmd_buf,
                                  size_t cmd_buf_len,
                                  kira_darwin_rpath_info_t *out_info);

int kira_darwin_validate_chained_fixups(const uint8_t *cmd_buf,
                                        size_t cmd_buf_len,
                                        const uint8_t *image_buf,
                                        size_t image_len,
                                        kira_darwin_fixups_info_t *out_info);

/* Module self-test: returns 0 on pass, non-zero on failure */
int kira_darwin_abi_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DARWIN_ABI_H */
