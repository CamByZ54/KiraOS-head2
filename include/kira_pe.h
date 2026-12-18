#ifndef KIRA_PE_H
#define KIRA_PE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Windows PE32 / PE32+ (.exe/.dll) Header, Security & Map-Plan Inspector
 * Pure ISO C11, 100% self-contained, zero external libraries.
 *
 * Parses DOS MZ headers, PE signatures, COFF file headers (x86/x64/ARM64),
 * Optional Headers (PE32 vs PE32+, entry RVA, subsystem GUI/CUI, image base,
 * data directories), section tables (.text, .rdata, .rsrc, etc.),
 * Import / Delay-Import / Bound-Import / IAT / Load-Config (CFG/XFG)
 * descriptors, KnownDlls pre-resolved bitmask, and strict W^X + mseal(2)
 * mapping plans.
 */

/* Standard PE signatures and magic constants */
#define KIRA_PE_DOS_MAGIC              0x5A4DU     /* "MZ" */
#define KIRA_PE_NT_SIGNATURE           0x00004550U /* "PE\0\0" */
#define KIRA_PE_MAGIC_PE32             0x010BU     /* PE32 (32-bit) */
#define KIRA_PE_MAGIC_PE32_PLUS        0x020BU     /* PE32+ (64-bit) */

/* COFF Machine types */
#define KIRA_PE_MACHINE_UNKNOWN        0x0000U
#define KIRA_PE_MACHINE_I386           0x014CU     /* x86 (32-bit) */
#define KIRA_PE_MACHINE_ARMNT          0x01C4U     /* ARM Thumb-2 */
#define KIRA_PE_MACHINE_IA64           0x0200U     /* Intel Itanium */
#define KIRA_PE_MACHINE_AMD64          0x8664U     /* x64 / x86_64 */
#define KIRA_PE_MACHINE_ARM64EC        0xA641U     /* ARM64EC */
#define KIRA_PE_MACHINE_ARM64          0xAA64U     /* ARM64 / AArch64 */

/* COFF Characteristics flags */
#define KIRA_PE_CHAR_RELOCS_STRIPPED   0x0001U
#define KIRA_PE_CHAR_EXECUTABLE_IMAGE  0x0002U
#define KIRA_PE_CHAR_LARGE_ADDR_AWARE  0x0020U
#define KIRA_PE_CHAR_32BIT_MACHINE     0x0100U
#define KIRA_PE_CHAR_SYSTEM            0x1000U
#define KIRA_PE_CHAR_DLL               0x2000U

/* Optional Header Subsystem values */
#define KIRA_PE_SUBSYS_UNKNOWN         0U
#define KIRA_PE_SUBSYS_NATIVE          1U
#define KIRA_PE_SUBSYS_WINDOWS_GUI     2U
#define KIRA_PE_SUBSYS_WINDOWS_CUI     3U
#define KIRA_PE_SUBSYS_POSIX_CUI       7U
#define KIRA_PE_SUBSYS_WINDOWS_CE_GUI  9U
#define KIRA_PE_SUBSYS_EFI_APPLICATION 10U
#define KIRA_PE_SUBSYS_EFI_BOOT_DRIVER 11U
#define KIRA_PE_SUBSYS_EFI_RT_DRIVER   12U
#define KIRA_PE_SUBSYS_XBOX            14U

/* Optional Header DLL Characteristics flags */
#define KIRA_PE_DLLCHAR_HIGH_ENTROPY   0x0020U
#define KIRA_PE_DLLCHAR_DYNAMIC_BASE   0x0040U
#define KIRA_PE_DLLCHAR_NX_COMPAT      0x0100U
#define KIRA_PE_DLLCHAR_NO_SEH         0x0400U
#define KIRA_PE_DLLCHAR_GUARD_CF       0x4000U

/* Section Characteristics flags */
#define KIRA_PE_SCN_CNT_CODE           0x00000020U
#define KIRA_PE_SCN_CNT_INIT_DATA      0x00000040U
#define KIRA_PE_SCN_CNT_UNINIT_DATA    0x00000080U
#define KIRA_PE_SCN_MEM_DISCARDABLE    0x02000000U
#define KIRA_PE_SCN_MEM_EXECUTE        0x20000000U
#define KIRA_PE_SCN_MEM_READ           0x40000000U
#define KIRA_PE_SCN_MEM_WRITE          0x80000000U

/* Data Directory indices */
#define KIRA_PE_DIR_EXPORT             0U
#define KIRA_PE_DIR_IMPORT             1U
#define KIRA_PE_DIR_RESOURCE           2U
#define KIRA_PE_DIR_EXCEPTION          3U
#define KIRA_PE_DIR_SECURITY           4U
#define KIRA_PE_DIR_BASERELOC          5U
#define KIRA_PE_DIR_DEBUG              6U
#define KIRA_PE_DIR_TLS                9U
#define KIRA_PE_DIR_LOAD_CONFIG        10U
#define KIRA_PE_DIR_BOUND_IMPORT       11U
#define KIRA_PE_DIR_IAT                12U
#define KIRA_PE_DIR_DELAY_IMPORT       13U
#define KIRA_PE_DIR_CLR_RUNTIME        14U
#define KIRA_PE_MAX_DATA_DIRS          16U

/* Load Config GuardFlags (IMAGE_GUARD_*) */
#define KIRA_PE_GUARD_CF_INSTRUMENTED                  0x00000100U
#define KIRA_PE_GUARD_CFW_INSTRUMENTED                 0x00000200U
#define KIRA_PE_GUARD_CF_FUNCTION_TABLE_PRESENT        0x00000400U
#define KIRA_PE_GUARD_SECURITY_COOKIE_UNUSED           0x00000800U
#define KIRA_PE_GUARD_PROTECT_DELAYLOAD_IAT            0x00001000U
#define KIRA_PE_GUARD_DELAYLOAD_IAT_IN_OWN_SECTION     0x00002000U
#define KIRA_PE_GUARD_CF_EXPORT_SUPPRESSION_PRESENT    0x00004000U
#define KIRA_PE_GUARD_CF_ENABLE_EXPORT_SUPPRESSION     0x00008000U
#define KIRA_PE_GUARD_CF_LONGJUMP_TABLE_PRESENT        0x00010000U
#define KIRA_PE_GUARD_RF_INSTRUMENTED                  0x00020000U
#define KIRA_PE_GUARD_RF_ENABLE                        0x00040000U
#define KIRA_PE_GUARD_RF_STRICT                        0x00080000U
#define KIRA_PE_GUARD_RETPOLINE_PRESENT                0x00100000U
#define KIRA_PE_GUARD_EH_CONTINUATION_TABLE_PRESENT    0x00400000U
#define KIRA_PE_GUARD_XFG_ENABLED                      0x00800000U
#define KIRA_PE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK      0xF0000000U
#define KIRA_PE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT     28U

/* KnownDlls pre-resolved bitmask */
#define KIRA_PE_KNOWNDLL_NONE          0x00000000U
#define KIRA_PE_KNOWNDLL_NTDLL         (1U << 0)
#define KIRA_PE_KNOWNDLL_KERNEL32      (1U << 1)
#define KIRA_PE_KNOWNDLL_KERNELBASE    (1U << 2)
#define KIRA_PE_KNOWNDLL_USER32        (1U << 3)
#define KIRA_PE_KNOWNDLL_GDI32         (1U << 4)
#define KIRA_PE_KNOWNDLL_ADVAPI32      (1U << 5)
#define KIRA_PE_KNOWNDLL_SHELL32       (1U << 6)
#define KIRA_PE_KNOWNDLL_OLE32         (1U << 7)
#define KIRA_PE_KNOWNDLL_OLEAUT32      (1U << 8)
#define KIRA_PE_KNOWNDLL_MSVCRT        (1U << 9)
#define KIRA_PE_KNOWNDLL_UCRTBASE      (1U << 10)
#define KIRA_PE_KNOWNDLL_WS2_32        (1U << 11)
#define KIRA_PE_KNOWNDLL_RPCRT4        (1U << 12)
#define KIRA_PE_KNOWNDLL_SECHOST       (1U << 13)
#define KIRA_PE_KNOWNDLL_COMBASE       (1U << 14)
#define KIRA_PE_KNOWNDLL_BCRYPT        (1U << 15)
#define KIRA_PE_KNOWNDLL_CRYPT32       (1U << 16)
#define KIRA_PE_KNOWNDLL_SHLWAPI       (1U << 17)
#define KIRA_PE_KNOWNDLL_WINMM         (1U << 18)
#define KIRA_PE_KNOWNDLL_IMM32         (1U << 19)
#define KIRA_PE_KNOWNDLL_SETUPAPI      (1U << 20)
#define KIRA_PE_KNOWNDLL_VERSION       (1U << 21)
#define KIRA_PE_KNOWNDLL_DXGI          (1U << 22)
#define KIRA_PE_KNOWNDLL_D3D11         (1U << 23)
#define KIRA_PE_KNOWNDLL_D3D12         (1U << 24)
#define KIRA_PE_KNOWNDLL_VULKAN1       (1U << 25)
#define KIRA_PE_KNOWNDLL_OPENGL32      (1U << 26)

/* Graphics API detection bitmask */
#define KIRA_PE_GFX_NONE               0x0000U
#define KIRA_PE_GFX_D3D8               (1U << 0)
#define KIRA_PE_GFX_D3D9               (1U << 1)
#define KIRA_PE_GFX_D3D10              (1U << 2)
#define KIRA_PE_GFX_D3D11              (1U << 3)
#define KIRA_PE_GFX_D3D12              (1U << 4)
#define KIRA_PE_GFX_DXGI               (1U << 5)
#define KIRA_PE_GFX_VULKAN             (1U << 6)
#define KIRA_PE_GFX_OPENGL             (1U << 7)
#define KIRA_PE_GFX_DDRAW              (1U << 8)

/* Limits (no artificial file-size cap; PE files are mmap'd read-only) */
#define KIRA_PE_MAX_SECTIONS           64U
#define KIRA_PE_MAX_IMPORTS            64U
#define KIRA_PE_DLL_NAME_MAX           64U

/* Map-plan region flags */
#define KIRA_PE_REGION_SEAL_RO_RX      (1U << 0)
#define KIRA_PE_REGION_IAT_ISOLATED    (1U << 1)
#define KIRA_PE_REGION_CFG_PROTECTED   (1U << 2)
#define KIRA_PE_REGION_DISCARDABLE     (1U << 3)

/* Status / error codes */
#define KIRA_PE_OK                     0
#define KIRA_PE_ERR_ARGS              -1
#define KIRA_PE_ERR_TRUNCATED         -2
#define KIRA_PE_ERR_DOS_MAGIC         -3
#define KIRA_PE_ERR_PE_OFFSET         -4
#define KIRA_PE_ERR_PE_MAGIC          -5
#define KIRA_PE_ERR_OPT_HEADER        -6
#define KIRA_PE_ERR_OPT_MAGIC         -7
#define KIRA_PE_ERR_SECTIONS          -8
#define KIRA_PE_ERR_IO                -9
#define KIRA_PE_ERR_TOO_LARGE         -10
#define KIRA_PE_ERR_WX_VIOLATION      -11

typedef enum {
    KIRA_PE_FMT_UNKNOWN   = 0,
    KIRA_PE_FMT_PE32      = 1,
    KIRA_PE_FMT_PE32_PLUS = 2
} kira_pe_format_t;

typedef enum {
    KIRA_PE_CLASS_UNKNOWN       = 0,
    KIRA_PE_CLASS_GAME_3D       = 1,
    KIRA_PE_CLASS_GUI_APP       = 2,
    KIRA_PE_CLASS_CONSOLE_APP   = 3,
    KIRA_PE_CLASS_DLL           = 4,
    KIRA_PE_CLASS_NATIVE_DRIVER = 5
} kira_pe_app_class_t;

typedef enum {
    KIRA_PE_ROUTE_NONE           = 0,
    KIRA_PE_ROUTE_PROTON_VKD3D   = 1, /* Direct3D 12 -> Proton + vkd3d-proton */
    KIRA_PE_ROUTE_PROTON_DXVK    = 2, /* Direct3D 8/9/10/11 / DXGI -> Proton + DXVK */
    KIRA_PE_ROUTE_PROTON_VULKAN  = 3, /* Native Vulkan -> Proton Vulkan passthrough */
    KIRA_PE_ROUTE_PROTON_WINE_GL = 4, /* OpenGL -> Proton / Wine OpenGL */
    KIRA_PE_ROUTE_WINE_GUI       = 5, /* Standard Win32 GUI application -> Wine */
    KIRA_PE_ROUTE_WINE_CLI       = 6  /* Console / CLI application -> Wine CUI */
} kira_pe_route_t;

typedef struct {
    uint32_t rva;
    uint32_t size;
} kira_pe_data_dir_t;

typedef struct {
    char     name[9];           /* 8-byte COFF section name + NUL */
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t raw_size;
    uint32_t raw_offset;
    uint32_t characteristics;
} kira_pe_section_t;

typedef struct {
    /* DOS header */
    uint16_t           dos_magic;
    uint32_t           pe_offset;

    /* COFF file header */
    uint16_t           machine;
    uint16_t           section_count_raw;
    uint32_t           timestamp;
    uint16_t           opt_header_size;
    uint16_t           characteristics;
    bool               is_dll;
    bool               is_executable;

    /* Optional header */
    kira_pe_format_t   format;
    uint16_t           opt_magic;
    uint8_t            linker_major;
    uint8_t            linker_minor;
    uint32_t           entry_rva;
    uint32_t           base_of_code;
    uint64_t           image_base;
    uint32_t           section_alignment;
    uint32_t           file_alignment;
    uint32_t           size_of_image;
    uint32_t           size_of_headers;
    uint16_t           subsystem;
    uint16_t           dll_characteristics;
    uint32_t           num_data_dirs;
    kira_pe_data_dir_t data_dirs[KIRA_PE_MAX_DATA_DIRS];

    /* Section table */
    kira_pe_section_t  sections[KIRA_PE_MAX_SECTIONS];
    size_t             section_count;
    bool               has_text_section;
    bool               has_rdata_section;
    bool               has_rsrc_section;
    bool               has_idata_section;
    bool               has_clr_runtime;

    /* Imported DLLs, KnownDlls bitmask & Graphics API classification */
    char               imports[KIRA_PE_MAX_IMPORTS][KIRA_PE_DLL_NAME_MAX];
    size_t             import_count;
    uint32_t           known_dlls_mask;
    uint32_t           gfx_api_mask;
    bool               has_game_input;   /* XInput / DirectInput */
    bool               has_game_audio;   /* XAudio2 / DirectSound */
    bool               has_win32_gui;    /* user32 / gdi32 */

    /* Load Config (CFG/XFG), Bound Import & IAT Isolation metadata */
    bool               has_load_config;
    uint32_t           guard_flags;
    uint32_t           guard_cf_function_table_rva;
    uint32_t           guard_cf_function_count;
    uint32_t           guard_xfg_check_rva;
    bool               guard_xfg_enabled;
    bool               has_bound_import;
    uint32_t           bound_import_count;
    bool               has_iat_dir;
    uint32_t           iat_rva;
    uint32_t           iat_size;
    bool               iat_isolated;

    /* Proton / DXVK / VKD3D routing result */
    kira_pe_app_class_t app_class;
    kira_pe_route_t     route;
} kira_pe_info_t;

typedef struct {
    bool     nx_compat;
    bool     dynamic_base;
    bool     high_entropy;
    bool     guard_cf;
    bool     guard_xfg;
    bool     guard_rf;
    bool     guard_eh_cont;
    bool     no_seh;
    bool     has_wx_section;
    bool     iat_isolated;
    uint32_t guard_flags;
} kira_pe_security_t;

/* Compact (~3.1 KiB) strict W^X + mseal(2) mapping plan */
typedef struct {
    uint64_t va_start;
    uint32_t rva_start;
    uint32_t file_off;
    uint32_t virt_size;
    uint32_t raw_size;
    uint32_t init_prot;
    uint32_t final_prot;
    uint32_t flags;
    char     name[12];
} kira_pe_map_region_t;

typedef struct {
    uint64_t             image_base;
    uint32_t             image_size;
    uint32_t             page_size;
    uint32_t             entry_rva;
    uint32_t             known_dlls_mask;
    uint32_t             guard_flags;
    uint32_t             iat_rva;
    uint32_t             iat_size;
    uint32_t             region_count;
    uint32_t             sealed_region_count;
    uint32_t             total_ro_bytes;
    uint32_t             total_rx_bytes;
    uint32_t             total_rw_bytes;
    bool                 wx_enforced;
    bool                 mseal_eligible;
    bool                 mseal_applied;
    bool                 hugepage_advised;
    kira_pe_map_region_t regions[KIRA_PE_MAX_SECTIONS];
} kira_pe_map_plan_t;

/* Core parsing */
/*
 * Contract: kira_pe_parse / kira_pe_parse_file
 *   requires:   out != NULL; buf != NULL when len > 0 (or path != NULL && path[0] != '\0').
 *   ensures:    zero-initializes *out, validates DOS/COFF/PE32+ headers, sections, imports,
 *               security directories, and returns KIRA_PE_OK or negative KIRA_PE_ERR_* code.
 *   terminates: bounded by len, number of sections, and bounded directory walks.
 *   effects:    mutates *out (kira_pe_parse_file reads filesystem with O_NOFOLLOW).
 */
int  kira_pe_parse(const uint8_t *buf, size_t len, kira_pe_info_t *out);
int  kira_pe_parse_file(const char *path, kira_pe_info_t *out);

/* Section & RVA helpers */
/*
 * Contract: kira_pe_find_section / kira_pe_rva_to_offset / kira_pe_known_dll_bit
 *   requires:   info != NULL (out_offset != NULL for rva_to_offset); dll_name != NULL.
 *   ensures:    pure bounded lookup/translation without integer overflow; returns NULL/false/0 on miss.
 *   terminates: bounded by info->section_count and fixed known-DLL table.
 *   effects:    writes *out_offset on success only.
 */
const kira_pe_section_t *kira_pe_find_section(const kira_pe_info_t *info, const char *name);
bool kira_pe_rva_to_offset(const kira_pe_info_t *info, uint32_t rva, size_t *out_offset);
uint32_t kira_pe_known_dll_bit(const char *dll_name);

/* Classification, routing & security */
/*
 * Contract: kira_pe_classify / kira_pe_get_security
 *   requires:   info != NULL (and out != NULL for get_security).
 *   ensures:    classifies app class, execution route, and security flags deterministically.
 *   terminates: O(1) / bounded by imported DLL bitmask.
 *   effects:    mutates *info or *out.
 */
void kira_pe_classify(kira_pe_info_t *info);
void kira_pe_get_security(const kira_pe_info_t *info, kira_pe_security_t *out);

/* Strict W^X + mseal(2) mapping plan */
/*
 * Contract: kira_pe_build_map_plan / kira_pe_apply_map_plan / kira_pe_selftest_layer3
 *   requires:   info != NULL && plan != NULL (and image_base_ptr != NULL for apply_map_plan).
 *   ensures:    enforces W^X (rejects RWX with KIRA_PE_ERR_WX_VIOLATION), guards uint32/uint64
 *               overflows, and applies mprotect + mseal transitions cleanly.
 *   terminates: bounded by info->section_count (<= KIRA_PE_MAX_SECTIONS).
 *   effects:    mutates *plan (apply_map_plan issues mprotect/madvise/mseal syscalls).
 */
int  kira_pe_build_map_plan(const kira_pe_info_t *info, uint32_t page_size,
                            kira_pe_map_plan_t *plan);
int  kira_pe_apply_map_plan(kira_pe_map_plan_t *plan, void *image_base_ptr,
                            size_t image_bytes, bool apply_mseal);

/*
 * Contract: kira_pe_apply_relocations
 *   requires:   plan != NULL && image_buf != NULL &&
 *               image_bytes >= plan->image_size && plan->image_size > 0.
 *   ensures:    when (uint64_t)(uintptr_t)image_buf != plan->image_base and a
 *               base relocation directory (or .reloc region) is present,
 *               validates directory bounds, block sizes (>= 8, 4-byte aligned),
 *               4 KiB-aligned page RVAs, target section bounds, target
 *               alignment (4-byte for HIGHLOW, 8-byte for DIR64), and
 *               overflow-safe arithmetic, applying IMAGE_REL_BASED_DIR64 and
 *               IMAGE_REL_BASED_HIGHLOW fixups in place and writing the
 *               applied count to *out_relocs_applied (if non-NULL).
 *   terminates: bounded by dir_size / 2 relocation entries and plan->region_count.
 *   effects:    mutates relocated 32-bit/64-bit slots within writable planned
 *               sections of image_buf[0 .. image_bytes) and *out_relocs_applied.
 */
int  kira_pe_apply_relocations(const kira_pe_map_plan_t *plan,
                               uint8_t *image_buf,
                               size_t image_bytes,
                               uint32_t *out_relocs_applied);

/*
 * Contract: kira_pe_release_discardable
 *   requires:   plan != NULL && plan->wx_enforced && image_base_ptr != NULL &&
 *               image_bytes >= plan->image_size.
 *   ensures:    transitions safe KIRA_PE_REGION_DISCARDABLE regions (non-exec,
 *               non-IAT, non-CFG, non-entry) to PROT_NONE + madvise(MADV_DONTNEED)
 *               and writes total discarded bytes to *out_discarded_bytes (if non-NULL).
 *   terminates: bounded by plan->region_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    issues mprotect(PROT_NONE) and madvise(MADV_DONTNEED) syscalls
 *               and writes *out_discarded_bytes.
 */
int  kira_pe_release_discardable(const kira_pe_map_plan_t *plan,
                                 void *image_base_ptr,
                                 size_t image_bytes,
                                 uint32_t *out_discarded_bytes);

/*
 * Contract: kira_pe_verify_cfg_target
 *   requires:   info != NULL (and image_base_ptr != NULL when CFG table present).
 *   ensures:    returns true iff target_rva is non-zero, within image bounds and
 *               an executable section, and (when GuardCFFunctionTable is present)
 *               matches an entry via O(log N) binary search with safe fallback
 *               for small or unsorted tables.
 *   terminates: O(log N) on sorted tables, bounded by guard_cf_function_count.
 *   effects:    none (pure).
 */
bool kira_pe_verify_cfg_target(const kira_pe_info_t *info,
                               const void *image_base_ptr,
                               size_t image_bytes,
                               uint32_t target_rva);

/* Integrity hashing & 0-float INT8 anomaly scoring */
/*
 * Contract: kira_pe_hash_bytes_fast
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns deterministic 64-bit hash over data[0..len).
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
uint64_t kira_pe_hash_bytes_fast(const uint8_t *data, size_t len);

/*
 * Contract: kira_pe_truss_anomaly_score_i8
 *   requires:   none (NULL-safe).
 *   ensures:    returns 0-float INT8 anomaly score in [0, 127]; returns 127 on NULL
 *               or >= 64 on W+X section, non-isolated IAT, or structural anomalies.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none (pure).
 */
int8_t   kira_pe_truss_anomaly_score_i8(const kira_pe_info_t *info);

/* Replayable deterministic proof/contract record */
#define KIRA_PE_PROOF_MAGIC   0x4B504550U /* "KPEP" */
#define KIRA_PE_PROOF_VERSION 1U

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t machine;
    uint32_t format;
    uint32_t image_size;
    uint32_t page_size;
    uint32_t section_count;
    uint32_t region_count;
    uint32_t sealed_region_count;
    uint32_t guard_flags;
    int8_t   anomaly_score_i8;
    uint8_t  wx_enforced;
    uint8_t  mseal_eligible;
    uint8_t  mseal_applied;
    uint8_t  hugepage_advised;
    uint8_t  iat_isolated;
    uint8_t  reserved[2];
    uint64_t image_digest;
    uint64_t plan_digest;
    uint64_t proof_chain_digest;
} kira_pe_proof_t;

/*
 * Contract: kira_pe_emit_proof
 *   requires:   info != NULL && plan != NULL && out_proof != NULL
 *               (image_bytes != NULL when image_len > 0).
 *   ensures:    zero-initializes *out_proof, validates info & plan invariants,
 *               records deterministic image/plan/chain digests and security
 *               posture, and returns KIRA_PE_OK or negative KIRA_PE_ERR_*.
 *   terminates: bounded by image_len and plan->region_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    mutates *out_proof only; zero heap allocation, zero syscalls.
 */
int  kira_pe_emit_proof(const kira_pe_info_t *info,
                        const kira_pe_map_plan_t *plan,
                        const uint8_t *image_bytes,
                        size_t image_len,
                        kira_pe_proof_t *out_proof);

/*
 * Contract: kira_pe_verify_proof
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff proof != NULL, magic/version match, strict W^X
 *               and anomaly_score_i8 < 64 hold, and proof_chain_digest matches
 *               the recomputed canonical digest.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
bool kira_pe_verify_proof(const kira_pe_proof_t *proof);

/* Self-test */
int  kira_pe_selftest_layer3(void);

/* Human-readable string helpers */
/*
 * Contract: kira_pe_*_str / kira_pe_strerror / kira_pe_format_gfx_apis
 *   requires:   out_buf != NULL && out_cap > 0 for kira_pe_format_gfx_apis.
 *   ensures:    returns static non-NULL string or writes NUL-terminated formatted API list.
 *   terminates: O(1).
 *   effects:    pure (format_gfx_apis writes out_buf[0..out_cap)).
 */
const char *kira_pe_machine_str(uint16_t machine);
const char *kira_pe_format_str(kira_pe_format_t format);
const char *kira_pe_subsystem_str(uint16_t subsystem);
const char *kira_pe_class_str(kira_pe_app_class_t app_class);
const char *kira_pe_route_str(kira_pe_route_t route);
const char *kira_pe_strerror(int err);
size_t      kira_pe_format_gfx_apis(uint32_t gfx_api_mask, char *out_buf, size_t out_cap);

#endif /* KIRA_PE_H */
