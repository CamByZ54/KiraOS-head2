#ifndef KIRA_PE_H
#define KIRA_PE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.0.0 Windows PE32 / PE32+ (.exe/.dll) Header & Graphics API Inspector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses DOS MZ headers, PE signatures, COFF file headers (x86/x64/ARM64),
 * Optional Headers (PE32 vs PE32+, entry RVA, subsystem GUI/CUI, image base,
 * data directories), section tables (.text, .rdata, .rsrc, etc.), and
 * Import / Delay-Import descriptors to classify Windows games and applications
 * for Proton / DXVK / VKD3D-Proton / Wine compatibility routing.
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
#define KIRA_PE_DIR_DELAY_IMPORT       13U
#define KIRA_PE_DIR_CLR_RUNTIME        14U
#define KIRA_PE_MAX_DATA_DIRS          16U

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

/* Limits */
#define KIRA_PE_MAX_SECTIONS           64U
#define KIRA_PE_MAX_IMPORTS            64U
#define KIRA_PE_DLL_NAME_MAX           64U
#define KIRA_PE_MAX_FILE_SIZE          (64U * 1024U * 1024U)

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

typedef enum {
    KIRA_PE_FMT_UNKNOWN = 0,
    KIRA_PE_FMT_PE32    = 1,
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

    /* Imported DLLs & Graphics API classification */
    char               imports[KIRA_PE_MAX_IMPORTS][KIRA_PE_DLL_NAME_MAX];
    size_t             import_count;
    uint32_t           gfx_api_mask;
    bool               has_game_input;   /* XInput / DirectInput */
    bool               has_game_audio;   /* XAudio2 / DirectSound */
    bool               has_win32_gui;    /* user32 / gdi32 */

    /* Proton / DXVK / VKD3D routing result */
    kira_pe_app_class_t app_class;
    kira_pe_route_t     route;
} kira_pe_info_t;

typedef struct {
    bool nx_compat;
    bool dynamic_base;
    bool high_entropy;
    bool guard_cf;
    bool no_seh;
    bool has_wx_section;
} kira_pe_security_t;

/* Core parsing */
int  kira_pe_parse(const uint8_t *buf, size_t len, kira_pe_info_t *out);
int  kira_pe_parse_file(const char *path, kira_pe_info_t *out);

/* Section & RVA helpers */
const kira_pe_section_t *kira_pe_find_section(const kira_pe_info_t *info, const char *name);
bool kira_pe_rva_to_offset(const kira_pe_info_t *info, uint32_t rva, size_t *out_offset);

/* Classification, routing & security */
void kira_pe_classify(kira_pe_info_t *info);
void kira_pe_get_security(const kira_pe_info_t *info, kira_pe_security_t *out);

/* Human-readable string helpers */
const char *kira_pe_machine_str(uint16_t machine);
const char *kira_pe_format_str(kira_pe_format_t format);
const char *kira_pe_subsystem_str(uint16_t subsystem);
const char *kira_pe_class_str(kira_pe_app_class_t app_class);
const char *kira_pe_route_str(kira_pe_route_t route);
const char *kira_pe_strerror(int err);
size_t      kira_pe_format_gfx_apis(uint32_t gfx_api_mask, char *out_buf, size_t out_cap);

#endif /* KIRA_PE_H */
