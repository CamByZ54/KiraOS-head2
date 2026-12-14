#ifndef KIRA_MACHO_H
#define KIRA_MACHO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Mach-O 64-bit & Universal Fat Binary Inspector (Layer-3 Streaming)
 * Pure ISO C11, 0 B .bss, <= 512 B fat index, <= 8 KiB single-slice view,
 * 16 KiB pread streaming (zero whole-file malloc, no 4 MiB / 64 MiB caps),
 * __LINKEDIT containment proof, and fail-closed W^X verification.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_MACHO_OK                   0
#define KIRA_MACHO_ERR_ARGS            -1
#define KIRA_MACHO_ERR_TRUNCATED       -2
#define KIRA_MACHO_ERR_MAGIC           -3
#define KIRA_MACHO_ERR_HEADER          -4
#define KIRA_MACHO_ERR_LC_BOUNDS       -5
#define KIRA_MACHO_ERR_LC_INVALID      -6
#define KIRA_MACHO_ERR_DYLIB_STR       -7
#define KIRA_MACHO_ERR_MAIN_BOUNDS     -8
#define KIRA_MACHO_ERR_SEG_BOUNDS      -9
#define KIRA_MACHO_ERR_FAT_COUNT      -10
#define KIRA_MACHO_ERR_FAT_BOUNDS     -11
#define KIRA_MACHO_ERR_FAT_OVERLAP    -12
#define KIRA_MACHO_ERR_FAT_MISMATCH   -13
#define KIRA_MACHO_ERR_IO             -14
#define KIRA_MACHO_ERR_TOO_LARGE      -15
#define KIRA_MACHO_ERR_WX_VIOLATION   -16
#define KIRA_MACHO_ERR_LINKEDIT       -17

/* Magic numbers */
#define KIRA_MACHO_MAGIC_64            0xFEEDFACFU /* Mach-O 64-bit */
#define KIRA_MACHO_CIGAM_64            0xCFFAEDFEU /* Mach-O 64-bit byte-swapped */
#define KIRA_MACHO_FAT_MAGIC           0xCAFEBABEU /* Universal Fat 32-bit (BE) */
#define KIRA_MACHO_FAT_CIGAM           0xBEBAFECAU /* Universal Fat 32-bit swapped */
#define KIRA_MACHO_FAT_MAGIC_64        0xCAFEBABFU /* Universal Fat 64-bit (BE) */
#define KIRA_MACHO_FAT_CIGAM_64        0xBFBAFECAU /* Universal Fat 64-bit swapped */

/* Structural sizes */
#define KIRA_MACHO_HEADER64_SIZE       32U
#define KIRA_MACHO_FAT_HEADER_SIZE      8U
#define KIRA_MACHO_FAT_ARCH_SIZE       20U
#define KIRA_MACHO_FAT_ARCH64_SIZE     32U
#define KIRA_MACHO_LC_HEADER_SIZE       8U
#define KIRA_MACHO_DYLIB_CMD_MIN_SIZE  24U
#define KIRA_MACHO_MAIN_CMD_SIZE       24U
#define KIRA_MACHO_SEG64_CMD_MIN_SIZE  72U
#define KIRA_MACHO_SECT64_SIZE         80U
#define KIRA_MACHO_UUID_CMD_SIZE       24U
#define KIRA_MACHO_LINKEDIT_CMD_SIZE   16U
#define KIRA_MACHO_ENC_INFO_SIZE       20U
#define KIRA_MACHO_ENC_INFO_64_SIZE    24U

/* Bounded view & streaming constants (no whole-file size cap) */
#define KIRA_MACHO_MAX_FAT_ARCHS        8U
#define KIRA_MACHO_MAX_DYLIBS          16U
#define KIRA_MACHO_MAX_SEGMENTS        16U
#define KIRA_MACHO_MAX_RPATHS           4U
#define KIRA_MACHO_MAX_PATH           256U
#define KIRA_MACHO_MAX_LOAD_CMDS     4096U
#define KIRA_MACHO_STREAM_BUF_SIZE  16384U /* 16 KiB pread streaming window */

/* CPU architecture masks & types */
#define KIRA_MACHO_CPU_ARCH_ABI64      0x01000000U
#define KIRA_MACHO_CPU_ARCH_ABI64_32   0x02000000U

#define KIRA_MACHO_CPU_TYPE_ANY        0xFFFFFFFFU
#define KIRA_MACHO_CPU_TYPE_X86        0x00000007U
#define KIRA_MACHO_CPU_TYPE_X86_64     (KIRA_MACHO_CPU_TYPE_X86 | KIRA_MACHO_CPU_ARCH_ABI64)
#define KIRA_MACHO_CPU_TYPE_ARM        0x0000000CU
#define KIRA_MACHO_CPU_TYPE_ARM64      (KIRA_MACHO_CPU_TYPE_ARM | KIRA_MACHO_CPU_ARCH_ABI64)
#define KIRA_MACHO_CPU_TYPE_ARM64_32   (KIRA_MACHO_CPU_TYPE_ARM | KIRA_MACHO_CPU_ARCH_ABI64_32)
#define KIRA_MACHO_CPU_TYPE_POWERPC    0x00000012U
#define KIRA_MACHO_CPU_TYPE_POWERPC64  (KIRA_MACHO_CPU_TYPE_POWERPC | KIRA_MACHO_CPU_ARCH_ABI64)

/* CPU subtype constants */
#define KIRA_MACHO_CPU_SUBTYPE_MASK    0x00FFFFFFU
#define KIRA_MACHO_CPU_SUBTYPE_X86_64_ALL 3U
#define KIRA_MACHO_CPU_SUBTYPE_X86_64_H   8U
#define KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL  0U
#define KIRA_MACHO_CPU_SUBTYPE_ARM64_V8   1U
#define KIRA_MACHO_CPU_SUBTYPE_ARM64E     2U

/* Mach-O file types */
#define KIRA_MACHO_MH_OBJECT           0x00000001U
#define KIRA_MACHO_MH_EXECUTE          0x00000002U
#define KIRA_MACHO_MH_FVMLIB           0x00000003U
#define KIRA_MACHO_MH_CORE             0x00000004U
#define KIRA_MACHO_MH_PRELOAD          0x00000005U
#define KIRA_MACHO_MH_DYLIB            0x00000006U
#define KIRA_MACHO_MH_DYLINKER         0x00000007U
#define KIRA_MACHO_MH_BUNDLE           0x00000008U
#define KIRA_MACHO_MH_DYLIB_STUB       0x00000009U
#define KIRA_MACHO_MH_DSYM             0x0000000AU
#define KIRA_MACHO_MH_KEXT_BUNDLE      0x0000000BU

/* Mach-O header flags */
#define KIRA_MACHO_MH_NOUNDEFS               0x00000001U
#define KIRA_MACHO_MH_DYLDLINK               0x00000004U
#define KIRA_MACHO_MH_TWOLEVEL               0x00000080U
#define KIRA_MACHO_MH_ALLOW_STACK_EXECUTION  0x00020000U
#define KIRA_MACHO_MH_PIE                    0x00200000U
#define KIRA_MACHO_MH_NO_HEAP_EXECUTION      0x01000000U

/* Load command constants */
#define KIRA_MACHO_LC_REQ_DYLD         0x80000000U
#define KIRA_MACHO_LC_LOAD_DYLIB       0x0000000CU
#define KIRA_MACHO_LC_ID_DYLIB         0x0000000DU
#define KIRA_MACHO_LC_LOAD_DYLINKER    0x0000000EU
#define KIRA_MACHO_LC_LOAD_WEAK_DYLIB  (0x00000018U | KIRA_MACHO_LC_REQ_DYLD)
#define KIRA_MACHO_LC_SEGMENT_64       0x00000019U
#define KIRA_MACHO_LC_UUID             0x0000001BU
#define KIRA_MACHO_LC_RPATH            (0x0000001CU | KIRA_MACHO_LC_REQ_DYLD)
#define KIRA_MACHO_LC_CODE_SIGNATURE   0x0000001DU
#define KIRA_MACHO_LC_REEXPORT_DYLIB   (0x0000001FU | KIRA_MACHO_LC_REQ_DYLD)
#define KIRA_MACHO_LC_LAZY_LOAD_DYLIB  0x00000020U
#define KIRA_MACHO_LC_LOAD_UPWARD_DYLIB (0x00000023U | KIRA_MACHO_LC_REQ_DYLD)
#define KIRA_MACHO_LC_MAIN             (0x00000028U | KIRA_MACHO_LC_REQ_DYLD)
#define KIRA_MACHO_LC_ENCRYPTION_INFO       0x00000021U
#define KIRA_MACHO_LC_ENCRYPTION_INFO_64    0x0000002CU
#define KIRA_MACHO_LC_DYLD_EXPORTS_TRIE     (0x00000033U | KIRA_MACHO_LC_REQ_DYLD)
#define KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS   (0x00000034U | KIRA_MACHO_LC_REQ_DYLD)

/* VM protection bits for LC_SEGMENT_64 */
#define KIRA_MACHO_VM_PROT_READ        0x1U
#define KIRA_MACHO_VM_PROT_WRITE       0x2U
#define KIRA_MACHO_VM_PROT_EXECUTE     0x4U

typedef enum {
    KIRA_MACHO_FMT_UNKNOWN = 0,
    KIRA_MACHO_FMT_THIN64  = 1,
    KIRA_MACHO_FMT_FAT32   = 2,
    KIRA_MACHO_FMT_FAT64   = 3
} kira_macho_format_t;

typedef struct {
    uint32_t cmd;
    uint32_t timestamp;
    uint32_t current_version;
    uint32_t compat_version;
    char     path[KIRA_MACHO_MAX_PATH];
} kira_macho_dylib_t;

typedef struct {
    char     segname[17];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t maxprot;
    uint32_t initprot;
    uint32_t nsects;
    uint32_t flags;
} kira_macho_segment_t;

/* Compact Fat architecture descriptor (32 bytes) */
typedef struct {
    uint64_t slice_offset;
    uint64_t slice_size;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t align;
    uint32_t filetype;
} kira_macho_fat_arch_t;

/* Lightweight <= 512 B Fat/Thin container index (replaces ~108 KiB image struct) */
typedef struct {
    kira_macho_format_t   format;
    bool                  is_fat;
    uint32_t              slice_count;
    uint64_t              file_size;
    kira_macho_fat_arch_t slices[KIRA_MACHO_MAX_FAT_ARCHS];
} kira_macho_fat_index_t;

/* Single-slice view (<= 8 KiB) */
typedef struct {
    /* Slice location within parent container */
    uint64_t slice_offset;
    uint64_t slice_size;
    uint32_t slice_align;

    /* Mach-O 64-bit header fields */
    uint32_t magic;
    bool     is_big_endian;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;

    /* LC_MAIN entry point */
    bool     has_main;
    uint64_t entryoff;
    uint64_t stacksize;

    /* LC_ID_DYLIB install name (for MH_DYLIB) */
    bool     has_id_dylib;
    kira_macho_dylib_t id_dylib;

    /* LC_LOAD_DYLIB (and weak/reexport/lazy/upward dylibs) */
    uint32_t total_dylib_count;
    uint32_t dylib_count;
    kira_macho_dylib_t dylibs[KIRA_MACHO_MAX_DYLIBS];

    /* LC_SEGMENT_64 entries */
    uint32_t total_segment_count;
    uint32_t segment_count;
    kira_macho_segment_t segments[KIRA_MACHO_MAX_SEGMENTS];

    /* Optional metadata load commands */
    bool     has_uuid;
    uint8_t  uuid[16];
    bool     has_dylinker;
    char     dylinker[KIRA_MACHO_MAX_PATH];
    bool     has_code_signature;
    uint32_t codesig_offset;
    uint32_t codesig_size;

    /* Derived security / binary properties */
    bool     is_pie;
    bool     has_wx_segment;
    bool     allows_stack_exec;
    bool     no_heap_exec;
    bool     has_linkedit;
    bool     linkedit_contained;
    uint64_t linkedit_fileoff;
    uint64_t linkedit_filesize;

    /* LC_RPATH entries */
    uint32_t total_rpath_count;
    uint32_t rpath_count;
    char     rpaths[KIRA_MACHO_MAX_RPATHS][KIRA_MACHO_MAX_PATH];

    /* dyld4 linkedit metadata & encryption info */
    bool     has_chained_fixups;
    uint32_t chained_fixups_off;
    uint32_t chained_fixups_size;
    bool     has_exports_trie;
    uint32_t exports_trie_off;
    uint32_t exports_trie_size;
    bool     has_encryption_info;
    uint32_t cryptoff;
    uint32_t cryptsize;
    uint32_t cryptid;
} kira_macho_slice_t;

typedef struct {
    bool has_pie;
    bool no_heap_exec;
    bool allows_stack_exec;
    bool has_code_signature;
    bool has_wx_segment;
    bool linkedit_contained;
} kira_macho_security_t;

/* Detect container format from initial magic bytes */
kira_macho_format_t kira_macho_detect_format(const uint8_t *buf, size_t len);

/* Parse Fat/Thin container index from an in-memory buffer */
int kira_macho_parse_fat_index(const uint8_t *buf, size_t len, kira_macho_fat_index_t *out_idx);

/* Parse Fat/Thin container index from an open file descriptor via pread */
int kira_macho_parse_fat_index_fd(int fd, uint64_t file_size, kira_macho_fat_index_t *out_idx);

/* Parse a single Mach-O 64-bit binary (thin slice) from an in-memory buffer */
int kira_macho_parse_slice(const uint8_t *buf, size_t len, kira_macho_slice_t *out);

/* Stream-parse a single Mach-O 64-bit slice from fd using 16 KiB pread windows */
int kira_macho_parse_slice_fd(int fd, uint64_t slice_offset, uint64_t slice_size, kira_macho_slice_t *out);

/* Parse either a thin Mach-O 64-bit or Universal Fat buffer into fat index + primary slice */
int kira_macho_parse(const uint8_t *buf,
                     size_t len,
                     kira_macho_fat_index_t *out_idx,
                     kira_macho_slice_t *out_primary);

/* Stream-parse a Mach-O or Universal Fat binary from disk via 16 KiB pread (zero 64 MiB malloc) */
int kira_macho_parse_file(const char *path,
                          kira_macho_fat_index_t *out_idx,
                          kira_macho_slice_t *out_primary);

/* Fail-closed W^X and __LINKEDIT containment verification */
int kira_macho_verify_truss_wx(const kira_macho_slice_t *slice);

/* Query helpers */
const kira_macho_fat_arch_t *kira_macho_find_slice(const kira_macho_fat_index_t *idx, uint32_t cputype);
bool kira_macho_has_dylib(const kira_macho_slice_t *slice, const char *name_substr);

/* Security-summary helpers */
bool kira_macho_has_pie(const kira_macho_slice_t *slice);
int kira_macho_get_security_info(const kira_macho_slice_t *slice, kira_macho_security_t *out);

/* Human-readable formatters */
const char *kira_macho_cputype_str(uint32_t cputype);
const char *kira_macho_filetype_str(uint32_t filetype);
const char *kira_macho_loadcmd_str(uint32_t cmd);
const char *kira_macho_strerror(int err);
int kira_macho_format_version(uint32_t packed, char *buf, size_t buf_size);
int kira_macho_format_summary(const kira_macho_fat_index_t *idx,
                              const kira_macho_slice_t *primary,
                              char *buf,
                              size_t buf_size);

/* Built-in selftest suite; returns 0 on PASS */
int kira_macho_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MACHO_H */
