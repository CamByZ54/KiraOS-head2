#ifndef KIRA_MACHO_H
#define KIRA_MACHO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

/*
 * KiraOS Mach-O 64-bit & Universal Fat Binary Inspector & Exec Arena Prep
 * Pure ISO C11, 0 B .bss, <= 512 B fat index, <= 8 KiB single-slice view,
 * 16 KiB pread streaming (zero whole-file malloc, no 4 MiB / 64 MiB caps),
 * __LINKEDIT containment proof, fail-closed W^X verification, and
 * 2 MiB MADV_HUGEPAGE segment-mapping execution arena preparation.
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
#define KIRA_MACHO_HEADER64_SIZE           32U
#define KIRA_MACHO_FAT_HEADER_SIZE          8U
#define KIRA_MACHO_FAT_ARCH_SIZE           20U
#define KIRA_MACHO_FAT_ARCH64_SIZE         32U
#define KIRA_MACHO_LC_HEADER_SIZE           8U
#define KIRA_MACHO_DYLIB_CMD_MIN_SIZE      24U
#define KIRA_MACHO_MAIN_CMD_SIZE           24U
#define KIRA_MACHO_SEG64_CMD_MIN_SIZE      72U
#define KIRA_MACHO_SECT64_SIZE             80U
#define KIRA_MACHO_UUID_CMD_SIZE           24U
#define KIRA_MACHO_LINKEDIT_CMD_SIZE       16U
#define KIRA_MACHO_ENC_INFO_SIZE           20U
#define KIRA_MACHO_ENC_INFO_64_SIZE        24U
#define KIRA_MACHO_UNIXTHREAD_MIN_SIZE     16U
#define KIRA_MACHO_CODESIG_MIN_SIZE        12U
#define KIRA_MACHO_CHAINED_FIXUPS_MIN_SIZE 28U
#define KIRA_MACHO_SYMTAB_CMD_SIZE         24U
#define KIRA_MACHO_DYSYMTAB_CMD_SIZE       80U
#define KIRA_MACHO_NLIST64_SIZE            16U
#define KIRA_MACHO_DYNLIB_MOD64_SIZE       56U
#define KIRA_MACHO_RELOC_SIZE               8U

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
#define KIRA_MACHO_LC_SYMTAB           0x00000002U
#define KIRA_MACHO_LC_THREAD           0x00000004U
#define KIRA_MACHO_LC_UNIXTHREAD       0x00000005U
#define KIRA_MACHO_LC_DYSYMTAB         0x0000000BU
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

/* Lightweight <= 512 B Fat/Thin container index */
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

    /* LC_UNIXTHREAD legacy entry point */
    bool     has_unixthread;
    uint32_t unixthread_flavor;
    uint64_t unixthread_pc;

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

    /* LC_SYMTAB symbol & string table */
    bool     has_symtab;
    uint32_t symoff;
    uint32_t nsyms;
    uint32_t stroff;
    uint32_t strsize;

    /* LC_DYSYMTAB dynamic symbol table */
    bool     has_dysymtab;
    uint32_t ilocalsym;
    uint32_t nlocalsym;
    uint32_t iextdefsym;
    uint32_t nextdefsym;
    uint32_t iundefsym;
    uint32_t nundefsym;
    uint32_t indirectsymoff;
    uint32_t nindirectsyms;
} kira_macho_slice_t;

typedef struct {
    bool has_pie;
    bool no_heap_exec;
    bool allows_stack_exec;
    bool has_code_signature;
    bool has_wx_segment;
    bool linkedit_contained;
} kira_macho_security_t;

typedef struct {
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint64_t arena_offset;
    uint32_t initprot;
    uint32_t maxprot;
    char     segname[17];
} kira_macho_mapped_seg_t;

/* 2 MiB MADV_HUGEPAGE execution arena for a verified Mach-O 64-bit slice */
typedef struct {
    kira_huge_buf_t         arena;
    uint64_t                vm_base;
    uint64_t                vm_span;
    uint64_t                entry_vaddr;
    uint64_t                entry_arena_off;
    bool                    has_entry;
    bool                    wx_sealed;
    uint32_t                mapped_count;
    kira_macho_mapped_seg_t mapped_segs[KIRA_MACHO_MAX_SEGMENTS];
} kira_macho_exec_arena_t;

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_macho_fat_index_t) <= 512U,
               "kira_macho_fat_index_t must remain <= 512 bytes");
_Static_assert(sizeof(kira_macho_slice_t) <= 8192U,
               "kira_macho_slice_t must remain <= 8 KiB");
_Static_assert(sizeof(kira_macho_exec_arena_t) <= 4096U,
               "kira_macho_exec_arena_t must remain <= 4 KiB");
_Static_assert(sizeof(kira_macho_security_t) <= 64U,
               "kira_macho_security_t must remain <= 64 bytes");
_Static_assert((sizeof(kira_macho_fat_index_t) +
                sizeof(kira_macho_slice_t) +
                sizeof(kira_macho_exec_arena_t)) < 65536U,
               "combined Mach-O stack structs must remain < 64 KiB");
#endif

/*
 * Contract: kira_macho_detect_format
 *   requires:   buf != NULL or len == 0.
 *   ensures:    returns container format from 4-byte magic or KIRA_MACHO_FMT_UNKNOWN.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_macho_format_t kira_macho_detect_format(const uint8_t *buf, size_t len);

/*
 * Contract: kira_macho_parse_fat_index
 *   requires:   buf != NULL, out_idx != NULL.
 *   ensures:    on KIRA_MACHO_OK, out_idx describes validated Fat/Thin slice bounds.
 *   terminates: bounded by nfat_arch <= KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    writes *out_idx only.
 */
int kira_macho_parse_fat_index(const uint8_t *buf, size_t len, kira_macho_fat_index_t *out_idx);

/*
 * Contract: kira_macho_parse_fat_index_fd
 *   requires:   fd >= 0, file_size <= INT64_MAX, out_idx != NULL.
 *   ensures:    on KIRA_MACHO_OK, out_idx describes validated Fat/Thin slice bounds via pread.
 *   terminates: bounded by nfat_arch <= KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    reads fd via pread, writes *out_idx only.
 */
int kira_macho_parse_fat_index_fd(int fd, uint64_t file_size, kira_macho_fat_index_t *out_idx);

/*
 * Contract: kira_macho_parse_slice
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    on KIRA_MACHO_OK, *out holds validated 64-bit Mach-O slice metadata.
 *   terminates: bounded by ncmds <= KIRA_MACHO_MAX_LOAD_CMDS and nsects.
 *   effects:    writes *out only.
 */
int kira_macho_parse_slice(const uint8_t *buf, size_t len, kira_macho_slice_t *out);

/*
 * Contract: kira_macho_parse_slice_fd
 *   requires:   fd >= 0, slice_offset + slice_size <= INT64_MAX (no overflow), out != NULL.
 *   ensures:    on KIRA_MACHO_OK, *out holds validated 64-bit Mach-O slice metadata
 *               streamed in 16 KiB pread windows.
 *   terminates: bounded by ncmds <= KIRA_MACHO_MAX_LOAD_CMDS and nsects.
 *   effects:    reads fd via pread, writes *out only.
 */
int kira_macho_parse_slice_fd(int fd, uint64_t slice_offset, uint64_t slice_size, kira_macho_slice_t *out);

/*
 * Contract: kira_macho_parse
 *   requires:   buf != NULL, out_idx != NULL.
 *   ensures:    on KIRA_MACHO_OK, *out_idx and optional *out_primary are validated.
 *   terminates: bounded by slice_count, ncmds, and nsects.
 *   effects:    writes *out_idx and *out_primary (if non-NULL).
 */
int kira_macho_parse(const uint8_t *buf,
                     size_t len,
                     kira_macho_fat_index_t *out_idx,
                     kira_macho_slice_t *out_primary);

/*
 * Contract: kira_macho_parse_file
 *   requires:   path != NULL, out_idx != NULL.
 *   ensures:    on KIRA_MACHO_OK, *out_idx and optional *out_primary are stream-parsed
 *               from regular file at path without whole-file allocation.
 *   terminates: bounded by slice_count, ncmds, and nsects.
 *   effects:    opens/reads/closes regular file, writes *out_idx and *out_primary.
 */
int kira_macho_parse_file(const char *path,
                          kira_macho_fat_index_t *out_idx,
                          kira_macho_slice_t *out_primary);

/*
 * Contract: kira_macho_verify_truss_wx
 *   requires:   slice != NULL.
 *   ensures:    returns KIRA_MACHO_OK iff no W^X segment, no stack exec, __LINKEDIT
 *               is non-writable/non-executable, and linkedit metadata is contained.
 *   terminates: bounded by segment_count <= KIRA_MACHO_MAX_SEGMENTS.
 *   effects:    none (pure read-only verification).
 */
int kira_macho_verify_truss_wx(const kira_macho_slice_t *slice);

/*
 * Contract: kira_macho_prepare_exec_arena
 *   requires:   slice != NULL, slice_bytes != NULL, slice_len > 0, out_arena != NULL.
 *   ensures:    on KIRA_MACHO_OK, verifies W^X, checks segment non-overlap, allocates a
 *               >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc, copies file-backed
 *               segments, resolves executable entry point, and applies W^X mprotect.
 *   terminates: bounded by segment_count <= KIRA_MACHO_MAX_SEGMENTS.
 *   effects:    allocates hugepage-backed arena, writes *out_arena, calls mprotect.
 */
int kira_macho_prepare_exec_arena(const kira_macho_slice_t *slice,
                                  const uint8_t *slice_bytes,
                                  size_t slice_len,
                                  kira_macho_exec_arena_t *out_arena);

/*
 * Contract: kira_macho_prepare_exec_arena_fd
 *   requires:   slice != NULL, fd >= 0, out_arena != NULL.
 *   ensures:    on KIRA_MACHO_OK, verifies W^X, checks segment non-overlap, allocates a
 *               >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc, streams file-backed
 *               segments via pread, resolves executable entry point, and applies W^X mprotect.
 *   terminates: bounded by segment_count <= KIRA_MACHO_MAX_SEGMENTS and segment filesize.
 *   effects:    reads fd via pread, allocates hugepage-backed arena, writes *out_arena, calls mprotect.
 */
int kira_macho_prepare_exec_arena_fd(const kira_macho_slice_t *slice,
                                     int fd,
                                     kira_macho_exec_arena_t *out_arena);

/*
 * Contract: kira_macho_free_exec_arena
 *   requires:   arena may be NULL or initialized by kira_macho_prepare_exec_arena.
 *   ensures:    releases backing hugepage/heap buffer and zeroes *arena.
 *   terminates: O(1)
 *   effects:    unmaps/frees arena->arena and clears *arena.
 */
void kira_macho_free_exec_arena(kira_macho_exec_arena_t *arena);

/*
 * Contract: kira_macho_exec_arena_entry_ptr
 *   requires:   arena may be NULL or initialized by kira_macho_prepare_exec_arena.
 *   ensures:    returns non-NULL executable entry pointer iff arena is W^X-sealed,
 *               has_entry is true, and entry_arena_off lies in an executable
 *               non-writable mapped segment; otherwise returns NULL.
 *   terminates: bounded by arena->mapped_count <= KIRA_MACHO_MAX_SEGMENTS.
 *   effects:    none (pure).
 */
const void *kira_macho_exec_arena_entry_ptr(const kira_macho_exec_arena_t *arena);

/*
 * Contract: kira_macho_exec_arena_run
 *   requires:   arena != NULL.
 *   ensures:    verifies host CPU architecture matches expected_cputype, validates
 *               W^X-sealed executable entry pointer, invokes entry(arg0) on host CPU,
 *               and writes return value to *out_result (if non-NULL).
 *   terminates: depends on guest Mach-O entry function return.
 *   effects:    executes mapped Mach-O entry point and writes *out_result.
 */
int kira_macho_exec_arena_run(const kira_macho_exec_arena_t *arena,
                              uint32_t expected_cputype,
                              int64_t arg0,
                              int64_t *out_result);

/*
 * Contract: kira_macho_find_slice
 *   requires:   none (returns NULL if idx == NULL).
 *   ensures:    returns pointer to first matching slice in idx or NULL.
 *   terminates: bounded by KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    none (pure)
 */
const kira_macho_fat_arch_t *kira_macho_find_slice(const kira_macho_fat_index_t *idx, uint32_t cputype);

/*
 * Contract: kira_macho_find_slice_exact
 *   requires:   none (returns NULL if idx == NULL).
 *   ensures:    returns exact (cputype, cpusubtype) match if present, else first cputype match, or NULL.
 *   terminates: bounded by KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    none (pure)
 */
const kira_macho_fat_arch_t *kira_macho_find_slice_exact(const kira_macho_fat_index_t *idx,
                                                         uint32_t cputype,
                                                         uint32_t cpusubtype);

/*
 * Contract: kira_macho_has_dylib
 *   requires:   none (returns false on NULL or empty name_substr).
 *   ensures:    returns true iff any recorded dylib path contains name_substr.
 *   terminates: bounded by KIRA_MACHO_MAX_DYLIBS.
 *   effects:    none (pure)
 */
bool kira_macho_has_dylib(const kira_macho_slice_t *slice, const char *name_substr);

/*
 * Contract: kira_macho_has_pie
 *   requires:   none
 *   ensures:    returns true iff slice != NULL and MH_PIE is set.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
bool kira_macho_has_pie(const kira_macho_slice_t *slice);

/*
 * Contract: kira_macho_get_security_info
 *   requires:   slice != NULL, out != NULL.
 *   ensures:    populates *out with derived security flags from slice.
 *   terminates: O(1)
 *   effects:    writes *out.
 */
int kira_macho_get_security_info(const kira_macho_slice_t *slice, kira_macho_security_t *out);

/*
 * Contract: kira_macho_cputype_str
 *   requires:   none.
 *   ensures:    returns non-NULL static string describing Mach-O cputype.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
const char *kira_macho_cputype_str(uint32_t cputype);

/*
 * Contract: kira_macho_filetype_str
 *   requires:   none.
 *   ensures:    returns non-NULL static string describing Mach-O filetype.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
const char *kira_macho_filetype_str(uint32_t filetype);

/*
 * Contract: kira_macho_loadcmd_str
 *   requires:   none.
 *   ensures:    returns non-NULL static string describing Mach-O load command.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
const char *kira_macho_loadcmd_str(uint32_t cmd);

/*
 * Contract: kira_macho_strerror
 *   requires:   none.
 *   ensures:    returns non-NULL static error string for err.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
const char *kira_macho_strerror(int err);

/*
 * Contract: kira_macho_format_version
 *   requires:   buf != NULL, buf_size > 0.
 *   ensures:    formats packed X.Y.Z version into buf as NUL-terminated string.
 *   terminates: O(1)
 *   effects:    writes buf.
 */
int kira_macho_format_version(uint32_t packed, char *buf, size_t buf_size);

/*
 * Contract: kira_macho_format_summary
 *   requires:   idx != NULL, buf != NULL, buf_size > 0.
 *   ensures:    formats human-readable Fat/Thin summary into buf.
 *   terminates: bounded by idx->slice_count <= KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    writes buf.
 */
int kira_macho_format_summary(const kira_macho_fat_index_t *idx,
                              const kira_macho_slice_t *primary,
                              char *buf,
                              size_t buf_size);

/*
 * Contract: kira_macho_selftest
 *   requires:   none.
 *   ensures:    returns KIRA_MACHO_OK (0) iff all self-tests pass.
 *   terminates: bounded deterministic test suite.
 *   effects:    creates/unlinks temporary file in /tmp and allocates/frees test arena.
 */
int kira_macho_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MACHO_H */
