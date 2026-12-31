#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_macho.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#endif

/*
 * Contract: kira_macho_module
 *   requires:   non-NULL Mach-O/Fat buffer or valid fd and bounded sizes.
 *   ensures:    validates MH_MAGIC_64/FAT_MAGIC, load-command sizes, segment
 *               bounds, __LINKEDIT containment, W^X invariants, and 2 MiB
 *               MADV_HUGEPAGE execution-arena preparation without integer
 *               overflow, whole-file malloc, or >= 64 KiB stack frames.
 *   terminates: bounded by ncmds, nsects, nfat_arch, and segment_count.
 *   effects:    writes parsed structs or prepares hugepage-backed exec arenas.
 */

_Static_assert(sizeof(kira_macho_fat_index_t) <= 512U,
               "kira_macho_fat_index_t must remain <= 512 bytes");
_Static_assert(sizeof(kira_macho_slice_t) <= 8192U,
               "kira_macho_slice_t must remain <= 8 KiB");
_Static_assert(sizeof(kira_macho_exec_arena_t) <= 4096U,
               "kira_macho_exec_arena_t must remain <= 4 KiB");
_Static_assert(KIRA_MACHO_STREAM_BUF_SIZE <= 16384U,
               "16 KiB stream window must remain < 64 KiB");
_Static_assert((KIRA_MACHO_FAT_HEADER_SIZE +
                (KIRA_MACHO_MAX_FAT_ARCHS * KIRA_MACHO_FAT_ARCH64_SIZE)) <= 512U,
               "fat header buffer must remain <= 512 bytes");

/* Section type mask and zerofill types (no file-backed payload) */
#define KIRA_MACHO_SECTION_TYPE_MASK          0x000000FFU
#define KIRA_MACHO_S_ZEROFILL                 0x00000001U
#define KIRA_MACHO_S_GB_ZEROFILL              0x0000000CU
#define KIRA_MACHO_S_THREAD_LOCAL_ZEROFILL    0x00000012U
#define KIRA_MACHO_RELOC_ENTRY_SIZE           8ULL

/* LC_UNIXTHREAD state flavors and counts */
#define KIRA_MACHO_X86_THREAD_STATE64         4U
#define KIRA_MACHO_X86_THREAD_STATE64_COUNT   42U
#define KIRA_MACHO_X86_64_RIP_OFF             128U
#define KIRA_MACHO_ARM_THREAD_STATE64         6U
#define KIRA_MACHO_ARM_THREAD_STATE64_COUNT   68U
#define KIRA_MACHO_ARM64_PC_OFF               256U

/*
 * Contract: read_le32
 *   requires:   p points to >= 4 readable bytes.
 *   ensures:    returns little-endian uint32_t without unaligned UB.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: read_be32
 *   requires:   p points to >= 4 readable bytes.
 *   ensures:    returns big-endian uint32_t without unaligned UB.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

/*
 * Contract: read_le64
 *   requires:   p points to >= 8 readable bytes.
 *   ensures:    returns little-endian uint64_t without unaligned UB.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t read_le64(const uint8_t *p) {
    return ((uint64_t)read_le32(p)) |
           ((uint64_t)read_le32(p + 4) << 32);
}

/*
 * Contract: read_be64
 *   requires:   p points to >= 8 readable bytes.
 *   ensures:    returns big-endian uint64_t without unaligned UB.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)read_be32(p) << 32) |
           ((uint64_t)read_be32(p + 4));
}

/*
 * Contract: read_u32
 *   requires:   p points to >= 4 readable bytes.
 *   ensures:    returns uint32_t decoded according to endianness flag be.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t read_u32(const uint8_t *p, bool be) {
    return be ? read_be32(p) : read_le32(p);
}

/*
 * Contract: read_u64
 *   requires:   p points to >= 8 readable bytes.
 *   ensures:    returns uint64_t decoded according to endianness flag be.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t read_u64(const uint8_t *p, bool be) {
    return be ? read_be64(p) : read_le64(p);
}

/*
 * Contract: range_ok
 *   requires:   none
 *   ensures:    returns true iff offset <= total and offset + size <= total without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool range_ok(uint64_t offset, uint64_t size, uint64_t total) {
    if (offset > total) {
        return false;
    }
    if (size > total - offset) {
        return false;
    }
    return true;
}

/*
 * Contract: subrange_ok
 *   requires:   none
 *   ensures:    returns true iff [inner_off, inner_off + inner_sz) lies within
 *               [outer_off, outer_off + outer_sz) without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool subrange_ok(uint64_t inner_off, uint64_t inner_sz,
                        uint64_t outer_off, uint64_t outer_sz) {
    if (!range_ok(outer_off, outer_sz, UINT64_MAX)) {
        return false;
    }
    uint64_t outer_end = outer_off + outer_sz;
    if (inner_off < outer_off || inner_off > outer_end) {
        return false;
    }
    return inner_sz <= outer_end - inner_off;
}

/*
 * Contract: ranges_overlap
 *   requires:   range_ok(a_off, a_sz, UINT64_MAX) and range_ok(b_off, b_sz, UINT64_MAX).
 *   ensures:    returns true iff two non-empty half-open intervals intersect.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool ranges_overlap(uint64_t a_off, uint64_t a_sz,
                           uint64_t b_off, uint64_t b_sz) {
    if (a_sz == 0ULL || b_sz == 0ULL) {
        return false;
    }
    if (!range_ok(a_off, a_sz, UINT64_MAX) || !range_ok(b_off, b_sz, UINT64_MAX)) {
        return true;
    }
    uint64_t a_end = a_off + a_sz;
    uint64_t b_end = b_off + b_sz;
    return (a_off < b_end) && (b_off < a_end);
}

/*
 * Contract: pread_exact
 *   requires:   fd >= 0, dst != NULL (or len == 0), offset <= INT64_MAX.
 *   ensures:    reads exactly len bytes from fd at offset into dst, handling EINTR.
 *   terminates: bounded by len bytes read or EOF/error.
 *   effects:    reads from fd, writes dst[0..len-1].
 */
static int pread_exact(int fd, uint8_t *dst, size_t len, uint64_t offset) {
    size_t done = 0U;
    if (offset > (uint64_t)INT64_MAX) {
        return KIRA_MACHO_ERR_IO;
    }
    while (done < len) {
        uint64_t cur_off = offset + (uint64_t)done;
        if (cur_off > (uint64_t)INT64_MAX) {
            return KIRA_MACHO_ERR_IO;
        }
        ssize_t n = pread(fd, dst + done, len - done, (off_t)cur_off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_MACHO_ERR_IO;
        }
        if (n == 0) {
            return KIRA_MACHO_ERR_TRUNCATED;
        }
        done += (size_t)n;
    }
    return KIRA_MACHO_OK;
}

/*
 * Contract: copy_macho_name16
 *   requires:   dst has >= 17 bytes, src has >= 16 bytes.
 *   ensures:    copies up to 16 bytes until NUL and zero-pads dst[len..16].
 *   terminates: <= 16 iterations.
 *   effects:    writes dst[0..16].
 */
static void copy_macho_name16(char dst[17], const uint8_t src[16]) {
    size_t len = 0U;
    while (len < 16U && src[len] != 0U) {
        dst[len] = (char)src[len];
        len++;
    }
    memset(dst + len, 0, 17U - len);
}

/*
 * Contract: is_zerofill_section
 *   requires:   none
 *   ensures:    returns true iff section flags denote a zerofill section type.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_zerofill_section(uint32_t flags) {
    uint32_t stype = flags & KIRA_MACHO_SECTION_TYPE_MASK;
    return stype == KIRA_MACHO_S_ZEROFILL ||
           stype == KIRA_MACHO_S_GB_ZEROFILL ||
           stype == KIRA_MACHO_S_THREAD_LOCAL_ZEROFILL;
}

/*
 * Contract: validate_one_section64
 *   requires:   sp points to >= 80 readable bytes, seg != NULL.
 *   ensures:    returns KIRA_MACHO_OK iff section VM range, file range, alignment,
 *               and relocation table lie within seg and slice_len without overflow.
 *   terminates: O(1)
 *   effects:    none (pure validation)
 */
static int validate_one_section64(const uint8_t *sp,
                                  const kira_macho_segment_t *seg,
                                  uint64_t slice_len,
                                  bool be) {
    char sectname[17];
    char sect_segname[17];
    copy_macho_name16(sectname, sp + 0);
    copy_macho_name16(sect_segname, sp + 16);
    (void)sectname;
    (void)sect_segname;

    uint64_t addr   = read_u64(sp + 32, be);
    uint64_t size   = read_u64(sp + 40, be);
    uint32_t offset = read_u32(sp + 48, be);
    uint32_t align  = read_u32(sp + 52, be);
    uint32_t reloff = read_u32(sp + 56, be);
    uint32_t nreloc = read_u32(sp + 60, be);
    uint32_t flags  = read_u32(sp + 64, be);

    if (size > UINT64_MAX - addr) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }
    if (!subrange_ok(addr, size, seg->vmaddr, seg->vmsize)) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }
    if (align > 31U) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }
    if (!is_zerofill_section(flags) && size > 0ULL) {
        if (!range_ok((uint64_t)offset, size, slice_len) ||
            !subrange_ok((uint64_t)offset, size, seg->fileoff, seg->filesize)) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
    }
    if (nreloc > 0U) {
        uint64_t reloc_bytes = (uint64_t)nreloc * KIRA_MACHO_RELOC_ENTRY_SIZE;
        if (!range_ok((uint64_t)reloff, reloc_bytes, slice_len)) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
    }
    return KIRA_MACHO_OK;
}

/*
 * Contract: validate_seg64_sections
 *   requires:   cmd_ptr points to >= cmdsize readable bytes, seg != NULL.
 *   ensures:    returns KIRA_MACHO_OK iff cmdsize matches 72 + nsects*80 and every
 *               section_64 entry passes validate_one_section64.
 *   terminates: bounded by seg->nsects.
 *   effects:    none (pure validation)
 */
static int validate_seg64_sections(const uint8_t *cmd_ptr,
                                   uint32_t cmdsize,
                                   const kira_macho_segment_t *seg,
                                   uint64_t slice_len,
                                   bool be) {
    uint32_t nsects = seg->nsects;
    uint64_t sects_bytes = (uint64_t)nsects * (uint64_t)KIRA_MACHO_SECT64_SIZE;
    if (!range_ok(KIRA_MACHO_SEG64_CMD_MIN_SIZE, sects_bytes, (uint64_t)cmdsize)) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }
    if ((uint64_t)KIRA_MACHO_SEG64_CMD_MIN_SIZE + sects_bytes != (uint64_t)cmdsize) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    for (uint32_t i = 0U; i < nsects; i++) {
        uint64_t sect_off = (uint64_t)KIRA_MACHO_SEG64_CMD_MIN_SIZE +
                            ((uint64_t)i * (uint64_t)KIRA_MACHO_SECT64_SIZE);
        int rc = validate_one_section64(cmd_ptr + (size_t)sect_off, seg, slice_len, be);
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }
    }
    return KIRA_MACHO_OK;
}

/*
 * Contract: is_load_dylib_cmd
 *   requires:   none
 *   ensures:    returns true iff cmd is one of the 5 LC_LOAD_*_DYLIB variants.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_load_dylib_cmd(uint32_t cmd) {
    return cmd == KIRA_MACHO_LC_LOAD_DYLIB ||
           cmd == KIRA_MACHO_LC_LOAD_WEAK_DYLIB ||
           cmd == KIRA_MACHO_LC_REEXPORT_DYLIB ||
           cmd == KIRA_MACHO_LC_LAZY_LOAD_DYLIB ||
           cmd == KIRA_MACHO_LC_LOAD_UPWARD_DYLIB;
}

/*
 * Contract: extract_lc_str
 *   requires:   cmd_buf points to >= cmdsize readable bytes, dst != NULL, dst_size > 0.
 *   ensures:    on KIRA_MACHO_OK, dst holds a non-empty NUL-terminated string
 *               within [min_offset, cmdsize).
 *   terminates: bounded by cmdsize - str_offset.
 *   effects:    writes dst[0..copy_len].
 */
static int extract_lc_str(const uint8_t *cmd_buf,
                          uint32_t cmdsize,
                          uint32_t min_offset,
                          uint32_t str_offset,
                          char *dst,
                          size_t dst_size) {
    if (!cmd_buf || !dst || dst_size == 0U) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (str_offset < min_offset || str_offset >= cmdsize) {
        return KIRA_MACHO_ERR_DYLIB_STR;
    }

    uint32_t max_scan = cmdsize - str_offset;
    const uint8_t *str_ptr = cmd_buf + str_offset;
    uint32_t nul_pos = max_scan;
    for (uint32_t i = 0U; i < max_scan; i++) {
        if (str_ptr[i] == 0U) {
            nul_pos = i;
            break;
        }
    }
    if (nul_pos == max_scan || nul_pos == 0U) {
        return KIRA_MACHO_ERR_DYLIB_STR;
    }

    size_t copy_len = (size_t)nul_pos;
    if (copy_len >= dst_size) {
        copy_len = dst_size - 1U;
    }
    memcpy(dst, str_ptr, copy_len);
    dst[copy_len] = '\0';
    return KIRA_MACHO_OK;
}

/*
 * Contract: validate_dylinker_path
 *   requires:   path != NULL and NUL-terminated.
 *   ensures:    returns true iff path is an absolute printable ASCII path free
 *               of backslashes, empty segments ("//" or trailing "/"), "." and
 *               ".." traversal segments.
 *   terminates: bounded by strlen(path) < KIRA_MACHO_MAX_PATH.
 *   effects:    none (pure)
 */
static bool validate_dylinker_path(const char *path) {
    if (!path || path[0] != '/' || path[1] == '\0') {
        return false;
    }
    size_t comp_start = 1U;
    size_t i = 1U;
    for (;; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c != '\0') {
            if (c < 0x20U || c > 0x7EU || c == '\\') {
                return false;
            }
        }
        if (c == '/' || c == '\0') {
            size_t comp_len = i - comp_start;
            if (comp_len == 0U) {
                return false;
            }
            if ((comp_len == 1U && path[comp_start] == '.') ||
                (comp_len == 2U && path[comp_start] == '.' && path[comp_start + 1U] == '.')) {
                return false;
            }
            if (c == '\0') {
                break;
            }
            comp_start = i + 1U;
        }
    }
    return true;
}

/*
 * Contract: parse_macho_header64
 *   requires:   hdr != NULL (>= 32 bytes), out != NULL, out_be != NULL,
 *               slice_len >= KIRA_MACHO_HEADER64_SIZE.
 *   ensures:    on KIRA_MACHO_OK, validates 64-bit magic, filetype, ncmds,
 *               sizeofcmds bounds, and populates header fields in *out.
 *   terminates: O(1)
 *   effects:    writes *out and *out_be.
 */
static int parse_macho_header64(const uint8_t hdr[KIRA_MACHO_HEADER64_SIZE],
                                uint64_t slice_len,
                                kira_macho_slice_t *out,
                                bool *out_be) {
    if (!hdr || !out || !out_be) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (slice_len < KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    uint32_t le_magic = read_le32(hdr);
    uint32_t be_magic = read_be32(hdr);
    bool be = false;

    if (le_magic == KIRA_MACHO_MAGIC_64) {
        be = false;
    } else if (be_magic == KIRA_MACHO_MAGIC_64) {
        be = true;
    } else {
        return KIRA_MACHO_ERR_MAGIC;
    }

    out->slice_offset  = 0ULL;
    out->slice_size    = slice_len;
    out->magic         = KIRA_MACHO_MAGIC_64;
    out->is_big_endian = be;
    out->cputype       = read_u32(hdr + 4, be);
    out->cpusubtype    = read_u32(hdr + 8, be);
    out->filetype      = read_u32(hdr + 12, be);
    out->ncmds         = read_u32(hdr + 16, be);
    out->sizeofcmds    = read_u32(hdr + 20, be);
    out->flags         = read_u32(hdr + 24, be);
    out->reserved      = read_u32(hdr + 28, be);

    if (out->cputype == 0U ||
        out->filetype == 0U ||
        out->filetype > KIRA_MACHO_MH_KEXT_BUNDLE) {
        return KIRA_MACHO_ERR_HEADER;
    }
    if (out->ncmds > KIRA_MACHO_MAX_LOAD_CMDS) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }
    if (!range_ok(KIRA_MACHO_HEADER64_SIZE, out->sizeofcmds, slice_len)) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }
    if (out->ncmds == 0U && out->sizeofcmds != 0U) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }
    if ((out->sizeofcmds & 7U) != 0U) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }
    if ((uint64_t)out->ncmds * (uint64_t)KIRA_MACHO_LC_HEADER_SIZE > (uint64_t)out->sizeofcmds) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }

    out->is_pie            = (out->flags & KIRA_MACHO_MH_PIE) != 0U;
    out->allows_stack_exec = (out->flags & KIRA_MACHO_MH_ALLOW_STACK_EXECUTION) != 0U;
    out->no_heap_exec      = (out->flags & KIRA_MACHO_MH_NO_HEAP_EXECUTION) != 0U;
    *out_be = be;
    return KIRA_MACHO_OK;
}

/*
 * Contract: parse_unixthread_cmd
 *   requires:   cmd_ptr points to >= cmdsize readable bytes, out != NULL.
 *   ensures:    on KIRA_MACHO_OK, validates LC_UNIXTHREAD flavor/count bounds,
 *               mutual exclusion with LC_MAIN, and extracts aligned entry PC.
 *   terminates: O(1)
 *   effects:    updates out->has_unixthread, unixthread_flavor, unixthread_pc.
 */
static int parse_unixthread_cmd(const uint8_t *cmd_ptr,
                                uint32_t cmdsize,
                                bool be,
                                kira_macho_slice_t *out) {
    if (out->has_unixthread || out->has_main || cmdsize < KIRA_MACHO_UNIXTHREAD_MIN_SIZE) {
        return KIRA_MACHO_ERR_LC_INVALID;
    }
    uint32_t flavor = read_u32(cmd_ptr + 8, be);
    uint32_t count  = read_u32(cmd_ptr + 12, be);
    if (count == 0U || count > (UINT32_MAX - KIRA_MACHO_UNIXTHREAD_MIN_SIZE) / 4U) {
        return KIRA_MACHO_ERR_LC_INVALID;
    }
    uint64_t state_bytes = (uint64_t)count * 4ULL;
    uint64_t min_cmdsize = (uint64_t)KIRA_MACHO_UNIXTHREAD_MIN_SIZE + state_bytes;
    if (min_cmdsize > (uint64_t)cmdsize || ((uint64_t)cmdsize - min_cmdsize) >= 8ULL) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }

    uint64_t pc = 0ULL;
    if (out->cputype == KIRA_MACHO_CPU_TYPE_X86_64) {
        if (flavor != KIRA_MACHO_X86_THREAD_STATE64 ||
            count != KIRA_MACHO_X86_THREAD_STATE64_COUNT) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        pc = read_u64(cmd_ptr + KIRA_MACHO_UNIXTHREAD_MIN_SIZE + KIRA_MACHO_X86_64_RIP_OFF, be);
    } else if (out->cputype == KIRA_MACHO_CPU_TYPE_ARM64 ||
               out->cputype == KIRA_MACHO_CPU_TYPE_ARM64_32) {
        if (flavor != KIRA_MACHO_ARM_THREAD_STATE64 ||
            count != KIRA_MACHO_ARM_THREAD_STATE64_COUNT) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        pc = read_u64(cmd_ptr + KIRA_MACHO_UNIXTHREAD_MIN_SIZE + KIRA_MACHO_ARM64_PC_OFF, be);
        if ((pc & 3ULL) != 0ULL) {
            return KIRA_MACHO_ERR_MAIN_BOUNDS;
        }
    } else {
        return KIRA_MACHO_ERR_LC_INVALID;
    }

    out->has_unixthread    = true;
    out->unixthread_flavor = flavor;
    out->unixthread_pc     = pc;
    return KIRA_MACHO_OK;
}

/*
 * Contract: apply_load_command_common
 *   requires:   cmd_ptr points to >= cmdsize readable bytes, out != NULL.
 *   ensures:    validates non-segment load commands (dylib, LC_MAIN, LC_UNIXTHREAD,
 *               LC_UUID, LC_RPATH, LC_LOAD_DYLINKER, LC_CODE_SIGNATURE,
 *               LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_ENCRYPTION_INFO*)
 *               with strict bounds and alignment checks.
 *   terminates: bounded by cmdsize.
 *   effects:    updates corresponding fields in *out.
 */
static int apply_load_command_common(const uint8_t *cmd_ptr,
                                     uint32_t cmd,
                                     uint32_t cmdsize,
                                     uint64_t cmd_end,
                                     uint64_t slice_len,
                                     bool be,
                                     kira_macho_slice_t *out) {
    if (is_load_dylib_cmd(cmd) || cmd == KIRA_MACHO_LC_ID_DYLIB) {
        if (cmdsize < KIRA_MACHO_DYLIB_CMD_MIN_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t name_off = read_u32(cmd_ptr + 8, be);
        kira_macho_dylib_t entry;
        memset(&entry, 0, sizeof(entry));
        entry.cmd             = cmd;
        entry.timestamp       = read_u32(cmd_ptr + 12, be);
        entry.current_version = read_u32(cmd_ptr + 16, be);
        entry.compat_version  = read_u32(cmd_ptr + 20, be);

        if (name_off >= KIRA_MACHO_DYLIB_CMD_MIN_SIZE && name_off < cmdsize &&
            (cmdsize - name_off) >= KIRA_MACHO_MAX_PATH &&
            memchr(cmd_ptr + name_off, '\0', KIRA_MACHO_MAX_PATH) == NULL) {
            return KIRA_MACHO_ERR_DYLIB_STR;
        }
        int rc = extract_lc_str(cmd_ptr, cmdsize, KIRA_MACHO_DYLIB_CMD_MIN_SIZE,
                                name_off, entry.path, sizeof(entry.path));
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }

        if (cmd == KIRA_MACHO_LC_ID_DYLIB) {
            out->has_id_dylib = true;
            out->id_dylib = entry;
        } else {
            out->total_dylib_count++;
            if (out->dylib_count < KIRA_MACHO_MAX_DYLIBS) {
                out->dylibs[out->dylib_count++] = entry;
            }
        }
    } else if (cmd == KIRA_MACHO_LC_MAIN) {
        if (out->has_main || out->has_unixthread || cmdsize != KIRA_MACHO_MAIN_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint64_t entryoff  = read_u64(cmd_ptr + 8, be);
        uint64_t stacksize = read_u64(cmd_ptr + 16, be);
        if (entryoff < cmd_end || entryoff >= slice_len) {
            return KIRA_MACHO_ERR_MAIN_BOUNDS;
        }
        if ((out->cputype == KIRA_MACHO_CPU_TYPE_ARM64 ||
             out->cputype == KIRA_MACHO_CPU_TYPE_ARM64_32 ||
             out->cputype == KIRA_MACHO_CPU_TYPE_POWERPC64) &&
            (entryoff & 3ULL) != 0ULL) {
            return KIRA_MACHO_ERR_MAIN_BOUNDS;
        }
        if (stacksize != 0ULL && (stacksize & 15ULL) != 0ULL) {
            return KIRA_MACHO_ERR_MAIN_BOUNDS;
        }
        out->has_main  = true;
        out->entryoff  = entryoff;
        out->stacksize = stacksize;
    } else if (cmd == KIRA_MACHO_LC_UNIXTHREAD) {
        return parse_unixthread_cmd(cmd_ptr, cmdsize, be, out);
    } else if (cmd == KIRA_MACHO_LC_UUID) {
        if (cmdsize != KIRA_MACHO_UUID_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        memcpy(out->uuid, cmd_ptr + 8, 16U);
        out->has_uuid = true;
    } else if (cmd == KIRA_MACHO_LC_RPATH) {
        if (cmdsize < 12U) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t path_off = read_u32(cmd_ptr + 8, be);
        if (path_off >= 12U && path_off < cmdsize &&
            (cmdsize - path_off) >= KIRA_MACHO_MAX_PATH &&
            memchr(cmd_ptr + path_off, '\0', KIRA_MACHO_MAX_PATH) == NULL) {
            return KIRA_MACHO_ERR_DYLIB_STR;
        }
        char rpath_buf[KIRA_MACHO_MAX_PATH];
        int rc = extract_lc_str(cmd_ptr, cmdsize, 12U, path_off,
                                rpath_buf, sizeof(rpath_buf));
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }
        out->total_rpath_count++;
        if (out->rpath_count < KIRA_MACHO_MAX_RPATHS) {
            size_t rlen = strlen(rpath_buf);
            if (rlen >= KIRA_MACHO_MAX_PATH) {
                rlen = KIRA_MACHO_MAX_PATH - 1U;
            }
            memcpy(out->rpaths[out->rpath_count], rpath_buf, rlen);
            out->rpaths[out->rpath_count][rlen] = '\0';
            out->rpath_count++;
        }
    } else if (cmd == KIRA_MACHO_LC_LOAD_DYLINKER) {
        if (out->has_dylinker || cmdsize < 16U) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t name_off = read_u32(cmd_ptr + 8, be);
        if (name_off >= 12U && name_off < cmdsize &&
            (cmdsize - name_off) >= KIRA_MACHO_MAX_PATH &&
            memchr(cmd_ptr + name_off, '\0', KIRA_MACHO_MAX_PATH) == NULL) {
            return KIRA_MACHO_ERR_DYLIB_STR;
        }
        int rc = extract_lc_str(cmd_ptr, cmdsize, 12U, name_off,
                                out->dylinker, sizeof(out->dylinker));
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }
        if (!validate_dylinker_path(out->dylinker)) {
            memset(out->dylinker, 0, sizeof(out->dylinker));
            return KIRA_MACHO_ERR_DYLIB_STR;
        }
        out->has_dylinker = true;
    } else if (cmd == KIRA_MACHO_LC_CODE_SIGNATURE) {
        if (out->has_code_signature || cmdsize != KIRA_MACHO_LINKEDIT_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t dataoff  = read_u32(cmd_ptr + 8, be);
        uint32_t datasize = read_u32(cmd_ptr + 12, be);
        if (datasize < KIRA_MACHO_CODESIG_MIN_SIZE ||
            (dataoff & 15U) != 0U ||
            (uint64_t)dataoff < cmd_end ||
            !range_ok((uint64_t)dataoff, (uint64_t)datasize, slice_len)) {
            return KIRA_MACHO_ERR_LC_BOUNDS;
        }
        out->has_code_signature = true;
        out->codesig_offset     = dataoff;
        out->codesig_size       = datasize;
    } else if (cmd == KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS) {
        if (out->has_chained_fixups || cmdsize != KIRA_MACHO_LINKEDIT_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t dataoff  = read_u32(cmd_ptr + 8, be);
        uint32_t datasize = read_u32(cmd_ptr + 12, be);
        if (datasize < KIRA_MACHO_CHAINED_FIXUPS_MIN_SIZE ||
            (dataoff & 7U) != 0U ||
            (uint64_t)dataoff < cmd_end ||
            !range_ok((uint64_t)dataoff, (uint64_t)datasize, slice_len)) {
            return KIRA_MACHO_ERR_LC_BOUNDS;
        }
        out->has_chained_fixups  = true;
        out->chained_fixups_off  = dataoff;
        out->chained_fixups_size = datasize;
    } else if (cmd == KIRA_MACHO_LC_DYLD_EXPORTS_TRIE) {
        if (out->has_exports_trie || cmdsize != KIRA_MACHO_LINKEDIT_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t dataoff  = read_u32(cmd_ptr + 8, be);
        uint32_t datasize = read_u32(cmd_ptr + 12, be);
        if (datasize == 0U ||
            (uint64_t)dataoff < cmd_end ||
            !range_ok((uint64_t)dataoff, (uint64_t)datasize, slice_len)) {
            return KIRA_MACHO_ERR_LC_BOUNDS;
        }
        out->has_exports_trie  = true;
        out->exports_trie_off  = dataoff;
        out->exports_trie_size = datasize;
    } else if (cmd == KIRA_MACHO_LC_ENCRYPTION_INFO ||
               cmd == KIRA_MACHO_LC_ENCRYPTION_INFO_64) {
        uint32_t min_size = (cmd == KIRA_MACHO_LC_ENCRYPTION_INFO_64)
                                ? KIRA_MACHO_ENC_INFO_64_SIZE
                                : KIRA_MACHO_ENC_INFO_SIZE;
        if (cmdsize < min_size) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t cryptoff  = read_u32(cmd_ptr + 8, be);
        uint32_t cryptsize = read_u32(cmd_ptr + 12, be);
        uint32_t cryptid   = read_u32(cmd_ptr + 16, be);
        if (cryptsize > 0U &&
            ((uint64_t)cryptoff < cmd_end ||
             !range_ok((uint64_t)cryptoff, (uint64_t)cryptsize, slice_len))) {
            return KIRA_MACHO_ERR_LC_BOUNDS;
        }
        if (!out->has_encryption_info || (out->cryptid == 0U && cryptid != 0U)) {
            out->cryptoff  = cryptoff;
            out->cryptsize = cryptsize;
            out->cryptid   = cryptid;
        }
        out->has_encryption_info = true;
    } else if (cmd == KIRA_MACHO_LC_SYMTAB) {
        if (out->has_symtab || cmdsize != KIRA_MACHO_SYMTAB_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t symoff  = read_u32(cmd_ptr + 8, be);
        uint32_t nsyms   = read_u32(cmd_ptr + 12, be);
        uint32_t stroff  = read_u32(cmd_ptr + 16, be);
        uint32_t strsize = read_u32(cmd_ptr + 20, be);
        if (nsyms > 0U) {
            uint64_t sym_bytes = (uint64_t)nsyms * (uint64_t)KIRA_MACHO_NLIST64_SIZE;
            if ((uint64_t)symoff < cmd_end ||
                !range_ok((uint64_t)symoff, sym_bytes, slice_len)) {
                return KIRA_MACHO_ERR_LC_BOUNDS;
            }
        }
        if (strsize > 0U) {
            if ((uint64_t)stroff < cmd_end ||
                !range_ok((uint64_t)stroff, (uint64_t)strsize, slice_len)) {
                return KIRA_MACHO_ERR_LC_BOUNDS;
            }
        }
        out->has_symtab = true;
        out->symoff     = symoff;
        out->nsyms      = nsyms;
        out->stroff     = stroff;
        out->strsize    = strsize;
    } else if (cmd == KIRA_MACHO_LC_DYSYMTAB) {
        if (out->has_dysymtab || cmdsize != KIRA_MACHO_DYSYMTAB_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t ilocalsym      = read_u32(cmd_ptr + 8, be);
        uint32_t nlocalsym      = read_u32(cmd_ptr + 12, be);
        uint32_t iextdefsym     = read_u32(cmd_ptr + 16, be);
        uint32_t nextdefsym     = read_u32(cmd_ptr + 20, be);
        uint32_t iundefsym      = read_u32(cmd_ptr + 24, be);
        uint32_t nundefsym      = read_u32(cmd_ptr + 28, be);
        uint32_t tocoff         = read_u32(cmd_ptr + 32, be);
        uint32_t ntoc           = read_u32(cmd_ptr + 36, be);
        uint32_t modtaboff      = read_u32(cmd_ptr + 40, be);
        uint32_t nmodtab        = read_u32(cmd_ptr + 44, be);
        uint32_t extrefsymoff   = read_u32(cmd_ptr + 48, be);
        uint32_t nextrefsyms    = read_u32(cmd_ptr + 52, be);
        uint32_t indirectsymoff = read_u32(cmd_ptr + 56, be);
        uint32_t nindirectsyms  = read_u32(cmd_ptr + 60, be);
        uint32_t extreloff      = read_u32(cmd_ptr + 64, be);
        uint32_t nextrel        = read_u32(cmd_ptr + 68, be);
        uint32_t locreloff      = read_u32(cmd_ptr + 72, be);
        uint32_t nlocrel        = read_u32(cmd_ptr + 76, be);

        const struct {
            uint32_t off;
            uint32_t cnt;
            uint64_t esz;
        } tabs[6] = {
            { tocoff,         ntoc,          8ULL },
            { modtaboff,      nmodtab,       (uint64_t)KIRA_MACHO_DYNLIB_MOD64_SIZE },
            { extrefsymoff,   nextrefsyms,   4ULL },
            { indirectsymoff, nindirectsyms, 4ULL },
            { extreloff,      nextrel,       (uint64_t)KIRA_MACHO_RELOC_SIZE },
            { locreloff,      nlocrel,       (uint64_t)KIRA_MACHO_RELOC_SIZE }
        };
        for (size_t t = 0U; t < 6U; t++) {
            if (tabs[t].cnt > 0U) {
                uint64_t bytes = (uint64_t)tabs[t].cnt * tabs[t].esz;
                if ((uint64_t)tabs[t].off < cmd_end ||
                    !range_ok((uint64_t)tabs[t].off, bytes, slice_len)) {
                    return KIRA_MACHO_ERR_LC_BOUNDS;
                }
            }
        }
        out->has_dysymtab   = true;
        out->ilocalsym      = ilocalsym;
        out->nlocalsym      = nlocalsym;
        out->iextdefsym     = iextdefsym;
        out->nextdefsym     = nextdefsym;
        out->iundefsym      = iundefsym;
        out->nundefsym      = nundefsym;
        out->indirectsymoff = indirectsymoff;
        out->nindirectsyms  = nindirectsyms;
    }

    return KIRA_MACHO_OK;
}

/*
 * Contract: record_segment_in_slice
 *   requires:   seg != NULL, out != NULL.
 *   ensures:    rejects duplicate __LINKEDIT segments, updates W^X flags,
 *               __LINKEDIT metadata, and bounded segment table.
 *   terminates: O(1)
 *   effects:    writes *out.
 */
static int record_segment_in_slice(const kira_macho_segment_t *seg,
                                   kira_macho_slice_t *out) {
    if ((seg->initprot & (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) ==
        (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) {
        out->has_wx_segment = true;
    }
    if ((seg->maxprot & (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) ==
        (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) {
        out->has_wx_segment = true;
    }
    if (strcmp(seg->segname, "__PAGEZERO") == 0 &&
        (seg->filesize != 0ULL || seg->initprot != 0U)) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }
    if (strcmp(seg->segname, "__LINKEDIT") == 0) {
        if (out->has_linkedit) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        out->has_linkedit      = true;
        out->linkedit_fileoff  = seg->fileoff;
        out->linkedit_filesize = seg->filesize;
        if ((seg->initprot & (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) != 0U) {
            out->has_wx_segment = true;
        }
    }

    out->total_segment_count++;
    if (out->segment_count < KIRA_MACHO_MAX_SEGMENTS) {
        out->segments[out->segment_count++] = *seg;
    }
    return KIRA_MACHO_OK;
}

/*
 * Contract: finalize_linkedit_containment
 *   requires:   out != NULL.
 *   ensures:    validates LC_DYSYMTAB indices against LC_SYMTAB nsyms and returns
 *               KIRA_MACHO_OK iff all __LINKEDIT blobs (code signature, chained
 *               fixups, exports trie, symtab, strtab, indirectsyms) are contained
 *               inside __LINKEDIT and pairwise non-overlapping.
 *   terminates: O(1) (at most 6 blobs checked pairwise)
 *   effects:    updates out->linkedit_contained.
 */
static int finalize_linkedit_containment(kira_macho_slice_t *out) {
    if (out->has_dysymtab) {
        bool has_sym_ranges = (out->nlocalsym > 0U || out->ilocalsym > 0U ||
                               out->nextdefsym > 0U || out->iextdefsym > 0U ||
                               out->nundefsym > 0U || out->iundefsym > 0U);
        if (has_sym_ranges) {
            if (!out->has_symtab) {
                out->linkedit_contained = false;
                return KIRA_MACHO_ERR_LC_BOUNDS;
            }
            if (out->ilocalsym > out->nsyms ||
                out->nlocalsym > (out->nsyms - out->ilocalsym) ||
                out->iextdefsym > out->nsyms ||
                out->nextdefsym > (out->nsyms - out->iextdefsym) ||
                out->iundefsym > out->nsyms ||
                out->nundefsym > (out->nsyms - out->iundefsym)) {
                out->linkedit_contained = false;
                return KIRA_MACHO_ERR_LC_BOUNDS;
            }
        }
    }

    if (out->has_symtab && out->nsyms > 0U && out->strsize > 0U) {
        uint64_t sym_bytes = (uint64_t)out->nsyms * (uint64_t)KIRA_MACHO_NLIST64_SIZE;
        if (ranges_overlap((uint64_t)out->symoff, sym_bytes,
                           (uint64_t)out->stroff, (uint64_t)out->strsize)) {
            out->linkedit_contained = false;
            return KIRA_MACHO_ERR_LINKEDIT;
        }
    }

    bool needs_linkedit = out->has_code_signature ||
                          out->has_chained_fixups ||
                          out->has_exports_trie;
    if (!needs_linkedit && !out->has_linkedit) {
        out->linkedit_contained = true;
        return KIRA_MACHO_OK;
    }
    if (!out->has_linkedit) {
        out->linkedit_contained = false;
        return KIRA_MACHO_ERR_LINKEDIT;
    }
    if (!range_ok(out->linkedit_fileoff, out->linkedit_filesize, out->slice_size)) {
        out->linkedit_contained = false;
        return KIRA_MACHO_ERR_LINKEDIT;
    }

    struct {
        uint64_t off;
        uint64_t sz;
    } blobs[6];
    size_t nblobs = 0U;

    if (out->has_code_signature) {
        blobs[nblobs].off = (uint64_t)out->codesig_offset;
        blobs[nblobs].sz  = (uint64_t)out->codesig_size;
        nblobs++;
    }
    if (out->has_chained_fixups) {
        blobs[nblobs].off = (uint64_t)out->chained_fixups_off;
        blobs[nblobs].sz  = (uint64_t)out->chained_fixups_size;
        nblobs++;
    }
    if (out->has_exports_trie) {
        blobs[nblobs].off = (uint64_t)out->exports_trie_off;
        blobs[nblobs].sz  = (uint64_t)out->exports_trie_size;
        nblobs++;
    }
    if (out->has_symtab && out->nsyms > 0U) {
        blobs[nblobs].off = (uint64_t)out->symoff;
        blobs[nblobs].sz  = (uint64_t)out->nsyms * (uint64_t)KIRA_MACHO_NLIST64_SIZE;
        nblobs++;
    }
    if (out->has_symtab && out->strsize > 0U) {
        blobs[nblobs].off = (uint64_t)out->stroff;
        blobs[nblobs].sz  = (uint64_t)out->strsize;
        nblobs++;
    }
    if (out->has_dysymtab && out->nindirectsyms > 0U) {
        blobs[nblobs].off = (uint64_t)out->indirectsymoff;
        blobs[nblobs].sz  = (uint64_t)out->nindirectsyms * 4ULL;
        nblobs++;
    }

    for (size_t i = 0U; i < nblobs; i++) {
        if (!subrange_ok(blobs[i].off, blobs[i].sz,
                         out->linkedit_fileoff, out->linkedit_filesize)) {
            out->linkedit_contained = false;
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        for (size_t j = i + 1U; j < nblobs; j++) {
            if (ranges_overlap(blobs[i].off, blobs[i].sz, blobs[j].off, blobs[j].sz)) {
                out->linkedit_contained = false;
                return KIRA_MACHO_ERR_LINKEDIT;
            }
        }
    }

    out->linkedit_contained = true;
    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_detect_format
 *   requires:   buf != NULL when len > 0.
 *   ensures:    returns detected Mach-O or FAT magic format, or KIRA_MACHO_FMT_UNKNOWN.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
kira_macho_format_t kira_macho_detect_format(const uint8_t *buf, size_t len) {
    if (!buf || len < 4U) {
        return KIRA_MACHO_FMT_UNKNOWN;
    }
    uint32_t le_magic = read_le32(buf);
    uint32_t be_magic = read_be32(buf);

    if (le_magic == KIRA_MACHO_MAGIC_64 || be_magic == KIRA_MACHO_MAGIC_64) {
        return KIRA_MACHO_FMT_THIN64;
    }
    if (be_magic == KIRA_MACHO_FAT_MAGIC) {
        return KIRA_MACHO_FMT_FAT32;
    }
    if (be_magic == KIRA_MACHO_FAT_MAGIC_64) {
        return KIRA_MACHO_FMT_FAT64;
    }
    return KIRA_MACHO_FMT_UNKNOWN;
}

/*
 * Contract: kira_macho_parse_slice
 *   requires:   buf != NULL, out != NULL, len <= SIZE_MAX (no 4 MiB cap).
 *   ensures:    zero heap allocation and < 64 KiB stack frame. Validates
 *               MH_MAGIC_64, 8-byte aligned load commands within len,
 *               subtraction-safe segment/section VM and file bounds, W^X flags,
 *               and __LINKEDIT containment/non-overlap; populates *out on
 *               KIRA_MACHO_OK and zeroes *out on any error.
 *   terminates: O(ncmds + sum(nsects)) bounded by KIRA_MACHO_MAX_LOAD_CMDS.
 *   effects:    writes *out only; never mutates buf.
 */
int kira_macho_parse_slice(const uint8_t *buf, size_t len, kira_macho_slice_t *out) {
    if (!buf || !out) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (len < KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    bool be = false;
    int err = parse_macho_header64(buf, (uint64_t)len, out, &be);
    if (err != KIRA_MACHO_OK) {
        goto fail;
    }

    uint64_t pos = KIRA_MACHO_HEADER64_SIZE;
    uint64_t cmd_end = (uint64_t)KIRA_MACHO_HEADER64_SIZE + (uint64_t)out->sizeofcmds;

    for (uint32_t i = 0U; i < out->ncmds; i++) {
        if (pos > cmd_end || (cmd_end - pos) < KIRA_MACHO_LC_HEADER_SIZE) {
            err = KIRA_MACHO_ERR_LC_BOUNDS;
            goto fail;
        }

        const uint8_t *cmd_ptr = buf + (size_t)pos;
        uint32_t cmd     = read_u32(cmd_ptr, be);
        uint32_t cmdsize = read_u32(cmd_ptr + 4, be);

        if (cmd == 0U || cmdsize < KIRA_MACHO_LC_HEADER_SIZE) {
            err = KIRA_MACHO_ERR_LC_INVALID;
            goto fail;
        }
        if (!range_ok(pos, (uint64_t)cmdsize, cmd_end) ||
            !range_ok(pos, (uint64_t)cmdsize, (uint64_t)len)) {
            err = KIRA_MACHO_ERR_LC_BOUNDS;
            goto fail;
        }
        if ((cmdsize & 7U) != 0U) {
            err = KIRA_MACHO_ERR_LC_INVALID;
            goto fail;
        }

        if (cmd == KIRA_MACHO_LC_SEGMENT_64) {
            if (cmdsize < KIRA_MACHO_SEG64_CMD_MIN_SIZE) {
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            kira_macho_segment_t seg;
            memset(&seg, 0, sizeof(seg));
            copy_macho_name16(seg.segname, cmd_ptr + 8);
            seg.vmaddr   = read_u64(cmd_ptr + 24, be);
            seg.vmsize   = read_u64(cmd_ptr + 32, be);
            seg.fileoff  = read_u64(cmd_ptr + 40, be);
            seg.filesize = read_u64(cmd_ptr + 48, be);
            seg.maxprot  = read_u32(cmd_ptr + 56, be);
            seg.initprot = read_u32(cmd_ptr + 60, be);
            seg.nsects   = read_u32(cmd_ptr + 64, be);
            seg.flags    = read_u32(cmd_ptr + 68, be);

            if (seg.vmsize > UINT64_MAX - seg.vmaddr ||
                seg.filesize > seg.vmsize ||
                (seg.initprot & ~seg.maxprot) != 0U ||
                !range_ok(seg.fileoff, seg.filesize, (uint64_t)len)) {
                err = KIRA_MACHO_ERR_SEG_BOUNDS;
                goto fail;
            }
            err = validate_seg64_sections(cmd_ptr, cmdsize, &seg, (uint64_t)len, be);
            if (err != KIRA_MACHO_OK) {
                goto fail;
            }
            err = record_segment_in_slice(&seg, out);
            if (err != KIRA_MACHO_OK) {
                goto fail;
            }
        } else {
            err = apply_load_command_common(cmd_ptr, cmd, cmdsize, cmd_end,
                                            (uint64_t)len, be, out);
            if (err != KIRA_MACHO_OK) {
                goto fail;
            }
        }

        pos += (uint64_t)cmdsize;
    }

    if (pos != cmd_end) {
        err = KIRA_MACHO_ERR_LC_BOUNDS;
        goto fail;
    }

    err = finalize_linkedit_containment(out);
    if (err != KIRA_MACHO_OK) {
        goto fail;
    }
    return KIRA_MACHO_OK;

fail:
    memset(out, 0, sizeof(*out));
    return err;
}

/*
 * Contract: kira_macho_parse_slice_fd
 *   requires:   fd >= 0, slice_offset + slice_size <= INT64_MAX (no overflow), out != NULL.
 *   ensures:    reads and validates Mach-O slice at slice_offset from fd; populates *out on OK.
 *   terminates: O(ncmds) bounded by KIRA_MACHO_MAX_LOAD_CMDS.
 *   effects:    pread() on fd, writes *out.
 */
int kira_macho_parse_slice_fd(int fd, uint64_t slice_offset, uint64_t slice_size, kira_macho_slice_t *out) {
    uint8_t hdr[KIRA_MACHO_HEADER64_SIZE];
    uint8_t win[KIRA_MACHO_STREAM_BUF_SIZE]; /* 16 KiB pread streaming window */
    bool be = false;
    int err;

    if (fd < 0 || !out) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (!range_ok(slice_offset, slice_size, (uint64_t)INT64_MAX)) {
        return KIRA_MACHO_ERR_IO;
    }
    if (slice_size < KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    err = pread_exact(fd, hdr, KIRA_MACHO_HEADER64_SIZE, slice_offset);
    if (err != KIRA_MACHO_OK) {
        goto fail;
    }

    err = parse_macho_header64(hdr, slice_size, out, &be);
    if (err != KIRA_MACHO_OK) {
        goto fail;
    }
    out->slice_offset = slice_offset;
    out->slice_size   = slice_size;

    uint64_t pos = KIRA_MACHO_HEADER64_SIZE;
    uint64_t cmd_end = (uint64_t)KIRA_MACHO_HEADER64_SIZE + (uint64_t)out->sizeofcmds;
    uint64_t win_off = 0ULL;
    size_t   win_len = 0U;

    for (uint32_t i = 0U; i < out->ncmds; i++) {
        if (pos > cmd_end || (cmd_end - pos) < KIRA_MACHO_LC_HEADER_SIZE) {
            err = KIRA_MACHO_ERR_LC_BOUNDS;
            goto fail;
        }

        if (pos < win_off ||
            (uint64_t)win_len < (uint64_t)KIRA_MACHO_LC_HEADER_SIZE ||
            (pos - win_off) > (uint64_t)win_len - (uint64_t)KIRA_MACHO_LC_HEADER_SIZE) {
            uint64_t rem = cmd_end - pos;
            size_t to_read = (rem > sizeof(win)) ? sizeof(win) : (size_t)rem;
            err = pread_exact(fd, win, to_read, slice_offset + pos);
            if (err != KIRA_MACHO_OK) {
                goto fail;
            }
            win_off = pos;
            win_len = to_read;
        }

        const uint8_t *lc_hdr = win + (size_t)(pos - win_off);
        uint32_t cmd     = read_u32(lc_hdr, be);
        uint32_t cmdsize = read_u32(lc_hdr + 4, be);

        if (cmd == 0U || cmdsize < KIRA_MACHO_LC_HEADER_SIZE) {
            err = KIRA_MACHO_ERR_LC_INVALID;
            goto fail;
        }
        if (!range_ok(pos, (uint64_t)cmdsize, cmd_end) ||
            !range_ok(pos, (uint64_t)cmdsize, slice_size)) {
            err = KIRA_MACHO_ERR_LC_BOUNDS;
            goto fail;
        }
        if ((cmdsize & 7U) != 0U) {
            err = KIRA_MACHO_ERR_LC_INVALID;
            goto fail;
        }

        if ((uint64_t)cmdsize <= sizeof(win)) {
            if (pos < win_off ||
                (uint64_t)win_len < (uint64_t)cmdsize ||
                (pos - win_off) > (uint64_t)win_len - (uint64_t)cmdsize) {
                uint64_t rem = cmd_end - pos;
                size_t to_read = (rem > sizeof(win)) ? sizeof(win) : (size_t)rem;
                err = pread_exact(fd, win, to_read, slice_offset + pos);
                if (err != KIRA_MACHO_OK) {
                    goto fail;
                }
                win_off = pos;
                win_len = to_read;
            }
            const uint8_t *cmd_ptr = win + (size_t)(pos - win_off);

            if (cmd == KIRA_MACHO_LC_SEGMENT_64) {
                if (cmdsize < KIRA_MACHO_SEG64_CMD_MIN_SIZE) {
                    err = KIRA_MACHO_ERR_LC_INVALID;
                    goto fail;
                }
                kira_macho_segment_t seg;
                memset(&seg, 0, sizeof(seg));
                copy_macho_name16(seg.segname, cmd_ptr + 8);
                seg.vmaddr   = read_u64(cmd_ptr + 24, be);
                seg.vmsize   = read_u64(cmd_ptr + 32, be);
                seg.fileoff  = read_u64(cmd_ptr + 40, be);
                seg.filesize = read_u64(cmd_ptr + 48, be);
                seg.maxprot  = read_u32(cmd_ptr + 56, be);
                seg.initprot = read_u32(cmd_ptr + 60, be);
                seg.nsects   = read_u32(cmd_ptr + 64, be);
                seg.flags    = read_u32(cmd_ptr + 68, be);

                if (seg.vmsize > UINT64_MAX - seg.vmaddr ||
                    seg.filesize > seg.vmsize ||
                    (seg.initprot & ~seg.maxprot) != 0U ||
                    !range_ok(seg.fileoff, seg.filesize, slice_size)) {
                    err = KIRA_MACHO_ERR_SEG_BOUNDS;
                    goto fail;
                }
                err = validate_seg64_sections(cmd_ptr, cmdsize, &seg, slice_size, be);
                if (err != KIRA_MACHO_OK) {
                    goto fail;
                }
                err = record_segment_in_slice(&seg, out);
                if (err != KIRA_MACHO_OK) {
                    goto fail;
                }
            } else {
                err = apply_load_command_common(cmd_ptr, cmd, cmdsize, cmd_end,
                                                slice_size, be, out);
                if (err != KIRA_MACHO_OK) {
                    goto fail;
                }
            }
        } else if (cmd == KIRA_MACHO_LC_SEGMENT_64) {
            /* Stream large LC_SEGMENT_64 (> 16 KiB) in bounded section batches */
            uint8_t seg_hdr[KIRA_MACHO_SEG64_CMD_MIN_SIZE];
            err = pread_exact(fd, seg_hdr, sizeof(seg_hdr), slice_offset + pos);
            if (err != KIRA_MACHO_OK) {
                goto fail;
            }
            kira_macho_segment_t seg;
            memset(&seg, 0, sizeof(seg));
            copy_macho_name16(seg.segname, seg_hdr + 8);
            seg.vmaddr   = read_u64(seg_hdr + 24, be);
            seg.vmsize   = read_u64(seg_hdr + 32, be);
            seg.fileoff  = read_u64(seg_hdr + 40, be);
            seg.filesize = read_u64(seg_hdr + 48, be);
            seg.maxprot  = read_u32(seg_hdr + 56, be);
            seg.initprot = read_u32(seg_hdr + 60, be);
            seg.nsects   = read_u32(seg_hdr + 64, be);
            seg.flags    = read_u32(seg_hdr + 68, be);

            uint64_t sects_bytes = (uint64_t)seg.nsects * (uint64_t)KIRA_MACHO_SECT64_SIZE;
            if (seg.vmsize > UINT64_MAX - seg.vmaddr ||
                seg.filesize > seg.vmsize ||
                (seg.initprot & ~seg.maxprot) != 0U ||
                !range_ok(seg.fileoff, seg.filesize, slice_size) ||
                !range_ok(KIRA_MACHO_SEG64_CMD_MIN_SIZE, sects_bytes, (uint64_t)cmdsize) ||
                (uint64_t)KIRA_MACHO_SEG64_CMD_MIN_SIZE + sects_bytes != (uint64_t)cmdsize) {
                err = KIRA_MACHO_ERR_SEG_BOUNDS;
                goto fail;
            }

            uint32_t done_sects = 0U;
            uint32_t per_batch = (uint32_t)(sizeof(win) / KIRA_MACHO_SECT64_SIZE);
            while (done_sects < seg.nsects) {
                uint32_t batch = seg.nsects - done_sects;
                if (batch > per_batch) {
                    batch = per_batch;
                }
                uint64_t sect_off = slice_offset + pos + KIRA_MACHO_SEG64_CMD_MIN_SIZE +
                                    ((uint64_t)done_sects * (uint64_t)KIRA_MACHO_SECT64_SIZE);
                err = pread_exact(fd, win, (size_t)batch * KIRA_MACHO_SECT64_SIZE, sect_off);
                if (err != KIRA_MACHO_OK) {
                    goto fail;
                }
                for (uint32_t s = 0U; s < batch; s++) {
                    err = validate_one_section64(win + ((size_t)s * KIRA_MACHO_SECT64_SIZE),
                                                 &seg, slice_size, be);
                    if (err != KIRA_MACHO_OK) {
                        goto fail;
                    }
                }
                done_sects += batch;
            }
            win_off = 0ULL;
            win_len = 0U;
            err = record_segment_in_slice(&seg, out);
            if (err != KIRA_MACHO_OK) {
                goto fail;
            }
        } else if (cmd == KIRA_MACHO_LC_MAIN ||
                   cmd == KIRA_MACHO_LC_UNIXTHREAD ||
                   cmd == KIRA_MACHO_LC_UUID ||
                   cmd == KIRA_MACHO_LC_CODE_SIGNATURE ||
                   cmd == KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS ||
                   cmd == KIRA_MACHO_LC_DYLD_EXPORTS_TRIE ||
                   cmd == KIRA_MACHO_LC_ENCRYPTION_INFO ||
                   cmd == KIRA_MACHO_LC_ENCRYPTION_INFO_64 ||
                   cmd == KIRA_MACHO_LC_SYMTAB ||
                   cmd == KIRA_MACHO_LC_DYSYMTAB) {
            /* Fixed/bounded metadata load commands must never exceed the 16 KiB window */
            err = KIRA_MACHO_ERR_LC_BOUNDS;
            goto fail;
        } else if (is_load_dylib_cmd(cmd) ||
                   cmd == KIRA_MACHO_LC_ID_DYLIB ||
                   cmd == KIRA_MACHO_LC_RPATH ||
                   cmd == KIRA_MACHO_LC_LOAD_DYLINKER) {
            /* Back large (> 16 KiB) variable-string load commands with tiered mTHP allocation */
            kira_huge_buf_t cmd_buf;
            kira_huge_alloc_meta_t cmd_meta;
            memset(&cmd_buf, 0, sizeof(cmd_buf));
            memset(&cmd_meta, 0, sizeof(cmd_meta));
            kira_huge_tier_t cmd_tier = kira_huge_select_tier((size_t)cmdsize);
            if (!kira_huge_alloc_tier_policy((size_t)cmdsize, cmd_tier, false,
                                             KIRA_HUGE_FORK_STRICT, &cmd_buf, &cmd_meta) ||
                !kira_huge_truss_buf_valid(&cmd_buf, (size_t)cmdsize) ||
                (cmd_buf.mapped_len > 0U && (!cmd_meta.dontfork_ok || !cmd_meta.trim_verified))) {
                kira_huge_free(&cmd_buf);
                err = KIRA_MACHO_ERR_IO;
                goto fail;
            }
            err = pread_exact(fd, (uint8_t *)cmd_buf.ptr, (size_t)cmdsize, slice_offset + pos);
            if (err != KIRA_MACHO_OK) {
                kira_huge_free(&cmd_buf);
                goto fail;
            }
            err = apply_load_command_common((const uint8_t *)cmd_buf.ptr,
                                            cmd, cmdsize, cmd_end,
                                            slice_size, be, out);
            kira_huge_free(&cmd_buf);
            if (err != KIRA_MACHO_OK) {
                goto fail;
            }
        } else {
            /* Unhandled load command > 16 KiB: bounds and 8-byte alignment already verified */
        }

        pos += (uint64_t)cmdsize;
    }

    if (pos != cmd_end) {
        err = KIRA_MACHO_ERR_LC_BOUNDS;
        goto fail;
    }

    err = finalize_linkedit_containment(out);
    if (err != KIRA_MACHO_OK) {
        goto fail;
    }
    return KIRA_MACHO_OK;

fail:
    memset(out, 0, sizeof(*out));
    return err;
}

/*
 * Contract: validate_fat_descs
 *   requires:   table_buf != NULL, nfat_arch <= KIRA_MACHO_MAX_FAT_ARCHS, descs != NULL.
 *   ensures:    on KIRA_MACHO_OK, validates alignment, file bounds, non-overlap,
 *               and unique (cputype, cpusubtype) across Fat architecture descriptors.
 *   terminates: bounded by nfat_arch^2 <= 64 iterations.
 *   effects:    writes descs[0..nfat_arch-1].
 */
static int validate_fat_descs(const uint8_t *table_buf,
                              uint32_t nfat_arch,
                              bool is_fat64,
                              uint64_t total_len,
                              kira_macho_fat_arch_t descs[KIRA_MACHO_MAX_FAT_ARCHS]) {
    uint64_t entry_size = is_fat64 ? KIRA_MACHO_FAT_ARCH64_SIZE : KIRA_MACHO_FAT_ARCH_SIZE;
    uint64_t table_bytes = (uint64_t)nfat_arch * entry_size;
    uint64_t header_end = (uint64_t)KIRA_MACHO_FAT_HEADER_SIZE + table_bytes;

    for (uint32_t i = 0U; i < nfat_arch; i++) {
        const uint8_t *ep = table_buf + ((size_t)i * (size_t)entry_size);
        descs[i].cputype    = read_be32(ep + 0);
        descs[i].cpusubtype = read_be32(ep + 4);
        if (is_fat64) {
            descs[i].slice_offset = read_be64(ep + 8);
            descs[i].slice_size   = read_be64(ep + 16);
            descs[i].align        = read_be32(ep + 24);
        } else {
            descs[i].slice_offset = (uint64_t)read_be32(ep + 8);
            descs[i].slice_size   = (uint64_t)read_be32(ep + 12);
            descs[i].align        = read_be32(ep + 16);
        }
        descs[i].filetype = 0U;

        if (descs[i].cputype == 0U || descs[i].align > 31U) {
            return KIRA_MACHO_ERR_FAT_BOUNDS;
        }
        uint64_t align_bytes = 1ULL << descs[i].align;
        if ((descs[i].slice_offset & (align_bytes - 1ULL)) != 0ULL) {
            return KIRA_MACHO_ERR_FAT_BOUNDS;
        }
        if (descs[i].slice_offset < header_end ||
            descs[i].slice_size < KIRA_MACHO_HEADER64_SIZE ||
            !range_ok(descs[i].slice_offset, descs[i].slice_size, total_len)) {
            return KIRA_MACHO_ERR_FAT_BOUNDS;
        }
    }

    for (uint32_t i = 0U; i < nfat_arch; i++) {
        uint64_t start_i = descs[i].slice_offset;
        uint64_t end_i   = descs[i].slice_offset + descs[i].slice_size;
        uint32_t sub_i   = descs[i].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        for (uint32_t j = i + 1U; j < nfat_arch; j++) {
            uint64_t start_j = descs[j].slice_offset;
            uint64_t end_j   = descs[j].slice_offset + descs[j].slice_size;
            if (start_i < end_j && start_j < end_i) {
                return KIRA_MACHO_ERR_FAT_OVERLAP;
            }
            uint32_t sub_j = descs[j].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
            if (descs[i].cputype == descs[j].cputype && sub_i == sub_j) {
                return KIRA_MACHO_ERR_FAT_MISMATCH;
            }
        }
    }

    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_parse_fat_index
 *   requires:   buf != NULL, out_idx != NULL.
 *   ensures:    parses FAT/FAT64 header and slice descriptors with overlap checks into *out_idx.
 *   terminates: O(nfat_arch^2) bounded by KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    writes *out_idx.
 */
int kira_macho_parse_fat_index(const uint8_t *buf, size_t len, kira_macho_fat_index_t *out_idx) {
    if (!buf || !out_idx) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out_idx, 0, sizeof(*out_idx));

    if (len < 4U) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    kira_macho_format_t fmt = kira_macho_detect_format(buf, len);
    if (fmt == KIRA_MACHO_FMT_THIN64) {
        if (len < KIRA_MACHO_HEADER64_SIZE) {
            return KIRA_MACHO_ERR_TRUNCATED;
        }
        kira_macho_slice_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        bool be = false;
        int rc = parse_macho_header64(buf, (uint64_t)len, &tmp, &be);
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }
        out_idx->format      = KIRA_MACHO_FMT_THIN64;
        out_idx->is_fat      = false;
        out_idx->slice_count = 1U;
        out_idx->file_size   = (uint64_t)len;
        out_idx->slices[0].slice_offset = 0ULL;
        out_idx->slices[0].slice_size   = (uint64_t)len;
        out_idx->slices[0].cputype      = tmp.cputype;
        out_idx->slices[0].cpusubtype   = tmp.cpusubtype;
        out_idx->slices[0].align        = 0U;
        out_idx->slices[0].filetype     = tmp.filetype;
        return KIRA_MACHO_OK;
    }

    if (fmt != KIRA_MACHO_FMT_FAT32 && fmt != KIRA_MACHO_FMT_FAT64) {
        return KIRA_MACHO_ERR_MAGIC;
    }
    if (len < KIRA_MACHO_FAT_HEADER_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    bool is_fat64 = (fmt == KIRA_MACHO_FMT_FAT64);
    uint32_t nfat_arch = read_be32(buf + 4);
    if (nfat_arch == 0U || nfat_arch > KIRA_MACHO_MAX_FAT_ARCHS) {
        return KIRA_MACHO_ERR_FAT_COUNT;
    }

    uint64_t entry_size = is_fat64 ? KIRA_MACHO_FAT_ARCH64_SIZE : KIRA_MACHO_FAT_ARCH_SIZE;
    uint64_t table_bytes = (uint64_t)nfat_arch * entry_size;
    if (!range_ok(KIRA_MACHO_FAT_HEADER_SIZE, table_bytes, (uint64_t)len)) {
        return KIRA_MACHO_ERR_FAT_BOUNDS;
    }

    int rc = validate_fat_descs(buf + KIRA_MACHO_FAT_HEADER_SIZE, nfat_arch, is_fat64,
                                (uint64_t)len, out_idx->slices);
    if (rc != KIRA_MACHO_OK) {
        memset(out_idx, 0, sizeof(*out_idx));
        return rc;
    }

    for (uint32_t i = 0U; i < nfat_arch; i++) {
        kira_macho_slice_t hdr_only;
        memset(&hdr_only, 0, sizeof(hdr_only));
        bool be = false;
        rc = parse_macho_header64(buf + (size_t)out_idx->slices[i].slice_offset,
                                  out_idx->slices[i].slice_size, &hdr_only, &be);
        if (rc != KIRA_MACHO_OK) {
            memset(out_idx, 0, sizeof(*out_idx));
            return rc;
        }
        uint32_t desc_sub  = out_idx->slices[i].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        uint32_t slice_sub = hdr_only.cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        if (hdr_only.cputype != out_idx->slices[i].cputype || slice_sub != desc_sub) {
            memset(out_idx, 0, sizeof(*out_idx));
            return KIRA_MACHO_ERR_FAT_MISMATCH;
        }
        out_idx->slices[i].filetype = hdr_only.filetype;
    }

    out_idx->format      = fmt;
    out_idx->is_fat      = true;
    out_idx->slice_count = nfat_arch;
    out_idx->file_size   = (uint64_t)len;
    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_parse_fat_index_fd
 *   requires:   fd >= 0, file_size <= INT64_MAX, out_idx != NULL.
 *   ensures:    reads and validates FAT/FAT64 index from fd into *out_idx.
 *   terminates: O(nfat_arch^2) bounded by KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    pread() on fd, writes *out_idx.
 */
int kira_macho_parse_fat_index_fd(int fd, uint64_t file_size, kira_macho_fat_index_t *out_idx) {
    uint8_t fat_buf[KIRA_MACHO_FAT_HEADER_SIZE +
                    (KIRA_MACHO_MAX_FAT_ARCHS * KIRA_MACHO_FAT_ARCH64_SIZE)];
    if (fd < 0 || !out_idx) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out_idx, 0, sizeof(*out_idx));

    if (file_size > (uint64_t)INT64_MAX) {
        return KIRA_MACHO_ERR_IO;
    }
    if (file_size < 4ULL) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    uint8_t magic_buf[4];
    int rc = pread_exact(fd, magic_buf, sizeof(magic_buf), 0ULL);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    kira_macho_format_t fmt = kira_macho_detect_format(magic_buf, sizeof(magic_buf));
    if (fmt == KIRA_MACHO_FMT_THIN64) {
        if (file_size < KIRA_MACHO_HEADER64_SIZE) {
            return KIRA_MACHO_ERR_TRUNCATED;
        }
        uint8_t hdr[KIRA_MACHO_HEADER64_SIZE];
        rc = pread_exact(fd, hdr, sizeof(hdr), 0ULL);
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }
        kira_macho_slice_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        bool be = false;
        rc = parse_macho_header64(hdr, file_size, &tmp, &be);
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }
        out_idx->format      = KIRA_MACHO_FMT_THIN64;
        out_idx->is_fat      = false;
        out_idx->slice_count = 1U;
        out_idx->file_size   = file_size;
        out_idx->slices[0].slice_offset = 0ULL;
        out_idx->slices[0].slice_size   = file_size;
        out_idx->slices[0].cputype      = tmp.cputype;
        out_idx->slices[0].cpusubtype   = tmp.cpusubtype;
        out_idx->slices[0].align        = 0U;
        out_idx->slices[0].filetype     = tmp.filetype;
        return KIRA_MACHO_OK;
    }

    if (fmt != KIRA_MACHO_FMT_FAT32 && fmt != KIRA_MACHO_FMT_FAT64) {
        return KIRA_MACHO_ERR_MAGIC;
    }
    if (file_size < KIRA_MACHO_FAT_HEADER_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    rc = pread_exact(fd, fat_buf, KIRA_MACHO_FAT_HEADER_SIZE, 0ULL);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    bool is_fat64 = (fmt == KIRA_MACHO_FMT_FAT64);
    uint32_t nfat_arch = read_be32(fat_buf + 4);
    if (nfat_arch == 0U || nfat_arch > KIRA_MACHO_MAX_FAT_ARCHS) {
        return KIRA_MACHO_ERR_FAT_COUNT;
    }

    uint64_t entry_size = is_fat64 ? KIRA_MACHO_FAT_ARCH64_SIZE : KIRA_MACHO_FAT_ARCH_SIZE;
    uint64_t table_bytes = (uint64_t)nfat_arch * entry_size;
    if (!range_ok(KIRA_MACHO_FAT_HEADER_SIZE, table_bytes, file_size)) {
        return KIRA_MACHO_ERR_FAT_BOUNDS;
    }

    rc = pread_exact(fd, fat_buf + KIRA_MACHO_FAT_HEADER_SIZE,
                     (size_t)table_bytes, KIRA_MACHO_FAT_HEADER_SIZE);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    rc = validate_fat_descs(fat_buf + KIRA_MACHO_FAT_HEADER_SIZE, nfat_arch, is_fat64,
                            file_size, out_idx->slices);
    if (rc != KIRA_MACHO_OK) {
        memset(out_idx, 0, sizeof(*out_idx));
        return rc;
    }

    for (uint32_t i = 0U; i < nfat_arch; i++) {
        uint8_t slice_hdr[KIRA_MACHO_HEADER64_SIZE];
        rc = pread_exact(fd, slice_hdr, sizeof(slice_hdr), out_idx->slices[i].slice_offset);
        if (rc != KIRA_MACHO_OK) {
            memset(out_idx, 0, sizeof(*out_idx));
            return rc;
        }
        kira_macho_slice_t hdr_only;
        memset(&hdr_only, 0, sizeof(hdr_only));
        bool be = false;
        rc = parse_macho_header64(slice_hdr, out_idx->slices[i].slice_size, &hdr_only, &be);
        if (rc != KIRA_MACHO_OK) {
            memset(out_idx, 0, sizeof(*out_idx));
            return rc;
        }
        uint32_t desc_sub  = out_idx->slices[i].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        uint32_t slice_sub = hdr_only.cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        if (hdr_only.cputype != out_idx->slices[i].cputype || slice_sub != desc_sub) {
            memset(out_idx, 0, sizeof(*out_idx));
            return KIRA_MACHO_ERR_FAT_MISMATCH;
        }
        out_idx->slices[i].filetype = hdr_only.filetype;
    }

    out_idx->format      = fmt;
    out_idx->is_fat      = true;
    out_idx->slice_count = nfat_arch;
    out_idx->file_size   = file_size;
    return KIRA_MACHO_OK;
}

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
                     kira_macho_slice_t *out_primary) {
    if (!buf || !out_idx) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (out_primary) {
        memset(out_primary, 0, sizeof(*out_primary));
    }

    int rc = kira_macho_parse_fat_index(buf, len, out_idx);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    if (out_idx->is_fat) {
        for (uint32_t i = 0U; i < out_idx->slice_count; i++) {
            kira_macho_slice_t tmp;
            const kira_macho_fat_arch_t *a = &out_idx->slices[i];
            rc = kira_macho_parse_slice(buf + (size_t)a->slice_offset,
                                        (size_t)a->slice_size,
                                        &tmp);
            if (rc != KIRA_MACHO_OK) {
                memset(out_idx, 0, sizeof(*out_idx));
                if (out_primary) {
                    memset(out_primary, 0, sizeof(*out_primary));
                }
                return rc;
            }
            if (i == 0U && out_primary) {
                *out_primary = tmp;
                out_primary->slice_offset = a->slice_offset;
                out_primary->slice_size   = a->slice_size;
                out_primary->slice_align  = a->align;
            }
        }
    } else if (out_primary) {
        rc = kira_macho_parse_slice(buf, len, out_primary);
        if (rc != KIRA_MACHO_OK) {
            memset(out_idx, 0, sizeof(*out_idx));
            memset(out_primary, 0, sizeof(*out_primary));
            return rc;
        }
    }

    return KIRA_MACHO_OK;
}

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
                          kira_macho_slice_t *out_primary) {
    if (!path || path[0] == '\0' || !out_idx) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out_idx, 0, sizeof(*out_idx));
    if (out_primary) {
        memset(out_primary, 0, sizeof(*out_primary));
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return KIRA_MACHO_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        (void)close(fd);
        return KIRA_MACHO_ERR_IO;
    }

    uint64_t fsize = (uint64_t)st.st_size;
    int rc = kira_macho_parse_fat_index_fd(fd, fsize, out_idx);
    if (rc != KIRA_MACHO_OK) {
        (void)close(fd);
        return rc;
    }

    if (out_idx->is_fat) {
        for (uint32_t i = 0U; i < out_idx->slice_count; i++) {
            kira_macho_slice_t tmp;
            const kira_macho_fat_arch_t *a = &out_idx->slices[i];
            rc = kira_macho_parse_slice_fd(fd, a->slice_offset, a->slice_size, &tmp);
            if (rc != KIRA_MACHO_OK) {
                memset(out_idx, 0, sizeof(*out_idx));
                if (out_primary) {
                    memset(out_primary, 0, sizeof(*out_primary));
                }
                (void)close(fd);
                return rc;
            }
            if (i == 0U && out_primary) {
                *out_primary = tmp;
                out_primary->slice_offset = a->slice_offset;
                out_primary->slice_size   = a->slice_size;
                out_primary->slice_align  = a->align;
            }
        }
    } else if (out_primary) {
        rc = kira_macho_parse_slice_fd(fd, 0ULL, fsize, out_primary);
        if (rc != KIRA_MACHO_OK) {
            memset(out_idx, 0, sizeof(*out_idx));
            memset(out_primary, 0, sizeof(*out_primary));
            (void)close(fd);
            return rc;
        }
    }

    (void)close(fd);
    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_verify_truss_wx
 *   requires:   slice != NULL.
 *   ensures:    returns KIRA_MACHO_OK iff no W^X violations and __LINKEDIT containment holds.
 *   terminates: O(segment_count) bounded by KIRA_MACHO_MAX_SEGMENTS.
 *   effects:    none (pure).
 */
int kira_macho_verify_truss_wx(const kira_macho_slice_t *slice) {
    if (!slice) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (slice->has_wx_segment || slice->allows_stack_exec) {
        return KIRA_MACHO_ERR_WX_VIOLATION;
    }

    for (uint32_t i = 0U; i < slice->segment_count && i < KIRA_MACHO_MAX_SEGMENTS; i++) {
        const kira_macho_segment_t *seg = &slice->segments[i];
        uint32_t wx = KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE;
        if ((seg->initprot & wx) == wx || (seg->maxprot & wx) == wx) {
            return KIRA_MACHO_ERR_WX_VIOLATION;
        }
        if (strcmp(seg->segname, "__LINKEDIT") == 0 &&
            (seg->initprot & wx) != 0U) {
            return KIRA_MACHO_ERR_WX_VIOLATION;
        }
    }

    if ((slice->has_code_signature || slice->has_chained_fixups || slice->has_exports_trie) &&
        !slice->linkedit_contained) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }

    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_free_exec_arena
 *   requires:   none (NULL-safe).
 *   ensures:    frees arena->arena via kira_huge_free and zeroes *arena.
 *   terminates: O(1)
 *   effects:    unmaps/frees arena memory and zeroes *arena.
 */
void kira_macho_free_exec_arena(kira_macho_exec_arena_t *arena) {
    if (!arena) {
        return;
    }
    kira_huge_free(&arena->arena);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: prepare_exec_arena_layout
 *   requires:   slice != NULL, slice_len > 0, out_arena != NULL, out_alloc_size != NULL.
 *   ensures:    verifies W^X, checks segment non-overlap and bounds within slice_len,
 *               allocates a >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc_tier_policy
 *               (KIRA_HUGE_TIER_2M, KIRA_HUGE_FORK_STRICT) with kira_huge_truss_buf_valid,
 *               dontfork_ok, and trim_verified postcondition checks.
 *   terminates: bounded by segment_count^2 <= 256 iterations.
 *   effects:    allocates hugepage-backed arena and initializes out_arena->vm_base/vm_span.
 */
static int prepare_exec_arena_layout(const kira_macho_slice_t *slice,
                                     uint64_t slice_len,
                                     kira_macho_exec_arena_t *out_arena,
                                     size_t *out_alloc_size) {
    int rc = kira_macho_verify_truss_wx(slice);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    uint32_t nsegs = slice->segment_count;
    if (nsegs > KIRA_MACHO_MAX_SEGMENTS ||
        slice->total_segment_count > slice->segment_count) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    bool     has_mappable = false;
    uint64_t vm_base = UINT64_MAX;
    uint64_t vm_end  = 0ULL;

    for (uint32_t i = 0U; i < nsegs; i++) {
        const kira_macho_segment_t *seg = &slice->segments[i];
        if (strcmp(seg->segname, "__PAGEZERO") == 0) {
            if (seg->filesize != 0ULL || seg->initprot != 0U) {
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
            continue;
        }
        if (seg->vmsize == 0ULL) {
            continue;
        }
        if (seg->vmsize > UINT64_MAX - seg->vmaddr ||
            seg->vmsize > (uint64_t)SIZE_MAX ||
            seg->filesize > seg->vmsize ||
            !range_ok(seg->fileoff, seg->filesize, slice_len)) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        for (uint32_t j = i + 1U; j < nsegs; j++) {
            const kira_macho_segment_t *other = &slice->segments[j];
            if (strcmp(other->segname, "__PAGEZERO") == 0 || other->vmsize == 0ULL) {
                continue;
            }
            if (ranges_overlap(seg->vmaddr, seg->vmsize, other->vmaddr, other->vmsize)) {
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
        }
        uint64_t seg_end = seg->vmaddr + seg->vmsize;
        if (!has_mappable || seg->vmaddr < vm_base) {
            vm_base = seg->vmaddr;
        }
        if (!has_mappable || seg_end > vm_end) {
            vm_end = seg_end;
        }
        has_mappable = true;
    }

    if (!has_mappable || vm_end <= vm_base) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    uint64_t vm_span = vm_end - vm_base;
    if (vm_span > (uint64_t)(SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U))) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }
    size_t alloc_size = kira_huge_align_up((size_t)vm_span, KIRA_HUGEPAGE_SIZE);
    if (alloc_size < KIRA_HUGEPAGE_SIZE || alloc_size < (size_t)vm_span) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    kira_huge_alloc_meta_t arena_meta;
    memset(&arena_meta, 0, sizeof(arena_meta));
    if (!kira_huge_alloc_tier_policy(alloc_size, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_STRICT,
                                     &out_arena->arena, &arena_meta) ||
        !kira_huge_truss_buf_valid(&out_arena->arena, alloc_size) ||
        (out_arena->arena.mapped_len > 0U &&
         (!arena_meta.dontfork_ok || !arena_meta.trim_verified))) {
        kira_macho_free_exec_arena(out_arena);
        return KIRA_MACHO_ERR_IO;
    }

    out_arena->vm_base = vm_base;
    out_arena->vm_span = (uint64_t)alloc_size;
    *out_alloc_size = alloc_size;
    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_plan_segment_prot
 *   requires:   segname != NULL, out_prot != NULL.
 *   ensures:    enforces strict W^X segment policy: rejects RWX in initprot/maxprot,
 *               rejects initprot bits not in maxprot, forbids W on __TEXT and
 *               __LINKEDIT, forbids X on __DATA_CONST, __DATA, and __LINKEDIT, and
 *               when post_fixup is true strips W from __DATA_CONST so it is sealed
 *               strictly read-only (RO). On KIRA_MACHO_OK writes *out_prot.
 *   terminates: O(1)
 *   effects:    writes *out_prot on success.
 */
static int kira_macho_plan_segment_prot(const char *segname,
                                        uint32_t initprot,
                                        uint32_t maxprot,
                                        bool post_fixup,
                                        uint32_t *out_prot) {
    if (!segname || !out_prot) {
        return KIRA_MACHO_ERR_ARGS;
    }
    const uint32_t wx = KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE;
    if ((initprot & wx) == wx || (maxprot & wx) == wx) {
        return KIRA_MACHO_ERR_WX_VIOLATION;
    }
    if ((initprot & ~maxprot) != 0U) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    uint32_t planned = initprot;
    if (strcmp(segname, "__TEXT") == 0) {
        if ((initprot & KIRA_MACHO_VM_PROT_WRITE) != 0U) {
            return KIRA_MACHO_ERR_WX_VIOLATION;
        }
        planned = initprot & (KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    } else if (strcmp(segname, "__DATA_CONST") == 0) {
        if ((initprot & KIRA_MACHO_VM_PROT_EXECUTE) != 0U ||
            (maxprot & KIRA_MACHO_VM_PROT_EXECUTE) != 0U) {
            return KIRA_MACHO_ERR_WX_VIOLATION;
        }
        if (post_fixup) {
            planned = (initprot & KIRA_MACHO_VM_PROT_READ);
        } else {
            planned = initprot & (KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
        }
    } else if (strcmp(segname, "__DATA") == 0) {
        if ((initprot & KIRA_MACHO_VM_PROT_EXECUTE) != 0U) {
            return KIRA_MACHO_ERR_WX_VIOLATION;
        }
        planned = initprot & (KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
    } else if (strcmp(segname, "__LINKEDIT") == 0) {
        if ((initprot & wx) != 0U) {
            return KIRA_MACHO_ERR_WX_VIOLATION;
        }
        planned = initprot & KIRA_MACHO_VM_PROT_READ;
    } else if (strcmp(segname, "__PAGEZERO") == 0) {
        if (initprot != 0U) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        planned = 0U;
    }

    if ((planned & wx) == wx) {
        return KIRA_MACHO_ERR_WX_VIOLATION;
    }
    *out_prot = planned;
    return KIRA_MACHO_OK;
}

/*
 * Contract: finalize_exec_arena_entry_and_wx
 *   requires:   slice != NULL, out_arena != NULL with mapped_segs populated, alloc_size > 0.
 *   ensures:    resolves executable non-writable entry point (if present) and applies
 *               strict per-segment W^X mprotect (__TEXT RX, __DATA_CONST RO after fixup,
 *               __DATA RW, __LINKEDIT RO) on POSIX mmap arenas.
 *   terminates: bounded by mapped_count <= KIRA_MACHO_MAX_SEGMENTS.
 *   effects:    updates entry fields, calls mprotect, sets wx_sealed; frees arena on error.
 */
static int finalize_exec_arena_entry_and_wx(const kira_macho_slice_t *slice,
                                            kira_macho_exec_arena_t *out_arena,
                                            size_t alloc_size) {
    uint64_t vm_base = out_arena->vm_base;
    uint8_t *base_ptr = (uint8_t *)out_arena->arena.ptr;

    if (slice->has_main && slice->has_unixthread) {
        kira_macho_free_exec_arena(out_arena);
        return KIRA_MACHO_ERR_LC_INVALID;
    }

    if (slice->has_main || slice->has_unixthread) {
        bool found_entry = false;
        for (uint32_t i = 0U; i < out_arena->mapped_count; i++) {
            const kira_macho_mapped_seg_t *ms = &out_arena->mapped_segs[i];
            if (slice->has_main) {
                if (ms->filesize > 0ULL &&
                    slice->entryoff >= ms->fileoff &&
                    (slice->entryoff - ms->fileoff) < ms->filesize) {
                    if ((ms->initprot & KIRA_MACHO_VM_PROT_EXECUTE) == 0U ||
                        (ms->initprot & KIRA_MACHO_VM_PROT_WRITE) != 0U) {
                        kira_macho_free_exec_arena(out_arena);
                        return KIRA_MACHO_ERR_WX_VIOLATION;
                    }
                    uint64_t entry_vaddr = ms->vmaddr + (slice->entryoff - ms->fileoff);
                    if ((slice->cputype == KIRA_MACHO_CPU_TYPE_ARM64 ||
                         slice->cputype == KIRA_MACHO_CPU_TYPE_ARM64_32 ||
                         slice->cputype == KIRA_MACHO_CPU_TYPE_POWERPC64) &&
                        (entry_vaddr & 3ULL) != 0ULL) {
                        kira_macho_free_exec_arena(out_arena);
                        return KIRA_MACHO_ERR_MAIN_BOUNDS;
                    }
                    out_arena->entry_vaddr     = entry_vaddr;
                    out_arena->entry_arena_off = entry_vaddr - vm_base;
                    out_arena->has_entry       = true;
                    found_entry = true;
                    break;
                }
            } else if (ms->filesize > 0ULL &&
                       slice->unixthread_pc >= ms->vmaddr &&
                       (slice->unixthread_pc - ms->vmaddr) < ms->filesize) {
                if ((ms->initprot & KIRA_MACHO_VM_PROT_EXECUTE) == 0U ||
                    (ms->initprot & KIRA_MACHO_VM_PROT_WRITE) != 0U) {
                    kira_macho_free_exec_arena(out_arena);
                    return KIRA_MACHO_ERR_WX_VIOLATION;
                }
                if ((slice->cputype == KIRA_MACHO_CPU_TYPE_ARM64 ||
                     slice->cputype == KIRA_MACHO_CPU_TYPE_ARM64_32 ||
                     slice->cputype == KIRA_MACHO_CPU_TYPE_POWERPC64) &&
                    (slice->unixthread_pc & 3ULL) != 0ULL) {
                    kira_macho_free_exec_arena(out_arena);
                    return KIRA_MACHO_ERR_MAIN_BOUNDS;
                }
                out_arena->entry_vaddr     = slice->unixthread_pc;
                out_arena->entry_arena_off = out_arena->entry_vaddr - vm_base;
                out_arena->has_entry       = true;
                found_entry = true;
                break;
            }
        }
        if (!found_entry) {
            kira_macho_free_exec_arena(out_arena);
            return KIRA_MACHO_ERR_MAIN_BOUNDS;
        }
    }

#if defined(__unix__) || defined(__APPLE__)
    if (out_arena->arena.mapped_len > 0U) {
        long psize = sysconf(_SC_PAGESIZE);
        size_t page_bytes = (psize > 0) ? (size_t)psize : 4096U;
        if (!kira_huge_truss_is_pow2(page_bytes)) {
            page_bytes = 4096U;
        }
        for (uint32_t i = 0U; i < out_arena->mapped_count; i++) {
            const kira_macho_mapped_seg_t *ms = &out_arena->mapped_segs[i];
            if ((ms->arena_offset & (uint64_t)(page_bytes - 1U)) != 0ULL) {
                kira_macho_free_exec_arena(out_arena);
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
            if (ms->vmsize > (uint64_t)SIZE_MAX) {
                kira_macho_free_exec_arena(out_arena);
                return KIRA_MACHO_ERR_TOO_LARGE;
            }
            size_t prot_len = kira_huge_align_up((size_t)ms->vmsize, page_bytes);
            if (prot_len == 0U || !range_ok(ms->arena_offset, (uint64_t)prot_len, (uint64_t)alloc_size)) {
                kira_macho_free_exec_arena(out_arena);
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
            uint32_t planned_prot = 0U;
            int prc = kira_macho_plan_segment_prot(ms->segname,
                                                   ms->initprot,
                                                   ms->maxprot,
                                                   true,
                                                   &planned_prot);
            if (prc != KIRA_MACHO_OK) {
                kira_macho_free_exec_arena(out_arena);
                return prc;
            }
            int prot = PROT_NONE;
            if ((planned_prot & KIRA_MACHO_VM_PROT_READ) != 0U) {
                prot |= PROT_READ;
            }
            if ((planned_prot & KIRA_MACHO_VM_PROT_WRITE) != 0U) {
                prot |= PROT_WRITE;
            }
            if ((planned_prot & KIRA_MACHO_VM_PROT_EXECUTE) != 0U) {
                prot |= PROT_EXEC;
            }
            if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
                kira_macho_free_exec_arena(out_arena);
                return KIRA_MACHO_ERR_WX_VIOLATION;
            }
            if (mprotect(base_ptr + (size_t)ms->arena_offset, prot_len, prot) != 0) {
                kira_macho_free_exec_arena(out_arena);
                return KIRA_MACHO_ERR_IO;
            }
        }
        out_arena->wx_sealed = true;
    }
#endif

    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_prepare_exec_arena
 *   requires:   slice != NULL, slice_bytes != NULL, slice_len > 0, out_arena != NULL.
 *   ensures:    on KIRA_MACHO_OK, verifies W^X, checks segment non-overlap, allocates a
 *               >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc_tier_policy
 *               (KIRA_HUGE_TIER_2M, KIRA_HUGE_FORK_STRICT) with kira_huge_truss_buf_valid,
 *               copies file-backed segments, resolves executable entry point, and applies
 *               W^X mprotect.
 *   terminates: bounded by segment_count <= KIRA_MACHO_MAX_SEGMENTS.
 *   effects:    allocates hugepage-backed arena, writes *out_arena, calls mprotect.
 */
int kira_macho_prepare_exec_arena(const kira_macho_slice_t *slice,
                                  const uint8_t *slice_bytes,
                                  size_t slice_len,
                                  kira_macho_exec_arena_t *out_arena) {
    if (!slice || !slice_bytes || slice_len == 0U || !out_arena) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out_arena, 0, sizeof(*out_arena));

    size_t alloc_size = 0U;
    int rc = prepare_exec_arena_layout(slice, (uint64_t)slice_len, out_arena, &alloc_size);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    uint8_t *base_ptr = (uint8_t *)out_arena->arena.ptr;
    uint64_t vm_base = out_arena->vm_base;
    for (uint32_t i = 0U; i < slice->segment_count; i++) {
        const kira_macho_segment_t *seg = &slice->segments[i];
        if (strcmp(seg->segname, "__PAGEZERO") == 0 || seg->vmsize == 0ULL) {
            continue;
        }
        if (out_arena->mapped_count >= KIRA_MACHO_MAX_SEGMENTS) {
            kira_macho_free_exec_arena(out_arena);
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        if (seg->vmaddr < vm_base) {
            kira_macho_free_exec_arena(out_arena);
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        uint64_t arena_off = seg->vmaddr - vm_base;
        if (!range_ok(arena_off, seg->vmsize, (uint64_t)alloc_size) ||
            !range_ok(seg->fileoff, seg->filesize, (uint64_t)slice_len)) {
            kira_macho_free_exec_arena(out_arena);
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        if (seg->filesize > 0ULL) {
            memcpy(base_ptr + (size_t)arena_off,
                   slice_bytes + (size_t)seg->fileoff,
                   (size_t)seg->filesize);
        }

        kira_macho_mapped_seg_t *ms = &out_arena->mapped_segs[out_arena->mapped_count++];
        ms->vmaddr       = seg->vmaddr;
        ms->vmsize       = seg->vmsize;
        ms->fileoff      = seg->fileoff;
        ms->filesize     = seg->filesize;
        ms->arena_offset = arena_off;
        ms->initprot     = seg->initprot;
        ms->maxprot      = seg->maxprot;
        memcpy(ms->segname, seg->segname, sizeof(ms->segname));
    }

    return finalize_exec_arena_entry_and_wx(slice, out_arena, alloc_size);
}

/*
 * Contract: kira_macho_prepare_exec_arena_fd
 *   requires:   slice != NULL, fd >= 0, out_arena != NULL.
 *   ensures:    on KIRA_MACHO_OK, verifies W^X, checks segment non-overlap, allocates a
 *               >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc_tier_policy
 *               (KIRA_HUGE_TIER_2M, KIRA_HUGE_FORK_STRICT) with kira_huge_truss_buf_valid,
 *               streams file-backed segments via pread_exact, resolves entry point, and
 *               applies W^X mprotect.
 *   terminates: bounded by segment_count <= KIRA_MACHO_MAX_SEGMENTS and segment filesize.
 *   effects:    reads fd via pread, allocates hugepage-backed arena, writes *out_arena, calls mprotect.
 */
int kira_macho_prepare_exec_arena_fd(const kira_macho_slice_t *slice,
                                     int fd,
                                     kira_macho_exec_arena_t *out_arena) {
    if (!slice || fd < 0 || !out_arena || slice->slice_size == 0ULL) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out_arena, 0, sizeof(*out_arena));

    size_t alloc_size = 0U;
    int rc = prepare_exec_arena_layout(slice, slice->slice_size, out_arena, &alloc_size);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    uint8_t *base_ptr = (uint8_t *)out_arena->arena.ptr;
    uint64_t vm_base = out_arena->vm_base;
    for (uint32_t i = 0U; i < slice->segment_count; i++) {
        const kira_macho_segment_t *seg = &slice->segments[i];
        if (strcmp(seg->segname, "__PAGEZERO") == 0 || seg->vmsize == 0ULL) {
            continue;
        }
        if (out_arena->mapped_count >= KIRA_MACHO_MAX_SEGMENTS) {
            kira_macho_free_exec_arena(out_arena);
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        if (seg->vmaddr < vm_base) {
            kira_macho_free_exec_arena(out_arena);
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        uint64_t arena_off = seg->vmaddr - vm_base;
        if (!range_ok(arena_off, seg->vmsize, (uint64_t)alloc_size) ||
            !range_ok(seg->fileoff, seg->filesize, slice->slice_size)) {
            kira_macho_free_exec_arena(out_arena);
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        if (seg->filesize > 0ULL) {
            if (slice->slice_offset > (uint64_t)INT64_MAX ||
                seg->fileoff > (uint64_t)INT64_MAX - slice->slice_offset) {
                kira_macho_free_exec_arena(out_arena);
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
            rc = pread_exact(fd, base_ptr + (size_t)arena_off,
                             (size_t)seg->filesize,
                             slice->slice_offset + seg->fileoff);
            if (rc != KIRA_MACHO_OK) {
                kira_macho_free_exec_arena(out_arena);
                return rc;
            }
        }

        kira_macho_mapped_seg_t *ms = &out_arena->mapped_segs[out_arena->mapped_count++];
        ms->vmaddr       = seg->vmaddr;
        ms->vmsize       = seg->vmsize;
        ms->fileoff      = seg->fileoff;
        ms->filesize     = seg->filesize;
        ms->arena_offset = arena_off;
        ms->initprot     = seg->initprot;
        ms->maxprot      = seg->maxprot;
        memcpy(ms->segname, seg->segname, sizeof(ms->segname));
    }

    return finalize_exec_arena_entry_and_wx(slice, out_arena, alloc_size);
}

/*
 * Contract: kira_macho_exec_arena_entry_ptr
 *   requires:   arena may be NULL or initialized by kira_macho_prepare_exec_arena.
 *   ensures:    returns non-NULL executable entry pointer iff arena is W^X-sealed,
 *               has_entry is true, arena->arena satisfies kira_huge_truss_buf_valid
 *               for vm_span, and entry_arena_off lies in an executable non-writable
 *               mapped segment whose maxprot does not grant W|X; otherwise returns NULL.
 *   terminates: bounded by arena->mapped_count <= KIRA_MACHO_MAX_SEGMENTS.
 *   effects:    none (pure).
 */
const void *kira_macho_exec_arena_entry_ptr(const kira_macho_exec_arena_t *arena) {
    if (!arena || !arena->has_entry || !arena->wx_sealed || !arena->arena.ptr) {
        return NULL;
    }
    if (arena->arena.mapped_len == 0U ||
        arena->vm_span == 0ULL ||
        arena->vm_span > (uint64_t)SIZE_MAX ||
        !kira_huge_truss_buf_valid(&arena->arena, (size_t)arena->vm_span) ||
        arena->entry_arena_off >= arena->vm_span ||
        arena->entry_arena_off >= (uint64_t)arena->arena.mapped_len) {
        return NULL;
    }

    const uint32_t wx_mask = KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE;
    bool entry_ok = false;
    for (uint32_t i = 0U; i < arena->mapped_count && i < KIRA_MACHO_MAX_SEGMENTS; i++) {
        const kira_macho_mapped_seg_t *ms = &arena->mapped_segs[i];
        if (ms->vmsize > 0ULL &&
            ms->filesize > 0ULL &&
            arena->entry_arena_off >= ms->arena_offset &&
            (arena->entry_arena_off - ms->arena_offset) < ms->filesize) {
            if ((ms->initprot & KIRA_MACHO_VM_PROT_EXECUTE) != 0U &&
                (ms->initprot & KIRA_MACHO_VM_PROT_WRITE) == 0U &&
                (ms->maxprot & wx_mask) != wx_mask) {
                entry_ok = true;
            }
            break;
        }
    }
    if (!entry_ok) {
        return NULL;
    }
    return (const uint8_t *)arena->arena.ptr + (size_t)arena->entry_arena_off;
}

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
                              int64_t *out_result) {
    if (!arena) {
        return KIRA_MACHO_ERR_ARGS;
    }

    uint32_t host_cpu = 0U;
#if defined(__x86_64__) || defined(_M_X64)
    host_cpu = KIRA_MACHO_CPU_TYPE_X86_64;
#elif defined(__aarch64__) || defined(_M_ARM64)
    host_cpu = KIRA_MACHO_CPU_TYPE_ARM64;
#endif
    if (host_cpu == 0U || expected_cputype != host_cpu) {
        return KIRA_MACHO_ERR_FAT_MISMATCH;
    }

    const void *entry = kira_macho_exec_arena_entry_ptr(arena);
    if (!entry) {
        return arena->wx_sealed ? KIRA_MACHO_ERR_MAIN_BOUNDS : KIRA_MACHO_ERR_WX_VIOLATION;
    }

    if (host_cpu == KIRA_MACHO_CPU_TYPE_ARM64 && (((uintptr_t)entry & 3U) != 0U)) {
        return KIRA_MACHO_ERR_MAIN_BOUNDS;
    }

    typedef int64_t (*kira_macho_entry_fn_t)(int64_t);
    union {
        const void            *obj;
        kira_macho_entry_fn_t  fn;
    } u;
    u.obj = entry;
    int64_t res = u.fn(arg0);
    if (out_result != NULL) {
        *out_result = res;
    }
    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_find_slice
 *   requires:   none (returns NULL if idx == NULL).
 *   ensures:    returns pointer to first matching slice in idx or NULL.
 *   terminates: bounded by KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    none (pure)
 */
const kira_macho_fat_arch_t *kira_macho_find_slice(const kira_macho_fat_index_t *idx, uint32_t cputype) {
    if (!idx) {
        return NULL;
    }
    for (uint32_t i = 0U; i < idx->slice_count && i < KIRA_MACHO_MAX_FAT_ARCHS; i++) {
        if (idx->slices[i].cputype == cputype) {
            return &idx->slices[i];
        }
    }
    return NULL;
}

/*
 * Contract: kira_macho_find_slice_exact
 *   requires:   none (returns NULL if idx == NULL).
 *   ensures:    returns exact (cputype, cpusubtype) match if present, else first
 *               cputype match, or NULL if no matching cputype exists.
 *   terminates: bounded by KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    none (pure)
 */
const kira_macho_fat_arch_t *kira_macho_find_slice_exact(const kira_macho_fat_index_t *idx,
                                                         uint32_t cputype,
                                                         uint32_t cpusubtype) {
    if (!idx) {
        return NULL;
    }
    uint32_t want_sub = cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
    const kira_macho_fat_arch_t *fallback = NULL;
    for (uint32_t i = 0U; i < idx->slice_count && i < KIRA_MACHO_MAX_FAT_ARCHS; i++) {
        if (idx->slices[i].cputype == cputype) {
            if ((idx->slices[i].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK) == want_sub) {
                return &idx->slices[i];
            }
            if (!fallback) {
                fallback = &idx->slices[i];
            }
        }
    }
    return fallback;
}

/*
 * Contract: kira_macho_has_dylib
 *   requires:   none (returns false on NULL or empty name_substr).
 *   ensures:    returns true iff any recorded dylib path contains name_substr.
 *   terminates: bounded by KIRA_MACHO_MAX_DYLIBS.
 *   effects:    none (pure)
 */
bool kira_macho_has_dylib(const kira_macho_slice_t *slice, const char *name_substr) {
    if (!slice || !name_substr || name_substr[0] == '\0') {
        return false;
    }
    for (uint32_t i = 0U; i < slice->dylib_count && i < KIRA_MACHO_MAX_DYLIBS; i++) {
        if (memchr(slice->dylibs[i].path, '\0', sizeof(slice->dylibs[i].path)) != NULL &&
            strstr(slice->dylibs[i].path, name_substr) != NULL) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_macho_has_pie
 *   requires:   none
 *   ensures:    returns true iff slice != NULL and MH_PIE is set.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
bool kira_macho_has_pie(const kira_macho_slice_t *slice) {
    if (!slice) {
        return false;
    }
    return slice->is_pie || ((slice->flags & KIRA_MACHO_MH_PIE) != 0U);
}

/*
 * Contract: kira_macho_get_security_info
 *   requires:   slice != NULL, out != NULL.
 *   ensures:    populates *out with derived security flags from slice.
 *   terminates: O(1)
 *   effects:    writes *out.
 */
int kira_macho_get_security_info(const kira_macho_slice_t *slice, kira_macho_security_t *out) {
    if (!slice || !out) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    out->has_pie            = kira_macho_has_pie(slice);
    out->no_heap_exec       = slice->no_heap_exec ||
                              ((slice->flags & KIRA_MACHO_MH_NO_HEAP_EXECUTION) != 0U);
    out->allows_stack_exec  = slice->allows_stack_exec ||
                              ((slice->flags & KIRA_MACHO_MH_ALLOW_STACK_EXECUTION) != 0U);
    out->has_code_signature = slice->has_code_signature;
    out->has_wx_segment     = slice->has_wx_segment;
    out->linkedit_contained = slice->linkedit_contained;
    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_cputype_str
 *   requires:   none.
 *   ensures:    returns non-NULL static string describing Mach-O cputype.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
const char *kira_macho_cputype_str(uint32_t cputype) {
    switch (cputype) {
        case KIRA_MACHO_CPU_TYPE_X86_64:    return "x86_64";
        case KIRA_MACHO_CPU_TYPE_ARM64:     return "ARM64";
        case KIRA_MACHO_CPU_TYPE_ARM64_32:  return "ARM64_32";
        case KIRA_MACHO_CPU_TYPE_X86:       return "x86";
        case KIRA_MACHO_CPU_TYPE_ARM:       return "ARM";
        case KIRA_MACHO_CPU_TYPE_POWERPC:   return "PowerPC";
        case KIRA_MACHO_CPU_TYPE_POWERPC64: return "PowerPC64";
        default:                            return "unknown";
    }
}

/*
 * Contract: kira_macho_filetype_str
 *   requires:   none.
 *   ensures:    returns non-NULL static string describing Mach-O filetype.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
const char *kira_macho_filetype_str(uint32_t filetype) {
    switch (filetype) {
        case KIRA_MACHO_MH_OBJECT:      return "MH_OBJECT";
        case KIRA_MACHO_MH_EXECUTE:     return "MH_EXECUTE";
        case KIRA_MACHO_MH_FVMLIB:      return "MH_FVMLIB";
        case KIRA_MACHO_MH_CORE:        return "MH_CORE";
        case KIRA_MACHO_MH_PRELOAD:     return "MH_PRELOAD";
        case KIRA_MACHO_MH_DYLIB:       return "MH_DYLIB";
        case KIRA_MACHO_MH_DYLINKER:    return "MH_DYLINKER";
        case KIRA_MACHO_MH_BUNDLE:      return "MH_BUNDLE";
        case KIRA_MACHO_MH_DYLIB_STUB:  return "MH_DYLIB_STUB";
        case KIRA_MACHO_MH_DSYM:        return "MH_DSYM";
        case KIRA_MACHO_MH_KEXT_BUNDLE: return "MH_KEXT_BUNDLE";
        default:                        return "MH_UNKNOWN";
    }
}

/*
 * Contract: kira_macho_loadcmd_str
 *   requires:   none.
 *   ensures:    returns non-NULL static string describing Mach-O load command.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
const char *kira_macho_loadcmd_str(uint32_t cmd) {
    switch (cmd) {
        case KIRA_MACHO_LC_SYMTAB:            return "LC_SYMTAB";
        case KIRA_MACHO_LC_THREAD:            return "LC_THREAD";
        case KIRA_MACHO_LC_UNIXTHREAD:        return "LC_UNIXTHREAD";
        case KIRA_MACHO_LC_DYSYMTAB:          return "LC_DYSYMTAB";
        case KIRA_MACHO_LC_LOAD_DYLIB:        return "LC_LOAD_DYLIB";
        case KIRA_MACHO_LC_ID_DYLIB:          return "LC_ID_DYLIB";
        case KIRA_MACHO_LC_LOAD_DYLINKER:     return "LC_LOAD_DYLINKER";
        case KIRA_MACHO_LC_LOAD_WEAK_DYLIB:   return "LC_LOAD_WEAK_DYLIB";
        case KIRA_MACHO_LC_SEGMENT_64:        return "LC_SEGMENT_64";
        case KIRA_MACHO_LC_UUID:              return "LC_UUID";
        case KIRA_MACHO_LC_RPATH:             return "LC_RPATH";
        case KIRA_MACHO_LC_CODE_SIGNATURE:    return "LC_CODE_SIGNATURE";
        case KIRA_MACHO_LC_REEXPORT_DYLIB:    return "LC_REEXPORT_DYLIB";
        case KIRA_MACHO_LC_LAZY_LOAD_DYLIB:   return "LC_LAZY_LOAD_DYLIB";
        case KIRA_MACHO_LC_LOAD_UPWARD_DYLIB: return "LC_LOAD_UPWARD_DYLIB";
        case KIRA_MACHO_LC_MAIN:                return "LC_MAIN";
        case KIRA_MACHO_LC_ENCRYPTION_INFO:     return "LC_ENCRYPTION_INFO";
        case KIRA_MACHO_LC_ENCRYPTION_INFO_64:  return "LC_ENCRYPTION_INFO_64";
        case KIRA_MACHO_LC_DYLD_EXPORTS_TRIE:   return "LC_DYLD_EXPORTS_TRIE";
        case KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS: return "LC_DYLD_CHAINED_FIXUPS";
        default:                                return "LC_UNKNOWN";
    }
}

/*
 * Contract: kira_macho_strerror
 *   requires:   none.
 *   ensures:    returns non-NULL static error string for err.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
const char *kira_macho_strerror(int err) {
    switch (err) {
        case KIRA_MACHO_OK:               return "OK";
        case KIRA_MACHO_ERR_ARGS:         return "invalid arguments";
        case KIRA_MACHO_ERR_TRUNCATED:    return "truncated binary";
        case KIRA_MACHO_ERR_MAGIC:        return "invalid Mach-O or Fat magic";
        case KIRA_MACHO_ERR_HEADER:       return "invalid Mach-O header";
        case KIRA_MACHO_ERR_LC_BOUNDS:    return "load command out of bounds";
        case KIRA_MACHO_ERR_LC_INVALID:   return "invalid load command";
        case KIRA_MACHO_ERR_DYLIB_STR:    return "invalid dylib or lc_str path";
        case KIRA_MACHO_ERR_MAIN_BOUNDS:  return "LC_MAIN entryoff out of bounds";
        case KIRA_MACHO_ERR_SEG_BOUNDS:   return "LC_SEGMENT_64 out of bounds";
        case KIRA_MACHO_ERR_FAT_COUNT:    return "invalid Fat architecture count";
        case KIRA_MACHO_ERR_FAT_BOUNDS:   return "Fat slice out of bounds";
        case KIRA_MACHO_ERR_FAT_OVERLAP:  return "overlapping Fat slices";
        case KIRA_MACHO_ERR_FAT_MISMATCH: return "Fat slice CPU type mismatch";
        case KIRA_MACHO_ERR_IO:           return "file I/O error";
        case KIRA_MACHO_ERR_TOO_LARGE:    return "file exceeds maximum size";
        case KIRA_MACHO_ERR_WX_VIOLATION: return "W^X protection invariant violated";
        case KIRA_MACHO_ERR_LINKEDIT:     return "__LINKEDIT containment violated";
        default:                          return "unknown error";
    }
}

/*
 * Contract: kira_macho_format_version
 *   requires:   buf != NULL, buf_size > 0.
 *   ensures:    formats packed X.Y.Z version into buf as NUL-terminated string.
 *   terminates: O(1)
 *   effects:    writes buf.
 */
int kira_macho_format_version(uint32_t packed, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0U) {
        return KIRA_MACHO_ERR_ARGS;
    }
    unsigned major = (packed >> 16) & 0xFFFFU;
    unsigned minor = (packed >> 8) & 0xFFU;
    unsigned patch = packed & 0xFFU;
    int n = snprintf(buf, buf_size, "%u.%u.%u", major, minor, patch);
    if (n < 0 || (size_t)n >= buf_size) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    return KIRA_MACHO_OK;
}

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
                              size_t buf_size) {
    if (!idx || !buf || buf_size == 0U) {
        return KIRA_MACHO_ERR_ARGS;
    }

    size_t used = 0U;
    int n = snprintf(buf,
                     buf_size,
                     "Format: %s (%u slice%s)\n",
                     idx->is_fat
                         ? (idx->format == KIRA_MACHO_FMT_FAT64 ? "Universal Fat64" : "Universal Fat")
                         : "Mach-O 64-bit",
                     idx->slice_count,
                     idx->slice_count == 1U ? "" : "s");
    if (n < 0 || (size_t)n >= buf_size) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    used = (size_t)n;

    for (uint32_t i = 0U; i < idx->slice_count && i < KIRA_MACHO_MAX_FAT_ARCHS; i++) {
        const kira_macho_fat_arch_t *a = &idx->slices[i];
        n = snprintf(buf + used,
                     buf_size - used,
                     "  [%u] %s %s off=0x%llx size=0x%llx",
                     i,
                     kira_macho_cputype_str(a->cputype),
                     kira_macho_filetype_str(a->filetype),
                     (unsigned long long)a->slice_offset,
                     (unsigned long long)a->slice_size);
        if (n < 0 || (size_t)n >= buf_size - used) {
            return KIRA_MACHO_ERR_TRUNCATED;
        }
        used += (size_t)n;

        if (i == 0U && primary != NULL && primary->has_main) {
            n = snprintf(buf + used,
                         buf_size - used,
                         " entry=0x%llx",
                         (unsigned long long)primary->entryoff);
            if (n < 0 || (size_t)n >= buf_size - used) {
                return KIRA_MACHO_ERR_TRUNCATED;
            }
            used += (size_t)n;
        }

        n = snprintf(buf + used, buf_size - used, "\n");
        if (n < 0 || (size_t)n >= buf_size - used) {
            return KIRA_MACHO_ERR_TRUNCATED;
        }
        used += (size_t)n;
    }

    return KIRA_MACHO_OK;
}

/*
 * Contract: write_le32_st
 *   requires:   p points to >= 4 writable bytes.
 *   ensures:    encodes v in little-endian at p[0..3].
 *   terminates: O(1)
 *   effects:    writes p[0..3].
 */
static void write_le32_st(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: write_le64_st
 *   requires:   p points to >= 8 writable bytes.
 *   ensures:    encodes v in little-endian at p[0..7].
 *   terminates: O(1)
 *   effects:    writes p[0..7].
 */
static void write_le64_st(uint8_t *p, uint64_t v) {
    write_le32_st(p, (uint32_t)(v & 0xFFFFFFFFULL));
    write_le32_st(p + 4, (uint32_t)(v >> 32));
}

/*
 * Contract: kira_macho_int8_anomaly_score
 *   requires:   none.
 *   ensures:    returns 0-float INT8 quantized anomaly score clamped to [0, 127].
 *   terminates: O(1)
 *   effects:    none (pure).
 */
static uint8_t kira_macho_int8_anomaly_score(uint32_t wx_violations,
                                             uint32_t bounds_errors,
                                             uint32_t traversal_probes,
                                             uint32_t thread_rejects) {
    uint64_t s = (uint64_t)(wx_violations > 4U ? 4U : wx_violations) * 32ULL +
                 (uint64_t)(bounds_errors > 8U ? 8U : bounds_errors) * 16ULL +
                 (uint64_t)(traversal_probes > 6U ? 6U : traversal_probes) * 24ULL +
                 (uint64_t)(thread_rejects > 8U ? 8U : thread_rejects) * 16ULL;
    return (s > 127ULL) ? 127U : (uint8_t)s;
}

#ifndef KIRA_TRUSS_APPLE_PROOF_DEFINED
#define KIRA_TRUSS_APPLE_PROOF_DEFINED 1
typedef struct kira_truss_apple_proof {
    uint32_t magic;
    uint16_t version;
    uint16_t domain;
    uint32_t item_count;
    uint32_t reserved;
    uint64_t flags_mask;
    uint64_t digest_lo;
    uint64_t digest_hi;
} kira_truss_apple_proof_t;
#endif

#define KIRA_TRUSS_APPLE_MAGIC 0x4B525031U
#define KIRA_TRUSS_APPLE_VER   1U
#define KIRA_TRUSS_DOM_MACHO   2U

/*
 * Contract: kira_macho_proof_fnv1a
 *   requires:   none
 *   ensures:    returns deterministic FNV-1a 64-bit hash update for val.
 *   terminates: O(1) (8 byte steps)
 *   effects:    none (pure)
 */
static uint64_t kira_macho_proof_fnv1a(uint64_t h, uint64_t val) {
    for (uint32_t i = 0U; i < 8U; i++) {
        h ^= (uint64_t)((val >> (i * 8U)) & 0xFFULL);
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: kira_macho_emit_proof
 *   requires:   slice != NULL, arena != NULL, out_proof != NULL.
 *   ensures:    on KIRA_MACHO_OK, *out_proof holds a deterministic replayable
 *               proof record over slice metadata and W^X-sealed arena state.
 *   terminates: O(1)
 *   effects:    writes *out_proof.
 */
static int kira_macho_emit_proof(const kira_macho_slice_t *slice,
                                 const kira_macho_exec_arena_t *arena,
                                 kira_truss_apple_proof_t *out_proof) {
    if (!slice || !arena || !out_proof) {
        return KIRA_MACHO_ERR_ARGS;
    }
    uint64_t h_lo = 14695981039346656037ULL;
    uint64_t h_hi = 0x9E3779B97F4A7C15ULL;

    h_lo = kira_macho_proof_fnv1a(h_lo, (uint64_t)slice->cputype);
    h_lo = kira_macho_proof_fnv1a(h_lo, (uint64_t)slice->cpusubtype);
    h_lo = kira_macho_proof_fnv1a(h_lo, (uint64_t)slice->filetype);
    h_lo = kira_macho_proof_fnv1a(h_lo, (uint64_t)slice->total_segment_count);
    h_lo = kira_macho_proof_fnv1a(h_lo, arena->entry_vaddr);

    h_hi = kira_macho_proof_fnv1a(h_hi, (uint64_t)arena->arena.mapped_len);
    h_hi = kira_macho_proof_fnv1a(h_hi, (uint64_t)arena->mapped_count);
    h_hi = kira_macho_proof_fnv1a(h_hi, (uint64_t)(arena->wx_sealed ? 1U : 0U));
    h_hi = kira_macho_proof_fnv1a(h_hi, (uint64_t)(slice->linkedit_contained ? 1U : 0U));

    out_proof->magic      = KIRA_TRUSS_APPLE_MAGIC;
    out_proof->version    = KIRA_TRUSS_APPLE_VER;
    out_proof->domain     = KIRA_TRUSS_DOM_MACHO;
    out_proof->item_count = slice->total_segment_count;
    out_proof->reserved   = 0U;
    out_proof->flags_mask = (uint64_t)slice->flags |
                            ((uint64_t)(arena->wx_sealed ? 1U : 0U) << 32) |
                            ((uint64_t)(arena->has_entry ? 1U : 0U) << 33);
    out_proof->digest_lo  = h_lo;
    out_proof->digest_hi  = h_hi;
    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_verify_proof
 *   requires:   slice != NULL, arena != NULL, proof != NULL.
 *   ensures:    returns KIRA_MACHO_OK iff proof matches recomputed digest and metadata.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int kira_macho_verify_proof(const kira_macho_slice_t *slice,
                                   const kira_macho_exec_arena_t *arena,
                                   const kira_truss_apple_proof_t *proof) {
    if (!slice || !arena || !proof) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (proof->magic != KIRA_TRUSS_APPLE_MAGIC ||
        proof->version != KIRA_TRUSS_APPLE_VER ||
        proof->domain != KIRA_TRUSS_DOM_MACHO) {
        return KIRA_MACHO_ERR_HEADER;
    }
    kira_truss_apple_proof_t expected;
    int rc = kira_macho_emit_proof(slice, arena, &expected);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }
    uint64_t diff = (expected.digest_lo ^ proof->digest_lo) |
                    (expected.digest_hi ^ proof->digest_hi) |
                    (expected.flags_mask ^ proof->flags_mask) |
                    (uint64_t)(expected.item_count ^ proof->item_count);
    return (diff == 0ULL) ? KIRA_MACHO_OK : KIRA_MACHO_ERR_HEADER;
}

#define KIRA_MACHO_SEG_PROOF_MAGIC 0x4B4D5350U /* "KMSP" */
#define KIRA_MACHO_SEG_PROOF_VER   1U

typedef struct kira_macho_seg_proof {
    uint32_t magic;
    uint16_t version;
    uint16_t seg_count;
    uint32_t aggregate_crc32c;
    uint32_t reserved0;
    uint64_t arena_span;
    uint64_t entry_vaddr;
    uint32_t seg_crc32c[KIRA_MACHO_MAX_SEGMENTS];
    uint32_t sealed_prot[KIRA_MACHO_MAX_SEGMENTS];
    uint8_t  anomaly_score;
    uint8_t  wx_sealed;
    uint8_t  reserved1[6];
} kira_macho_seg_proof_t;

_Static_assert(sizeof(kira_macho_seg_proof_t) <= 256U,
               "kira_macho_seg_proof_t must remain <= 256 bytes");

/*
 * Contract: kira_macho_crc32c_update
 *   requires:   data != NULL when len > 0.
 *   ensures:    updates running CRC32C (Castagnoli polynomial 0x82F63B78) over
 *               data[0..len-1] in pure ISO C11 with zero heap, zero .bss, and
 *               zero floating-point operations. Initial seed is 0U (caller
 *               passes previous returned CRC to chain chunks).
 *   terminates: O(len) with 8 constant bit steps per byte.
 *   effects:    none (pure).
 */
static uint32_t kira_macho_crc32c_update(uint32_t crc, const uint8_t *data, size_t len) {
    if (!data && len > 0U) {
        return crc;
    }
    uint32_t c = ~crc;
    for (size_t i = 0U; i < len; i++) {
        c ^= (uint32_t)data[i];
        for (uint32_t b = 0U; b < 8U; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(c & 1U);
            c = (c >> 1) ^ (0x82F63B78U & mask);
        }
    }
    return ~c;
}

/*
 * Contract: kira_macho_emit_seg_proof
 *   requires:   slice != NULL, arena != NULL, out_proof != NULL.
 *   ensures:    on KIRA_MACHO_OK, computes a deterministic CRC32C proof record
 *               covering every mapped segment's name, VM bounds, post-fixup
 *               sealed W^X protection (__DATA_CONST -> RO), and readable
 *               file-backed payload bytes, plus the 0-float INT8 anomaly score.
 *               Never reads PROT_NONE (non-readable) pages.
 *   terminates: bounded by mapped_count <= KIRA_MACHO_MAX_SEGMENTS and segment filesize.
 *   effects:    writes *out_proof; reads readable mapped arena memory.
 */
static int kira_macho_emit_seg_proof(const kira_macho_slice_t *slice,
                                     const kira_macho_exec_arena_t *arena,
                                     uint8_t anomaly_score,
                                     kira_macho_seg_proof_t *out_proof) {
    if (!slice || !arena || !out_proof) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (arena->mapped_count > KIRA_MACHO_MAX_SEGMENTS || !arena->arena.ptr) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    memset(out_proof, 0, sizeof(*out_proof));
    out_proof->magic         = KIRA_MACHO_SEG_PROOF_MAGIC;
    out_proof->version       = KIRA_MACHO_SEG_PROOF_VER;
    out_proof->seg_count     = (uint16_t)arena->mapped_count;
    out_proof->arena_span    = arena->vm_span;
    out_proof->entry_vaddr   = arena->entry_vaddr;
    out_proof->anomaly_score = (anomaly_score > 127U) ? 127U : anomaly_score;
    out_proof->wx_sealed     = arena->wx_sealed ? 1U : 0U;

    const uint8_t *base_ptr = (const uint8_t *)arena->arena.ptr;
    uint32_t agg = 0U;

    for (uint32_t i = 0U; i < arena->mapped_count; i++) {
        const kira_macho_mapped_seg_t *ms = &arena->mapped_segs[i];
        uint32_t sealed = 0U;
        int prc = kira_macho_plan_segment_prot(ms->segname, ms->initprot, ms->maxprot,
                                               true, &sealed);
        if (prc != KIRA_MACHO_OK) {
            memset(out_proof, 0, sizeof(*out_proof));
            return prc;
        }
        uint32_t scrc = 0U;
        scrc = kira_macho_crc32c_update(scrc, (const uint8_t *)ms->segname, sizeof(ms->segname));
        uint8_t meta[28];
        write_le64_st(meta + 0U, ms->vmaddr);
        write_le64_st(meta + 8U, ms->vmsize);
        write_le64_st(meta + 16U, ms->filesize);
        write_le32_st(meta + 24U, sealed);
        scrc = kira_macho_crc32c_update(scrc, meta, sizeof(meta));

        if (ms->filesize > 0ULL && (sealed & KIRA_MACHO_VM_PROT_READ) != 0U) {
            if (!range_ok(ms->arena_offset, ms->filesize, arena->vm_span) ||
                ms->filesize > (uint64_t)SIZE_MAX) {
                memset(out_proof, 0, sizeof(*out_proof));
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
            scrc = kira_macho_crc32c_update(scrc,
                                            base_ptr + (size_t)ms->arena_offset,
                                            (size_t)ms->filesize);
        }

        out_proof->seg_crc32c[i]  = scrc;
        out_proof->sealed_prot[i] = sealed;

        uint8_t scrc_bytes[4];
        write_le32_st(scrc_bytes, scrc);
        agg = kira_macho_crc32c_update(agg, scrc_bytes, sizeof(scrc_bytes));
    }

    uint8_t hdr_meta[20];
    write_le32_st(hdr_meta + 0U, slice->cputype);
    write_le32_st(hdr_meta + 4U, slice->filetype);
    write_le64_st(hdr_meta + 8U, arena->entry_vaddr);
    hdr_meta[16U] = out_proof->anomaly_score;
    hdr_meta[17U] = out_proof->wx_sealed;
    hdr_meta[18U] = 0U;
    hdr_meta[19U] = 0U;
    agg = kira_macho_crc32c_update(agg, hdr_meta, sizeof(hdr_meta));

    out_proof->aggregate_crc32c = agg;
    return KIRA_MACHO_OK;
}

/*
 * Contract: kira_macho_verify_seg_proof
 *   requires:   slice != NULL, arena != NULL, proof != NULL.
 *   ensures:    returns KIRA_MACHO_OK iff proof magic/version match and every
 *               per-segment CRC32C, sealed_prot, anomaly_score, and aggregate
 *               CRC32C match the recomputed segment proof record.
 *   terminates: bounded by mapped_count <= KIRA_MACHO_MAX_SEGMENTS and segment filesize.
 *   effects:    reads readable mapped arena memory; never mutates inputs.
 */
static int kira_macho_verify_seg_proof(const kira_macho_slice_t *slice,
                                       const kira_macho_exec_arena_t *arena,
                                       const kira_macho_seg_proof_t *proof) {
    if (!slice || !arena || !proof) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (proof->magic != KIRA_MACHO_SEG_PROOF_MAGIC ||
        proof->version != KIRA_MACHO_SEG_PROOF_VER ||
        proof->seg_count != (uint16_t)arena->mapped_count) {
        return KIRA_MACHO_ERR_HEADER;
    }

    kira_macho_seg_proof_t expected;
    int rc = kira_macho_emit_seg_proof(slice, arena, proof->anomaly_score, &expected);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    uint32_t diff = (expected.aggregate_crc32c ^ proof->aggregate_crc32c) |
                    (uint32_t)(expected.wx_sealed ^ proof->wx_sealed) |
                    (uint32_t)(expected.anomaly_score ^ proof->anomaly_score);
    uint64_t diff64 = (expected.arena_span ^ proof->arena_span) |
                      (expected.entry_vaddr ^ proof->entry_vaddr);
    for (uint32_t i = 0U; i < KIRA_MACHO_MAX_SEGMENTS; i++) {
        diff |= (expected.seg_crc32c[i] ^ proof->seg_crc32c[i]);
        diff |= (expected.sealed_prot[i] ^ proof->sealed_prot[i]);
    }
    return (diff == 0U && diff64 == 0ULL) ? KIRA_MACHO_OK : KIRA_MACHO_ERR_HEADER;
}

/* Chained fixups structural constants (Apple dyld_chained_fixups layout) */
#define KIRA_DYLD_CHAINED_FIXUPS_HDR_SIZE     28U
#define KIRA_DYLD_CHAINED_STARTS_IMG_HDR_SIZE  4U
#define KIRA_DYLD_CHAINED_STARTS_SEG_HDR_SIZE 22U
#define KIRA_DYLD_CHAINED_PTR_START_NONE       0xFFFFU
#define KIRA_DYLD_CHAINED_PTR_START_MULTI      0x8000U
#define KIRA_DYLD_CHAINED_PTR_ARM64E           1U
#define KIRA_DYLD_CHAINED_PTR_64               2U
#define KIRA_DYLD_CHAINED_PTR_64_OFFSET        6U
#define KIRA_DYLD_CHAINED_PTR_ARM64E_KERNEL    7U
#define KIRA_DYLD_CHAINED_PTR_ARM64E_USERLAND  9U
#define KIRA_DYLD_CHAINED_PTR_ARM64E_USERLAND24 12U
#define KIRA_DYLD_CHAINED_MAX_CHAIN_STEPS      16384U
#define KIRA_DYLD_CHAINED_MAX_SEGMENTS         64U

static bool macho_is_pow2_u64(uint64_t v);

/*
 * Contract: read_le16
 *   requires:   p points to >= 2 readable bytes.
 *   ensures:    returns little-endian uint16_t without unaligned UB.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Contract: chained_ptr_format_stride
 *   requires:   out_is_pac != NULL.
 *   ensures:    returns chain stride in bytes (4 or 8) and PAC indicator for
 *               supported 64-bit dyld chained pointer formats, or 0 otherwise.
 *   terminates: O(1)
 *   effects:    writes *out_is_pac.
 */
static uint64_t chained_ptr_format_stride(uint16_t fmt, bool *out_is_pac) {
    switch (fmt) {
    case KIRA_DYLD_CHAINED_PTR_ARM64E:
    case KIRA_DYLD_CHAINED_PTR_ARM64E_USERLAND:
    case KIRA_DYLD_CHAINED_PTR_ARM64E_USERLAND24:
        *out_is_pac = true;
        return 8ULL;
    case KIRA_DYLD_CHAINED_PTR_ARM64E_KERNEL:
        *out_is_pac = true;
        return 4ULL;
    case KIRA_DYLD_CHAINED_PTR_64:
    case KIRA_DYLD_CHAINED_PTR_64_OFFSET:
        *out_is_pac = false;
        return 4ULL;
    default:
        *out_is_pac = false;
        return 0ULL;
    }
}

/*
 * Contract: chained_delta_stride_guard
 *   requires:   out_next_off != NULL, stride in {4, 8}.
 *   ensures:    returns true iff next_field advances strictly forward by an
 *               overflow-free stride multiple within [cur_off + 8, page_end],
 *               passing an integer-only INT8 delta-stride monotonicity guard.
 *   terminates: O(1)
 *   effects:    writes *out_next_off on success.
 */
static bool chained_delta_stride_guard(uint64_t next_field,
                                       uint64_t stride,
                                       uint64_t cur_off,
                                       uint64_t page_end,
                                       uint64_t *out_next_off) {
    if (!out_next_off || stride == 0ULL || next_field == 0ULL) {
        return false;
    }
    if (next_field > (UINT64_MAX / stride)) {
        return false;
    }
    uint64_t delta = next_field * stride;
    if (delta == 0ULL || (delta % stride) != 0ULL) {
        return false;
    }
    /* 0-float INT8 delta-stride monotonicity guard (rejects zero/negative step) */
    uint64_t scaled = delta / stride;
    int8_t step_q = (scaled > 127ULL) ? (int8_t)127 : (int8_t)scaled;
    if (step_q <= 0) {
        return false;
    }
    if (delta > UINT64_MAX - cur_off) {
        return false;
    }
    uint64_t next_off = cur_off + delta;
    if (next_off <= cur_off || !range_ok(next_off, 8ULL, page_end)) {
        return false;
    }
    *out_next_off = next_off;
    return true;
}

/*
 * Contract: kira_macho_apply_chained_fixups
 *   requires:   slice != NULL, image_buf != NULL, image_len > 0.
 *   ensures:    streaming, zero-malloc validator/applier (no 4 MiB cap, < 64 KiB
 *               stack). Validates dyld_chained_fixups_header, starts_in_image,
 *               and per-segment page_start tables strictly inside __LINKEDIT
 *               (failing closed on OOB, misaligned, or overlapping ranges).
 *               Walks rebase/bind/PAC chains using uint64_t slide + range_ok()
 *               bounds and a 0-float INT8 delta-stride guard. Folds fixup count,
 *               segment count, and post-fixup FNV-1a digest into *io_proof when
 *               provided.
 *   terminates: bounded by seg_count, page_count, and KIRA_DYLD_CHAINED_MAX_CHAIN_STEPS.
 *   effects:    rewrites validated rebase fixup slots in image_buf; optionally
 *               updates *io_proof, *out_fixup_count, and *out_post_digest.
 */
static int kira_macho_apply_chained_fixups(const kira_macho_slice_t *slice,
                                           uint8_t *image_buf,
                                           uint64_t image_len,
                                           uint64_t slide,
                                           kira_truss_apple_proof_t *io_proof,
                                           uint32_t *out_fixup_count,
                                           uint64_t *out_post_digest) {
    if (!slice || !image_buf || image_len == 0ULL) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (!slice->has_chained_fixups) {
        if (out_fixup_count) {
            *out_fixup_count = 0U;
        }
        if (out_post_digest) {
            *out_post_digest = 0ULL;
        }
        return KIRA_MACHO_OK;
    }
    if (!slice->has_linkedit || !slice->linkedit_contained) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }
    if (!range_ok(slice->linkedit_fileoff, slice->linkedit_filesize, image_len)) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }

    uint64_t cf_off = (uint64_t)slice->chained_fixups_off;
    uint64_t cf_sz  = (uint64_t)slice->chained_fixups_size;
    if ((cf_off & 7ULL) != 0ULL || cf_sz < (uint64_t)KIRA_DYLD_CHAINED_FIXUPS_HDR_SIZE) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }
    if (!subrange_ok(cf_off, cf_sz, slice->linkedit_fileoff, slice->linkedit_filesize)) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }

    uint32_t fixups_ver     = read_le32(image_buf + cf_off + 0U);
    uint32_t starts_offset  = read_le32(image_buf + cf_off + 4U);
    uint32_t imports_offset = read_le32(image_buf + cf_off + 8U);
    uint32_t symbols_offset = read_le32(image_buf + cf_off + 12U);
    uint32_t imports_count  = read_le32(image_buf + cf_off + 16U);
    uint32_t imports_format = read_le32(image_buf + cf_off + 20U);
    uint32_t symbols_format = read_le32(image_buf + cf_off + 24U);
    (void)symbols_format;

    if (fixups_ver != 0U) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }
    if (starts_offset < KIRA_DYLD_CHAINED_FIXUPS_HDR_SIZE ||
        (starts_offset & 3U) != 0U ||
        !range_ok((uint64_t)starts_offset, (uint64_t)KIRA_DYLD_CHAINED_STARTS_IMG_HDR_SIZE, cf_sz)) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }

    uint64_t starts_abs = cf_off + (uint64_t)starts_offset;
    uint32_t seg_count  = read_le32(image_buf + starts_abs);
    if (seg_count > slice->segment_count || seg_count > KIRA_DYLD_CHAINED_MAX_SEGMENTS) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }

    uint64_t starts_hdr_sz = (uint64_t)KIRA_DYLD_CHAINED_STARTS_IMG_HDR_SIZE +
                             ((uint64_t)seg_count * 4ULL);
    if (!range_ok((uint64_t)starts_offset, starts_hdr_sz, cf_sz) ||
        !subrange_ok(starts_abs, starts_hdr_sz, slice->linkedit_fileoff, slice->linkedit_filesize)) {
        return KIRA_MACHO_ERR_LINKEDIT;
    }

    uint64_t imports_bytes = 0ULL;
    if (imports_count > 0U) {
        uint64_t entry_sz = 0ULL;
        if (imports_format == 1U) {
            entry_sz = 4ULL;
        } else if (imports_format == 2U) {
            entry_sz = 8ULL;
        } else if (imports_format == 3U) {
            entry_sz = 16ULL;
        } else {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        if (imports_count > (UINT64_MAX / entry_sz)) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        imports_bytes = (uint64_t)imports_count * entry_sz;
        if (imports_offset < KIRA_DYLD_CHAINED_FIXUPS_HDR_SIZE ||
            !range_ok((uint64_t)imports_offset, imports_bytes, cf_sz) ||
            ranges_overlap((uint64_t)starts_offset, starts_hdr_sz,
                           (uint64_t)imports_offset, imports_bytes)) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        if (symbols_offset < KIRA_DYLD_CHAINED_FIXUPS_HDR_SIZE ||
            (uint64_t)symbols_offset > cf_sz ||
            ranges_overlap((uint64_t)imports_offset, imports_bytes,
                           (uint64_t)symbols_offset, cf_sz - (uint64_t)symbols_offset)) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
    }

    uint64_t post_digest = 14695981039346656037ULL;
    uint32_t fixup_count = 0U;
    uint64_t seen_abs[KIRA_DYLD_CHAINED_MAX_SEGMENTS];
    uint64_t seen_sz[KIRA_DYLD_CHAINED_MAX_SEGMENTS];
    uint32_t seen_count = 0U;

    for (uint32_t s = 0U; s < seg_count; s++) {
        uint32_t seg_info_off = read_le32(image_buf + starts_abs + 4ULL + ((uint64_t)s * 4ULL));
        if (seg_info_off == 0U) {
            continue;
        }
        if ((seg_info_off & 3U) != 0U || (uint64_t)seg_info_off < starts_hdr_sz) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        uint64_t rel_info_off = (uint64_t)starts_offset + (uint64_t)seg_info_off;
        if (!range_ok(rel_info_off, (uint64_t)KIRA_DYLD_CHAINED_STARTS_SEG_HDR_SIZE, cf_sz)) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        uint64_t seg_info_abs = cf_off + rel_info_off;
        if (!subrange_ok(seg_info_abs, (uint64_t)KIRA_DYLD_CHAINED_STARTS_SEG_HDR_SIZE,
                         slice->linkedit_fileoff, slice->linkedit_filesize)) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }

        uint32_t info_size = read_le32(image_buf + seg_info_abs + 0U);
        uint16_t page_size = read_le16(image_buf + seg_info_abs + 4U);
        uint16_t ptr_fmt   = read_le16(image_buf + seg_info_abs + 6U);
        uint64_t seg_off   = read_le64(image_buf + seg_info_abs + 8U);
        uint32_t max_valid = read_le32(image_buf + seg_info_abs + 16U);
        uint16_t page_cnt  = read_le16(image_buf + seg_info_abs + 20U);
        (void)max_valid;

        if (!macho_is_pow2_u64((uint64_t)page_size) || page_size < 4096U) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        uint64_t table_sz = (uint64_t)KIRA_DYLD_CHAINED_STARTS_SEG_HDR_SIZE +
                            ((uint64_t)page_cnt * 2ULL);
        if ((uint64_t)info_size < table_sz ||
            !range_ok(rel_info_off, (uint64_t)info_size, cf_sz) ||
            !subrange_ok(seg_info_abs, (uint64_t)info_size,
                         slice->linkedit_fileoff, slice->linkedit_filesize)) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        if (ranges_overlap(starts_abs, starts_hdr_sz, seg_info_abs, (uint64_t)info_size) ||
            (imports_bytes > 0ULL &&
             ranges_overlap(cf_off + (uint64_t)imports_offset, imports_bytes,
                            seg_info_abs, (uint64_t)info_size))) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        for (uint32_t prev = 0U; prev < seen_count; prev++) {
            if (ranges_overlap(seen_abs[prev], seen_sz[prev], seg_info_abs, (uint64_t)info_size)) {
                return KIRA_MACHO_ERR_LINKEDIT;
            }
        }
        if (seen_count >= KIRA_DYLD_CHAINED_MAX_SEGMENTS) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        seen_abs[seen_count] = seg_info_abs;
        seen_sz[seen_count]  = (uint64_t)info_size;
        seen_count++;

        bool is_pac = false;
        uint64_t stride = chained_ptr_format_stride(ptr_fmt, &is_pac);
        if (stride == 0ULL) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
        uint64_t seg_span = (uint64_t)page_cnt * (uint64_t)page_size;
        if (!range_ok(seg_off, seg_span, image_len)) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }

        for (uint16_t p = 0U; p < page_cnt; p++) {
            uint16_t page_start = read_le16(image_buf + seg_info_abs +
                                            (uint64_t)KIRA_DYLD_CHAINED_STARTS_SEG_HDR_SIZE +
                                            ((uint64_t)p * 2ULL));
            if (page_start == KIRA_DYLD_CHAINED_PTR_START_NONE) {
                continue;
            }
            if ((page_start & KIRA_DYLD_CHAINED_PTR_START_MULTI) != 0U) {
                return KIRA_MACHO_ERR_LINKEDIT;
            }
            if ((uint64_t)page_start >= (uint64_t)page_size ||
                ((uint64_t)page_start % stride) != 0ULL) {
                return KIRA_MACHO_ERR_LINKEDIT;
            }

            uint64_t page_base = seg_off + ((uint64_t)p * (uint64_t)page_size);
            uint64_t page_end  = page_base + (uint64_t)page_size;
            uint64_t cur_off   = page_base + (uint64_t)page_start;

            for (uint32_t step = 0U; step < KIRA_DYLD_CHAINED_MAX_CHAIN_STEPS; step++) {
                if (!range_ok(cur_off, 8ULL, image_len) ||
                    !range_ok(cur_off, 8ULL, page_end) ||
                    ranges_overlap(cur_off, 8ULL, cf_off, cf_sz)) {
                    return KIRA_MACHO_ERR_LINKEDIT;
                }
                uint64_t raw        = read_le64(image_buf + cur_off);
                bool is_bind        = ((raw >> 63) & 1ULL) != 0ULL;
                uint64_t next_field = is_pac ? ((raw >> 51) & 0x7FFULL)
                                             : ((raw >> 51) & 0xFFFULL);
                uint64_t applied    = raw;

                if (is_bind) {
                    uint64_t ordinal = is_pac ? (raw & 0xFFFFULL) : (raw & 0xFFFFFFULL);
                    if (ordinal >= (uint64_t)imports_count) {
                        return KIRA_MACHO_ERR_LINKEDIT;
                    }
                } else {
                    uint64_t target = is_pac ? (raw & 0xFFFFFFFFULL)
                                             : (raw & 0xFFFFFFFFFULL);
                    if (slide > UINT64_MAX - target) {
                        return KIRA_MACHO_ERR_SEG_BOUNDS;
                    }
                    applied = target + slide;
                    write_le64_st(image_buf + cur_off, applied);
                }

                post_digest = kira_macho_proof_fnv1a(post_digest, cur_off);
                post_digest = kira_macho_proof_fnv1a(post_digest, raw);
                post_digest = kira_macho_proof_fnv1a(post_digest, applied);
                post_digest = kira_macho_proof_fnv1a(post_digest,
                                                     ((uint64_t)(is_bind ? 1U : 0U) << 1) |
                                                     (uint64_t)(is_pac ? 1U : 0U));

                if (fixup_count == UINT32_MAX) {
                    return KIRA_MACHO_ERR_LINKEDIT;
                }
                fixup_count++;

                if (next_field == 0ULL) {
                    break;
                }
                if (step + 1U >= KIRA_DYLD_CHAINED_MAX_CHAIN_STEPS) {
                    return KIRA_MACHO_ERR_LINKEDIT;
                }
                uint64_t next_off = 0ULL;
                if (!chained_delta_stride_guard(next_field, stride, cur_off, page_end, &next_off)) {
                    return KIRA_MACHO_ERR_LINKEDIT;
                }
                cur_off = next_off;
            }
        }
    }

    post_digest = kira_macho_proof_fnv1a(post_digest, (uint64_t)fixup_count);
    post_digest = kira_macho_proof_fnv1a(post_digest, (uint64_t)seg_count);

    if (io_proof) {
        if (io_proof->magic != KIRA_TRUSS_APPLE_MAGIC ||
            io_proof->version != KIRA_TRUSS_APPLE_VER ||
            io_proof->domain != KIRA_TRUSS_DOM_MACHO) {
            return KIRA_MACHO_ERR_HEADER;
        }
        io_proof->digest_lo = kira_macho_proof_fnv1a(io_proof->digest_lo, (uint64_t)fixup_count);
        io_proof->digest_lo = kira_macho_proof_fnv1a(io_proof->digest_lo, (uint64_t)seg_count);
        io_proof->digest_hi = kira_macho_proof_fnv1a(io_proof->digest_hi, post_digest);
        io_proof->reserved  = fixup_count;
    }
    if (out_fixup_count) {
        *out_fixup_count = fixup_count;
    }
    if (out_post_digest) {
        *out_post_digest = post_digest;
    }
    return KIRA_MACHO_OK;
}

/*
 * Contract: macho_is_pow2_u64
 *   requires:   none.
 *   ensures:    returns true iff v != 0 and v is an exact power of two.
 *   terminates: O(1)
 *   effects:    none (pure).
 */
static bool macho_is_pow2_u64(uint64_t v) {
    return (v != 0ULL) && ((v & (v - 1ULL)) == 0ULL);
}

/*
 * Contract: macho_align_up_checked
 *   requires:   out != NULL.
 *   ensures:    returns true iff align is a power of two and val rounds up to a
 *               multiple of align without unsigned 64-bit overflow (subtraction-safe).
 *   terminates: O(1)
 *   effects:    writes *out on success.
 */
static bool macho_align_up_checked(uint64_t val, uint64_t align, uint64_t *out) {
    if (!out || !macho_is_pow2_u64(align)) {
        return false;
    }
    uint64_t mask = align - 1ULL;
    if (val > UINT64_MAX - mask) {
        return false;
    }
    *out = (val + mask) & ~mask;
    return true;
}

/*
 * Contract: macho_segment_rwx_rejected
 *   requires:   none (NULL returns true as invalid).
 *   ensures:    returns true iff seg violates strict W^X policy (any RWX in
 *               initprot/maxprot, or W/X initprot on __LINKEDIT).
 *   terminates: O(1)
 *   effects:    none (pure).
 */
static bool macho_segment_rwx_rejected(const kira_macho_segment_t *seg) {
    if (!seg) {
        return true;
    }
    uint32_t wx = KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE;
    if ((seg->initprot & wx) == wx || (seg->maxprot & wx) == wx) {
        return true;
    }
    if (strcmp(seg->segname, "__LINKEDIT") == 0 && (seg->initprot & wx) != 0U) {
        return true;
    }
    return false;
}

/*
 * Contract: kira_macho_validate_arena_layout
 *   requires:   slice != NULL, slice_len > 0, out_aligned_span != NULL,
 *               out_entry_vaddr != NULL, out_digest != NULL.
 *   ensures:    performs zero heap allocation and uses < 64 KiB stack frame.
 *               Validates subtraction-safe VM/file bounds (no 4 MiB cap),
 *               power-of-2 alignments, strict W^X rejection (no RWX),
 *               __LINKEDIT containment, 2 MiB HugePage alignment via
 *               kira_huge_align_up, pairwise VM non-overlap, and executable
 *               non-writable entry point. On KIRA_MACHO_OK writes the 2 MiB
 *               aligned span, resolved entry vaddr (or 0 if absent), and a
 *               deterministic FNV-1a-64 replay digest over all segment mappings.
 *   terminates: O(segment_count^2) bounded by KIRA_MACHO_MAX_SEGMENTS^2.
 *   effects:    writes *out_aligned_span, *out_entry_vaddr, *out_digest.
 */
static int kira_macho_validate_arena_layout(const kira_macho_slice_t *slice,
                                            uint64_t slice_len,
                                            uint64_t page_align,
                                            uint64_t *out_aligned_span,
                                            uint64_t *out_entry_vaddr,
                                            uint64_t *out_digest) {
    if (!slice || slice_len == 0ULL ||
        !out_aligned_span || !out_entry_vaddr || !out_digest) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (!macho_is_pow2_u64(page_align) ||
        !kira_huge_truss_is_pow2(KIRA_HUGEPAGE_SIZE)) {
        return KIRA_MACHO_ERR_ARGS;
    }

    int wx_rc = kira_macho_verify_truss_wx(slice);
    if (wx_rc != KIRA_MACHO_OK) {
        return wx_rc;
    }

    uint32_t nsegs = slice->segment_count;
    if (nsegs > KIRA_MACHO_MAX_SEGMENTS ||
        slice->total_segment_count > slice->segment_count) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    if (slice->has_main && slice->has_unixthread) {
        return KIRA_MACHO_ERR_LC_INVALID;
    }

    bool     has_mappable = false;
    uint64_t vm_base = UINT64_MAX;
    uint64_t vm_end  = 0ULL;
    uint32_t mapped_count = 0U;

    for (uint32_t i = 0U; i < nsegs; i++) {
        const kira_macho_segment_t *seg = &slice->segments[i];
        if (macho_segment_rwx_rejected(seg)) {
            return KIRA_MACHO_ERR_WX_VIOLATION;
        }
        if ((seg->initprot & ~seg->maxprot) != 0U) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        if (strcmp(seg->segname, "__PAGEZERO") == 0) {
            if (seg->filesize != 0ULL || seg->initprot != 0U) {
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
            continue;
        }
        if (seg->vmsize == 0ULL) {
            continue;
        }
        /* Subtraction-safe VM and file range checks; no artificial 4 MiB cap. */
        if (seg->vmsize > UINT64_MAX - seg->vmaddr ||
            seg->filesize > seg->vmsize ||
            !range_ok(seg->fileoff, seg->filesize, slice_len)) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        for (uint32_t j = i + 1U; j < nsegs; j++) {
            const kira_macho_segment_t *other = &slice->segments[j];
            if (strcmp(other->segname, "__PAGEZERO") == 0 || other->vmsize == 0ULL) {
                continue;
            }
            if (ranges_overlap(seg->vmaddr, seg->vmsize, other->vmaddr, other->vmsize)) {
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
        }
        uint64_t seg_end = seg->vmaddr + seg->vmsize;
        if (!has_mappable || seg->vmaddr < vm_base) {
            vm_base = seg->vmaddr;
        }
        if (!has_mappable || seg_end > vm_end) {
            vm_end = seg_end;
        }
        has_mappable = true;
        mapped_count++;
    }

    if (!has_mappable || vm_end <= vm_base) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    uint64_t vm_span = vm_end - vm_base;
    if (vm_span > (uint64_t)(SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U))) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }
    size_t huge_span = kira_huge_align_up((size_t)vm_span, KIRA_HUGEPAGE_SIZE);
    if (huge_span < KIRA_HUGEPAGE_SIZE ||
        (huge_span & (KIRA_HUGEPAGE_SIZE - 1U)) != 0U) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    uint64_t entry_vaddr = 0ULL;
    bool     has_entry = false;
    if (slice->has_main || slice->has_unixthread) {
        for (uint32_t i = 0U; i < nsegs; i++) {
            const kira_macho_segment_t *seg = &slice->segments[i];
            if (strcmp(seg->segname, "__PAGEZERO") == 0 || seg->vmsize == 0ULL) {
                continue;
            }
            bool matched = false;
            uint64_t candidate = 0ULL;
            if (slice->has_main) {
                if (seg->filesize > 0ULL &&
                    slice->entryoff >= seg->fileoff &&
                    (slice->entryoff - seg->fileoff) < seg->filesize) {
                    candidate = seg->vmaddr + (slice->entryoff - seg->fileoff);
                    matched = true;
                }
            } else if (seg->filesize > 0ULL &&
                       slice->unixthread_pc >= seg->vmaddr &&
                       (slice->unixthread_pc - seg->vmaddr) < seg->filesize) {
                candidate = slice->unixthread_pc;
                matched = true;
            }
            if (matched) {
                if ((seg->initprot & KIRA_MACHO_VM_PROT_EXECUTE) == 0U ||
                    (seg->initprot & KIRA_MACHO_VM_PROT_WRITE) != 0U) {
                    return KIRA_MACHO_ERR_WX_VIOLATION;
                }
                if ((slice->cputype == KIRA_MACHO_CPU_TYPE_ARM64 ||
                     slice->cputype == KIRA_MACHO_CPU_TYPE_ARM64_32 ||
                     slice->cputype == KIRA_MACHO_CPU_TYPE_POWERPC64) &&
                    (candidate & 3ULL) != 0ULL) {
                    return KIRA_MACHO_ERR_MAIN_BOUNDS;
                }
                entry_vaddr = candidate;
                has_entry = true;
                break;
            }
        }
        if (!has_entry) {
            return KIRA_MACHO_ERR_MAIN_BOUNDS;
        }
    }

    uint64_t h = 14695981039346656037ULL;
    h = kira_macho_proof_fnv1a(h, (uint64_t)slice->cputype);
    h = kira_macho_proof_fnv1a(h, (uint64_t)slice->cpusubtype);
    h = kira_macho_proof_fnv1a(h, (uint64_t)slice->filetype);
    h = kira_macho_proof_fnv1a(h, (uint64_t)slice->flags);
    h = kira_macho_proof_fnv1a(h, vm_base);
    h = kira_macho_proof_fnv1a(h, (uint64_t)huge_span);
    h = kira_macho_proof_fnv1a(h, (uint64_t)mapped_count);

    for (uint32_t i = 0U; i < nsegs; i++) {
        const kira_macho_segment_t *seg = &slice->segments[i];
        if (strcmp(seg->segname, "__PAGEZERO") == 0 || seg->vmsize == 0ULL) {
            continue;
        }
        uint64_t arena_off = seg->vmaddr - vm_base;
        uint64_t aligned_off = 0ULL;
        if (!macho_align_up_checked(arena_off, page_align, &aligned_off) ||
            aligned_off != arena_off ||
            !range_ok(arena_off, seg->vmsize, (uint64_t)huge_span)) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        h = kira_macho_proof_fnv1a(h, read_le64((const uint8_t *)seg->segname));
        h = kira_macho_proof_fnv1a(h, read_le64((const uint8_t *)seg->segname + 8));
        h = kira_macho_proof_fnv1a(h, seg->vmaddr);
        h = kira_macho_proof_fnv1a(h, seg->vmsize);
        h = kira_macho_proof_fnv1a(h, seg->fileoff);
        h = kira_macho_proof_fnv1a(h, seg->filesize);
        h = kira_macho_proof_fnv1a(h, arena_off);
        h = kira_macho_proof_fnv1a(h, (uint64_t)seg->initprot);
        h = kira_macho_proof_fnv1a(h, (uint64_t)seg->maxprot);
    }

    h = kira_macho_proof_fnv1a(h, (uint64_t)(has_entry ? 1U : 0U));
    h = kira_macho_proof_fnv1a(h, entry_vaddr);

    *out_aligned_span = (uint64_t)huge_span;
    *out_entry_vaddr  = entry_vaddr;
    *out_digest       = h;
    return KIRA_MACHO_OK;
}

/*
 * Contract: macho_stage_verify_2m_arena
 *   requires:   image_buf != NULL, image_len >= KIRA_MACHO_HEADER64_SIZE,
 *               out_slice != NULL, out_aligned_span != NULL,
 *               out_entry_vaddr != NULL, out_digest != NULL.
 *   ensures:    no 4 MiB cap and < 64 KiB stack frame. Allocates a 2 MiB-aligned
 *               MADV_HUGEPAGE staging arena via kira_huge_alloc_tier (with safe
 *               heap fallback when mmap is unavailable), tracks explicit
 *               stage.mapped_len (exported via out_mapped_len when non-NULL),
 *               copies image_buf into staging, parses Mach-O64 headers/commands,
 *               and verifies non-overlapping segment bounds, W^X policy,
 *               __LINKEDIT containment, and deterministic replay digest.
 *               Always releases stage via kira_huge_free before returning.
 *   terminates: bounded by image_len copy, KIRA_MACHO_MAX_LOAD_CMDS, and
 *               KIRA_MACHO_MAX_SEGMENTS^2.
 *   effects:    temporarily allocates/frees a tiered staging arena; writes
 *               *out_slice, *out_aligned_span, *out_entry_vaddr, *out_digest,
 *               and optionally *out_mapped_len.
 */
static int macho_stage_verify_2m_arena(const uint8_t *image_buf,
                                       uint64_t image_len,
                                       kira_macho_slice_t *out_slice,
                                       uint64_t *out_aligned_span,
                                       uint64_t *out_entry_vaddr,
                                       uint64_t *out_digest,
                                       size_t *out_mapped_len) {
    if (!image_buf || !out_slice || !out_aligned_span ||
        !out_entry_vaddr || !out_digest) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (out_mapped_len) {
        *out_mapped_len = 0U;
    }
    if (image_len < (uint64_t)KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    if (image_len > (uint64_t)(SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U))) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    size_t stage_len = kira_huge_align_up((size_t)image_len, KIRA_HUGEPAGE_SIZE);
    if (stage_len < KIRA_HUGEPAGE_SIZE || stage_len < (size_t)image_len) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    kira_huge_buf_t stage;
    kira_huge_alloc_meta_t stage_meta;
    memset(&stage, 0, sizeof(stage));
    memset(&stage_meta, 0, sizeof(stage_meta));
    if (!kira_huge_alloc_tier_policy(stage_len, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_STRICT, &stage, &stage_meta) ||
        !kira_huge_truss_buf_valid(&stage, stage_len) ||
        (stage.mapped_len > 0U && (!stage_meta.dontfork_ok || !stage_meta.trim_verified))) {
        kira_huge_free(&stage);
        return KIRA_MACHO_ERR_IO;
    }
    if (out_mapped_len) {
        *out_mapped_len = stage.mapped_len;
    }

    memcpy(stage.ptr, image_buf, (size_t)image_len);

    int rc = kira_macho_parse_slice((const uint8_t *)stage.ptr,
                                    (size_t)image_len,
                                    out_slice);
    if (rc == KIRA_MACHO_OK) {
        rc = kira_macho_validate_arena_layout(out_slice,
                                              image_len,
                                              4096ULL,
                                              out_aligned_span,
                                              out_entry_vaddr,
                                              out_digest);
    }

    kira_huge_free(&stage);
    return rc;
}

/*
 * Contract: macho_verify_codesig_bounds
 *   requires:   slice != NULL, slice_len >= KIRA_MACHO_HEADER64_SIZE.
 *   ensures:    if slice->has_code_signature is false, returns KIRA_MACHO_OK.
 *               Otherwise enforces 16-byte alignment, datasize >= KIRA_MACHO_CODESIG_MIN_SIZE,
 *               overflow-safe containment inside [header_end, slice_len), containment
 *               inside __LINKEDIT when present, and non-overlap with writable or
 *               executable file-backed segments.
 *   terminates: bounded by slice->segment_count <= KIRA_MACHO_MAX_SEGMENTS.
 *   effects:    none (pure validation).
 */
static int macho_verify_codesig_bounds(const kira_macho_slice_t *slice,
                                       uint64_t slice_len) {
    if (!slice) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (!slice->has_code_signature) {
        return KIRA_MACHO_OK;
    }
    if (slice_len < (uint64_t)KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    if (slice->sizeofcmds > slice_len - (uint64_t)KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }

    uint64_t cmd_end = (uint64_t)KIRA_MACHO_HEADER64_SIZE + (uint64_t)slice->sizeofcmds;
    uint64_t cs_off  = (uint64_t)slice->codesig_offset;
    uint64_t cs_sz   = (uint64_t)slice->codesig_size;

    if (cs_sz < (uint64_t)KIRA_MACHO_CODESIG_MIN_SIZE ||
        (cs_off & 15ULL) != 0ULL ||
        cs_off < cmd_end ||
        !range_ok(cs_off, cs_sz, slice_len)) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }

    if (slice->has_linkedit) {
        if (!slice->linkedit_contained ||
            !subrange_ok(cs_off, cs_sz, slice->linkedit_fileoff, slice->linkedit_filesize)) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
    }

    uint32_t nsegs = slice->segment_count;
    if (nsegs > KIRA_MACHO_MAX_SEGMENTS) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }
    const uint32_t wx_mask = KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE;
    for (uint32_t i = 0U; i < nsegs; i++) {
        const kira_macho_segment_t *seg = &slice->segments[i];
        if (seg->filesize == 0ULL || strcmp(seg->segname, "__LINKEDIT") == 0) {
            continue;
        }
        if ((seg->initprot & wx_mask) != 0U &&
            ranges_overlap(cs_off, cs_sz, seg->fileoff, seg->filesize)) {
            return KIRA_MACHO_ERR_LINKEDIT;
        }
    }
    return KIRA_MACHO_OK;
}

/*
 * Contract: macho_select_fat_slice_index
 *   requires:   idx != NULL, out_index != NULL, total_len >= KIRA_MACHO_FAT_HEADER_SIZE.
 *   ensures:    validates every Fat descriptor in idx (non-zero cputype, align <= 31,
 *               slice_offset aligned to (1ULL << align), overflow-safe bounds within
 *               total_len, pairwise non-overlap, unique (cputype, cpusubtype)).
 *               Selects the first slice matching preferred_cputype, or index 0 when
 *               preferred_cputype == 0. On KIRA_MACHO_OK writes *out_index.
 *   terminates: O(nfat_arch^2) bounded by KIRA_MACHO_MAX_FAT_ARCHS.
 *   effects:    writes *out_index on success.
 */
static int macho_select_fat_slice_index(const kira_macho_fat_index_t *idx,
                                        uint64_t total_len,
                                        uint32_t preferred_cputype,
                                        uint32_t *out_index) {
    if (!idx || !out_index) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (idx->slice_count == 0U || idx->slice_count > KIRA_MACHO_MAX_FAT_ARCHS) {
        return KIRA_MACHO_ERR_FAT_COUNT;
    }

    uint64_t entry_sz = (idx->format == KIRA_MACHO_FMT_FAT64)
                            ? (uint64_t)KIRA_MACHO_FAT_ARCH64_SIZE
                            : (uint64_t)KIRA_MACHO_FAT_ARCH_SIZE;
    uint64_t header_end = (uint64_t)KIRA_MACHO_FAT_HEADER_SIZE +
                          ((uint64_t)idx->slice_count * entry_sz);

    uint32_t match_idx = UINT32_MAX;
    for (uint32_t i = 0U; i < idx->slice_count; i++) {
        const kira_macho_fat_arch_t *a = &idx->slices[i];
        if (a->cputype == 0U || a->align > 31U) {
            return KIRA_MACHO_ERR_FAT_BOUNDS;
        }
        uint64_t align_bytes = 1ULL << a->align;
        if ((a->slice_offset & (align_bytes - 1ULL)) != 0ULL) {
            return KIRA_MACHO_ERR_FAT_BOUNDS;
        }
        if (a->slice_offset < header_end ||
            a->slice_size < (uint64_t)KIRA_MACHO_HEADER64_SIZE ||
            !range_ok(a->slice_offset, a->slice_size, total_len)) {
            return KIRA_MACHO_ERR_FAT_BOUNDS;
        }
        uint32_t sub_i = a->cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        for (uint32_t j = i + 1U; j < idx->slice_count; j++) {
            const kira_macho_fat_arch_t *b = &idx->slices[j];
            if (ranges_overlap(a->slice_offset, a->slice_size,
                               b->slice_offset, b->slice_size)) {
                return KIRA_MACHO_ERR_FAT_OVERLAP;
            }
            uint32_t sub_j = b->cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
            if (a->cputype == b->cputype && sub_i == sub_j) {
                return KIRA_MACHO_ERR_FAT_MISMATCH;
            }
        }
        if (match_idx == UINT32_MAX &&
            (preferred_cputype == 0U || a->cputype == preferred_cputype)) {
            match_idx = i;
        }
    }

    if (match_idx == UINT32_MAX) {
        return KIRA_MACHO_ERR_FAT_MISMATCH;
    }
    *out_index = match_idx;
    return KIRA_MACHO_OK;
}

/*
 * Contract: macho_stage_fat_or_thin_2m_verify
 *   requires:   image_buf != NULL, image_len >= KIRA_MACHO_FAT_HEADER_SIZE,
 *               out_slice != NULL, out_aligned_span != NULL,
 *               out_entry_vaddr != NULL, out_digest != NULL.
 *   ensures:    accepts either a thin Mach-O 64-bit image or a universal Fat/Fat64
 *               image with zero 4 MiB cap and < 64 KiB stack usage. Validates Fat
 *               slice alignment/non-overlap and selects preferred_cputype (or first
 *               slice when 0). Stages the target slice into a 2 MiB-aligned
 *               MADV_HUGEPAGE arena via kira_huge_alloc_tier(KIRA_HUGE_TIER_2M, true),
 *               verifies LC_SEGMENT_64/LC_MAIN/LC_CODE_SIGNATURE bounds, W^X policy,
 *               and deterministic arena digest, and always frees staging memory.
 *   terminates: bounded by slice copy, nfat_arch^2, ncmds, and segment_count^2.
 *   effects:    temporarily allocates/frees a 2 MiB-tier staging arena; writes
 *               *out_slice, *out_aligned_span, *out_entry_vaddr, *out_digest, and
 *               optionally *out_stage_len (the aligned staging arena size).
 */
static int macho_stage_fat_or_thin_2m_verify(const uint8_t *image_buf,
                                             uint64_t image_len,
                                             uint32_t preferred_cputype,
                                             kira_macho_slice_t *out_slice,
                                             uint64_t *out_aligned_span,
                                             uint64_t *out_entry_vaddr,
                                             uint64_t *out_digest,
                                             size_t *out_stage_len) {
    if (!image_buf || !out_slice || !out_aligned_span ||
        !out_entry_vaddr || !out_digest) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (out_stage_len) {
        *out_stage_len = 0U;
    }
    if (image_len < (uint64_t)KIRA_MACHO_FAT_HEADER_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    if (image_len > (uint64_t)SIZE_MAX) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    const uint8_t *slice_ptr = image_buf;
    uint64_t slice_off = 0ULL;
    uint64_t slice_len = image_len;

    uint32_t be_magic = read_be32(image_buf);
    if (be_magic == KIRA_MACHO_FAT_MAGIC || be_magic == KIRA_MACHO_FAT_MAGIC_64) {
        kira_macho_fat_index_t idx;
        int frc = kira_macho_parse_fat_index(image_buf, (size_t)image_len, &idx);
        if (frc != KIRA_MACHO_OK) {
            return frc;
        }
        uint32_t chosen = 0U;
        frc = macho_select_fat_slice_index(&idx, image_len, preferred_cputype, &chosen);
        if (frc != KIRA_MACHO_OK) {
            return frc;
        }
        slice_off = idx.slices[chosen].slice_offset;
        slice_len = idx.slices[chosen].slice_size;
        slice_ptr = image_buf + (size_t)slice_off;
    } else if (image_len < (uint64_t)KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    if (slice_len < (uint64_t)KIRA_MACHO_HEADER64_SIZE ||
        slice_len > (uint64_t)(SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U))) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    size_t stage_len = kira_huge_align_up((size_t)slice_len, KIRA_HUGEPAGE_SIZE);
    if (stage_len < KIRA_HUGEPAGE_SIZE || stage_len < (size_t)slice_len) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    kira_huge_buf_t stage;
    kira_huge_alloc_meta_t stage_meta;
    memset(&stage, 0, sizeof(stage));
    memset(&stage_meta, 0, sizeof(stage_meta));
    if (!kira_huge_alloc_tier_policy(stage_len, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_STRICT, &stage, &stage_meta) ||
        !kira_huge_truss_buf_valid(&stage, stage_len) ||
        (stage.mapped_len > 0U && (!stage_meta.dontfork_ok || !stage_meta.trim_verified))) {
        kira_huge_free(&stage);
        return KIRA_MACHO_ERR_IO;
    }

    memcpy(stage.ptr, slice_ptr, (size_t)slice_len);

    int rc = kira_macho_parse_slice((const uint8_t *)stage.ptr,
                                    (size_t)slice_len,
                                    out_slice);
    if (rc == KIRA_MACHO_OK) {
        out_slice->slice_offset = slice_off;
        rc = kira_macho_verify_truss_wx(out_slice);
    }
    if (rc == KIRA_MACHO_OK) {
        rc = macho_verify_codesig_bounds(out_slice, slice_len);
    }
    if (rc == KIRA_MACHO_OK) {
        rc = kira_macho_validate_arena_layout(out_slice,
                                              slice_len,
                                              4096ULL,
                                              out_aligned_span,
                                              out_entry_vaddr,
                                              out_digest);
    }
    if (rc == KIRA_MACHO_OK && out_stage_len) {
        *out_stage_len = stage_len;
    }

    kira_huge_free(&stage);
    return rc;
}

/*
 * Contract: macho_validate_lc_dylib_str_bounds
 *   requires:   image_buf != NULL, image_len >= KIRA_MACHO_HEADER64_SIZE,
 *               slice != NULL.
 *   ensures:    walks every load command in [32, 32 + sizeofcmds) without
 *               overflow and returns KIRA_MACHO_OK iff every LC_LOAD_*_DYLIB
 *               and LC_ID_DYLIB command has cmdsize >= 24, name_off within
 *               [24, cmdsize), and a non-empty NUL-terminated string inside
 *               cmdsize.
 *   terminates: bounded by slice->ncmds <= KIRA_MACHO_MAX_LOAD_CMDS and
 *               individual cmdsize bytes scanned.
 *   effects:    none (pure validation).
 */
static int macho_validate_lc_dylib_str_bounds(const uint8_t *image_buf,
                                              uint64_t image_len,
                                              const kira_macho_slice_t *slice) {
    if (!image_buf || !slice) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (image_len < (uint64_t)KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    if (slice->ncmds > KIRA_MACHO_MAX_LOAD_CMDS ||
        !range_ok((uint64_t)KIRA_MACHO_HEADER64_SIZE, (uint64_t)slice->sizeofcmds, image_len)) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }

    bool be = slice->is_big_endian;
    uint64_t pos = (uint64_t)KIRA_MACHO_HEADER64_SIZE;
    uint64_t end = pos + (uint64_t)slice->sizeofcmds;

    for (uint32_t i = 0U; i < slice->ncmds; i++) {
        if (!range_ok(pos, (uint64_t)KIRA_MACHO_LC_HEADER_SIZE, end)) {
            return KIRA_MACHO_ERR_LC_BOUNDS;
        }
        const uint8_t *cmd_ptr = image_buf + (size_t)pos;
        uint32_t cmd     = read_u32(cmd_ptr + 0U, be);
        uint32_t cmdsize = read_u32(cmd_ptr + 4U, be);

        if (cmdsize < KIRA_MACHO_LC_HEADER_SIZE ||
            (cmdsize & 7U) != 0U ||
            !range_ok(pos, (uint64_t)cmdsize, end)) {
            return KIRA_MACHO_ERR_LC_BOUNDS;
        }

        if (is_load_dylib_cmd(cmd) || cmd == KIRA_MACHO_LC_ID_DYLIB) {
            if (cmdsize < KIRA_MACHO_DYLIB_CMD_MIN_SIZE) {
                return KIRA_MACHO_ERR_DYLIB_STR;
            }
            uint32_t name_off = read_u32(cmd_ptr + 8U, be);
            if (name_off < KIRA_MACHO_DYLIB_CMD_MIN_SIZE || name_off >= cmdsize) {
                return KIRA_MACHO_ERR_DYLIB_STR;
            }
            uint32_t max_scan = cmdsize - name_off;
            const void *nul = memchr(cmd_ptr + name_off, '\0', (size_t)max_scan);
            if (nul == NULL || nul == (const void *)(cmd_ptr + name_off)) {
                return KIRA_MACHO_ERR_DYLIB_STR;
            }
        }
        pos += (uint64_t)cmdsize;
    }

    return (pos == end) ? KIRA_MACHO_OK : KIRA_MACHO_ERR_LC_BOUNDS;
}

/*
 * Contract: macho_validate_and_stage_segments_2m
 *   requires:   image_buf != NULL, image_len >= KIRA_MACHO_HEADER64_SIZE,
 *               out_slice != NULL, out_arena != NULL.
 *   ensures:    no 4 MiB cap and < 64 KiB stack frame. Parses Mach-O64 headers
 *               and load commands, enforces overflow-safe vmaddr/vmsize and
 *               fileoff/filesize bounds, non-overlapping VM ranges, strict W^X
 *               (rejects PROT_WRITE|PROT_EXECUTE on any segment), NUL-terminated
 *               LC_LOAD_DYLIB strings inside cmdsize, and executable-segment
 *               containment for LC_MAIN/LC_UNIXTHREAD entry points. Allocates a
 *               2 MiB-aligned MADV_HUGEPAGE arena via
 *               kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, true, out_arena),
 *               stages file-backed non-__PAGEZERO segments at (vmaddr - vm_base),
 *               and fails closed (calling kira_huge_free(out_arena)) on any error.
 *               On KIRA_MACHO_OK caller owns *out_arena and must release it with
 *               kira_huge_free(out_arena).
 *   terminates: bounded by KIRA_MACHO_MAX_LOAD_CMDS, KIRA_MACHO_MAX_SEGMENTS^2,
 *               and total staged file-backed bytes.
 *   effects:    allocates a 2 MiB-tier arena into *out_arena (or leaves it zeroed
 *               on error); writes *out_slice and optional output scalars.
 */
static int macho_validate_and_stage_segments_2m(const uint8_t *image_buf,
                                                uint64_t image_len,
                                                kira_macho_slice_t *out_slice,
                                                kira_huge_buf_t *out_arena,
                                                uint64_t *out_vm_base,
                                                uint64_t *out_entry_off,
                                                uint32_t *out_staged_count) {
    if (!image_buf || !out_slice || !out_arena) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out_arena, 0, sizeof(*out_arena));
    if (out_vm_base) {
        *out_vm_base = 0ULL;
    }
    if (out_entry_off) {
        *out_entry_off = 0ULL;
    }
    if (out_staged_count) {
        *out_staged_count = 0U;
    }
    if (image_len < (uint64_t)KIRA_MACHO_HEADER64_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    if (image_len > (uint64_t)SIZE_MAX) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    int rc = kira_macho_parse_slice(image_buf, (size_t)image_len, out_slice);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    rc = macho_validate_lc_dylib_str_bounds(image_buf, image_len, out_slice);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    uint32_t nsegs = out_slice->segment_count;
    if (out_slice->total_segment_count > nsegs || nsegs > KIRA_MACHO_MAX_SEGMENTS) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    /* Pass 1: validate segment bounds, W^X, non-overlap, and compute VM span */
    const uint32_t wx_mask = KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE;
    uint64_t vm_base = UINT64_MAX;
    uint64_t vm_end  = 0ULL;
    bool have_mapped = false;

    for (uint32_t i = 0U; i < nsegs; i++) {
        const kira_macho_segment_t *seg = &out_slice->segments[i];
        if ((seg->initprot & wx_mask) == wx_mask ||
            (seg->maxprot & wx_mask) == wx_mask ||
            macho_segment_rwx_rejected(seg)) {
            return KIRA_MACHO_ERR_WX_VIOLATION;
        }
        if (seg->vmsize > UINT64_MAX - seg->vmaddr) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        if (seg->filesize > seg->vmsize ||
            !range_ok(seg->fileoff, seg->filesize, image_len)) {
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }

        if (strcmp(seg->segname, "__PAGEZERO") == 0) {
            if (seg->filesize != 0ULL || seg->initprot != 0U || seg->maxprot != 0U) {
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
            continue;
        }
        if (seg->vmsize == 0ULL) {
            continue;
        }

        for (uint32_t j = i + 1U; j < nsegs; j++) {
            const kira_macho_segment_t *other = &out_slice->segments[j];
            if (strcmp(other->segname, "__PAGEZERO") == 0 || other->vmsize == 0ULL) {
                continue;
            }
            if (ranges_overlap(seg->vmaddr, seg->vmsize, other->vmaddr, other->vmsize)) {
                return KIRA_MACHO_ERR_SEG_BOUNDS;
            }
        }

        uint64_t seg_end = seg->vmaddr + seg->vmsize;
        if (seg->vmaddr < vm_base) {
            vm_base = seg->vmaddr;
        }
        if (seg_end > vm_end) {
            vm_end = seg_end;
        }
        have_mapped = true;
    }

    if (!have_mapped || vm_end <= vm_base) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }

    rc = kira_macho_verify_truss_wx(out_slice);
    if (rc != KIRA_MACHO_OK) {
        return rc;
    }

    /* Pass 2: validate LC_MAIN / LC_UNIXTHREAD entry inside an executable segment */
    uint64_t entry_vaddr = 0ULL;
    uint64_t entry_off   = 0ULL;
    bool has_entry = out_slice->has_main || out_slice->has_unixthread;
    if (has_entry) {
        bool entry_ok = false;
        for (uint32_t i = 0U; i < nsegs; i++) {
            const kira_macho_segment_t *seg = &out_slice->segments[i];
            if (strcmp(seg->segname, "__PAGEZERO") == 0 || seg->filesize == 0ULL) {
                continue;
            }
            if ((seg->initprot & KIRA_MACHO_VM_PROT_EXECUTE) == 0U ||
                (seg->initprot & KIRA_MACHO_VM_PROT_WRITE) != 0U) {
                continue;
            }
            if (out_slice->has_main) {
                if (out_slice->entryoff >= seg->fileoff &&
                    (out_slice->entryoff - seg->fileoff) < seg->filesize) {
                    uint64_t delta = out_slice->entryoff - seg->fileoff;
                    if (delta <= UINT64_MAX - seg->vmaddr) {
                        entry_vaddr = seg->vmaddr + delta;
                        entry_ok = true;
                        break;
                    }
                }
            } else if (out_slice->has_unixthread) {
                if (out_slice->unixthread_pc >= seg->vmaddr &&
                    (out_slice->unixthread_pc - seg->vmaddr) < seg->filesize) {
                    entry_vaddr = out_slice->unixthread_pc;
                    entry_ok = true;
                    break;
                }
            }
        }
        if (!entry_ok || entry_vaddr < vm_base || entry_vaddr >= vm_end) {
            return KIRA_MACHO_ERR_MAIN_BOUNDS;
        }
        entry_off = entry_vaddr - vm_base;
    }

    /* Pass 3: allocate 2 MiB MADV_HUGEPAGE arena and stage file-backed segments */
    uint64_t span = vm_end - vm_base;
    uint64_t aligned_span = 0ULL;
    if (!macho_align_up_checked(span, (uint64_t)KIRA_HUGEPAGE_SIZE, &aligned_span) ||
        aligned_span < (uint64_t)KIRA_HUGEPAGE_SIZE ||
        aligned_span > (uint64_t)SIZE_MAX) {
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    kira_huge_buf_t arena;
    kira_huge_alloc_meta_t arena_meta;
    memset(&arena, 0, sizeof(arena));
    memset(&arena_meta, 0, sizeof(arena_meta));
    if (!kira_huge_alloc_tier_policy((size_t)aligned_span, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_STRICT, &arena, &arena_meta) ||
        !kira_huge_truss_buf_valid(&arena, (size_t)aligned_span) ||
        (arena.mapped_len > 0U && (!arena_meta.dontfork_ok || !arena_meta.trim_verified))) {
        kira_huge_free(&arena);
        return KIRA_MACHO_ERR_IO;
    }

    uint32_t staged = 0U;
    for (uint32_t i = 0U; i < nsegs; i++) {
        const kira_macho_segment_t *seg = &out_slice->segments[i];
        if (strcmp(seg->segname, "__PAGEZERO") == 0 || seg->vmsize == 0ULL) {
            continue;
        }
        if (seg->vmaddr < vm_base) {
            kira_huge_free(&arena);
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        uint64_t arena_off = seg->vmaddr - vm_base;
        if (!range_ok(arena_off, seg->vmsize, aligned_span) ||
            !range_ok(seg->fileoff, seg->filesize, image_len)) {
            kira_huge_free(&arena);
            return KIRA_MACHO_ERR_SEG_BOUNDS;
        }
        if (seg->filesize > 0ULL) {
            uint8_t *dst = (uint8_t *)arena.ptr + (size_t)arena_off;
            memcpy(dst, image_buf + (size_t)seg->fileoff, (size_t)seg->filesize);
        }
        staged++;
    }

    *out_arena = arena;
    if (out_vm_base) {
        *out_vm_base = vm_base;
    }
    if (out_entry_off) {
        *out_entry_off = entry_off;
    }
    if (out_staged_count) {
        *out_staged_count = staged;
    }
    return KIRA_MACHO_OK;
}


/*
 * Contract: kira_macho_selftest
 *   requires:   none.
 *   ensures:    returns KIRA_MACHO_OK (0) iff all self-tests pass, including
 *               header/fat parsing, W^X and __LINKEDIT checks, chained fixups,
 *               and 2 MiB MADV_HUGEPAGE staging verification with zero leaks.
 *   terminates: bounded deterministic test suite.
 *   effects:    creates/unlinks temporary file in /tmp and allocates/frees test arenas.
 */
int kira_macho_selftest(void) {
    uint8_t bin[256];
    kira_macho_fat_index_t idx;
    kira_macho_slice_t slice;
    char path[128];
    int fd;

    memset(bin, 0, sizeof(bin));
    /* Header: 2 load commands (LC_SEGMENT_64 __LINKEDIT + LC_CODE_SIGNATURE), sizeofcmds = 88 */
    write_le32_st(bin + 0, KIRA_MACHO_MAGIC_64);
    write_le32_st(bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    write_le32_st(bin + 8, KIRA_MACHO_CPU_SUBTYPE_ARM64E);
    write_le32_st(bin + 12, KIRA_MACHO_MH_EXECUTE);
    write_le32_st(bin + 16, 2U);
    write_le32_st(bin + 20, 88U);
    write_le32_st(bin + 24, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);

    /* LC_SEGMENT_64 __LINKEDIT at 32 (72 bytes) */
    write_le32_st(bin + 32, KIRA_MACHO_LC_SEGMENT_64);
    write_le32_st(bin + 36, 72U);
    memcpy(bin + 40, "__LINKEDIT", 10U);
    write_le64_st(bin + 56, 0x100004000ULL);
    write_le64_st(bin + 64, 128ULL);
    write_le64_st(bin + 72, 128ULL); /* fileoff */
    write_le64_st(bin + 80, 128ULL); /* filesize */
    write_le32_st(bin + 88, KIRA_MACHO_VM_PROT_READ);
    write_le32_st(bin + 92, KIRA_MACHO_VM_PROT_READ);

    /* LC_CODE_SIGNATURE at 104 (16 bytes), 16B aligned & contained in [128, 256) */
    write_le32_st(bin + 104, KIRA_MACHO_LC_CODE_SIGNATURE);
    write_le32_st(bin + 108, 16U);
    write_le32_st(bin + 112, 160U);
    write_le32_st(bin + 116, 64U);

    if (kira_macho_parse(bin, sizeof(bin), &idx, &slice) != KIRA_MACHO_OK ||
        !slice.linkedit_contained ||
        kira_macho_verify_truss_wx(&slice) != KIRA_MACHO_OK) {
        return -1;
    }

    /* Stream parse via 16 KiB pread */
    (void)snprintf(path, sizeof(path), "/tmp/kira_macho_st_%ld.bin", (long)getpid());
    fd = open(path, O_CREAT | O_TRUNC | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -2;
    }
    if (write(fd, bin, sizeof(bin)) != (ssize_t)sizeof(bin)) {
        (void)close(fd);
        (void)unlink(path);
        return -3;
    }
    (void)close(fd);

    if (kira_macho_parse_file(path, &idx, &slice) != KIRA_MACHO_OK ||
        !slice.linkedit_contained ||
        kira_macho_verify_truss_wx(&slice) != KIRA_MACHO_OK) {
        (void)unlink(path);
        return -4;
    }
    (void)unlink(path);

    /* Escaped LC_CODE_SIGNATURE outside __LINKEDIT must fail */
    write_le32_st(bin + 112, 120U); /* not 16B aligned & < 128 fileoff */
    if (kira_macho_parse(bin, sizeof(bin), &idx, &slice) == KIRA_MACHO_OK) {
        return -5;
    }
    /* Test unaligned LC_CODE_SIGNATURE (offset 132) */
    write_le32_st(bin + 112, 132U);
    if (kira_macho_parse(bin, sizeof(bin), &idx, &slice) != KIRA_MACHO_ERR_LC_BOUNDS) {
        return -6;
    }
    write_le32_st(bin + 112, 160U);

    /* W^X violation on __LINKEDIT must fail */
    write_le32_st(bin + 88, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
    write_le32_st(bin + 92, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
    if (kira_macho_parse(bin, sizeof(bin), &idx, &slice) != KIRA_MACHO_OK ||
        kira_macho_verify_truss_wx(&slice) != KIRA_MACHO_ERR_WX_VIOLATION) {
        return -7;
    }

    /* Hardened LC_MAIN + LC_LOAD_DYLINKER + LC_DYLD_CHAINED_FIXUPS + exec arena test */
    uint8_t exec_bin[1024];
    memset(exec_bin, 0, sizeof(exec_bin));
    uint32_t off = KIRA_MACHO_HEADER64_SIZE;

    /* LC_SEGMENT_64 __TEXT [0x100000000, +0x4000) file [0, 512) RX */
    write_le32_st(exec_bin + off + 0, KIRA_MACHO_LC_SEGMENT_64);
    write_le32_st(exec_bin + off + 4, 72U);
    memcpy(exec_bin + off + 8, "__TEXT", 6U);
    write_le64_st(exec_bin + off + 24, 0x100000000ULL);
    write_le64_st(exec_bin + off + 32, 0x4000ULL);
    write_le64_st(exec_bin + off + 40, 0ULL);
    write_le64_st(exec_bin + off + 48, 512ULL);
    write_le32_st(exec_bin + off + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    write_le32_st(exec_bin + off + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    off += 72U;

    /* LC_SEGMENT_64 __DATA [0x100004000, +0x4000) file [512, 768) RW */
    write_le32_st(exec_bin + off + 0, KIRA_MACHO_LC_SEGMENT_64);
    write_le32_st(exec_bin + off + 4, 72U);
    memcpy(exec_bin + off + 8, "__DATA", 6U);
    write_le64_st(exec_bin + off + 24, 0x100004000ULL);
    write_le64_st(exec_bin + off + 32, 0x4000ULL);
    write_le64_st(exec_bin + off + 40, 512ULL);
    write_le64_st(exec_bin + off + 48, 256ULL);
    write_le32_st(exec_bin + off + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
    write_le32_st(exec_bin + off + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
    off += 72U;

    /* LC_SEGMENT_64 __LINKEDIT [0x100008000, +0x4000) file [768, 1024) R */
    write_le32_st(exec_bin + off + 0, KIRA_MACHO_LC_SEGMENT_64);
    write_le32_st(exec_bin + off + 4, 72U);
    memcpy(exec_bin + off + 8, "__LINKEDIT", 10U);
    write_le64_st(exec_bin + off + 24, 0x100008000ULL);
    write_le64_st(exec_bin + off + 32, 0x4000ULL);
    write_le64_st(exec_bin + off + 40, 768ULL);
    write_le64_st(exec_bin + off + 48, 256ULL);
    write_le32_st(exec_bin + off + 56, KIRA_MACHO_VM_PROT_READ);
    write_le32_st(exec_bin + off + 60, KIRA_MACHO_VM_PROT_READ);
    off += 72U;

    /* LC_MAIN at off (24 bytes): entryoff = 448 (4B aligned, in __TEXT), stacksize = 0x10000 */
    uint32_t main_off = off;
    write_le32_st(exec_bin + off + 0, KIRA_MACHO_LC_MAIN);
    write_le32_st(exec_bin + off + 4, KIRA_MACHO_MAIN_CMD_SIZE);
    write_le64_st(exec_bin + off + 8, 448ULL);
    write_le64_st(exec_bin + off + 16, 0x10000ULL);
    off += KIRA_MACHO_MAIN_CMD_SIZE;

    /* LC_LOAD_DYLINKER at off (32 bytes): "/usr/lib/dyld" */
    uint32_t dyld_off = off;
    write_le32_st(exec_bin + off + 0, KIRA_MACHO_LC_LOAD_DYLINKER);
    write_le32_st(exec_bin + off + 4, 32U);
    write_le32_st(exec_bin + off + 8, 12U);
    memcpy(exec_bin + off + 12, "/usr/lib/dyld", 14U);
    off += 32U;

    /* LC_DYLD_CHAINED_FIXUPS at off (16 bytes): [768, 832) 8B aligned inside __LINKEDIT */
    uint32_t fix_off = off;
    write_le32_st(exec_bin + off + 0, KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS);
    write_le32_st(exec_bin + off + 4, KIRA_MACHO_LINKEDIT_CMD_SIZE);
    write_le32_st(exec_bin + off + 8, 768U);
    write_le32_st(exec_bin + off + 12, 64U);
    off += KIRA_MACHO_LINKEDIT_CMD_SIZE;

    /* Header for exec_bin */
    write_le32_st(exec_bin + 0, KIRA_MACHO_MAGIC_64);
    write_le32_st(exec_bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    write_le32_st(exec_bin + 8, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    write_le32_st(exec_bin + 12, KIRA_MACHO_MH_EXECUTE);
    write_le32_st(exec_bin + 16, 6U);
    write_le32_st(exec_bin + 20, off - KIRA_MACHO_HEADER64_SIZE);
    write_le32_st(exec_bin + 24, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);

    /* Marker ARM64 RET (0xD65F03C0) at entryoff 448 */
    write_le32_st(exec_bin + 448, 0xD65F03C0U);

    if (kira_macho_parse(exec_bin, sizeof(exec_bin), &idx, &slice) != KIRA_MACHO_OK) {
        return -8;
    }

    kira_macho_exec_arena_t arena;
    if (kira_macho_prepare_exec_arena(&slice, exec_bin, sizeof(exec_bin), &arena) != KIRA_MACHO_OK) {
        return -9;
    }
    if (!arena.has_entry ||
        arena.entry_vaddr != 0x1000001C0ULL ||
        arena.entry_arena_off != 448ULL ||
        arena.mapped_count != 3U ||
        arena.arena.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_macho_free_exec_arena(&arena);
        return -10;
    }
    kira_macho_free_exec_arena(&arena);
    if (arena.arena.ptr != NULL) {
        return -11;
    }

    /* Negative contract tests: unaligned ARM64 LC_MAIN entryoff, traversal dylinker, unaligned fixups */
    write_le64_st(exec_bin + main_off + 8, 449ULL);
    if (kira_macho_parse(exec_bin, sizeof(exec_bin), &idx, &slice) != KIRA_MACHO_ERR_MAIN_BOUNDS) {
        return -12;
    }
    write_le64_st(exec_bin + main_off + 8, 448ULL);

    memcpy(exec_bin + dyld_off + 12, "/usr/../dyld\0", 13U);
    if (kira_macho_parse(exec_bin, sizeof(exec_bin), &idx, &slice) != KIRA_MACHO_ERR_DYLIB_STR) {
        return -13;
    }
    memcpy(exec_bin + dyld_off + 12, "/usr/lib/dyld", 14U);

    write_le32_st(exec_bin + fix_off + 8, 770U); /* not 8B aligned */
    if (kira_macho_parse(exec_bin, sizeof(exec_bin), &idx, &slice) != KIRA_MACHO_ERR_LC_BOUNDS) {
        return -14;
    }

    /* Negative LC_UNIXTHREAD test: invalid count/flavor must fail */
    uint8_t ut_bin[512];
    memset(ut_bin, 0, sizeof(ut_bin));
    uint32_t ut_cmdsize = KIRA_MACHO_UNIXTHREAD_MIN_SIZE + (KIRA_MACHO_ARM_THREAD_STATE64_COUNT * 4U);
    write_le32_st(ut_bin + 0, KIRA_MACHO_MAGIC_64);
    write_le32_st(ut_bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    write_le32_st(ut_bin + 8, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    write_le32_st(ut_bin + 12, KIRA_MACHO_MH_EXECUTE);
    write_le32_st(ut_bin + 16, 1U);
    write_le32_st(ut_bin + 20, ut_cmdsize);
    write_le32_st(ut_bin + 32, KIRA_MACHO_LC_UNIXTHREAD);
    write_le32_st(ut_bin + 36, ut_cmdsize);
    write_le32_st(ut_bin + 40, KIRA_MACHO_ARM_THREAD_STATE64);
    write_le32_st(ut_bin + 44, KIRA_MACHO_ARM_THREAD_STATE64_COUNT);
    write_le64_st(ut_bin + 48 + KIRA_MACHO_ARM64_PC_OFF, 0x100001000ULL);
    if (kira_macho_parse(ut_bin, sizeof(ut_bin), &idx, &slice) != KIRA_MACHO_OK ||
        !slice.has_unixthread ||
        slice.unixthread_pc != 0x100001000ULL) {
        return -15;
    }
    write_le32_st(ut_bin + 44, 4U); /* mismatched count */
    if (kira_macho_parse(ut_bin, sizeof(ut_bin), &idx, &slice) == KIRA_MACHO_OK) {
        return -16;
    }

    if (kira_macho_int8_anomaly_score(0U, 0U, 0U, 0U) != 0U ||
        kira_macho_int8_anomaly_score(1U, 1U, 1U, 1U) == 0U ||
        kira_macho_int8_anomaly_score(100U, 100U, 100U, 100U) != 127U ||
        kira_macho_int8_anomaly_score(0x08000000U, 0U, 0U, 0U) != 127U ||
        kira_macho_int8_anomaly_score(0U, 0x10000000U, 0U, 0U) != 127U ||
        kira_macho_int8_anomaly_score(UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX) != 127U) {
        return -17;
    }

    /* LC_SYMTAB + LC_DYSYMTAB + __LINKEDIT containment & fd exec arena test */
    uint8_t sym_bin[1024];
    memset(sym_bin, 0, sizeof(sym_bin));
    uint32_t soff = KIRA_MACHO_HEADER64_SIZE;

    /* LC_SEGMENT_64 __TEXT [0x100000000, +0x4000) file [0, 512) RX */
    write_le32_st(sym_bin + soff + 0, KIRA_MACHO_LC_SEGMENT_64);
    write_le32_st(sym_bin + soff + 4, 72U);
    memcpy(sym_bin + soff + 8, "__TEXT", 6U);
    write_le64_st(sym_bin + soff + 24, 0x100000000ULL);
    write_le64_st(sym_bin + soff + 32, 0x4000ULL);
    write_le64_st(sym_bin + soff + 40, 0ULL);
    write_le64_st(sym_bin + soff + 48, 512ULL);
    write_le32_st(sym_bin + soff + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    write_le32_st(sym_bin + soff + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    soff += 72U;

    /* LC_SEGMENT_64 __LINKEDIT [0x100004000, +0x4000) file [512, 1024) R */
    write_le32_st(sym_bin + soff + 0, KIRA_MACHO_LC_SEGMENT_64);
    write_le32_st(sym_bin + soff + 4, 72U);
    memcpy(sym_bin + soff + 8, "__LINKEDIT", 10U);
    write_le64_st(sym_bin + soff + 24, 0x100004000ULL);
    write_le64_st(sym_bin + soff + 32, 0x4000ULL);
    write_le64_st(sym_bin + soff + 40, 512ULL);
    write_le64_st(sym_bin + soff + 48, 512ULL);
    write_le32_st(sym_bin + soff + 56, KIRA_MACHO_VM_PROT_READ);
    write_le32_st(sym_bin + soff + 60, KIRA_MACHO_VM_PROT_READ);
    soff += 72U;

    /* LC_SYMTAB: 4 nlist_64 entries at [512, 576), strtab at [576, 640) */
    uint32_t symtab_off = soff;
    write_le32_st(sym_bin + soff + 0, KIRA_MACHO_LC_SYMTAB);
    write_le32_st(sym_bin + soff + 4, KIRA_MACHO_SYMTAB_CMD_SIZE);
    write_le32_st(sym_bin + soff + 8, 512U);
    write_le32_st(sym_bin + soff + 12, 4U);
    write_le32_st(sym_bin + soff + 16, 576U);
    write_le32_st(sym_bin + soff + 20, 64U);
    soff += KIRA_MACHO_SYMTAB_CMD_SIZE;

    /* LC_DYSYMTAB: local [0,2), extdef [2,3), undef [3,4), indirectsyms at [640, 656) */
    uint32_t dysym_off = soff;
    write_le32_st(sym_bin + soff + 0, KIRA_MACHO_LC_DYSYMTAB);
    write_le32_st(sym_bin + soff + 4, KIRA_MACHO_DYSYMTAB_CMD_SIZE);
    write_le32_st(sym_bin + soff + 8, 0U);
    write_le32_st(sym_bin + soff + 12, 2U);
    write_le32_st(sym_bin + soff + 16, 2U);
    write_le32_st(sym_bin + soff + 20, 1U);
    write_le32_st(sym_bin + soff + 24, 3U);
    write_le32_st(sym_bin + soff + 28, 1U);
    write_le32_st(sym_bin + soff + 56, 640U);
    write_le32_st(sym_bin + soff + 60, 4U);
    soff += KIRA_MACHO_DYSYMTAB_CMD_SIZE;

    /* LC_MAIN at 448 */
    write_le32_st(sym_bin + soff + 0, KIRA_MACHO_LC_MAIN);
    write_le32_st(sym_bin + soff + 4, KIRA_MACHO_MAIN_CMD_SIZE);
    write_le64_st(sym_bin + soff + 8, 448ULL);
    write_le64_st(sym_bin + soff + 16, 0x10000ULL);
    soff += KIRA_MACHO_MAIN_CMD_SIZE;

    write_le32_st(sym_bin + 0, KIRA_MACHO_MAGIC_64);
    write_le32_st(sym_bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    write_le32_st(sym_bin + 8, KIRA_MACHO_CPU_SUBTYPE_ARM64E);
    write_le32_st(sym_bin + 12, KIRA_MACHO_MH_EXECUTE);
    write_le32_st(sym_bin + 16, 5U);
    write_le32_st(sym_bin + 20, soff - KIRA_MACHO_HEADER64_SIZE);
    write_le32_st(sym_bin + 24, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);

    if (kira_macho_parse(sym_bin, sizeof(sym_bin), &idx, &slice) != KIRA_MACHO_OK ||
        !slice.has_symtab || slice.nsyms != 4U ||
        !slice.has_dysymtab || slice.nindirectsyms != 4U ||
        !slice.linkedit_contained) {
        return -18;
    }

    if (kira_macho_find_slice_exact(&idx, KIRA_MACHO_CPU_TYPE_ARM64,
                                    KIRA_MACHO_CPU_SUBTYPE_ARM64E) == NULL) {
        return -19;
    }

    /* Stream exec arena directly from fd */
    (void)snprintf(path, sizeof(path), "/tmp/kira_macho_fd_arena_%ld.bin", (long)getpid());
    fd = open(path, O_CREAT | O_TRUNC | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -20;
    }
    if (write(fd, sym_bin, sizeof(sym_bin)) != (ssize_t)sizeof(sym_bin)) {
        (void)close(fd);
        (void)unlink(path);
        return -21;
    }
    if (kira_macho_prepare_exec_arena_fd(&slice, fd, &arena) != KIRA_MACHO_OK ||
        !arena.has_entry || arena.entry_vaddr != 0x1000001C0ULL) {
        kira_macho_free_exec_arena(&arena);
        (void)close(fd);
        (void)unlink(path);
        return -22;
    }
    kira_macho_free_exec_arena(&arena);
    (void)close(fd);
    (void)unlink(path);

    /* Negative: LC_DYSYMTAB index out of LC_SYMTAB nsyms range */
    write_le32_st(sym_bin + dysym_off + 28, 5U);
    if (kira_macho_parse(sym_bin, sizeof(sym_bin), &idx, &slice) != KIRA_MACHO_ERR_LC_BOUNDS) {
        return -23;
    }
    write_le32_st(sym_bin + dysym_off + 28, 1U);

    /* Negative: LC_SYMTAB overlapping strtab inside __LINKEDIT */
    write_le32_st(sym_bin + symtab_off + 16, 540U);
    if (kira_macho_parse(sym_bin, sizeof(sym_bin), &idx, &slice) != KIRA_MACHO_ERR_LINKEDIT) {
        return -24;
    }
    write_le32_st(sym_bin + symtab_off + 16, 576U);

    /* Negative: non-8-byte-aligned sizeofcmds */
    write_le32_st(sym_bin + 20, (soff - KIRA_MACHO_HEADER64_SIZE) + 4U);
    if (kira_macho_parse(sym_bin, sizeof(sym_bin), &idx, &slice) != KIRA_MACHO_ERR_LC_BOUNDS) {
        return -25;
    }

    /* Negative: malformed __PAGEZERO with non-zero initprot */
    uint8_t pz_bin[128];
    memset(pz_bin, 0, sizeof(pz_bin));
    write_le32_st(pz_bin + 0, KIRA_MACHO_MAGIC_64);
    write_le32_st(pz_bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    write_le32_st(pz_bin + 12, KIRA_MACHO_MH_EXECUTE);
    write_le32_st(pz_bin + 16, 1U);
    write_le32_st(pz_bin + 20, 72U);
    write_le32_st(pz_bin + 32, KIRA_MACHO_LC_SEGMENT_64);
    write_le32_st(pz_bin + 36, 72U);
    memcpy(pz_bin + 40, "__PAGEZERO", 10U);
    write_le64_st(pz_bin + 64, 0x100000000ULL);
    write_le32_st(pz_bin + 88, KIRA_MACHO_VM_PROT_READ);
    write_le32_st(pz_bin + 92, KIRA_MACHO_VM_PROT_READ);
    if (kira_macho_parse(pz_bin, sizeof(pz_bin), &idx, &slice) != KIRA_MACHO_ERR_SEG_BOUNDS) {
        return -26;
    }

    /* 6 MiB (> 4 MiB) 2 MiB MADV_HUGEPAGE arena allocation + truncated segment guard */
    write_le64_st(exec_bin + KIRA_MACHO_HEADER64_SIZE + 144U + 32U, 0x600000ULL); /* __LINKEDIT vmsize = 6 MiB */
    write_le32_st(exec_bin + fix_off + 8, 768U);
    if (kira_macho_parse(exec_bin, sizeof(exec_bin), &idx, &slice) != KIRA_MACHO_OK) {
        return -27;
    }
    if (kira_macho_prepare_exec_arena(&slice, exec_bin, sizeof(exec_bin), &arena) != KIRA_MACHO_OK ||
        arena.arena.mapped_len < (6U * 1024U * 1024U) ||
        !arena.wx_sealed) {
        kira_macho_free_exec_arena(&arena);
        return -28;
    }
    kira_truss_apple_proof_t proof;
    if (kira_macho_emit_proof(&slice, &arena, &proof) != KIRA_MACHO_OK ||
        kira_macho_verify_proof(&slice, &arena, &proof) != KIRA_MACHO_OK) {
        kira_macho_free_exec_arena(&arena);
        return -30;
    }
    proof.digest_lo ^= 1ULL;
    if (kira_macho_verify_proof(&slice, &arena, &proof) != KIRA_MACHO_ERR_HEADER) {
        kira_macho_free_exec_arena(&arena);
        return -31;
    }
    kira_macho_free_exec_arena(&arena);

    slice.total_segment_count = slice.segment_count + 1U;
    if (kira_macho_prepare_exec_arena(&slice, exec_bin, sizeof(exec_bin), &arena) != KIRA_MACHO_ERR_SEG_BOUNDS) {
        kira_macho_free_exec_arena(&arena);
        return -29;
    }

    /* Live Mach-O entry execution test in 2 MiB MADV_HUGEPAGE W^X arena */
#if defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64)
    memset(exec_bin, 0, sizeof(exec_bin));
    uint32_t run_off = KIRA_MACHO_HEADER64_SIZE;
    write_le32_st(exec_bin + run_off + 0, KIRA_MACHO_LC_SEGMENT_64);
    write_le32_st(exec_bin + run_off + 4, 72U);
    memcpy(exec_bin + run_off + 8, "__TEXT", 6U);
    write_le64_st(exec_bin + run_off + 24, 0x100000000ULL);
    write_le64_st(exec_bin + run_off + 32, 0x4000ULL);
    write_le64_st(exec_bin + run_off + 40, 0ULL);
    write_le64_st(exec_bin + run_off + 48, 512ULL);
    write_le32_st(exec_bin + run_off + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    write_le32_st(exec_bin + run_off + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    run_off += 72U;

    write_le32_st(exec_bin + run_off + 0, KIRA_MACHO_LC_MAIN);
    write_le32_st(exec_bin + run_off + 4, KIRA_MACHO_MAIN_CMD_SIZE);
    write_le64_st(exec_bin + run_off + 8, 256ULL);
    write_le64_st(exec_bin + run_off + 16, 0x10000ULL);
    run_off += KIRA_MACHO_MAIN_CMD_SIZE;

#if defined(__x86_64__) || defined(_M_X64)
    uint32_t host_cputype = KIRA_MACHO_CPU_TYPE_X86_64;
    uint32_t bad_cputype  = KIRA_MACHO_CPU_TYPE_ARM64;
    /* x86_64: mov rax, rdi; add rax, 7; ret */
    static const uint8_t x86_stub[8] = {
        0x48U, 0x89U, 0xF8U, 0x48U, 0x83U, 0xC0U, 0x07U, 0xC3U
    };
    memcpy(exec_bin + 256, x86_stub, sizeof(x86_stub));
#else
    uint32_t host_cputype = KIRA_MACHO_CPU_TYPE_ARM64;
    uint32_t bad_cputype  = KIRA_MACHO_CPU_TYPE_X86_64;
    /* aarch64: add x0, x0, #7; ret */
    write_le32_st(exec_bin + 256, 0x91001C00U);
    write_le32_st(exec_bin + 260, 0xD65F03C0U);
#endif

    write_le32_st(exec_bin + 0, KIRA_MACHO_MAGIC_64);
    write_le32_st(exec_bin + 4, host_cputype);
    write_le32_st(exec_bin + 8, 0U);
    write_le32_st(exec_bin + 12, KIRA_MACHO_MH_EXECUTE);
    write_le32_st(exec_bin + 16, 2U);
    write_le32_st(exec_bin + 20, run_off - KIRA_MACHO_HEADER64_SIZE);
    write_le32_st(exec_bin + 24, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);

    if (kira_macho_parse(exec_bin, sizeof(exec_bin), &idx, &slice) != KIRA_MACHO_OK ||
        kira_macho_prepare_exec_arena(&slice, exec_bin, sizeof(exec_bin), &arena) != KIRA_MACHO_OK) {
        kira_macho_free_exec_arena(&arena);
        return -32;
    }
    int64_t exec_out = 0;
    if (kira_macho_exec_arena_entry_ptr(&arena) == NULL ||
        kira_macho_exec_arena_run(&arena, bad_cputype, 35, &exec_out) != KIRA_MACHO_ERR_FAT_MISMATCH ||
        kira_macho_exec_arena_run(&arena, host_cputype, 35, &exec_out) != KIRA_MACHO_OK ||
        exec_out != 42) {
        kira_macho_free_exec_arena(&arena);
        return -33;
    }
    kira_macho_free_exec_arena(&arena);
#endif

    /* Negative: fd slice_offset + slice_size overflow / > INT64_MAX guard */
    if (kira_macho_parse_slice_fd(0, UINT64_MAX - 16ULL, 64ULL, &slice) != KIRA_MACHO_ERR_IO ||
        kira_macho_parse_fat_index_fd(0, (uint64_t)INT64_MAX + 1ULL, &idx) != KIRA_MACHO_ERR_IO) {
        return -34;
    }

    /* Contract helper checks: power-of-2 alignment and subtraction-safe overflow */
    uint64_t aligned_val = 0ULL;
    if (!macho_is_pow2_u64(4096ULL) ||
        !macho_is_pow2_u64((uint64_t)KIRA_HUGEPAGE_SIZE) ||
        macho_is_pow2_u64(0ULL) ||
        macho_is_pow2_u64(3072ULL) ||
        !macho_align_up_checked(4097ULL, (uint64_t)KIRA_HUGEPAGE_SIZE, &aligned_val) ||
        aligned_val != (uint64_t)KIRA_HUGEPAGE_SIZE ||
        macho_align_up_checked(UINT64_MAX, (uint64_t)KIRA_HUGEPAGE_SIZE, &aligned_val) ||
        macho_align_up_checked(4096ULL, 3U, &aligned_val)) {
        return -35;
    }

    /* Positive: >4 MiB segment fileoff (5 MiB) + deterministic FNV-1a-64 replay digest */
    {
        kira_macho_slice_t big_slice;
        memset(&big_slice, 0, sizeof(big_slice));
        big_slice.cputype             = KIRA_MACHO_CPU_TYPE_ARM64;
        big_slice.cpusubtype          = KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL;
        big_slice.filetype            = KIRA_MACHO_MH_EXECUTE;
        big_slice.flags               = KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION;
        big_slice.total_segment_count = 2U;
        big_slice.segment_count       = 2U;
        big_slice.has_main            = true;
        big_slice.entryoff            = 0x500040ULL; /* > 4 MiB file offset */
        big_slice.linkedit_contained  = true;

        memcpy(big_slice.segments[0].segname, "__TEXT", 7U);
        big_slice.segments[0].vmaddr   = 0x100000000ULL;
        big_slice.segments[0].vmsize   = 0x4000ULL;
        big_slice.segments[0].fileoff  = 0x500000ULL; /* 5 MiB (> 4 MiB) */
        big_slice.segments[0].filesize = 0x1000ULL;
        big_slice.segments[0].maxprot  = KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE;
        big_slice.segments[0].initprot = KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE;

        memcpy(big_slice.segments[1].segname, "__DATA", 7U);
        big_slice.segments[1].vmaddr   = 0x100004000ULL;
        big_slice.segments[1].vmsize   = 0x4000ULL;
        big_slice.segments[1].fileoff  = 0x501000ULL;
        big_slice.segments[1].filesize = 0x1000ULL;
        big_slice.segments[1].maxprot  = KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE;
        big_slice.segments[1].initprot = KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE;

        uint64_t span1 = 0ULL, entry1 = 0ULL, dig1 = 0ULL;
        uint64_t span2 = 0ULL, entry2 = 0ULL, dig2 = 0ULL;
        if (kira_macho_validate_arena_layout(&big_slice, 0x600000ULL, 4096ULL,
                                             &span1, &entry1, &dig1) != KIRA_MACHO_OK ||
            kira_macho_validate_arena_layout(&big_slice, 0x600000ULL, 4096ULL,
                                             &span2, &entry2, &dig2) != KIRA_MACHO_OK ||
            span1 != (uint64_t)KIRA_HUGEPAGE_SIZE ||
            entry1 != 0x100000040ULL ||
            span1 != span2 || entry1 != entry2 || dig1 != dig2 || dig1 == 0ULL) {
            return -36;
        }

        /* Digest sensitivity check: modifying segment mapping must change digest */
        big_slice.segments[1].vmsize = 0x8000ULL;
        uint64_t span3 = 0ULL, entry3 = 0ULL, dig3 = 0ULL;
        if (kira_macho_validate_arena_layout(&big_slice, 0x600000ULL, 4096ULL,
                                             &span3, &entry3, &dig3) != KIRA_MACHO_OK ||
            dig3 == dig1) {
            return -37;
        }

        /* Negative: strict W^X rejection on RWX segment */
        big_slice.segments[0].initprot = KIRA_MACHO_VM_PROT_READ |
                                         KIRA_MACHO_VM_PROT_WRITE |
                                         KIRA_MACHO_VM_PROT_EXECUTE;
        big_slice.segments[0].maxprot  = big_slice.segments[0].initprot;
        if (!macho_segment_rwx_rejected(&big_slice.segments[0]) ||
            kira_macho_verify_truss_wx(&big_slice) != KIRA_MACHO_ERR_WX_VIOLATION ||
            kira_macho_validate_arena_layout(&big_slice, 0x600000ULL, 4096ULL,
                                             &span3, &entry3, &dig3) != KIRA_MACHO_ERR_WX_VIOLATION) {
            return -38;
        }
    }

    /* Negative: malformed load-command overflow rejection (cmdsize, vmaddr+vmsize, nsects*80) */
    {
        uint8_t ovf_bin[128];
        memset(ovf_bin, 0, sizeof(ovf_bin));
        write_le32_st(ovf_bin + 0, KIRA_MACHO_MAGIC_64);
        write_le32_st(ovf_bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
        write_le32_st(ovf_bin + 12, KIRA_MACHO_MH_EXECUTE);
        write_le32_st(ovf_bin + 16, 1U);
        write_le32_st(ovf_bin + 20, 72U);

        /* Case A: cmdsize causing pos + cmdsize 32-bit wraparound */
        write_le32_st(ovf_bin + 32, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(ovf_bin + 36, 0xFFFFFFF8U);
        if (kira_macho_parse(ovf_bin, sizeof(ovf_bin), &idx, &slice) != KIRA_MACHO_ERR_LC_BOUNDS) {
            return -39;
        }

        /* Case B: vmaddr + vmsize 64-bit overflow */
        write_le32_st(ovf_bin + 36, 72U);
        memcpy(ovf_bin + 40, "__TEXT", 6U);
        write_le64_st(ovf_bin + 56, UINT64_MAX - 0xFFFULL);
        write_le64_st(ovf_bin + 64, 0x4000ULL);
        write_le32_st(ovf_bin + 88, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        write_le32_st(ovf_bin + 92, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        if (kira_macho_parse(ovf_bin, sizeof(ovf_bin), &idx, &slice) != KIRA_MACHO_ERR_SEG_BOUNDS) {
            return -40;
        }

        /* Case C: nsects * 80 overflow / exceeds cmdsize */
        write_le64_st(ovf_bin + 56, 0x100000000ULL);
        write_le64_st(ovf_bin + 64, 0x4000ULL);
        write_le32_st(ovf_bin + 96, 0x04000000U); /* nsects */
        if (kira_macho_parse(ovf_bin, sizeof(ovf_bin), &idx, &slice) != KIRA_MACHO_ERR_SEG_BOUNDS) {
            return -41;
        }
    }

    /* Chained fixups streaming validator/applier + proof-fold selftest */
    {
        uint8_t cf_img[4608];
        memset(cf_img, 0, sizeof(cf_img));
        kira_macho_slice_t cf_slice;
        memset(&cf_slice, 0, sizeof(cf_slice));
        cf_slice.segment_count       = 1U;
        cf_slice.total_segment_count = 1U;
        cf_slice.has_linkedit        = true;
        cf_slice.linkedit_contained  = true;
        cf_slice.linkedit_fileoff    = 4096ULL;
        cf_slice.linkedit_filesize   = 512ULL;
        cf_slice.has_chained_fixups  = true;
        cf_slice.chained_fixups_off  = 4096U;
        cf_slice.chained_fixups_size = 256U;

        /* dyld_chained_fixups_header at 4096 */
        write_le32_st(cf_img + 4096U + 0U, 0U);    /* fixups_version */
        write_le32_st(cf_img + 4096U + 4U, 28U);   /* starts_offset */
        write_le32_st(cf_img + 4096U + 8U, 128U);  /* imports_offset */
        write_le32_st(cf_img + 4096U + 12U, 144U); /* symbols_offset */
        write_le32_st(cf_img + 4096U + 16U, 0U);   /* imports_count */
        write_le32_st(cf_img + 4096U + 20U, 1U);   /* imports_format */

        /* dyld_chained_starts_in_image at 4124 */
        write_le32_st(cf_img + 4124U + 0U, 1U); /* seg_count */
        write_le32_st(cf_img + 4124U + 4U, 8U); /* seg_info_offset[0] */

        /* dyld_chained_starts_in_segment at 4132 (size=24, page_size=4096, PTR_64) */
        write_le32_st(cf_img + 4132U + 0U, 24U);
        cf_img[4132U + 4U] = 0x00U; cf_img[4132U + 5U] = 0x10U; /* page_size = 4096 */
        cf_img[4132U + 6U] = 0x02U; cf_img[4132U + 7U] = 0x00U; /* PTR_64 */
        write_le64_st(cf_img + 4132U + 8U, 0ULL);               /* segment_offset */
        write_le32_st(cf_img + 4132U + 16U, 0U);                /* max_valid_pointer */
        cf_img[4132U + 20U] = 0x01U; cf_img[4132U + 21U] = 0x00U; /* page_count = 1 */
        cf_img[4132U + 22U] = 0x40U; cf_img[4132U + 23U] = 0x00U; /* page_start[0] = 64 */

        /* Valid 2-entry rebase chain at offsets 64 -> 80 (stride 4 * next 4 = 16) */
        write_le64_st(cf_img + 64U, (4ULL << 51) | 0x100ULL);
        write_le64_st(cf_img + 80U, 0x200ULL);

        kira_truss_apple_proof_t cf_proof;
        memset(&cf_proof, 0, sizeof(cf_proof));
        cf_proof.magic     = KIRA_TRUSS_APPLE_MAGIC;
        cf_proof.version   = KIRA_TRUSS_APPLE_VER;
        cf_proof.domain    = KIRA_TRUSS_DOM_MACHO;
        cf_proof.digest_lo = 14695981039346656037ULL;
        cf_proof.digest_hi = 0x9E3779B97F4A7C15ULL;
        uint64_t orig_lo = cf_proof.digest_lo;
        uint64_t orig_hi = cf_proof.digest_hi;

        uint32_t fixup_cnt = 0U;
        uint64_t post_dig  = 0ULL;
        if (kira_macho_apply_chained_fixups(&cf_slice, cf_img, sizeof(cf_img),
                                            0x10000ULL, &cf_proof,
                                            &fixup_cnt, &post_dig) != KIRA_MACHO_OK ||
            fixup_cnt != 2U || post_dig == 0ULL ||
            read_le64(cf_img + 64U) != 0x10100ULL ||
            read_le64(cf_img + 80U) != 0x10200ULL ||
            cf_proof.reserved != 2U ||
            cf_proof.digest_lo == orig_lo || cf_proof.digest_hi == orig_hi) {
            return -42;
        }

        /* Negative: OOB next offset escaping page must fail closed */
        write_le64_st(cf_img + 64U, (0xFFFULL << 51) | 0x100ULL);
        if (kira_macho_apply_chained_fixups(&cf_slice, cf_img, sizeof(cf_img),
                                            0x10000ULL, NULL, NULL, NULL) != KIRA_MACHO_ERR_LINKEDIT) {
            return -43;
        }

        /* Negative: OOB / misaligned page_start and out-of-__LINKEDIT starts_offset */
        cf_img[4132U + 22U] = 0x42U; cf_img[4132U + 23U] = 0x00U; /* unaligned */
        if (kira_macho_apply_chained_fixups(&cf_slice, cf_img, sizeof(cf_img),
                                            0x10000ULL, NULL, NULL, NULL) != KIRA_MACHO_ERR_LINKEDIT) {
            return -44;
        }
        cf_img[4132U + 22U] = 0x00U; cf_img[4132U + 23U] = 0x10U; /* page_start = 4096 (OOB) */
        if (kira_macho_apply_chained_fixups(&cf_slice, cf_img, sizeof(cf_img),
                                            0x10000ULL, NULL, NULL, NULL) != KIRA_MACHO_ERR_LINKEDIT) {
            return -45;
        }
        write_le32_st(cf_img + 4096U + 4U, 600U); /* starts_offset OOB */
        if (kira_macho_apply_chained_fixups(&cf_slice, cf_img, sizeof(cf_img),
                                            0x10000ULL, NULL, NULL, NULL) != KIRA_MACHO_ERR_LINKEDIT) {
            return -46;
        }

        /* Direct INT8 delta-stride guard check: zero-stride and cycle/OOB rejected */
        uint64_t next_off = 0ULL;
        if (chained_delta_stride_guard(0ULL, 4ULL, 64ULL, 4096ULL, &next_off) ||
            chained_delta_stride_guard(1024ULL, 4ULL, 64ULL, 4096ULL, &next_off) ||
            !chained_delta_stride_guard(4ULL, 4ULL, 64ULL, 4096ULL, &next_off) ||
            next_off != 80ULL) {
            return -47;
        }
    }

    /* 2 MiB MADV_HUGEPAGE staging verification selftest (valid, truncated, overlapping) */
    {
        uint8_t st_img[256];
        memset(st_img, 0, sizeof(st_img));

        /* Minimal valid arm64 Mach-O64 image with one __TEXT segment */
        write_le32_st(st_img + 0U, KIRA_MACHO_MAGIC_64);
        write_le32_st(st_img + 4U, KIRA_MACHO_CPU_TYPE_ARM64);
        write_le32_st(st_img + 8U, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
        write_le32_st(st_img + 12U, KIRA_MACHO_MH_EXECUTE);
        write_le32_st(st_img + 16U, 1U);
        write_le32_st(st_img + 20U, 72U);
        write_le32_st(st_img + 24U, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);

        write_le32_st(st_img + 32U, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(st_img + 36U, 72U);
        memcpy(st_img + 40U, "__TEXT", 6U);
        write_le64_st(st_img + 56U, 0x100000000ULL);
        write_le64_st(st_img + 64U, 0x4000ULL);
        write_le64_st(st_img + 72U, 0ULL);
        write_le64_st(st_img + 80U, 256ULL);
        write_le32_st(st_img + 88U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        write_le32_st(st_img + 92U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);

        kira_macho_slice_t st_slice;
        uint64_t st_span = 0ULL;
        uint64_t st_entry = 0ULL;
        uint64_t st_digest = 0ULL;
        size_t st_mapped = 0U;

        if (macho_stage_verify_2m_arena(st_img, sizeof(st_img), &st_slice,
                                        &st_span, &st_entry, &st_digest,
                                        &st_mapped) != KIRA_MACHO_OK ||
            st_span != (uint64_t)KIRA_HUGEPAGE_SIZE ||
            st_digest == 0ULL ||
            (st_mapped != 0U && st_mapped < KIRA_HUGEPAGE_SIZE)) {
            return -48;
        }

        /* Negative: truncated segment payload (image_len < seg->filesize) */
        if (macho_stage_verify_2m_arena(st_img, 128ULL, &st_slice,
                                        &st_span, &st_entry, &st_digest,
                                        &st_mapped) != KIRA_MACHO_ERR_SEG_BOUNDS) {
            return -49;
        }

        /* Negative: overlapping LC_SEGMENT_64 VM ranges */
        write_le32_st(st_img + 16U, 2U);
        write_le32_st(st_img + 20U, 144U);
        write_le32_st(st_img + 104U, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(st_img + 108U, 72U);
        memcpy(st_img + 112U, "__DATA", 6U);
        write_le64_st(st_img + 128U, 0x100002000ULL); /* overlaps __TEXT [0x100000000, +0x4000) */
        write_le64_st(st_img + 136U, 0x4000ULL);
        write_le64_st(st_img + 144U, 0ULL);
        write_le64_st(st_img + 152U, 0ULL);
        write_le32_st(st_img + 160U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
        write_le32_st(st_img + 164U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);

        if (macho_stage_verify_2m_arena(st_img, sizeof(st_img), &st_slice,
                                        &st_span, &st_entry, &st_digest,
                                        &st_mapped) != KIRA_MACHO_ERR_SEG_BOUNDS) {
            return -50;
        }
    }

    /* Strict W^X segment planning (__TEXT RX, __DATA_CONST RO after fixup, __DATA RW, __LINKEDIT RO) */
    {
        uint32_t prot_out = 0U;
        const uint32_t R  = KIRA_MACHO_VM_PROT_READ;
        const uint32_t W  = KIRA_MACHO_VM_PROT_WRITE;
        const uint32_t X  = KIRA_MACHO_VM_PROT_EXECUTE;

        /* __TEXT: RX allowed, W rejected */
        if (kira_macho_plan_segment_prot("__TEXT", R | X, R | X, true, &prot_out) != KIRA_MACHO_OK ||
            prot_out != (R | X) ||
            kira_macho_plan_segment_prot("__TEXT", R | W, R | W, true, &prot_out) != KIRA_MACHO_ERR_WX_VIOLATION) {
            return -51;
        }
        /* __DATA_CONST: RW pre-fixup -> RO post-fixup, X rejected */
        if (kira_macho_plan_segment_prot("__DATA_CONST", R | W, R | W, false, &prot_out) != KIRA_MACHO_OK ||
            prot_out != (R | W) ||
            kira_macho_plan_segment_prot("__DATA_CONST", R | W, R | W, true, &prot_out) != KIRA_MACHO_OK ||
            prot_out != R ||
            kira_macho_plan_segment_prot("__DATA_CONST", R | X, R | X, true, &prot_out) != KIRA_MACHO_ERR_WX_VIOLATION) {
            return -52;
        }
        /* __DATA: RW allowed, X rejected */
        if (kira_macho_plan_segment_prot("__DATA", R | W, R | W, true, &prot_out) != KIRA_MACHO_OK ||
            prot_out != (R | W) ||
            kira_macho_plan_segment_prot("__DATA", R | X, R | X, true, &prot_out) != KIRA_MACHO_ERR_WX_VIOLATION) {
            return -53;
        }
        /* __LINKEDIT: RO allowed, W/X rejected; RWX rejected universally */
        if (kira_macho_plan_segment_prot("__LINKEDIT", R, R, true, &prot_out) != KIRA_MACHO_OK ||
            prot_out != R ||
            kira_macho_plan_segment_prot("__LINKEDIT", R | W, R | W, true, &prot_out) != KIRA_MACHO_ERR_WX_VIOLATION ||
            kira_macho_plan_segment_prot("__DATA", R | W | X, R | W | X, true, &prot_out) != KIRA_MACHO_ERR_WX_VIOLATION) {
            return -54;
        }
    }

    /* CRC32C Castagnoli standard vector ("123456789" -> 0xE3069283U) */
    {
        static const uint8_t vec[9] = { '1','2','3','4','5','6','7','8','9' };
        uint32_t crc = kira_macho_crc32c_update(0U, vec, sizeof(vec));
        uint32_t crc_split = kira_macho_crc32c_update(0U, vec, 4U);
        crc_split = kira_macho_crc32c_update(crc_split, vec + 4U, 5U);
        if (crc != 0xE3069283U || crc_split != 0xE3069283U) {
            return -55;
        }
    }

    /* CRC32C segment proof record over __TEXT (RX) + __DATA_CONST (RW->RO) + __DATA (RW) */
    {
        uint8_t dc_bin[1024];
        memset(dc_bin, 0, sizeof(dc_bin));
        uint32_t doff = KIRA_MACHO_HEADER64_SIZE;

        write_le32_st(dc_bin + doff + 0, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(dc_bin + doff + 4, 72U);
        memcpy(dc_bin + doff + 8, "__TEXT", 6U);
        write_le64_st(dc_bin + doff + 24, 0x100000000ULL);
        write_le64_st(dc_bin + doff + 32, 0x4000ULL);
        write_le64_st(dc_bin + doff + 40, 0ULL);
        write_le64_st(dc_bin + doff + 48, 512ULL);
        write_le32_st(dc_bin + doff + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        write_le32_st(dc_bin + doff + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        doff += 72U;

        write_le32_st(dc_bin + doff + 0, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(dc_bin + doff + 4, 72U);
        memcpy(dc_bin + doff + 8, "__DATA_CONST", 12U);
        write_le64_st(dc_bin + doff + 24, 0x100004000ULL);
        write_le64_st(dc_bin + doff + 32, 0x4000ULL);
        write_le64_st(dc_bin + doff + 40, 512ULL);
        write_le64_st(dc_bin + doff + 48, 256ULL);
        write_le32_st(dc_bin + doff + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
        write_le32_st(dc_bin + doff + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
        doff += 72U;

        write_le32_st(dc_bin + doff + 0, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(dc_bin + doff + 4, 72U);
        memcpy(dc_bin + doff + 8, "__DATA", 6U);
        write_le64_st(dc_bin + doff + 24, 0x100008000ULL);
        write_le64_st(dc_bin + doff + 32, 0x4000ULL);
        write_le64_st(dc_bin + doff + 40, 768ULL);
        write_le64_st(dc_bin + doff + 48, 256ULL);
        write_le32_st(dc_bin + doff + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
        write_le32_st(dc_bin + doff + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
        doff += 72U;

        write_le32_st(dc_bin + 0, KIRA_MACHO_MAGIC_64);
        write_le32_st(dc_bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
        write_le32_st(dc_bin + 12, KIRA_MACHO_MH_EXECUTE);
        write_le32_st(dc_bin + 16, 3U);
        write_le32_st(dc_bin + 20, doff - KIRA_MACHO_HEADER64_SIZE);
        write_le32_st(dc_bin + 24, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);

        kira_macho_slice_t dc_slice;
        kira_macho_exec_arena_t dc_arena;
        kira_macho_seg_proof_t seg_proof;
        if (kira_macho_parse_slice(dc_bin, sizeof(dc_bin), &dc_slice) != KIRA_MACHO_OK ||
            kira_macho_prepare_exec_arena(&dc_slice, dc_bin, sizeof(dc_bin), &dc_arena) != KIRA_MACHO_OK) {
            return -56;
        }
        uint8_t score = kira_macho_int8_anomaly_score(0U, 0U, 0U, 0U);
        if (kira_macho_emit_seg_proof(&dc_slice, &dc_arena, score, &seg_proof) != KIRA_MACHO_OK ||
            seg_proof.seg_count != 3U ||
            seg_proof.sealed_prot[0] != (KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE) ||
            seg_proof.sealed_prot[1] != KIRA_MACHO_VM_PROT_READ ||
            seg_proof.sealed_prot[2] != (KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE) ||
            kira_macho_verify_seg_proof(&dc_slice, &dc_arena, &seg_proof) != KIRA_MACHO_OK) {
            kira_macho_free_exec_arena(&dc_arena);
            return -57;
        }
        /* Tamper rejection */
        seg_proof.aggregate_crc32c ^= 1U;
        if (kira_macho_verify_seg_proof(&dc_slice, &dc_arena, &seg_proof) != KIRA_MACHO_ERR_HEADER) {
            kira_macho_free_exec_arena(&dc_arena);
            return -58;
        }
        seg_proof.aggregate_crc32c ^= 1U;
        seg_proof.sealed_prot[1] |= KIRA_MACHO_VM_PROT_WRITE;
        if (kira_macho_verify_seg_proof(&dc_slice, &dc_arena, &seg_proof) != KIRA_MACHO_ERR_HEADER) {
            kira_macho_free_exec_arena(&dc_arena);
            return -59;
        }
        kira_macho_free_exec_arena(&dc_arena);
    }

    /* Negative regression check: overlong/unterminated LC_RPATH must return KIRA_MACHO_ERR_DYLIB_STR */
    {
        enum { RP_CMDSIZE = 16U + KIRA_MACHO_MAX_PATH };
        uint8_t rp_bin[KIRA_MACHO_HEADER64_SIZE + RP_CMDSIZE];
        kira_macho_slice_t rp_slice;
        memset(rp_bin, 'A', sizeof(rp_bin));
        memset(rp_bin, 0, KIRA_MACHO_HEADER64_SIZE + 12U);
        write_le32_st(rp_bin + 0, KIRA_MACHO_MAGIC_64);
        write_le32_st(rp_bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
        write_le32_st(rp_bin + 12, KIRA_MACHO_MH_EXECUTE);
        write_le32_st(rp_bin + 16, 1U);
        write_le32_st(rp_bin + 20, RP_CMDSIZE);
        write_le32_st(rp_bin + KIRA_MACHO_HEADER64_SIZE + 0, KIRA_MACHO_LC_RPATH);
        write_le32_st(rp_bin + KIRA_MACHO_HEADER64_SIZE + 4, RP_CMDSIZE);
        write_le32_st(rp_bin + KIRA_MACHO_HEADER64_SIZE + 8, 12U);
        if (kira_macho_parse_slice(rp_bin, sizeof(rp_bin), &rp_slice) != KIRA_MACHO_ERR_DYLIB_STR) {
            return -60;
        }
    }

    /* Negative regression check: non-adjacent overlapping dyld_chained_starts_in_segment (seg 0 vs seg 2) */
    {
        uint8_t cf_img[512];
        kira_macho_slice_t cf_slice;
        memset(cf_img, 0, sizeof(cf_img));
        memset(&cf_slice, 0, sizeof(cf_slice));
        cf_slice.segment_count = 3U;
        cf_slice.has_linkedit = true;
        cf_slice.linkedit_contained = true;
        cf_slice.linkedit_fileoff = 0ULL;
        cf_slice.linkedit_filesize = sizeof(cf_img);
        cf_slice.has_chained_fixups = true;
        cf_slice.chained_fixups_off = 64U;
        cf_slice.chained_fixups_size = 256U;
        /* dyld_chained_fixups_header at cf_off=64 */
        write_le32_st(cf_img + 64U + 0U, 0U);   /* fixups_version */
        write_le32_st(cf_img + 64U + 4U, 32U);  /* starts_offset (starts_abs = 96) */
        /* dyld_chained_starts_in_image at starts_abs=96: seg_count=3, starts_hdr_sz=16 */
        write_le32_st(cf_img + 96U + 0U, 3U);
        write_le32_st(cf_img + 96U + 4U, 16U);  /* seg 0 info at rel 16 (abs 112, sz 32 -> [112,144)) */
        write_le32_st(cf_img + 96U + 8U, 64U);  /* seg 1 info at rel 64 (abs 160, sz 24 -> [160,184)) */
        write_le32_st(cf_img + 96U + 12U, 40U); /* seg 2 info at rel 40 (abs 136, sz 24 -> [136,160), overlaps seg 0 only!) */
        /* seg 0 table at abs 112: size=32, page_size=4096 (0x1000), ptr_fmt=6 */
        write_le32_st(cf_img + 112U + 0U, 32U);
        cf_img[112U + 5U] = 0x10U;
        cf_img[112U + 6U] = 6U;
        /* seg 1 table at abs 160: disjoint from seg 0 and seg 2 */
        write_le32_st(cf_img + 160U + 0U, 24U);
        cf_img[160U + 5U] = 0x10U;
        cf_img[160U + 6U] = 6U;
        /* seg 2 table at abs 136 (overlaps seg 0 padding [136,144)) */
        write_le32_st(cf_img + 136U + 0U, 24U);
        cf_img[136U + 5U] = 0x10U;
        cf_img[136U + 6U] = 6U;
        if (kira_macho_apply_chained_fixups(&cf_slice, cf_img, sizeof(cf_img), 0ULL,
                                            NULL, NULL, NULL) != KIRA_MACHO_ERR_LINKEDIT) {
            return -61;
        }
    }

    /* Regression check: LC_UNIXTHREAD entry PC must lie within file-backed RX bytes */
    {
        uint8_t ut_img[512];
        memset(ut_img, 0, sizeof(ut_img));
        kira_macho_slice_t ut_slice;
        memset(&ut_slice, 0, sizeof(ut_slice));
        ut_slice.cputype             = KIRA_MACHO_CPU_TYPE_ARM64;
        ut_slice.cpusubtype          = KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL;
        ut_slice.filetype            = KIRA_MACHO_MH_EXECUTE;
        ut_slice.flags               = KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION;
        ut_slice.total_segment_count = 1U;
        ut_slice.segment_count       = 1U;
        ut_slice.has_unixthread      = true;
        ut_slice.unixthread_flavor   = KIRA_MACHO_ARM_THREAD_STATE64;
        ut_slice.unixthread_pc       = 0x100000100ULL; /* inside [0, 512) file-backed */
        ut_slice.linkedit_contained  = true;

        memcpy(ut_slice.segments[0].segname, "__TEXT", 7U);
        ut_slice.segments[0].vmaddr   = 0x100000000ULL;
        ut_slice.segments[0].vmsize   = 0x4000ULL;
        ut_slice.segments[0].fileoff  = 0ULL;
        ut_slice.segments[0].filesize = 512ULL;
        ut_slice.segments[0].maxprot  = KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE;
        ut_slice.segments[0].initprot = KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE;

        uint64_t ut_span = 0ULL, ut_entry = 0ULL, ut_dig = 0ULL;
        kira_macho_exec_arena_t ut_arena;
        if (kira_macho_validate_arena_layout(&ut_slice, sizeof(ut_img), 4096ULL,
                                             &ut_span, &ut_entry, &ut_dig) != KIRA_MACHO_OK ||
            ut_entry != 0x100000100ULL ||
            kira_macho_prepare_exec_arena(&ut_slice, ut_img, sizeof(ut_img), &ut_arena) != KIRA_MACHO_OK) {
            return -62;
        }
        /* Forged entry_arena_off in zero-fill tail must fail closed in entry_ptr */
        ut_arena.entry_arena_off = 512ULL;
        if (kira_macho_exec_arena_entry_ptr(&ut_arena) != NULL) {
            kira_macho_free_exec_arena(&ut_arena);
            return -63;
        }
        kira_macho_free_exec_arena(&ut_arena);

        /* LC_UNIXTHREAD PC in zero-fill tail (>= filesize, < vmsize) must fail closed */
        ut_slice.unixthread_pc = 0x100000200ULL;
        if (kira_macho_validate_arena_layout(&ut_slice, sizeof(ut_img), 4096ULL,
                                             &ut_span, &ut_entry, &ut_dig) != KIRA_MACHO_ERR_MAIN_BOUNDS ||
            kira_macho_prepare_exec_arena(&ut_slice, ut_img, sizeof(ut_img), &ut_arena) != KIRA_MACHO_ERR_MAIN_BOUNDS) {
            kira_macho_free_exec_arena(&ut_arena);
            return -64;
        }
        /* Hardened dylinker path validation: reject empty/dot/traversal/backslash/trailing-slash */
        if (!validate_dylinker_path("/usr/lib/dyld") ||
            validate_dylinker_path("/") ||
            validate_dylinker_path("/usr/lib//dyld") ||
            validate_dylinker_path("/usr/lib/./dyld") ||
            validate_dylinker_path("/usr/lib/../dyld") ||
            validate_dylinker_path("/usr\\lib\\dyld") ||
            validate_dylinker_path("/usr/lib/dyld/")) {
            return -65;
        }
    }

    /* Universal Fat/thin 2 MiB staging + LC_CODE_SIGNATURE containment self-check */
    {
        uint8_t thin[512];
        memset(thin, 0, sizeof(thin));
        /* mach_header_64: 3 cmds (__TEXT, __LINKEDIT, LC_CODE_SIGNATURE), sizeofcmds = 160 */
        write_le32_st(thin + 0U, KIRA_MACHO_MAGIC_64);
        write_le32_st(thin + 4U, KIRA_MACHO_CPU_TYPE_ARM64);
        write_le32_st(thin + 8U, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
        write_le32_st(thin + 12U, KIRA_MACHO_MH_EXECUTE);
        write_le32_st(thin + 16U, 3U);
        write_le32_st(thin + 20U, 160U);
        write_le32_st(thin + 24U, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);
        /* cmd 0: __TEXT (RX) at offset 32, size 72 */
        write_le32_st(thin + 32U + 0U, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(thin + 32U + 4U, KIRA_MACHO_SEG64_CMD_MIN_SIZE);
        memcpy(thin + 32U + 8U, "__TEXT", 6U);
        write_le64_st(thin + 32U + 24U, 0x100000000ULL);
        write_le64_st(thin + 32U + 32U, 0x4000ULL);
        write_le64_st(thin + 32U + 40U, 0ULL);
        write_le64_st(thin + 32U + 48U, 256ULL);
        write_le32_st(thin + 32U + 56U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        write_le32_st(thin + 32U + 60U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        /* cmd 1: __LINKEDIT (RO) at offset 104, size 72 */
        write_le32_st(thin + 104U + 0U, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(thin + 104U + 4U, KIRA_MACHO_SEG64_CMD_MIN_SIZE);
        memcpy(thin + 104U + 8U, "__LINKEDIT", 10U);
        write_le64_st(thin + 104U + 24U, 0x100004000ULL);
        write_le64_st(thin + 104U + 32U, 0x4000ULL);
        write_le64_st(thin + 104U + 40U, 256ULL);
        write_le64_st(thin + 104U + 48U, 256ULL);
        write_le32_st(thin + 104U + 56U, KIRA_MACHO_VM_PROT_READ);
        write_le32_st(thin + 104U + 60U, KIRA_MACHO_VM_PROT_READ);
        /* cmd 2: LC_CODE_SIGNATURE at offset 176, size 16 -> [256, 320) inside __LINKEDIT */
        write_le32_st(thin + 176U + 0U, KIRA_MACHO_LC_CODE_SIGNATURE);
        write_le32_st(thin + 176U + 4U, KIRA_MACHO_LINKEDIT_CMD_SIZE);
        write_le32_st(thin + 176U + 8U, 256U);
        write_le32_st(thin + 176U + 12U, 64U);

        kira_macho_slice_t cs_slice;
        uint64_t cs_span = 0ULL, cs_entry = 0ULL, cs_dig = 0ULL;
        size_t cs_stage_len = 0U;
        if (macho_stage_fat_or_thin_2m_verify(thin, sizeof(thin), 0U,
                                              &cs_slice, &cs_span, &cs_entry,
                                              &cs_dig, &cs_stage_len) != KIRA_MACHO_OK ||
            cs_stage_len < KIRA_HUGEPAGE_SIZE) {
            return -66;
        }

        /* Code signature overlapping RX __TEXT must fail closed */
        cs_slice.codesig_offset = 240U;
        cs_slice.codesig_size   = 64U;
        if (macho_verify_codesig_bounds(&cs_slice, sizeof(thin)) != KIRA_MACHO_ERR_LINKEDIT) {
            return -67;
        }

        /* Fat32 container wrapping the valid thin slice at aligned offset 64 (align=6) */
        uint8_t fat[64U + 512U];
        memset(fat, 0, sizeof(fat));
        /* fat_header (BE): FAT_MAGIC, nfat_arch=1 */
        fat[0] = 0xCA; fat[1] = 0xFE; fat[2] = 0xBA; fat[3] = 0xBE;
        fat[7] = 1U;
        /* fat_arch (BE) at offset 8: cputype=ARM64, cpusubtype=0, off=64, size=512, align=6 */
        fat[8]  = 0x01; fat[9]  = 0x00; fat[10] = 0x00; fat[11] = 0x0C;
        fat[19] = 64U;
        fat[22] = 0x02; fat[23] = 0x00;
        fat[27] = 6U;
        memcpy(fat + 64U, thin, sizeof(thin));

        cs_stage_len = 0U;
        if (macho_stage_fat_or_thin_2m_verify(fat, sizeof(fat), KIRA_MACHO_CPU_TYPE_ARM64,
                                              &cs_slice, &cs_span, &cs_entry,
                                              &cs_dig, &cs_stage_len) != KIRA_MACHO_OK ||
            cs_slice.slice_offset != 64ULL || cs_stage_len < KIRA_HUGEPAGE_SIZE) {
            return -68;
        }
        /* Requesting absent cputype must fail closed */
        if (macho_stage_fat_or_thin_2m_verify(fat, sizeof(fat), KIRA_MACHO_CPU_TYPE_X86_64,
                                              &cs_slice, &cs_span, &cs_entry,
                                              &cs_dig, &cs_stage_len) != KIRA_MACHO_ERR_FAT_MISMATCH) {
            return -69;
        }
        /* Misaligned Fat slice offset relative to declared align must fail closed */
        kira_macho_fat_index_t bad_idx;
        memset(&bad_idx, 0, sizeof(bad_idx));
        bad_idx.format = KIRA_MACHO_FMT_FAT32;
        bad_idx.slice_count = 1U;
        bad_idx.slices[0].cputype = KIRA_MACHO_CPU_TYPE_ARM64;
        bad_idx.slices[0].slice_offset = 64U;
        bad_idx.slices[0].slice_size = 512U;
        bad_idx.slices[0].align = 12U; /* 64 is not 4096-byte aligned */
        uint32_t bad_chosen = 0U;
        if (macho_select_fat_slice_index(&bad_idx, sizeof(fat), 0U, &bad_chosen) != KIRA_MACHO_ERR_FAT_BOUNDS) {
            return -70;
        }
    }

    /* Hardened segment validation & 2 MiB MADV_HUGEPAGE staging selftests */
    {
        uint8_t img[512];
        memset(img, 0, sizeof(img));
        uint32_t off = KIRA_MACHO_HEADER64_SIZE;

        /* cmd 0: __TEXT (RX), vm=[0x100000000, +0x4000), file=[0, 512) */
        uint32_t text_off = off;
        write_le32_st(img + off + 0U, KIRA_MACHO_LC_SEGMENT_64);
        write_le32_st(img + off + 4U, KIRA_MACHO_SEG64_CMD_MIN_SIZE);
        memcpy(img + off + 8U, "__TEXT", 6U);
        write_le64_st(img + off + 24U, 0x100000000ULL);
        write_le64_st(img + off + 32U, 0x4000ULL);
        write_le64_st(img + off + 40U, 0ULL);
        write_le64_st(img + off + 48U, 512ULL);
        write_le32_st(img + off + 56U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        write_le32_st(img + off + 60U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        off += KIRA_MACHO_SEG64_CMD_MIN_SIZE;

        /* cmd 1: LC_MAIN entryoff=256 (aligned, inside __TEXT) */
        uint32_t main_off = off;
        write_le32_st(img + off + 0U, KIRA_MACHO_LC_MAIN);
        write_le32_st(img + off + 4U, KIRA_MACHO_MAIN_CMD_SIZE);
        write_le64_st(img + off + 8U, 256ULL);
        write_le64_st(img + off + 16U, 0ULL);
        off += KIRA_MACHO_MAIN_CMD_SIZE;

        /* cmd 2: LC_LOAD_DYLIB with valid NUL-terminated path inside cmdsize=48 */
        uint32_t dylib_off = off;
        write_le32_st(img + off + 0U, KIRA_MACHO_LC_LOAD_DYLIB);
        write_le32_st(img + off + 4U, 48U);
        write_le32_st(img + off + 8U, 24U);
        memset(img + off + 24U, 0, 24U);
        memcpy(img + off + 24U, "/usr/lib/libfoo.dylib", 21U);
        off += 48U;

        /* Marker payload at entryoff=256 */
        write_le32_st(img + 256U, 0xD65F03C0U);

        /* mach_header_64 */
        write_le32_st(img + 0U, KIRA_MACHO_MAGIC_64);
        write_le32_st(img + 4U, KIRA_MACHO_CPU_TYPE_ARM64);
        write_le32_st(img + 8U, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
        write_le32_st(img + 12U, KIRA_MACHO_MH_EXECUTE);
        write_le32_st(img + 16U, 3U);
        write_le32_st(img + 20U, off - KIRA_MACHO_HEADER64_SIZE);
        write_le32_st(img + 24U, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);

        kira_macho_slice_t s;
        kira_huge_buf_t ha;
        uint64_t vm_base = 0ULL;
        uint64_t entry_off = 0ULL;
        uint32_t staged_cnt = 0U;

        /* Positive: valid Mach-O64 staged cleanly into 2 MiB MADV_HUGEPAGE arena */
        if (macho_validate_and_stage_segments_2m(img, sizeof(img), &s, &ha,
                                                 &vm_base, &entry_off, &staged_cnt) != KIRA_MACHO_OK ||
            ha.ptr == NULL ||
            (ha.mapped_len != 0U && ha.mapped_len < KIRA_HUGEPAGE_SIZE) ||
            vm_base != 0x100000000ULL ||
            entry_off != 256ULL ||
            staged_cnt != 1U ||
            read_le32((const uint8_t *)ha.ptr + (size_t)entry_off) != 0xD65F03C0U) {
            kira_huge_free(&ha);
            return -71;
        }
        kira_huge_free(&ha);

        /* Negative 1: W^X reject (PROT_WRITE | PROT_EXECUTE) */
        write_le32_st(img + text_off + 56U,
                      KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE);
        write_le32_st(img + text_off + 60U,
                      KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE);
        if (macho_validate_and_stage_segments_2m(img, sizeof(img), &s, &ha,
                                                 &vm_base, &entry_off, &staged_cnt) != KIRA_MACHO_ERR_WX_VIOLATION ||
            ha.ptr != NULL) {
            kira_huge_free(&ha);
            return -72;
        }
        write_le32_st(img + text_off + 56U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
        write_le32_st(img + text_off + 60U, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);

        /* Negative 2: overflow reject (vmaddr + vmsize wraparound) */
        write_le64_st(img + text_off + 24U, UINT64_MAX - 0x0FFFULL);
        if (macho_validate_and_stage_segments_2m(img, sizeof(img), &s, &ha,
                                                 &vm_base, &entry_off, &staged_cnt) != KIRA_MACHO_ERR_SEG_BOUNDS ||
            ha.ptr != NULL) {
            kira_huge_free(&ha);
            return -73;
        }
        write_le64_st(img + text_off + 24U, 0x100000000ULL);

        /* Negative 3: out-of-bounds LC_MAIN entry point reject (past executable segment filesize) */
        write_le64_st(img + text_off + 48U, 240ULL); /* filesize < entryoff (256) */
        if (macho_validate_and_stage_segments_2m(img, sizeof(img), &s, &ha,
                                                 &vm_base, &entry_off, &staged_cnt) != KIRA_MACHO_ERR_MAIN_BOUNDS ||
            ha.ptr != NULL) {
            kira_huge_free(&ha);
            return -74;
        }
        write_le64_st(img + text_off + 48U, 512ULL);

        /* Negative 4: truncated / unterminated LC_LOAD_DYLIB name inside cmdsize */
        memset(img + dylib_off + 24U, 'x', 24U);
        if (macho_validate_and_stage_segments_2m(img, sizeof(img), &s, &ha,
                                                 &vm_base, &entry_off, &staged_cnt) != KIRA_MACHO_ERR_DYLIB_STR ||
            ha.ptr != NULL) {
            kira_huge_free(&ha);
            return -75;
        }
        (void)main_off;
    }

    return KIRA_MACHO_OK;
}
