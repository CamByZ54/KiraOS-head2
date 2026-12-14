#define _POSIX_C_SOURCE 200809L

#include "kira_macho.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Contract: kira_macho_module
 *   requires:   non-NULL Mach-O/Fat buffer or valid fd and bounded sizes.
 *   ensures:    validates MH_MAGIC_64/FAT_MAGIC, load-command sizes, segment
 *               bounds, __LINKEDIT containment, and W^X invariants without
 *               integer overflow, whole-file malloc, or >= 64 KiB stack frames.
 *   terminates: bounded by ncmds, nsects, and nfat_arch.
 *   effects:    writes parsed index/slice structs only.
 */

_Static_assert(sizeof(kira_macho_fat_index_t) <= 512U,
               "kira_macho_fat_index_t must remain <= 512 bytes");
_Static_assert(sizeof(kira_macho_slice_t) <= 8192U,
               "kira_macho_slice_t must remain <= 8 KiB");

/* Section type mask and zerofill types (no file-backed payload) */
#define KIRA_MACHO_SECTION_TYPE_MASK          0x000000FFU
#define KIRA_MACHO_S_ZEROFILL                 0x00000001U
#define KIRA_MACHO_S_GB_ZEROFILL              0x0000000CU
#define KIRA_MACHO_S_THREAD_LOCAL_ZEROFILL    0x00000012U
#define KIRA_MACHO_RELOC_ENTRY_SIZE           8ULL

/* Endian-safe unaligned integer readers */
static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

static uint64_t read_le64(const uint8_t *p) {
    return ((uint64_t)read_le32(p)) |
           ((uint64_t)read_le32(p + 4) << 32);
}

static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)read_be32(p) << 32) |
           ((uint64_t)read_be32(p + 4));
}

static uint32_t read_u32(const uint8_t *p, bool be) {
    return be ? read_be32(p) : read_le32(p);
}

static uint64_t read_u64(const uint8_t *p, bool be) {
    return be ? read_be64(p) : read_le64(p);
}

/* Overflow-safe range check: offset + size <= total */
static bool range_ok(uint64_t offset, uint64_t size, uint64_t total) {
    if (offset > total) {
        return false;
    }
    if (size > total - offset) {
        return false;
    }
    return true;
}

/* Overflow-safe sub-range check: [inner_off, inner_off + inner_sz) inside [outer_off, outer_off + outer_sz) */
static bool subrange_ok(uint64_t inner_off, uint64_t inner_sz,
                        uint64_t outer_off, uint64_t outer_sz) {
    if (!range_ok(outer_off, outer_sz, UINT64_MAX)) {
        return false;
    }
    if (inner_off < outer_off) {
        return false;
    }
    return inner_sz <= (outer_off + outer_sz) - inner_off;
}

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

/* Safely copy a 16-byte fixed-width Mach-O segment or section name with NUL guarantee */
static void copy_macho_name16(char dst[17], const uint8_t src[16]) {
    size_t len = 0U;
    while (len < 16U && src[len] != 0U) {
        dst[len] = (char)src[len];
        len++;
    }
    memset(dst + len, 0, 17U - len);
}

static bool is_zerofill_section(uint32_t flags) {
    uint32_t stype = flags & KIRA_MACHO_SECTION_TYPE_MASK;
    return stype == KIRA_MACHO_S_ZEROFILL ||
           stype == KIRA_MACHO_S_GB_ZEROFILL ||
           stype == KIRA_MACHO_S_THREAD_LOCAL_ZEROFILL;
}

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
    if (addr < seg->vmaddr || size > (seg->vmaddr + seg->vmsize) - addr) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }
    if (align > 31U) {
        return KIRA_MACHO_ERR_SEG_BOUNDS;
    }
    if (!is_zerofill_section(flags) && size > 0ULL) {
        if (!range_ok((uint64_t)offset, size, slice_len) ||
            (uint64_t)offset < seg->fileoff ||
            size > (seg->fileoff + seg->filesize) - (uint64_t)offset) {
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

/* Validate all section_64 entries inside an in-memory LC_SEGMENT_64 command */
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

static bool is_load_dylib_cmd(uint32_t cmd) {
    return cmd == KIRA_MACHO_LC_LOAD_DYLIB ||
           cmd == KIRA_MACHO_LC_LOAD_WEAK_DYLIB ||
           cmd == KIRA_MACHO_LC_REEXPORT_DYLIB ||
           cmd == KIRA_MACHO_LC_LAZY_LOAD_DYLIB ||
           cmd == KIRA_MACHO_LC_LOAD_UPWARD_DYLIB;
}

/* Extract a strictly bounded, NUL-terminated lc_str within a load command */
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

static int parse_macho_header64(const uint8_t hdr[KIRA_MACHO_HEADER64_SIZE],
                                uint64_t slice_len,
                                kira_macho_slice_t *out,
                                bool *out_be) {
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

    if (out->filetype == 0U || out->filetype > KIRA_MACHO_MH_KEXT_BUNDLE) {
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
    if ((uint64_t)out->ncmds * (uint64_t)KIRA_MACHO_LC_HEADER_SIZE > (uint64_t)out->sizeofcmds) {
        return KIRA_MACHO_ERR_LC_BOUNDS;
    }

    out->is_pie            = (out->flags & KIRA_MACHO_MH_PIE) != 0U;
    out->allows_stack_exec = (out->flags & KIRA_MACHO_MH_ALLOW_STACK_EXECUTION) != 0U;
    out->no_heap_exec      = (out->flags & KIRA_MACHO_MH_NO_HEAP_EXECUTION) != 0U;
    *out_be = be;
    return KIRA_MACHO_OK;
}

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
        if (out->has_main || cmdsize != KIRA_MACHO_MAIN_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint64_t entryoff  = read_u64(cmd_ptr + 8, be);
        uint64_t stacksize = read_u64(cmd_ptr + 16, be);
        if (entryoff >= slice_len) {
            return KIRA_MACHO_ERR_MAIN_BOUNDS;
        }
        out->has_main  = true;
        out->entryoff  = entryoff;
        out->stacksize = stacksize;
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
        if (cmdsize < 12U) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t name_off = read_u32(cmd_ptr + 8, be);
        int rc = extract_lc_str(cmd_ptr, cmdsize, 12U, name_off,
                                out->dylinker, sizeof(out->dylinker));
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }
        out->has_dylinker = true;
    } else if (cmd == KIRA_MACHO_LC_CODE_SIGNATURE) {
        if (out->has_code_signature || cmdsize != KIRA_MACHO_LINKEDIT_CMD_SIZE) {
            return KIRA_MACHO_ERR_LC_INVALID;
        }
        uint32_t dataoff  = read_u32(cmd_ptr + 8, be);
        uint32_t datasize = read_u32(cmd_ptr + 12, be);
        if (datasize == 0U ||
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
        if (datasize == 0U ||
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
            !range_ok((uint64_t)cryptoff, (uint64_t)cryptsize, slice_len)) {
            return KIRA_MACHO_ERR_LC_BOUNDS;
        }
        if (!out->has_encryption_info || (out->cryptid == 0U && cryptid != 0U)) {
            out->cryptoff  = cryptoff;
            out->cryptsize = cryptsize;
            out->cryptid   = cryptid;
        }
        out->has_encryption_info = true;
    }

    return KIRA_MACHO_OK;
}

static void record_segment_in_slice(const kira_macho_segment_t *seg,
                                    kira_macho_slice_t *out) {
    if ((seg->initprot & (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) ==
        (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) {
        out->has_wx_segment = true;
    }
    if ((seg->maxprot & (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) ==
        (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) {
        out->has_wx_segment = true;
    }
    if (strcmp(seg->segname, "__LINKEDIT") == 0) {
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
}

static int finalize_linkedit_containment(kira_macho_slice_t *out) {
    bool needs_linkedit = out->has_code_signature ||
                          out->has_chained_fixups ||
                          out->has_exports_trie;
    if (!needs_linkedit) {
        out->linkedit_contained = !out->has_linkedit ||
                                  range_ok(out->linkedit_fileoff,
                                           out->linkedit_filesize,
                                           out->slice_size);
        return KIRA_MACHO_OK;
    }
    if (!out->has_linkedit) {
        out->linkedit_contained = false;
        return KIRA_MACHO_ERR_LINKEDIT;
    }
    if (out->has_code_signature &&
        !subrange_ok((uint64_t)out->codesig_offset, (uint64_t)out->codesig_size,
                     out->linkedit_fileoff, out->linkedit_filesize)) {
        out->linkedit_contained = false;
        return KIRA_MACHO_ERR_LINKEDIT;
    }
    if (out->has_chained_fixups &&
        !subrange_ok((uint64_t)out->chained_fixups_off, (uint64_t)out->chained_fixups_size,
                     out->linkedit_fileoff, out->linkedit_filesize)) {
        out->linkedit_contained = false;
        return KIRA_MACHO_ERR_LINKEDIT;
    }
    if (out->has_exports_trie &&
        !subrange_ok((uint64_t)out->exports_trie_off, (uint64_t)out->exports_trie_size,
                     out->linkedit_fileoff, out->linkedit_filesize)) {
        out->linkedit_contained = false;
        return KIRA_MACHO_ERR_LINKEDIT;
    }
    out->linkedit_contained = true;
    return KIRA_MACHO_OK;
}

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
            record_segment_in_slice(&seg, out);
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

int kira_macho_parse_slice_fd(int fd, uint64_t slice_offset, uint64_t slice_size, kira_macho_slice_t *out) {
    uint8_t hdr[KIRA_MACHO_HEADER64_SIZE];
    uint8_t win[KIRA_MACHO_STREAM_BUF_SIZE]; /* 16 KiB pread streaming window */
    bool be = false;
    int err;

    if (fd < 0 || !out) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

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

        if (pos < win_off || (pos - win_off) + KIRA_MACHO_LC_HEADER_SIZE > (uint64_t)win_len) {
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
            if (pos < win_off || (pos - win_off) + (uint64_t)cmdsize > (uint64_t)win_len) {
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
                record_segment_in_slice(&seg, out);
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
            record_segment_in_slice(&seg, out);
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

        if (descs[i].align > 31U) {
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

int kira_macho_parse_fat_index_fd(int fd, uint64_t file_size, kira_macho_fat_index_t *out_idx) {
    uint8_t fat_buf[KIRA_MACHO_FAT_HEADER_SIZE +
                    (KIRA_MACHO_MAX_FAT_ARCHS * KIRA_MACHO_FAT_ARCH64_SIZE)];
    if (fd < 0 || !out_idx) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out_idx, 0, sizeof(*out_idx));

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

int kira_macho_parse_file(const char *path,
                          kira_macho_fat_index_t *out_idx,
                          kira_macho_slice_t *out_primary) {
    if (!path || !out_idx) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out_idx, 0, sizeof(*out_idx));
    if (out_primary) {
        memset(out_primary, 0, sizeof(*out_primary));
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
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

bool kira_macho_has_pie(const kira_macho_slice_t *slice) {
    if (!slice) {
        return false;
    }
    return slice->is_pie || ((slice->flags & KIRA_MACHO_MH_PIE) != 0U);
}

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

const char *kira_macho_loadcmd_str(uint32_t cmd) {
    switch (cmd) {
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

static void write_le32_st(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void write_le64_st(uint8_t *p, uint64_t v) {
    write_le32_st(p, (uint32_t)(v & 0xFFFFFFFFULL));
    write_le32_st(p + 4, (uint32_t)(v >> 32));
}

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

    /* LC_CODE_SIGNATURE at 104 (16 bytes), contained in [128, 256) */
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
    write_le32_st(bin + 112, 120U); /* < 128 fileoff */
    if (kira_macho_parse(bin, sizeof(bin), &idx, &slice) != KIRA_MACHO_ERR_LINKEDIT) {
        return -5;
    }
    write_le32_st(bin + 112, 160U);

    /* W^X violation on __LINKEDIT must fail */
    write_le32_st(bin + 88, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
    write_le32_st(bin + 92, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE);
    if (kira_macho_parse(bin, sizeof(bin), &idx, &slice) != KIRA_MACHO_OK ||
        kira_macho_verify_truss_wx(&slice) != KIRA_MACHO_ERR_WX_VIOLATION) {
        return -6;
    }

    return KIRA_MACHO_OK;
}
