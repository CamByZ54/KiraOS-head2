#define _POSIX_C_SOURCE 200809L

#include "kira_macho.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Contract: kira_macho_module
 *   requires:   non-NULL Mach-O/Fat buffer and bounded len >= mach_header.
 *   ensures:    validates MH_MAGIC_64/FAT_MAGIC, load-command sizes, and segment
 *               bounds without integer overflow.
 *   terminates: bounded by ncmds and nfat_arch.
 *   effects:    writes parsed Mach-O info struct only.
 */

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

/* Safely copy a 16-byte fixed-width Mach-O segment or section name with NUL guarantee */
static void copy_macho_name16(char dst[17], const uint8_t src[16]) {
    size_t len = 0;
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

/* Validate all section_64 entries inside an LC_SEGMENT_64 command */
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

    for (uint32_t i = 0; i < nsects; i++) {
        uint64_t sect_off = (uint64_t)KIRA_MACHO_SEG64_CMD_MIN_SIZE +
                            ((uint64_t)i * (uint64_t)KIRA_MACHO_SECT64_SIZE);
        const uint8_t *sp = cmd_ptr + (size_t)sect_off;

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
    if (!cmd_buf || !dst || dst_size == 0) {
        return KIRA_MACHO_ERR_ARGS;
    }
    if (str_offset < min_offset || str_offset >= cmdsize) {
        return KIRA_MACHO_ERR_DYLIB_STR;
    }

    uint32_t max_scan = cmdsize - str_offset;
    const uint8_t *str_ptr = cmd_buf + str_offset;
    uint32_t nul_pos = max_scan;
    for (uint32_t i = 0; i < max_scan; i++) {
        if (str_ptr[i] == 0) {
            nul_pos = i;
            break;
        }
    }
    if (nul_pos == max_scan || nul_pos == 0) {
        /* Unterminated or empty lc_str inside load command */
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

    uint32_t le_magic = read_le32(buf);
    uint32_t be_magic = read_be32(buf);
    bool be = false;

    if (le_magic == KIRA_MACHO_MAGIC_64) {
        be = false;
    } else if (be_magic == KIRA_MACHO_MAGIC_64) {
        be = true;
    } else {
        return KIRA_MACHO_ERR_MAGIC;
    }

    int err = KIRA_MACHO_OK;

    out->slice_offset  = 0;
    out->slice_size    = (uint64_t)len;
    out->magic         = KIRA_MACHO_MAGIC_64;
    out->is_big_endian = be;
    out->cputype       = read_u32(buf + 4, be);
    out->cpusubtype    = read_u32(buf + 8, be);
    out->filetype      = read_u32(buf + 12, be);
    out->ncmds         = read_u32(buf + 16, be);
    out->sizeofcmds    = read_u32(buf + 20, be);
    out->flags         = read_u32(buf + 24, be);
    out->reserved      = read_u32(buf + 28, be);

    if (out->filetype == 0 || out->filetype > KIRA_MACHO_MH_KEXT_BUNDLE) {
        err = KIRA_MACHO_ERR_HEADER;
        goto fail;
    }
    if (out->ncmds > KIRA_MACHO_MAX_LOAD_CMDS) {
        err = KIRA_MACHO_ERR_LC_BOUNDS;
        goto fail;
    }
    if (!range_ok(KIRA_MACHO_HEADER64_SIZE, out->sizeofcmds, (uint64_t)len)) {
        err = KIRA_MACHO_ERR_LC_BOUNDS;
        goto fail;
    }
    if (out->ncmds == 0U && out->sizeofcmds != 0U) {
        err = KIRA_MACHO_ERR_LC_BOUNDS;
        goto fail;
    }
    if ((uint64_t)out->ncmds * (uint64_t)KIRA_MACHO_LC_HEADER_SIZE > (uint64_t)out->sizeofcmds) {
        err = KIRA_MACHO_ERR_LC_BOUNDS;
        goto fail;
    }

    out->is_pie            = (out->flags & KIRA_MACHO_MH_PIE) != 0U;
    out->allows_stack_exec = (out->flags & KIRA_MACHO_MH_ALLOW_STACK_EXECUTION) != 0U;
    out->no_heap_exec      = (out->flags & KIRA_MACHO_MH_NO_HEAP_EXECUTION) != 0U;

    uint64_t pos = KIRA_MACHO_HEADER64_SIZE;
    uint64_t cmd_end = (uint64_t)KIRA_MACHO_HEADER64_SIZE + (uint64_t)out->sizeofcmds;

    for (uint32_t i = 0; i < out->ncmds; i++) {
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

        if (is_load_dylib_cmd(cmd) || cmd == KIRA_MACHO_LC_ID_DYLIB) {
            if (cmdsize < KIRA_MACHO_DYLIB_CMD_MIN_SIZE) {
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            uint32_t name_off = read_u32(cmd_ptr + 8, be);
            kira_macho_dylib_t entry;
            memset(&entry, 0, sizeof(entry));
            entry.cmd             = cmd;
            entry.timestamp       = read_u32(cmd_ptr + 12, be);
            entry.current_version = read_u32(cmd_ptr + 16, be);
            entry.compat_version  = read_u32(cmd_ptr + 20, be);

            int rc = extract_lc_str(cmd_ptr,
                                    cmdsize,
                                    KIRA_MACHO_DYLIB_CMD_MIN_SIZE,
                                    name_off,
                                    entry.path,
                                    sizeof(entry.path));
            if (rc != KIRA_MACHO_OK) {
                err = rc;
                goto fail;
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
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            uint64_t entryoff  = read_u64(cmd_ptr + 8, be);
            uint64_t stacksize = read_u64(cmd_ptr + 16, be);
            if (entryoff >= (uint64_t)len) {
                err = KIRA_MACHO_ERR_MAIN_BOUNDS;
                goto fail;
            }
            out->has_main  = true;
            out->entryoff  = entryoff;
            out->stacksize = stacksize;
        } else if (cmd == KIRA_MACHO_LC_SEGMENT_64) {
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

            /* Validate virtual, file, and protection invariants */
            if (seg.vmsize > UINT64_MAX - seg.vmaddr ||
                seg.filesize > seg.vmsize ||
                (seg.initprot & ~seg.maxprot) != 0U ||
                !range_ok(seg.fileoff, seg.filesize, (uint64_t)len)) {
                err = KIRA_MACHO_ERR_SEG_BOUNDS;
                goto fail;
            }
            /* Validate section array bounds and each section_64 entry */
            int s_rc = validate_seg64_sections(cmd_ptr, cmdsize, &seg, (uint64_t)len, be);
            if (s_rc != KIRA_MACHO_OK) {
                err = s_rc;
                goto fail;
            }

            if ((seg.initprot & (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) ==
                (KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE)) {
                out->has_wx_segment = true;
            }

            out->total_segment_count++;
            if (out->segment_count < KIRA_MACHO_MAX_SEGMENTS) {
                out->segments[out->segment_count++] = seg;
            }
        } else if (cmd == KIRA_MACHO_LC_UUID) {
            if (cmdsize != KIRA_MACHO_UUID_CMD_SIZE) {
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            memcpy(out->uuid, cmd_ptr + 8, 16);
            out->has_uuid = true;
        } else if (cmd == KIRA_MACHO_LC_RPATH) {
            if (cmdsize < 12U) {
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            uint32_t path_off = read_u32(cmd_ptr + 8, be);
            char rpath_buf[KIRA_MACHO_MAX_PATH];
            int rc = extract_lc_str(cmd_ptr,
                                    cmdsize,
                                    12U,
                                    path_off,
                                    rpath_buf,
                                    sizeof(rpath_buf));
            if (rc != KIRA_MACHO_OK) {
                err = rc;
                goto fail;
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
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            uint32_t name_off = read_u32(cmd_ptr + 8, be);
            int rc = extract_lc_str(cmd_ptr,
                                    cmdsize,
                                    12U,
                                    name_off,
                                    out->dylinker,
                                    sizeof(out->dylinker));
            if (rc != KIRA_MACHO_OK) {
                err = rc;
                goto fail;
            }
            out->has_dylinker = true;
        } else if (cmd == KIRA_MACHO_LC_CODE_SIGNATURE) {
            if (out->has_code_signature || cmdsize != KIRA_MACHO_LINKEDIT_CMD_SIZE) {
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            uint32_t dataoff  = read_u32(cmd_ptr + 8, be);
            uint32_t datasize = read_u32(cmd_ptr + 12, be);
            if (datasize == 0U ||
                (uint64_t)dataoff < cmd_end ||
                !range_ok(dataoff, datasize, (uint64_t)len)) {
                err = KIRA_MACHO_ERR_LC_BOUNDS;
                goto fail;
            }
            out->has_code_signature = true;
            out->codesig_offset     = dataoff;
            out->codesig_size       = datasize;
        } else if (cmd == KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS) {
            if (out->has_chained_fixups || cmdsize != KIRA_MACHO_LINKEDIT_CMD_SIZE) {
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            uint32_t dataoff  = read_u32(cmd_ptr + 8, be);
            uint32_t datasize = read_u32(cmd_ptr + 12, be);
            if (datasize == 0U ||
                !range_ok((uint64_t)dataoff, (uint64_t)datasize, (uint64_t)len)) {
                err = KIRA_MACHO_ERR_LC_BOUNDS;
                goto fail;
            }
            out->has_chained_fixups  = true;
            out->chained_fixups_off  = dataoff;
            out->chained_fixups_size = datasize;
        } else if (cmd == KIRA_MACHO_LC_DYLD_EXPORTS_TRIE) {
            if (out->has_exports_trie || cmdsize != KIRA_MACHO_LINKEDIT_CMD_SIZE) {
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            uint32_t dataoff  = read_u32(cmd_ptr + 8, be);
            uint32_t datasize = read_u32(cmd_ptr + 12, be);
            if (datasize == 0U ||
                !range_ok((uint64_t)dataoff, (uint64_t)datasize, (uint64_t)len)) {
                err = KIRA_MACHO_ERR_LC_BOUNDS;
                goto fail;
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
                err = KIRA_MACHO_ERR_LC_INVALID;
                goto fail;
            }
            uint32_t cryptoff  = read_u32(cmd_ptr + 8, be);
            uint32_t cryptsize = read_u32(cmd_ptr + 12, be);
            uint32_t cryptid   = read_u32(cmd_ptr + 16, be);
            if (cryptsize > 0U &&
                !range_ok((uint64_t)cryptoff, (uint64_t)cryptsize, (uint64_t)len)) {
                err = KIRA_MACHO_ERR_LC_BOUNDS;
                goto fail;
            }
            if (!out->has_encryption_info || (out->cryptid == 0U && cryptid != 0U)) {
                out->cryptoff  = cryptoff;
                out->cryptsize = cryptsize;
                out->cryptid   = cryptid;
            }
            out->has_encryption_info = true;
        }

        pos += (uint64_t)cmdsize;
    }

    if (pos != cmd_end) {
        err = KIRA_MACHO_ERR_LC_BOUNDS;
        goto fail;
    }

    return KIRA_MACHO_OK;

fail:
    memset(out, 0, sizeof(*out));
    return err;
}

static int parse_fat_container(const uint8_t *buf,
                               size_t len,
                               bool is_fat64,
                               kira_macho_image_t *out) {
    if (len < KIRA_MACHO_FAT_HEADER_SIZE) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    uint32_t nfat_arch = read_be32(buf + 4);
    if (nfat_arch == 0 || nfat_arch > KIRA_MACHO_MAX_FAT_ARCHS) {
        return KIRA_MACHO_ERR_FAT_COUNT;
    }

    uint64_t entry_size = is_fat64 ? KIRA_MACHO_FAT_ARCH64_SIZE : KIRA_MACHO_FAT_ARCH_SIZE;
    uint64_t table_bytes = (uint64_t)nfat_arch * entry_size;
    if (!range_ok(KIRA_MACHO_FAT_HEADER_SIZE, table_bytes, (uint64_t)len)) {
        return KIRA_MACHO_ERR_FAT_BOUNDS;
    }
    uint64_t header_end = (uint64_t)KIRA_MACHO_FAT_HEADER_SIZE + table_bytes;

    typedef struct {
        uint32_t cputype;
        uint32_t cpusubtype;
        uint64_t offset;
        uint64_t size;
        uint32_t align;
    } fat_desc_t;

    fat_desc_t descs[KIRA_MACHO_MAX_FAT_ARCHS];
    for (uint32_t i = 0; i < nfat_arch; i++) {
        uint64_t entry_off = (uint64_t)KIRA_MACHO_FAT_HEADER_SIZE + ((uint64_t)i * entry_size);
        const uint8_t *ep = buf + (size_t)entry_off;
        descs[i].cputype    = read_be32(ep + 0);
        descs[i].cpusubtype = read_be32(ep + 4);
        if (is_fat64) {
            descs[i].offset = read_be64(ep + 8);
            descs[i].size   = read_be64(ep + 16);
            descs[i].align  = read_be32(ep + 24);
        } else {
            descs[i].offset = (uint64_t)read_be32(ep + 8);
            descs[i].size   = (uint64_t)read_be32(ep + 12);
            descs[i].align  = read_be32(ep + 16);
        }

        if (descs[i].align > 31U) {
            return KIRA_MACHO_ERR_FAT_BOUNDS;
        }
        if (descs[i].offset < header_end ||
            descs[i].size < KIRA_MACHO_HEADER64_SIZE ||
            descs[i].offset > (uint64_t)SIZE_MAX ||
            descs[i].size > (uint64_t)SIZE_MAX ||
            !range_ok(descs[i].offset, descs[i].size, (uint64_t)len)) {
            return KIRA_MACHO_ERR_FAT_BOUNDS;
        }
    }

    /* Reject overlapping slices and duplicate architecture entries */
    for (uint32_t i = 0; i < nfat_arch; i++) {
        uint64_t start_i = descs[i].offset;
        uint64_t end_i   = descs[i].offset + descs[i].size;
        uint32_t sub_i   = descs[i].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        for (uint32_t j = i + 1U; j < nfat_arch; j++) {
            uint64_t start_j = descs[j].offset;
            uint64_t end_j   = descs[j].offset + descs[j].size;
            if (start_i < end_j && start_j < end_i) {
                return KIRA_MACHO_ERR_FAT_OVERLAP;
            }
            uint32_t sub_j = descs[j].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
            if (descs[i].cputype == descs[j].cputype && sub_i == sub_j) {
                return KIRA_MACHO_ERR_FAT_MISMATCH;
            }
        }
    }

    for (uint32_t i = 0; i < nfat_arch; i++) {
        int rc = kira_macho_parse_slice(buf + (size_t)descs[i].offset,
                                        (size_t)descs[i].size,
                                        &out->slices[i]);
        if (rc != KIRA_MACHO_OK) {
            memset(out, 0, sizeof(*out));
            return rc;
        }
        uint32_t desc_sub  = descs[i].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        uint32_t slice_sub = out->slices[i].cpusubtype & KIRA_MACHO_CPU_SUBTYPE_MASK;
        if (out->slices[i].cputype != descs[i].cputype || slice_sub != desc_sub) {
            memset(out, 0, sizeof(*out));
            return KIRA_MACHO_ERR_FAT_MISMATCH;
        }
        out->slices[i].slice_offset = descs[i].offset;
        out->slices[i].slice_size   = descs[i].size;
        out->slices[i].slice_align  = descs[i].align;
    }

    out->format      = is_fat64 ? KIRA_MACHO_FMT_FAT64 : KIRA_MACHO_FMT_FAT32;
    out->is_fat      = true;
    out->slice_count = nfat_arch;

    return KIRA_MACHO_OK;
}

int kira_macho_parse(const uint8_t *buf, size_t len, kira_macho_image_t *out) {
    if (!buf || !out) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (len < 4U) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }

    kira_macho_format_t fmt = kira_macho_detect_format(buf, len);
    if (fmt == KIRA_MACHO_FMT_THIN64) {
        int rc = kira_macho_parse_slice(buf, len, &out->slices[0]);
        if (rc != KIRA_MACHO_OK) {
            return rc;
        }
        out->format      = KIRA_MACHO_FMT_THIN64;
        out->is_fat      = false;
        out->slice_count = 1U;
        return KIRA_MACHO_OK;
    }
    if (fmt == KIRA_MACHO_FMT_FAT32) {
        return parse_fat_container(buf, len, false, out);
    }
    if (fmt == KIRA_MACHO_FMT_FAT64) {
        return parse_fat_container(buf, len, true, out);
    }

    return KIRA_MACHO_ERR_MAGIC;
}

int kira_macho_parse_file(const char *path, kira_macho_image_t *out) {
    if (!path || !out) {
        return KIRA_MACHO_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_MACHO_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return KIRA_MACHO_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_MACHO_ERR_IO;
    }
    if (st.st_size < 0) {
        close(fd);
        return KIRA_MACHO_ERR_IO;
    }
    if ((uint64_t)st.st_size > KIRA_MACHO_MAX_FILE_SIZE) {
        close(fd);
        return KIRA_MACHO_ERR_TOO_LARGE;
    }

    size_t fsize = (size_t)st.st_size;
    size_t alloc_size = fsize > 0U ? fsize : 1U;
    uint8_t *buf = (uint8_t *)malloc(alloc_size);
    if (!buf) {
        close(fd);
        return KIRA_MACHO_ERR_IO;
    }

    size_t total_read = 0;
    while (total_read < fsize) {
        ssize_t n = read(fd, buf + total_read, fsize - total_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return KIRA_MACHO_ERR_IO;
        }
        if (n == 0) {
            free(buf);
            close(fd);
            return KIRA_MACHO_ERR_IO;
        }
        total_read += (size_t)n;
    }
    /* Detect TOCTOU file growth past bounded stat size */
    for (;;) {
        uint8_t extra = 0;
        ssize_t tail = read(fd, &extra, 1U);
        if (tail < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return KIRA_MACHO_ERR_IO;
        }
        if (tail > 0) {
            free(buf);
            close(fd);
            return (fsize >= KIRA_MACHO_MAX_FILE_SIZE)
                       ? KIRA_MACHO_ERR_TOO_LARGE
                       : KIRA_MACHO_ERR_IO;
        }
        break;
    }
    close(fd);

    int rc = kira_macho_parse(buf, total_read, out);
    free(buf);
    return rc;
}

const kira_macho_slice_t *kira_macho_find_slice(const kira_macho_image_t *img, uint32_t cputype) {
    if (!img) {
        return NULL;
    }
    for (uint32_t i = 0; i < img->slice_count && i < KIRA_MACHO_MAX_FAT_ARCHS; i++) {
        if (img->slices[i].cputype == cputype) {
            return &img->slices[i];
        }
    }
    return NULL;
}

bool kira_macho_has_dylib(const kira_macho_slice_t *slice, const char *name_substr) {
    if (!slice || !name_substr || name_substr[0] == '\0') {
        return false;
    }
    for (uint32_t i = 0; i < slice->dylib_count && i < KIRA_MACHO_MAX_DYLIBS; i++) {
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
        default:                          return "unknown error";
    }
}

int kira_macho_format_version(uint32_t packed, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) {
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

int kira_macho_format_summary(const kira_macho_image_t *img, char *buf, size_t buf_size) {
    if (!img || !buf || buf_size == 0) {
        return KIRA_MACHO_ERR_ARGS;
    }

    size_t used = 0;
    int n = snprintf(buf,
                     buf_size,
                     "Format: %s (%u slice%s)\n",
                     img->is_fat
                         ? (img->format == KIRA_MACHO_FMT_FAT64 ? "Universal Fat64" : "Universal Fat")
                         : "Mach-O 64-bit",
                     img->slice_count,
                     img->slice_count == 1U ? "" : "s");
    if (n < 0 || (size_t)n >= buf_size) {
        return KIRA_MACHO_ERR_TRUNCATED;
    }
    used = (size_t)n;

    for (uint32_t i = 0; i < img->slice_count && i < KIRA_MACHO_MAX_FAT_ARCHS; i++) {
        const kira_macho_slice_t *s = &img->slices[i];
        n = snprintf(buf + used,
                     buf_size - used,
                     "  [%u] %s %s cmds=%u dylibs=%u pie=%s",
                     i,
                     kira_macho_cputype_str(s->cputype),
                     kira_macho_filetype_str(s->filetype),
                     s->ncmds,
                     s->total_dylib_count,
                     s->is_pie ? "yes" : "no");
        if (n < 0 || (size_t)n >= buf_size - used) {
            return KIRA_MACHO_ERR_TRUNCATED;
        }
        used += (size_t)n;

        if (s->has_main) {
            n = snprintf(buf + used,
                         buf_size - used,
                         " entry=0x%llx",
                         (unsigned long long)s->entryoff);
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
