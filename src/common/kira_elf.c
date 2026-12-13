#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_elf.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static uint16_t read_u16(const uint8_t *p, bool be) {
    if (be) {
        return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
    }
    return (uint16_t)(((uint16_t)p[1] << 8) | (uint16_t)p[0]);
}

static uint32_t read_u32(const uint8_t *p, bool be) {
    if (be) {
        return ((uint32_t)p[0] << 24) |
               ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8)  |
               ((uint32_t)p[3]);
    }
    return ((uint32_t)p[3] << 24) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[0]);
}

static uint64_t read_u64(const uint8_t *p, bool be) {
    if (be) {
        return ((uint64_t)read_u32(p, true) << 32) |
               (uint64_t)read_u32(p + 4, true);
    }
    return ((uint64_t)read_u32(p + 4, false) << 32) |
           (uint64_t)read_u32(p, false);
}

static bool range_in_bounds(uint64_t offset, uint64_t size, size_t total_len) {
    if (offset > (uint64_t)total_len) {
        return false;
    }
    if (size > (uint64_t)total_len - offset) {
        return false;
    }
    return true;
}

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    if (UINT64_MAX - a < b) {
        return UINT64_MAX;
    }
    return a + b;
}

static void parse_dynamic_entries(const uint8_t *data,
                                  size_t total_len,
                                  uint64_t offset,
                                  uint64_t filesz,
                                  bool be,
                                  kira_elf_info_t *out) {
    if (!range_in_bounds(offset, filesz, total_len)) {
        return;
    }
    uint64_t pos = 0;
    while (pos <= filesz && filesz - pos >= KIRA_ELF_DYN_SIZE) {
        const uint8_t *entry = data + (size_t)offset + (size_t)pos;
        uint64_t d_tag = read_u64(entry + 0, be);
        uint64_t d_val = read_u64(entry + 8, be);

        if (d_tag == KIRA_ELF_DT_NULL) {
            break;
        }
        if (d_tag == KIRA_ELF_DT_NEEDED) {
            out->needed_count++;
        } else if (d_tag == KIRA_ELF_DT_BIND_NOW) {
            out->has_bind_now = true;
        } else if (d_tag == KIRA_ELF_DT_FLAGS) {
            out->dt_flags |= d_val;
            if ((d_val & KIRA_ELF_DF_BIND_NOW) != 0ULL) {
                out->has_bind_now = true;
            }
        } else if (d_tag == KIRA_ELF_DT_FLAGS_1) {
            out->dt_flags_1 |= d_val;
            if ((d_val & KIRA_ELF_DF_1_NOW) != 0ULL) {
                out->has_bind_now = true;
            }
        }

        pos += KIRA_ELF_DYN_SIZE;
    }
}

int kira_elf_parse(const uint8_t *data, size_t len, kira_elf_info_t *out) {
    if (data == NULL || out == NULL) {
        return KIRA_ELF_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));
    out->file_size = len;

    if (len < KIRA_ELF_EHDR_SIZE) {
        return KIRA_ELF_ERR_TRUNCATED;
    }

    /* Validate ELF magic: 0x7F 'E' 'L' 'F' */
    if (data[KIRA_ELF_EI_MAG0] != 0x7FU ||
        data[KIRA_ELF_EI_MAG1] != (uint8_t)'E' ||
        data[KIRA_ELF_EI_MAG2] != (uint8_t)'L' ||
        data[KIRA_ELF_EI_MAG3] != (uint8_t)'F') {
        return KIRA_ELF_ERR_MAGIC;
    }

    out->ei_class      = data[KIRA_ELF_EI_CLASS];
    out->ei_data       = data[KIRA_ELF_EI_DATA];
    out->ei_version    = data[KIRA_ELF_EI_VERSION];
    out->ei_osabi      = data[KIRA_ELF_EI_OSABI];
    out->ei_abiversion = data[KIRA_ELF_EI_ABIVERSION];

    if (out->ei_class != KIRA_ELF_CLASS64) {
        return KIRA_ELF_ERR_CLASS;
    }

    if (out->ei_data == KIRA_ELF_DATA2LSB) {
        out->is_big_endian = false;
    } else if (out->ei_data == KIRA_ELF_DATA2MSB) {
        out->is_big_endian = true;
    } else {
        return KIRA_ELF_ERR_DATA;
    }

    if (out->ei_version != KIRA_ELF_EV_CURRENT) {
        return KIRA_ELF_ERR_VERSION;
    }

    const bool be = out->is_big_endian;

    /* Parse ELF64 File Header (offsets 16..63) */
    out->e_type      = read_u16(data + 16, be);
    out->e_machine   = read_u16(data + 18, be);
    out->e_version   = read_u32(data + 20, be);
    out->e_entry     = read_u64(data + 24, be);
    out->e_phoff     = read_u64(data + 32, be);
    out->e_shoff     = read_u64(data + 40, be);
    out->e_flags     = read_u32(data + 48, be);
    out->e_ehsize    = read_u16(data + 52, be);
    out->e_phentsize = read_u16(data + 54, be);
    out->e_phnum     = read_u16(data + 56, be);
    out->e_shentsize = read_u16(data + 58, be);
    out->e_shnum     = read_u16(data + 60, be);
    out->e_shstrndx  = read_u16(data + 62, be);

    if (out->e_version != KIRA_ELF_EV_CURRENT) {
        return KIRA_ELF_ERR_VERSION;
    }

    if (out->e_ehsize < KIRA_ELF_EHDR_SIZE) {
        return KIRA_ELF_ERR_HEADER;
    }

    /* Validate Section Header table bounds if present (overflow-safe subtraction) */
    if (out->e_shnum > 0U) {
        if (out->e_shentsize < KIRA_ELF_SHDR_SIZE || out->e_shoff == 0ULL) {
            return KIRA_ELF_ERR_SHDR_BOUNDS;
        }
        uint64_t sh_table_size = (uint64_t)out->e_shnum * (uint64_t)out->e_shentsize;
        if (!range_in_bounds(out->e_shoff, sh_table_size, len)) {
            return KIRA_ELF_ERR_SHDR_BOUNDS;
        }
    }

    /* Validate and parse Program Header table if present (overflow-safe subtraction) */
    if (out->e_phnum > 0U) {
        if (out->e_phentsize < KIRA_ELF_PHDR_SIZE || out->e_phoff == 0ULL) {
            return KIRA_ELF_ERR_PHDR_TABLE;
        }

        uint64_t ph_table_size = (uint64_t)out->e_phnum * (uint64_t)out->e_phentsize;
        if (!range_in_bounds(out->e_phoff, ph_table_size, len)) {
            return KIRA_ELF_ERR_PHDR_BOUNDS;
        }

        for (uint16_t i = 0; i < out->e_phnum; i++) {
            uint64_t entry_off = out->e_phoff + (uint64_t)i * (uint64_t)out->e_phentsize;
            if (!range_in_bounds(entry_off, KIRA_ELF_PHDR_SIZE, len)) {
                return KIRA_ELF_ERR_PHDR_BOUNDS;
            }
            const uint8_t *p = data + (size_t)entry_off;

            kira_elf_phdr_t ph;
            ph.p_type   = read_u32(p + 0, be);
            ph.p_flags  = read_u32(p + 4, be);
            ph.p_offset = read_u64(p + 8, be);
            ph.p_vaddr  = read_u64(p + 16, be);
            ph.p_paddr  = read_u64(p + 24, be);
            ph.p_filesz = read_u64(p + 32, be);
            ph.p_memsz  = read_u64(p + 40, be);
            ph.p_align  = read_u64(p + 48, be);

            /* Strict file-range bounds check for file-backed segments */
            if (ph.p_type != KIRA_ELF_PT_NULL && ph.p_filesz > 0ULL) {
                if (!range_in_bounds(ph.p_offset, ph.p_filesz, len)) {
                    return KIRA_ELF_ERR_SEG_BOUNDS;
                }
            }

            if (out->stored_phdr_count < KIRA_ELF_MAX_PHDRS) {
                out->phdrs[out->stored_phdr_count++] = ph;
            }

            switch (ph.p_type) {
                case KIRA_ELF_PT_LOAD:
                    if (ph.p_filesz > ph.p_memsz) {
                        return KIRA_ELF_ERR_SEG_INVALID;
                    }
                    out->load_count++;
                    out->total_load_filesz = sat_add_u64(out->total_load_filesz, ph.p_filesz);
                    out->total_load_memsz  = sat_add_u64(out->total_load_memsz, ph.p_memsz);
                    if ((ph.p_flags & KIRA_ELF_PF_W) != 0U &&
                        (ph.p_flags & KIRA_ELF_PF_X) != 0U) {
                        out->has_wx_segment = true;
                    }
                    break;

                case KIRA_ELF_PT_INTERP: {
                    if (ph.p_filesz == 0ULL) {
                        return KIRA_ELF_ERR_INTERP;
                    }
                    const uint8_t *interp_ptr = data + (size_t)ph.p_offset;
                    const uint8_t *nul = (const uint8_t *)memchr(
                        interp_ptr, '\0', (size_t)ph.p_filesz);
                    if (nul == NULL) {
                        return KIRA_ELF_ERR_INTERP;
                    }
                    size_t str_len = (size_t)(nul - interp_ptr);
                    if (str_len == 0U || str_len >= KIRA_ELF_MAX_INTERP) {
                        return KIRA_ELF_ERR_INTERP;
                    }
                    memcpy(out->interp, interp_ptr, str_len);
                    out->interp[str_len] = '\0';
                    out->has_interp = true;
                    break;
                }

                case KIRA_ELF_PT_DYNAMIC:
                    out->has_dynamic    = true;
                    out->dynamic_offset = ph.p_offset;
                    out->dynamic_vaddr  = ph.p_vaddr;
                    out->dynamic_filesz = ph.p_filesz;
                    if (ph.p_filesz > 0ULL) {
                        parse_dynamic_entries(data, len, ph.p_offset, ph.p_filesz, be, out);
                    }
                    break;

                case KIRA_ELF_PT_PHDR:
                    out->has_phdr = true;
                    break;

                case KIRA_ELF_PT_GNU_STACK:
                    out->has_gnu_stack = true;
                    out->stack_flags   = ph.p_flags;
                    out->nx_stack      = ((ph.p_flags & KIRA_ELF_PF_X) == 0U);
                    break;

                case KIRA_ELF_PT_GNU_RELRO:
                    out->has_gnu_relro = true;
                    break;

                default:
                    break;
            }
        }
    }

    /* Derive PIE, shared library, and Full RELRO properties */
    if (out->e_type == KIRA_ELF_ET_DYN) {
        if (out->has_interp ||
            (out->dt_flags_1 & KIRA_ELF_DF_1_PIE) != 0ULL ||
            out->e_entry != 0ULL) {
            out->is_pie = true;
        } else {
            out->is_shared_lib = true;
        }
    }

    out->full_relro = out->has_gnu_relro && out->has_bind_now;

    return KIRA_ELF_OK;
}

int kira_elf_parse_file(const char *path, kira_elf_info_t *out) {
    if (path == NULL || path[0] == '\0' || out == NULL) {
        return KIRA_ELF_ERR_ARGS;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_ELF_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return KIRA_ELF_ERR_IO;
    }

    if ((uint64_t)st.st_size > (uint64_t)KIRA_ELF_MAX_FILE_SIZE) {
        close(fd);
        return KIRA_ELF_ERR_TOO_LARGE;
    }

    size_t file_len = (size_t)st.st_size;
    if (file_len == 0U) {
        close(fd);
        uint8_t dummy = 0;
        return kira_elf_parse(&dummy, 0U, out);
    }

    uint8_t *buf = (uint8_t *)malloc(file_len);
    if (buf == NULL) {
        close(fd);
        return KIRA_ELF_ERR_IO;
    }

    size_t total = 0U;
    while (total < file_len) {
        ssize_t n = read(fd, buf + total, file_len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return KIRA_ELF_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    close(fd);

    if (total != file_len) {
        free(buf);
        return KIRA_ELF_ERR_IO;
    }

    int rc = kira_elf_parse(buf, file_len, out);
    free(buf);
    return rc;
}

const kira_elf_phdr_t *kira_elf_find_phdr(const kira_elf_info_t *info,
                                          uint32_t p_type,
                                          size_t start_index,
                                          size_t *out_index) {
    if (info == NULL) {
        return NULL;
    }
    size_t limit = info->stored_phdr_count;
    if (limit > KIRA_ELF_MAX_PHDRS) {
        limit = KIRA_ELF_MAX_PHDRS;
    }
    for (size_t i = start_index; i < limit; i++) {
        if (info->phdrs[i].p_type == p_type) {
            if (out_index != NULL) {
                *out_index = i;
            }
            return &info->phdrs[i];
        }
    }
    return NULL;
}

void kira_elf_format_flags(uint32_t p_flags, char out[4]) {
    if (out == NULL) {
        return;
    }
    out[0] = ((p_flags & KIRA_ELF_PF_R) != 0U) ? 'R' : '-';
    out[1] = ((p_flags & KIRA_ELF_PF_W) != 0U) ? 'W' : '-';
    out[2] = ((p_flags & KIRA_ELF_PF_X) != 0U) ? 'X' : '-';
    out[3] = '\0';
}

const char *kira_elf_type_name(uint16_t e_type) {
    switch (e_type) {
        case KIRA_ELF_ET_NONE: return "ET_NONE";
        case KIRA_ELF_ET_REL:  return "ET_REL";
        case KIRA_ELF_ET_EXEC: return "ET_EXEC";
        case KIRA_ELF_ET_DYN:  return "ET_DYN";
        case KIRA_ELF_ET_CORE: return "ET_CORE";
        default:               return "ET_UNKNOWN";
    }
}

const char *kira_elf_machine_name(uint16_t e_machine) {
    switch (e_machine) {
        case KIRA_ELF_EM_NONE:      return "EM_NONE";
        case KIRA_ELF_EM_386:       return "EM_386";
        case KIRA_ELF_EM_MIPS:      return "EM_MIPS";
        case KIRA_ELF_EM_PPC:       return "EM_PPC";
        case KIRA_ELF_EM_PPC64:     return "EM_PPC64";
        case KIRA_ELF_EM_S390:      return "EM_S390";
        case KIRA_ELF_EM_ARM:       return "EM_ARM";
        case KIRA_ELF_EM_X86_64:    return "EM_X86_64";
        case KIRA_ELF_EM_AARCH64:   return "EM_AARCH64";
        case KIRA_ELF_EM_RISCV:     return "EM_RISCV";
        case KIRA_ELF_EM_LOONGARCH: return "EM_LOONGARCH";
        default:                    return "EM_UNKNOWN";
    }
}

const char *kira_elf_ptype_name(uint32_t p_type) {
    switch (p_type) {
        case KIRA_ELF_PT_NULL:         return "PT_NULL";
        case KIRA_ELF_PT_LOAD:         return "PT_LOAD";
        case KIRA_ELF_PT_DYNAMIC:      return "PT_DYNAMIC";
        case KIRA_ELF_PT_INTERP:       return "PT_INTERP";
        case KIRA_ELF_PT_NOTE:         return "PT_NOTE";
        case KIRA_ELF_PT_SHLIB:        return "PT_SHLIB";
        case KIRA_ELF_PT_PHDR:         return "PT_PHDR";
        case KIRA_ELF_PT_TLS:          return "PT_TLS";
        case KIRA_ELF_PT_GNU_EH_FRAME: return "PT_GNU_EH_FRAME";
        case KIRA_ELF_PT_GNU_STACK:    return "PT_GNU_STACK";
        case KIRA_ELF_PT_GNU_RELRO:    return "PT_GNU_RELRO";
        case KIRA_ELF_PT_GNU_PROPERTY: return "PT_GNU_PROPERTY";
        default:                       return "PT_UNKNOWN";
    }
}

const char *kira_elf_strerror(int err) {
    switch (err) {
        case KIRA_ELF_OK:              return "OK";
        case KIRA_ELF_ERR_ARGS:        return "Invalid arguments";
        case KIRA_ELF_ERR_TRUNCATED:   return "Buffer truncated";
        case KIRA_ELF_ERR_MAGIC:       return "Invalid ELF magic";
        case KIRA_ELF_ERR_CLASS:       return "Unsupported ELF class (expected ELF64)";
        case KIRA_ELF_ERR_DATA:        return "Invalid ELF data encoding";
        case KIRA_ELF_ERR_VERSION:     return "Invalid ELF version";
        case KIRA_ELF_ERR_HEADER:      return "Invalid ELF64 header size";
        case KIRA_ELF_ERR_PHDR_TABLE:  return "Invalid program header table descriptor";
        case KIRA_ELF_ERR_PHDR_BOUNDS: return "Program header table out of bounds";
        case KIRA_ELF_ERR_SEG_BOUNDS:  return "Segment file range out of bounds";
        case KIRA_ELF_ERR_SEG_INVALID: return "Invalid segment metadata (p_filesz > p_memsz)";
        case KIRA_ELF_ERR_INTERP:      return "Invalid or unterminated PT_INTERP string";
        case KIRA_ELF_ERR_SHDR_BOUNDS: return "Section header table out of bounds";
        case KIRA_ELF_ERR_IO:          return "File I/O error";
        case KIRA_ELF_ERR_TOO_LARGE:   return "File exceeds maximum allowed size";
        default:                       return "Unknown error";
    }
}

/* ============================================================================
 * K5c KiraElf16kGate: ELF64 16 KiB Page-Size Compatibility Gate
 * ============================================================================ */

#define KIRA_ELF_16K_PAGE_SIZE   16384ULL
#define KIRA_ELF_16K_PAGE_MASK   (KIRA_ELF_16K_PAGE_SIZE - 1ULL)
#define KIRA_ELF_16K_MAX_PHNUM   256U

static int parse_16k_ehdr(const uint8_t *ehdr,
                          uint64_t file_size,
                          bool *out_be,
                          uint64_t *out_phoff,
                          uint16_t *out_phentsize,
                          uint16_t *out_phnum,
                          kira_elf_16k_report_t *out) {
    if (file_size < KIRA_ELF_EHDR_SIZE) {
        out->err_code = -EBADMSG;
        return -EBADMSG;
    }

    if (ehdr[KIRA_ELF_EI_MAG0] != 0x7FU ||
        ehdr[KIRA_ELF_EI_MAG1] != (uint8_t)'E' ||
        ehdr[KIRA_ELF_EI_MAG2] != (uint8_t)'L' ||
        ehdr[KIRA_ELF_EI_MAG3] != (uint8_t)'F') {
        out->err_code = -EBADMSG;
        return -EBADMSG;
    }

    if (ehdr[KIRA_ELF_EI_CLASS] != KIRA_ELF_CLASS64) {
        out->is_elf64 = false;
        out->err_code = -EBADMSG;
        return -EBADMSG;
    }
    out->is_elf64 = true;

    bool be = false;
    if (ehdr[KIRA_ELF_EI_DATA] == KIRA_ELF_DATA2LSB) {
        be = false;
    } else if (ehdr[KIRA_ELF_EI_DATA] == KIRA_ELF_DATA2MSB) {
        be = true;
    } else {
        out->err_code = -EBADMSG;
        return -EBADMSG;
    }

    uint64_t e_phoff     = read_u64(ehdr + 32, be);
    uint16_t e_phentsize = read_u16(ehdr + 54, be);
    uint16_t e_phnum     = read_u16(ehdr + 56, be);

    if (e_phentsize < KIRA_ELF_PHDR_SIZE || e_phnum > KIRA_ELF_16K_MAX_PHNUM) {
        out->err_code = -EBADMSG;
        return -EBADMSG;
    }

    if (e_phoff > file_size) {
        out->err_code = -EBADMSG;
        return -EBADMSG;
    }

    uint64_t ph_table_size = (uint64_t)e_phnum * (uint64_t)e_phentsize;
    if (ph_table_size > file_size - e_phoff) {
        out->err_code = -EBADMSG;
        return -EBADMSG;
    }

    *out_be        = be;
    *out_phoff     = e_phoff;
    *out_phentsize = e_phentsize;
    *out_phnum     = e_phnum;
    return 0;
}

static int check_16k_phdrs(const uint8_t *ph_table,
                           uint16_t e_phnum,
                           uint16_t e_phentsize,
                           bool be,
                           kira_elf_16k_report_t *out) {
    bool all_loads_16k = true;
    bool relro_safe    = true;
    uint32_t load_count = 0U;
    uint32_t min_align  = 0U;

    /* Pass 1: inspect all PT_LOAD headers and validate vaddr+memsz overflow */
    for (uint16_t i = 0; i < e_phnum; i++) {
        const uint8_t *p = ph_table + (size_t)i * (size_t)e_phentsize;
        uint32_t p_type  = read_u32(p + 0, be);
        if (p_type != KIRA_ELF_PT_LOAD) {
            continue;
        }
        uint64_t p_vaddr = read_u64(p + 16, be);
        uint64_t p_memsz = read_u64(p + 40, be);
        uint64_t p_align = read_u64(p + 48, be);

        if (UINT64_MAX - p_vaddr < p_memsz) {
            out->err_code = -EBADMSG;
            return -EBADMSG;
        }

        uint32_t align32 = (p_align > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)p_align;
        if (load_count == 0U || align32 < min_align) {
            min_align = align32;
        }
        load_count++;

        if (p_align < KIRA_ELF_16K_PAGE_SIZE) {
            all_loads_16k = false;
        }
    }

    /* Pass 2: inspect PT_GNU_RELRO headers for 16 KiB boundary safety */
    for (uint16_t i = 0; i < e_phnum; i++) {
        const uint8_t *p = ph_table + (size_t)i * (size_t)e_phentsize;
        uint32_t p_type  = read_u32(p + 0, be);
        if (p_type != KIRA_ELF_PT_GNU_RELRO) {
            continue;
        }
        uint64_t p_vaddr = read_u64(p + 16, be);
        uint64_t p_memsz = read_u64(p + 40, be);
        if (p_memsz == 0ULL) {
            continue;
        }
        if (UINT64_MAX - p_vaddr < p_memsz) {
            out->err_code = -EBADMSG;
            return -EBADMSG;
        }

        uint64_t relro_end = p_vaddr + p_memsz;
        if ((relro_end & KIRA_ELF_16K_PAGE_MASK) != 0ULL) {
            uint64_t page_base = relro_end & ~KIRA_ELF_16K_PAGE_MASK;
            uint64_t page_end  = (page_base <= UINT64_MAX - KIRA_ELF_16K_PAGE_SIZE)
                                     ? (page_base + KIRA_ELF_16K_PAGE_SIZE)
                                     : UINT64_MAX;

            for (uint16_t j = 0; j < e_phnum; j++) {
                const uint8_t *lp = ph_table + (size_t)j * (size_t)e_phentsize;
                uint32_t l_type   = read_u32(lp + 0, be);
                if (l_type != KIRA_ELF_PT_LOAD) {
                    continue;
                }
                uint32_t l_flags = read_u32(lp + 4, be);
                if ((l_flags & KIRA_ELF_PF_W) == 0U) {
                    continue;
                }
                uint64_t l_vaddr = read_u64(lp + 16, be);
                uint64_t l_memsz = read_u64(lp + 40, be);
                if (l_memsz == 0ULL) {
                    continue;
                }
                uint64_t l_end = l_vaddr + l_memsz;
                /* Writable non-RELRO bytes exist in [relro_end, page_end) */
                if (l_end > relro_end && l_vaddr < page_end) {
                    relro_safe = false;
                    break;
                }
            }
        }
    }

    out->pt_load_count    = load_count;
    out->min_load_align   = min_align;
    out->load_16k_aligned = (load_count > 0U) && all_loads_16k;
    out->relro_16k_safe   = relro_safe;

    if (out->load_16k_aligned && out->relro_16k_safe) {
        out->err_code = 0;
        return 0;
    }

    out->err_code = -ENOEXEC;
    return -ENOEXEC;
}

int kira_elf_check_16k_compat_buf(const uint8_t *buf, size_t len, kira_elf_16k_report_t *out) {
    if (out == NULL) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    if (buf == NULL) {
        out->err_code = -EINVAL;
        return -EINVAL;
    }

    bool be = false;
    uint64_t e_phoff = 0ULL;
    uint16_t e_phentsize = 0U;
    uint16_t e_phnum = 0U;

    int rc = parse_16k_ehdr(buf, (uint64_t)len, &be, &e_phoff, &e_phentsize, &e_phnum, out);
    if (rc != 0) {
        return rc;
    }

    const uint8_t *ph_table = (e_phnum > 0U) ? (buf + (size_t)e_phoff) : buf;
    return check_16k_phdrs(ph_table, e_phnum, e_phentsize, be, out);
}

static int pread_full(int fd, uint8_t *dst, size_t count, off_t offset) {
    size_t done = 0U;
    while (done < count) {
        ssize_t n = pread(fd, dst + done, count - done, offset + (off_t)done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EBADMSG;
        }
        done += (size_t)n;
    }
    return 0;
}

int kira_elf_check_16k_compat_fd(int fd, kira_elf_16k_report_t *out) {
    if (out == NULL) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    if (fd < 0) {
        out->err_code = -EBADF;
        return -EBADF;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = -errno;
        out->err_code = e;
        return e;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
        out->err_code = -EINVAL;
        return -EINVAL;
    }

    uint64_t file_size = (uint64_t)st.st_size;
    if (file_size < KIRA_ELF_EHDR_SIZE) {
        out->err_code = -EBADMSG;
        return -EBADMSG;
    }

    uint8_t ehdr[KIRA_ELF_EHDR_SIZE];
    int rc = pread_full(fd, ehdr, sizeof(ehdr), 0);
    if (rc != 0) {
        out->err_code = rc;
        return rc;
    }

    bool be = false;
    uint64_t e_phoff = 0ULL;
    uint16_t e_phentsize = 0U;
    uint16_t e_phnum = 0U;

    rc = parse_16k_ehdr(ehdr, file_size, &be, &e_phoff, &e_phentsize, &e_phnum, out);
    if (rc != 0) {
        return rc;
    }

    if (e_phnum == 0U) {
        return check_16k_phdrs(ehdr, 0U, e_phentsize, be, out);
    }

    size_t ph_table_size = (size_t)((uint64_t)e_phnum * (uint64_t)e_phentsize);
    uint8_t stack_buf[4096];
    uint8_t *ph_buf = stack_buf;
    bool heap_alloc = false;

    if (ph_table_size > sizeof(stack_buf)) {
        ph_buf = (uint8_t *)malloc(ph_table_size);
        if (ph_buf == NULL) {
            out->err_code = -ENOMEM;
            return -ENOMEM;
        }
        heap_alloc = true;
    }

    rc = pread_full(fd, ph_buf, ph_table_size, (off_t)e_phoff);
    if (rc != 0) {
        if (heap_alloc) {
            free(ph_buf);
        }
        out->err_code = rc;
        return rc;
    }

    rc = check_16k_phdrs(ph_buf, e_phnum, e_phentsize, be, out);
    if (heap_alloc) {
        free(ph_buf);
    }
    return rc;
}
