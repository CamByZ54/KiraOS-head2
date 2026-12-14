#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_elf_loader.h"
#include "kira_hugepage.h"

#include <stdio.h>
#include <string.h>

#define KIRA_ELR_MAX_PHNUM        65535U
#define KIRA_ELR_MAX_INTERP_LEN   4096U
#define KIRA_ELR_ELF64_EHDR_SIZE  64U
#define KIRA_ELR_ELF64_PHDR_SIZE  56U
#define KIRA_ELR_ELFCLASS64       2U
#define KIRA_ELR_ELFDATA2LSB      1U
#define KIRA_ELR_PN_XNUM          0xFFFFU

static void write_u64_le(uint8_t *dst, uint64_t val) {
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
    dst[4] = (uint8_t)((val >> 32) & 0xFFU);
    dst[5] = (uint8_t)((val >> 40) & 0xFFU);
    dst[6] = (uint8_t)((val >> 48) & 0xFFU);
    dst[7] = (uint8_t)((val >> 56) & 0xFFU);
}

static uint16_t read_u16_le(const uint8_t *src) {
    return (uint16_t)(((uint16_t)src[0]) |
                      ((uint16_t)src[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *src) {
    return ((uint64_t)src[0]) |
           ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

static uint64_t splitmix64_next(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static bool fill_os_random(uint8_t *dst, size_t len) {
    FILE *fp = fopen("/dev/urandom", "rb");
    if (fp == NULL) {
        return false;
    }
    size_t n = fread(dst, 1U, len, fp);
    (void)fclose(fp);
    return n == len;
}

/*
 * Validate a PT_INTERP string payload from an ELF64 image.
 *
 * Contract:
 *   requires:   buf == NULL || buf[0..len-1] is readable for len bytes.
 *   ensures:    Returns KIRA_ELR_OK iff buf != NULL,
 *               2 <= len <= KIRA_ELR_MAX_INTERP_LEN, buf[len-1] == '\0',
 *               all trailing bytes after the first NUL are '\0', and the
 *               string is a clean absolute path without control characters,
 *               empty segments ("//"), trailing '/', or ".." components;
 *               otherwise returns KIRA_ELR_ERR_MALFORMED.
 *   terminates: Always terminates in O(len) time (bounded by KIRA_ELR_MAX_INTERP_LEN).
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
static int validate_pt_interp_string(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 2U || len > KIRA_ELR_MAX_INTERP_LEN) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (buf[len - 1U] != '\0') {
        return KIRA_ELR_ERR_MALFORMED;
    }

    const uint8_t *nul = (const uint8_t *)memchr(buf, '\0', len);
    if (nul == NULL) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    size_t str_len = (size_t)(nul - buf);
    if (str_len < 2U || str_len >= KIRA_ELR_MAX_INTERP_LEN) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    /* Reject non-NUL bytes hidden after the first NUL terminator */
    for (size_t i = str_len + 1U; i < len; ++i) {
        if (buf[i] != '\0') {
            return KIRA_ELR_ERR_MALFORMED;
        }
    }

    if (buf[0] != '/' || buf[str_len - 1U] == '/') {
        return KIRA_ELR_ERR_MALFORMED;
    }

    size_t comp_start = 1U;
    for (size_t i = 1U; i <= str_len; ++i) {
        uint8_t c = (i < str_len) ? buf[i] : (uint8_t)'/';
        if (c < 0x20U || c == 0x7FU) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (c == '/') {
            size_t comp_len = i - comp_start;
            if (comp_len == 0U) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (comp_len == 2U &&
                buf[comp_start] == '.' &&
                buf[comp_start + 1U] == '.') {
                return KIRA_ELR_ERR_MALFORMED;
            }
            comp_start = i + 1U;
        }
    }

    return KIRA_ELR_OK;
}

/*
 * Validate ELF64 little-endian header, program header table bounds,
 * segment size/offset/vaddr arithmetic, and PT_INTERP payload when present.
 *
 * Contract:
 *   requires:   elf_buf == NULL || elf_buf[0..elf_sz-1] is readable.
 *   ensures:    Returns KIRA_ELR_OK if elf_buf == NULL, elf_sz < 4, or magic
 *               is not 0x7F 'E' 'L' 'F'. Otherwise verifies ELF64/LSB class,
 *               e_phoff + e_phnum * 56 overflow and bounds in elf_sz,
 *               p_offset + p_filesz and p_vaddr + p_memsz overflow for every
 *               program header, p_offset + p_filesz <= elf_sz when p_filesz > 0,
 *               PT_LOAD/PT_PHDR invariants, and at most one valid PT_INTERP.
 *   terminates: Always terminates in O(e_phnum + interp_len) time (e_phnum < 0xFFFF).
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
static int validate_elf64_image_headers(const uint8_t *elf_buf, size_t elf_sz) {
    if (elf_buf == NULL || elf_sz < 4U) {
        return KIRA_ELR_OK;
    }
    if (elf_buf[0] != 0x7FU || elf_buf[1] != 'E' ||
        elf_buf[2] != 'L'  || elf_buf[3] != 'F') {
        return KIRA_ELR_OK;
    }
    if (elf_sz < KIRA_ELR_ELF64_EHDR_SIZE) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (elf_buf[4] != KIRA_ELR_ELFCLASS64 || elf_buf[5] != KIRA_ELR_ELFDATA2LSB) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint64_t e_phoff = read_u64_le(elf_buf + 32U);
    uint16_t e_phentsize = read_u16_le(elf_buf + 54U);
    uint16_t e_phnum = read_u16_le(elf_buf + 56U);

    if (e_phnum == 0U) {
        return KIRA_ELR_OK;
    }
    if (e_phnum == KIRA_ELR_PN_XNUM || e_phentsize != KIRA_ELR_ELF64_PHDR_SIZE) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint64_t table_bytes = (uint64_t)e_phnum * (uint64_t)e_phentsize;
    if (e_phoff > UINT64_MAX - table_bytes) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (e_phoff > (uint64_t)elf_sz || table_bytes > (uint64_t)elf_sz - e_phoff) {
        return KIRA_ELR_ERR_BOUNDS;
    }

    bool seen_interp = false;
    for (uint16_t i = 0U; i < e_phnum; ++i) {
        const uint8_t *ph = elf_buf + (size_t)e_phoff +
                            (size_t)i * KIRA_ELR_ELF64_PHDR_SIZE;
        uint32_t p_type   = read_u32_le(ph + 0U);
        uint64_t p_offset = read_u64_le(ph + 8U);
        uint64_t p_vaddr  = read_u64_le(ph + 16U);
        uint64_t p_filesz = read_u64_le(ph + 32U);
        uint64_t p_memsz  = read_u64_le(ph + 40U);

        if (p_offset > UINT64_MAX - p_filesz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (p_vaddr > UINT64_MAX - p_memsz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (p_filesz > 0ULL) {
            if (p_offset > (uint64_t)elf_sz ||
                p_filesz > (uint64_t)elf_sz - p_offset) {
                return KIRA_ELR_ERR_BOUNDS;
            }
        }

        if (p_type == KIRA_ELR_PT_LOAD) {
            if (p_memsz == 0ULL || p_filesz > p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
        } else if (p_type == KIRA_ELR_PT_INTERP) {
            if (seen_interp) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_interp = true;
            if (p_filesz < 2ULL || p_filesz > KIRA_ELR_MAX_INTERP_LEN ||
                p_filesz > p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            int rc = validate_pt_interp_string(elf_buf + (size_t)p_offset,
                                               (size_t)p_filesz);
            if (rc != KIRA_ELR_OK) {
                return rc;
            }
        } else if (p_type == KIRA_ELR_PT_PHDR) {
            if (p_filesz > p_memsz || p_filesz < table_bytes) {
                return KIRA_ELR_ERR_MALFORMED;
            }
        } else if (p_memsz > 0ULL && p_filesz > p_memsz) {
            return KIRA_ELR_ERR_MALFORMED;
        }
    }

    return KIRA_ELR_OK;
}

/*
 * Decode ELF p_flags (PF_R/W/X) into KIRA_ELR_PROT_* protection bits.
 *
 * Contract:
 *   requires:   Any 32-bit p_flags value.
 *   ensures:    Returns bitwise OR of KIRA_ELR_PROT_{READ,WRITE,EXEC} matching
 *               p_flags (or KIRA_ELR_PROT_NONE when none are set).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
uint32_t kira_elr_prot_from_pflags(uint32_t p_flags) {
    uint32_t prot = KIRA_ELR_PROT_NONE;
    if ((p_flags & KIRA_ELR_PF_R) != 0U) {
        prot |= KIRA_ELR_PROT_READ;
    }
    if ((p_flags & KIRA_ELR_PF_W) != 0U) {
        prot |= KIRA_ELR_PROT_WRITE;
    }
    if ((p_flags & KIRA_ELR_PF_X) != 0U) {
        prot |= KIRA_ELR_PROT_EXEC;
    }
    return prot;
}

/*
 * Parse ELF64 program headers and compute a page-aligned PT_LOAD mapping plan.
 *
 * Contract:
 *   requires:   plan == NULL || plan is writable; phdrs == NULL ||
 *               phdrs[0..phnum-1] is readable.
 *   ensures:    On KIRA_ELR_OK, *plan contains 1..KIRA_ELR_MAX_SEGMENTS
 *               non-overlapping 4096-byte page-aligned PT_LOAD mappings
 *               relocated by pie_base with overflow-safe p_offset + p_filesz,
 *               p_vaddr + p_memsz, and pie_base + p_vaddr + p_memsz arithmetic.
 *               On any error (KIRA_ELR_ERR_*), *plan is zeroed when non-NULL.
 *   terminates: Always terminates in O(phnum * KIRA_ELR_MAX_SEGMENTS) time
 *               (bounded by KIRA_ELR_MAX_PHNUM).
 *   effects:    Mutates only *plan; no dynamic allocation or I/O.
 */
int kira_elr_plan_segments(const kira_elr_phdr_t *phdrs,
                           size_t phnum,
                           uint64_t pie_base,
                           kira_elr_plan_t *plan) {
    if (plan == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    memset(plan, 0, sizeof(*plan));

    if (phdrs == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (phnum == 0U) {
        return KIRA_ELR_ERR_NO_LOAD;
    }
    if (phnum > (SIZE_MAX / sizeof(kira_elr_phdr_t)) ||
        (uint64_t)phnum > (UINT64_MAX / (uint64_t)sizeof(kira_elr_phdr_t))) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (phnum > KIRA_ELR_MAX_PHNUM) {
        return KIRA_ELR_ERR_ARGS;
    }
    size_t phdr_table_bytes = phnum * sizeof(kira_elr_phdr_t);
    if ((uintptr_t)phdrs > (UINTPTR_MAX - (uintptr_t)phdr_table_bytes)) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if ((pie_base & KIRA_ELR_PAGE_MASK) != 0ULL) {
        return KIRA_ELR_ERR_ALIGN;
    }

    uint64_t min_vaddr = UINT64_MAX;
    uint64_t max_vaddr = 0ULL;
    bool has_wx = false;
    bool seen_interp = false;

    for (size_t i = 0U; i < phnum; ++i) {
        const kira_elr_phdr_t *p = &phdrs[i];

        /* Guard p_offset + p_filesz and p_vaddr + p_memsz overflow across all phdrs */
        if (p->p_offset > UINT64_MAX - p->p_filesz ||
            p->p_vaddr > UINT64_MAX - p->p_memsz) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_ELR_ERR_OVERFLOW;
        }

        if (p->p_type == KIRA_ELR_PT_INTERP) {
            if (seen_interp ||
                p->p_filesz < 2ULL ||
                p->p_filesz > KIRA_ELR_MAX_INTERP_LEN ||
                p->p_filesz > p->p_memsz) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (pie_base > UINT64_MAX - p->p_vaddr ||
                (pie_base + p->p_vaddr) > UINT64_MAX - p->p_memsz) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_OVERFLOW;
            }
            seen_interp = true;
            continue;
        }

        if (p->p_type == KIRA_ELR_PT_PHDR) {
            if (p->p_filesz > p->p_memsz ||
                p->p_filesz < (uint64_t)phdr_table_bytes) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_MALFORMED;
            }
            continue;
        }

        if (p->p_type != KIRA_ELR_PT_LOAD) {
            if (p->p_memsz > 0ULL && p->p_filesz > p->p_memsz) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_MALFORMED;
            }
            continue;
        }

        if (plan->count >= KIRA_ELR_MAX_SEGMENTS) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_ELR_ERR_TOO_MANY;
        }

        /* Malformed segment checks */
        if (p->p_memsz == 0ULL || p->p_filesz > p->p_memsz) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_ELR_ERR_MALFORMED;
        }

        /* Alignment checks: p_align must be 0 or power of two, and congruent */
        if (p->p_align != 0ULL) {
            if ((p->p_align & (p->p_align - 1ULL)) != 0ULL) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_ALIGN;
            }
            if (p->p_align > 1ULL &&
                (p->p_vaddr % p->p_align) != (p->p_offset % p->p_align)) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_ALIGN;
            }
        }

        /* 4096-byte page mapping requires vaddr and offset to share page offset */
        if ((p->p_vaddr & KIRA_ELR_PAGE_MASK) != (p->p_offset & KIRA_ELR_PAGE_MASK)) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_ELR_ERR_ALIGN;
        }

        /* Overflow checks */
        if (pie_base > UINT64_MAX - p->p_vaddr) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_ELR_ERR_OVERFLOW;
        }
        uint64_t vaddr = pie_base + p->p_vaddr;

        if (vaddr > UINT64_MAX - p->p_memsz) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_ELR_ERR_OVERFLOW;
        }
        uint64_t vaddr_end = vaddr + p->p_memsz;

        if (vaddr_end > UINT64_MAX - KIRA_ELR_PAGE_MASK) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_ELR_ERR_OVERFLOW;
        }

        uint64_t map_vaddr = vaddr & ~KIRA_ELR_PAGE_MASK;
        uint64_t page_offset = vaddr - map_vaddr;
        if (p->p_offset < page_offset) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_ELR_ERR_ALIGN;
        }
        uint64_t map_end = (vaddr_end + KIRA_ELR_PAGE_MASK) & ~KIRA_ELR_PAGE_MASK;
        uint64_t map_size = map_end - map_vaddr;
        uint64_t file_offset = p->p_offset - page_offset;
        uint32_t prot_flags = kira_elr_prot_from_pflags(p->p_flags);

        /* Reject overlapping 4096-byte mapped virtual page ranges */
        for (size_t j = 0U; j < plan->count; ++j) {
            uint64_t other_start = plan->segments[j].map_vaddr;
            uint64_t other_end = other_start + plan->segments[j].map_size;
            if (map_vaddr < other_end && other_start < map_end) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_OVERLAP;
            }
        }

        kira_elr_seg_map_t *seg = &plan->segments[plan->count++];
        seg->map_vaddr = map_vaddr;
        seg->map_size = map_size;
        seg->vaddr = vaddr;
        seg->file_offset = file_offset;
        seg->raw_file_offset = p->p_offset;
        seg->page_offset = page_offset;
        seg->copy_bytes = p->p_filesz;
        seg->bss_zero_start = vaddr + p->p_filesz;
        seg->bss_zero_len = p->p_memsz - p->p_filesz;
        seg->prot_flags = prot_flags;
        seg->phdr_index = (uint32_t)i;

        if (map_vaddr < min_vaddr) {
            min_vaddr = map_vaddr;
        }
        if (map_end > max_vaddr) {
            max_vaddr = map_end;
        }
        if ((prot_flags & (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) ==
            (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) {
            has_wx = true;
        }
    }

    if (plan->count == 0U) {
        memset(plan, 0, sizeof(*plan));
        return KIRA_ELR_ERR_NO_LOAD;
    }

    plan->pie_base = pie_base;
    plan->min_vaddr = min_vaddr;
    plan->max_vaddr = max_vaddr;
    plan->total_span = max_vaddr - min_vaddr;
    plan->has_wx_segment = has_wx;
    return KIRA_ELR_OK;
}

/*
 * Validate and materialize a PT_LOAD mapping plan into mem_buf.
 *
 * Contract:
 *   requires:   plan == NULL || readable; elf_buf == NULL || elf_buf[0..elf_sz-1]
 *               is readable; mem_buf == NULL || mem_buf[0..mem_sz-1] is writable.
 *   ensures:    Verifies mem_base_vaddr + mem_sz, optional ELF64 headers,
 *               segment map_vaddr + map_size and raw_file_offset + copy_bytes
 *               overflow/bounds, and non-overlap before mutating mem_buf.
 *               Returns KIRA_ELR_OK iff mapped pages are zeroed, file bytes
 *               copied, and BSS zeroed; on error mem_buf is untouched.
 *   terminates: Always terminates in O(plan->count^2 + mem_sz) time
 *               (plan->count <= KIRA_ELR_MAX_SEGMENTS).
 *   effects:    Mutates mem_buf[0..mem_sz-1] only after all checks pass.
 */
int kira_elr_apply_segments(const kira_elr_plan_t *plan,
                            const uint8_t *elf_buf,
                            size_t elf_sz,
                            uint8_t *mem_buf,
                            size_t mem_sz,
                            uint64_t mem_base_vaddr) {
    if (plan == NULL || mem_buf == NULL || mem_sz == 0U || plan->count == 0U) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (plan->count > KIRA_ELR_MAX_SEGMENTS) {
        return KIRA_ELR_ERR_TOO_MANY;
    }
    if (mem_base_vaddr > UINT64_MAX - (uint64_t)mem_sz) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    uint64_t mem_end_vaddr = mem_base_vaddr + (uint64_t)mem_sz;

    /* Validate embedded ELF64 headers and PT_INTERP string when present */
    if (elf_buf != NULL && elf_sz > 0U) {
        int hdr_rc = validate_elf64_image_headers(elf_buf, elf_sz);
        if (hdr_rc != KIRA_ELR_OK) {
            return hdr_rc;
        }
    }

    /* Validate all bounds, sub-ranges, and overlaps before mutating mem_buf */
    for (size_t i = 0U; i < plan->count; ++i) {
        const kira_elr_seg_map_t *seg = &plan->segments[i];
        if (seg->map_size == 0ULL) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (seg->map_vaddr > UINT64_MAX - seg->map_size) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        uint64_t seg_end = seg->map_vaddr + seg->map_size;
        if (seg->map_vaddr < mem_base_vaddr || seg_end > mem_end_vaddr) {
            return KIRA_ELR_ERR_BOUNDS;
        }
        /* Reject overlapping mapped virtual ranges even on caller-crafted plans */
        for (size_t j = 0U; j < i; ++j) {
            uint64_t other_start = plan->segments[j].map_vaddr;
            uint64_t other_end = other_start + plan->segments[j].map_size;
            if (seg->map_vaddr < other_end && other_start < seg_end) {
                return KIRA_ELR_ERR_OVERLAP;
            }
        }
        if (seg->copy_bytes > 0ULL) {
            if (elf_buf == NULL) {
                return KIRA_ELR_ERR_ARGS;
            }
            if (seg->raw_file_offset > UINT64_MAX - seg->copy_bytes) {
                return KIRA_ELR_ERR_OVERFLOW;
            }
            if (seg->vaddr < seg->map_vaddr || seg->vaddr > seg_end ||
                seg->copy_bytes > seg_end - seg->vaddr) {
                return KIRA_ELR_ERR_BOUNDS;
            }
            if (seg->raw_file_offset > (uint64_t)elf_sz ||
                seg->copy_bytes > (uint64_t)elf_sz - seg->raw_file_offset) {
                return KIRA_ELR_ERR_BOUNDS;
            }
        }
        if (seg->bss_zero_len > 0ULL) {
            if (seg->bss_zero_start < seg->map_vaddr || seg->bss_zero_start > seg_end ||
                seg->bss_zero_len > seg_end - seg->bss_zero_start) {
                return KIRA_ELR_ERR_BOUNDS;
            }
        }
    }

    /* Materialize segments: advise 2 MiB THP on >=2 MiB mappings, zero padding/BSS, copy file bytes */
    for (size_t i = 0U; i < plan->count; ++i) {
        const kira_elr_seg_map_t *seg = &plan->segments[i];
        size_t map_off = (size_t)(seg->map_vaddr - mem_base_vaddr);
        size_t map_len = (size_t)seg->map_size;

        if (seg->map_size >= (uint64_t)KIRA_HUGEPAGE_SIZE) {
            (void)kira_huge_advise_region(mem_buf + map_off, map_len);
        }

        if (seg->copy_bytes == 0ULL) {
            memset(mem_buf + map_off, 0, map_len);
        } else {
            size_t dst_off = (size_t)(seg->vaddr - mem_base_vaddr);
            size_t copy_len = (size_t)seg->copy_bytes;
            size_t seg_end_off = map_off + map_len;
            size_t copy_end_off = dst_off + copy_len;

            if (dst_off > map_off) {
                memset(mem_buf + map_off, 0, dst_off - map_off);
            }
            memmove(mem_buf + dst_off,
                    elf_buf + (size_t)seg->raw_file_offset,
                    copy_len);
            if (copy_end_off < seg_end_off) {
                memset(mem_buf + copy_end_off, 0, seg_end_off - copy_end_off);
            }
            if (seg->bss_zero_len > 0ULL &&
                seg->bss_zero_start < seg->vaddr + seg->copy_bytes) {
                size_t bss_off = (size_t)(seg->bss_zero_start - mem_base_vaddr);
                memset(mem_buf + bss_off, 0, (size_t)seg->bss_zero_len);
            }
        }
    }

    return KIRA_ELR_OK;
}

/*
 * Populate a downward-growing initial process stack (argc, argv, envp, auxv).
 *
 * Contract:
 *   requires:   stack_buf != NULL implies stack_buf[0..stack_sz-1] is writable;
 *               argv, envp, and auxv[0..auxv_count-1] are readable when non-NULL.
 *   ensures:    On KIRA_ELR_OK, writes 16-byte-aligned SP to *out_sp and lays out
 *               strings, pointer tables, optional AT_RANDOM payload, and AT_NULL
 *               strictly within [stack_top_vaddr - stack_sz, stack_top_vaddr);
 *               returns KIRA_ELR_ERR_* on invalid args, limits, or overflow.
 *   terminates: Always terminates in O(argc + envc + auxv_count) time.
 *   effects:    Writes stack_buf and *out_sp; may read OS CSPRNG for AT_RANDOM.
 */
int kira_elr_build_stack(uint8_t *stack_buf,
                         size_t stack_sz,
                         uint64_t stack_top_vaddr,
                         const char *const *argv,
                         const char *const *envp,
                         const kira_elr_auxv_t *auxv,
                         size_t auxv_count,
                         uint64_t *out_sp) {
    if (stack_buf == NULL || out_sp == NULL || stack_sz == 0U) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (stack_top_vaddr < (uint64_t)stack_sz) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (auxv == NULL && auxv_count > 0U) {
        return KIRA_ELR_ERR_ARGS;
    }

    uint64_t stack_base_vaddr = stack_top_vaddr - (uint64_t)stack_sz;

    /* Count argv */
    size_t argc = 0U;
    if (argv != NULL) {
        while (argv[argc] != NULL) {
            if (argc >= KIRA_ELR_MAX_ARGV) {
                return KIRA_ELR_ERR_TOO_MANY;
            }
            argc++;
        }
    }

    /* Count envp */
    size_t envc = 0U;
    if (envp != NULL) {
        while (envp[envc] != NULL) {
            if (envc >= KIRA_ELR_MAX_ENVP) {
                return KIRA_ELR_ERR_TOO_MANY;
            }
            envc++;
        }
    }

    /* Count effective auxv entries (stopping at first AT_NULL if provided) */
    size_t eff_auxv = 0U;
    bool need_auto_random = false;
    for (size_t i = 0U; i < auxv_count; ++i) {
        if (auxv[i].a_type == KIRA_ELR_AT_NULL) {
            break;
        }
        if (eff_auxv >= KIRA_ELR_MAX_AUXV) {
            return KIRA_ELR_ERR_TOO_MANY;
        }
        if (auxv[i].a_type == KIRA_ELR_AT_RANDOM && auxv[i].a_val == 0ULL) {
            need_auto_random = true;
        }
        eff_auxv++;
    }

    uint64_t argv_vaddrs[KIRA_ELR_MAX_ARGV];
    uint64_t envp_vaddrs[KIRA_ELR_MAX_ENVP];
    uint64_t cursor = stack_top_vaddr;

    /* Place envp strings top-down so memory order matches envp[0..envc-1] */
    for (size_t i = envc; i > 0U; --i) {
        const char *s = envp[i - 1U];
        size_t len = strlen(s) + 1U;
        if (cursor - stack_base_vaddr < (uint64_t)len) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        cursor -= (uint64_t)len;
        memcpy(stack_buf + (size_t)(cursor - stack_base_vaddr), s, len);
        envp_vaddrs[i - 1U] = cursor;
    }

    /* Place argv strings top-down so memory order matches argv[0..argc-1] */
    for (size_t i = argc; i > 0U; --i) {
        const char *s = argv[i - 1U];
        size_t len = strlen(s) + 1U;
        if (cursor - stack_base_vaddr < (uint64_t)len) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        cursor -= (uint64_t)len;
        memcpy(stack_buf + (size_t)(cursor - stack_base_vaddr), s, len);
        argv_vaddrs[i - 1U] = cursor;
    }

    /* Optional 16-byte AT_RANDOM payload if requested with a_val == 0 */
    uint64_t auto_random_vaddr = 0ULL;
    if (need_auto_random) {
        uint64_t aligned_cursor = cursor & ~(KIRA_ELR_STACK_ALIGN - 1ULL);
        if (aligned_cursor < stack_base_vaddr ||
            aligned_cursor - stack_base_vaddr < (uint64_t)KIRA_ELR_RANDOM_SIZE) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        if (aligned_cursor < cursor) {
            memset(stack_buf + (size_t)(aligned_cursor - stack_base_vaddr),
                   0,
                   (size_t)(cursor - aligned_cursor));
        }
        cursor = aligned_cursor - (uint64_t)KIRA_ELR_RANDOM_SIZE;
        auto_random_vaddr = cursor;

        uint64_t r0 = 0ULL;
        uint64_t r1 = 0ULL;
        uint8_t rand_bytes[KIRA_ELR_RANDOM_SIZE];
        if (fill_os_random(rand_bytes, sizeof(rand_bytes))) {
            r0 = read_u64_le(rand_bytes);
            r1 = read_u64_le(rand_bytes + 8U);
        } else {
            uint64_t rng = stack_top_vaddr ^ ((uint64_t)argc << 32) ^ (uint64_t)envc ^ 0x4B4952414F533239ULL;
            r0 = splitmix64_next(&rng);
            r1 = splitmix64_next(&rng);
        }
        if (r0 == 0ULL) {
            r0 = 0x5A5A5A5A5A5A5A5AULL;
        }
        if (r1 == 0ULL) {
            r1 = 0xA5A5A5A5A5A5A5A5ULL;
        }
        uint8_t *rdst = stack_buf + (size_t)(auto_random_vaddr - stack_base_vaddr);
        write_u64_le(rdst, r0);
        write_u64_le(rdst + 8U, r1);
    }

    /*
     * Compute pointer/auxv table size:
     *   1 (argc) + argc + 1 (NULL) + envc + 1 (NULL) + 2 * (eff_auxv + 1 AT_NULL)
     */
    uint64_t slots = 1ULL + (uint64_t)argc + 1ULL + (uint64_t)envc + 1ULL +
                     2ULL * ((uint64_t)eff_auxv + 1ULL);
    uint64_t ptr_bytes = slots * 8ULL;

    if (cursor - stack_base_vaddr < ptr_bytes) {
        return KIRA_ELR_ERR_STACK_OVERFLOW;
    }

    uint64_t raw_sp = cursor - ptr_bytes;
    uint64_t sp = raw_sp & ~(KIRA_ELR_STACK_ALIGN - 1ULL);
    if (sp < stack_base_vaddr) {
        return KIRA_ELR_ERR_STACK_OVERFLOW;
    }

    /* Zero pointer/auxv area and alignment padding up to cursor */
    memset(stack_buf + (size_t)(sp - stack_base_vaddr),
           0,
           (size_t)(cursor - sp));

    uint8_t *w = stack_buf + (size_t)(sp - stack_base_vaddr);

    /* 1. argc */
    write_u64_le(w, (uint64_t)argc);
    w += 8U;

    /* 2. argv[0..argc-1] + NULL */
    for (size_t i = 0U; i < argc; ++i) {
        write_u64_le(w, argv_vaddrs[i]);
        w += 8U;
    }
    write_u64_le(w, 0ULL);
    w += 8U;

    /* 3. envp[0..envc-1] + NULL */
    for (size_t i = 0U; i < envc; ++i) {
        write_u64_le(w, envp_vaddrs[i]);
        w += 8U;
    }
    write_u64_le(w, 0ULL);
    w += 8U;

    /* 4. auxv pairs + AT_NULL terminator */
    for (size_t i = 0U; i < eff_auxv; ++i) {
        uint64_t a_type = auxv[i].a_type;
        uint64_t a_val = auxv[i].a_val;
        if (a_type == KIRA_ELR_AT_RANDOM && a_val == 0ULL) {
            a_val = auto_random_vaddr;
        }
        write_u64_le(w, a_type);
        w += 8U;
        write_u64_le(w, a_val);
        w += 8U;
    }
    write_u64_le(w, KIRA_ELR_AT_NULL);
    w += 8U;
    write_u64_le(w, 0ULL);

    *out_sp = sp;
    return KIRA_ELR_OK;
}

/*
 * Map a KIRA_ELR_* status code to a static human-readable description.
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_elr_strerror(int err) {
    switch (err) {
        case KIRA_ELR_OK:                 return "OK";
        case KIRA_ELR_ERR_ARGS:           return "invalid arguments";
        case KIRA_ELR_ERR_NO_LOAD:        return "no PT_LOAD segments";
        case KIRA_ELR_ERR_MALFORMED:      return "malformed program header";
        case KIRA_ELR_ERR_ALIGN:          return "alignment or congruence violation";
        case KIRA_ELR_ERR_OVERFLOW:       return "integer address overflow";
        case KIRA_ELR_ERR_OVERLAP:        return "overlapping mapped PT_LOAD segments";
        case KIRA_ELR_ERR_TOO_MANY:       return "too many entries";
        case KIRA_ELR_ERR_STACK_OVERFLOW: return "initial stack buffer overflow";
        case KIRA_ELR_ERR_BOUNDS:         return "buffer out of bounds";
        case KIRA_ELR_ERR_WX:             return "writable and executable PT_LOAD segment";
        case KIRA_ELR_ERR_EXEC_STACK:     return "executable PT_GNU_STACK rejected";
        default:                          return "unknown error";
    }
}

/*
 * Validate ELF64 program headers for W^X, bounds/overflow, and PT_GNU_STACK.
 *
 * Contract:
 *   requires:   phdrs == NULL || phdrs[0..phnum-1] is readable.
 *   ensures:    Returns KIRA_ELR_OK iff phdrs != NULL, 1 <= phnum <= KIRA_ELR_MAX_PHNUM,
 *               at least one PT_LOAD segment exists, no PT_LOAD has PF_W | PF_X,
 *               no PT_GNU_STACK has PF_X, and all p_offset + p_filesz,
 *               p_vaddr + p_memsz, and p_filesz <= p_memsz checks pass;
 *               otherwise returns a negative KIRA_ELR_ERR_* code.
 *   terminates: Always terminates in O(phnum) time (phnum <= KIRA_ELR_MAX_PHNUM).
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
int kira_elr_validate_wx_phdrs(const kira_elr_phdr_t *phdrs, size_t phnum) {
    if (phdrs == NULL || phnum == 0U) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (phnum > KIRA_ELR_MAX_PHNUM) {
        return KIRA_ELR_ERR_TOO_MANY;
    }
    bool has_load = false;
    for (size_t i = 0U; i < phnum; ++i) {
        const kira_elr_phdr_t *p = &phdrs[i];
        if (p->p_offset > UINT64_MAX - p->p_filesz ||
            p->p_vaddr > UINT64_MAX - p->p_memsz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (p->p_type == KIRA_ELR_PT_LOAD) {
            if ((p->p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                return KIRA_ELR_ERR_WX;
            }
            if (p->p_memsz == 0ULL || p->p_filesz > p->p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (p->p_vaddr > UINT64_MAX - p->p_memsz) {
                return KIRA_ELR_ERR_OVERFLOW;
            }
            has_load = true;
        } else if (p->p_type == KIRA_ELR_PT_GNU_STACK) {
            if ((p->p_flags & KIRA_ELR_PF_X) != 0U) {
                return KIRA_ELR_ERR_EXEC_STACK;
            }
        }
    }
    return has_load ? KIRA_ELR_OK : KIRA_ELR_ERR_NO_LOAD;
}

/*
 * Run self-tests covering W^X and PT_GNU_STACK validation cases.
 *
 * Contract:
 *   requires:   None.
 *   ensures:    Returns 0 iff all W^X, size, overflow, and bounds checks pass;
 *               otherwise returns a negative step index.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure computation on stack constants; no memory mutations or I/O.
 */
int kira_elf_wx_selftest(void) {
    const kira_elr_phdr_t valid[] = {
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x1000ULL, 0x401000ULL, 0ULL, 0x1000ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0x2000ULL, 0x402000ULL, 0ULL, 0x0800ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_GNU_STACK, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 16ULL }
    };
    const kira_elr_phdr_t wx_bad = {
        KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_W | KIRA_ELR_PF_X, 0x1000ULL, 0x401000ULL, 0ULL, 0x1000ULL, 0x1000ULL, 0x1000ULL
    };
    const kira_elr_phdr_t sz_bad = {
        KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0x1000ULL, 0x401000ULL, 0ULL, 0x2000ULL, 0x1000ULL, 0x1000ULL
    };
    const kira_elr_phdr_t ovf_bad = {
        KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R, 0ULL, UINT64_MAX - 0xFFFULL, 0ULL, 0x100ULL, 0x2000ULL, 0x1000ULL
    };
    const kira_elr_phdr_t xstack_bad[] = {
        valid[0],
        { KIRA_ELR_PT_GNU_STACK, KIRA_ELR_PF_R | KIRA_ELR_PF_W | KIRA_ELR_PF_X, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 16ULL }
    };
    if (kira_elr_validate_wx_phdrs(valid, 3U) != KIRA_ELR_OK) return -1;
    if (kira_elr_validate_wx_phdrs(&wx_bad, 1U) != KIRA_ELR_ERR_WX) return -2;
    if (kira_elr_validate_wx_phdrs(&sz_bad, 1U) != KIRA_ELR_ERR_MALFORMED) return -3;
    if (kira_elr_validate_wx_phdrs(&ovf_bad, 1U) != KIRA_ELR_ERR_OVERFLOW) return -4;
    if (kira_elr_validate_wx_phdrs(xstack_bad, 2U) != KIRA_ELR_ERR_EXEC_STACK) return -5;
    if (kira_elr_validate_wx_phdrs(NULL, 1U) != KIRA_ELR_ERR_ARGS) return -6;
    if (kira_elr_validate_wx_phdrs(valid, 0U) != KIRA_ELR_ERR_ARGS) return -7;
    if (kira_elr_validate_wx_phdrs(valid, KIRA_ELR_MAX_PHNUM + 1U) != KIRA_ELR_ERR_TOO_MANY) return -8;
    if (kira_elr_validate_wx_phdrs(&valid[2], 1U) != KIRA_ELR_ERR_NO_LOAD) return -9;
    return 0;
}
