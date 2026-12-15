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
#define KIRA_ELR_EV_CURRENT       1U
#define KIRA_ELR_PN_XNUM          0xFFFFU

/*
 * Write a 64-bit unsigned integer in little-endian byte order.
 *
 * Contract:
 *   requires:   dst[0..7] is writable.
 *   ensures:    dst[0..7] encodes val in little-endian order.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates dst[0..7] only.
 */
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

/*
 * Read a 16-bit unsigned integer in little-endian byte order.
 *
 * Contract:
 *   requires:   src[0..1] is readable.
 *   ensures:    Returns the decoded 16-bit little-endian value.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static uint16_t read_u16_le(const uint8_t *src) {
    return (uint16_t)(((uint16_t)src[0]) |
                      ((uint16_t)src[1] << 8));
}

/*
 * Read a 32-bit unsigned integer in little-endian byte order.
 *
 * Contract:
 *   requires:   src[0..3] is readable.
 *   ensures:    Returns the decoded 32-bit little-endian value.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static uint32_t read_u32_le(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

/*
 * Read a 64-bit unsigned integer in little-endian byte order.
 *
 * Contract:
 *   requires:   src[0..7] is readable.
 *   ensures:    Returns the decoded 64-bit little-endian value.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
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

/*
 * Advance a SplitMix64 deterministic fallback PRNG state by one step.
 *
 * Contract:
 *   requires:   state != NULL and *state is initialized.
 *   ensures:    Advances *state and returns a mixed 64-bit pseudo-random word.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *state only.
 */
static uint64_t splitmix64_next(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/*
 * Fill dst[0..len-1] with OS CSPRNG bytes from /dev/urandom when available.
 *
 * Contract:
 *   requires:   dst != NULL implies dst[0..len-1] is writable.
 *   ensures:    Returns true iff exactly len bytes were read from /dev/urandom
 *               into dst[0..len-1]; otherwise returns false.
 *   terminates: Always terminates after a single bounded read of len bytes.
 *   effects:    Opens/reads/closes /dev/urandom and writes dst[0..len-1].
 */
static bool fill_os_random(uint8_t *dst, size_t len) {
    if (dst == NULL || len == 0U) {
        return false;
    }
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
 *               string is a clean canonical absolute path without control
 *               characters, empty segments ("//"), trailing '/', ".", or "..";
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
            if (comp_len == 1U && buf[comp_start] == '.') {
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
 * Decode one little-endian Elf64_Phdr from a raw ELF64 program header table.
 *
 * Contract:
 *   requires:   ph_bytes[0..KIRA_ELR_ELF64_PHDR_SIZE-1] is readable and
 *               out != NULL is writable.
 *   ensures:    Populates all fields of *out from ph_bytes in little-endian order.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out only.
 */
static void parse_elf64_phdr_at(const uint8_t *ph_bytes, kira_elr_phdr_t *out) {
    out->p_type   = read_u32_le(ph_bytes + 0U);
    out->p_flags  = read_u32_le(ph_bytes + 4U);
    out->p_offset = read_u64_le(ph_bytes + 8U);
    out->p_vaddr  = read_u64_le(ph_bytes + 16U);
    out->p_paddr  = read_u64_le(ph_bytes + 24U);
    out->p_filesz = read_u64_le(ph_bytes + 32U);
    out->p_memsz  = read_u64_le(ph_bytes + 40U);
    out->p_align  = read_u64_le(ph_bytes + 48U);
}

/*
 * Validate ELF64 little-endian header, program header table bounds,
 * segment size/offset/vaddr arithmetic, W^X/PT_GNU_STACK policy, and
 * PT_INTERP payload when present.
 *
 * Contract:
 *   requires:   elf_buf == NULL || elf_buf[0..elf_sz-1] is readable.
 *   ensures:    Returns KIRA_ELR_OK if elf_buf == NULL, elf_sz < 4, or magic
 *               is not 0x7F 'E' 'L' 'F'. Otherwise verifies ELF64/LSB/EV_CURRENT,
 *               e_ehsize == 64, e_phoff + e_phnum * 56 overflow and bounds in elf_sz,
 *               p_offset + p_filesz and p_vaddr + p_memsz overflow for every
 *               program header, p_offset + p_filesz <= elf_sz when p_filesz > 0,
 *               PT_LOAD W^X and alignment invariants, non-executable PT_GNU_STACK,
 *               PT_PHDR invariants, and at most one valid PT_INTERP.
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
    if (elf_buf[4] != KIRA_ELR_ELFCLASS64 ||
        elf_buf[5] != KIRA_ELR_ELFDATA2LSB ||
        elf_buf[6] != KIRA_ELR_EV_CURRENT) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint16_t e_ehsize    = read_u16_le(elf_buf + 52U);
    uint64_t e_phoff     = read_u64_le(elf_buf + 32U);
    uint16_t e_phentsize = read_u16_le(elf_buf + 54U);
    uint16_t e_phnum     = read_u16_le(elf_buf + 56U);

    if (e_ehsize != KIRA_ELR_ELF64_EHDR_SIZE) {
        return KIRA_ELR_ERR_MALFORMED;
    }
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
        kira_elr_phdr_t ph;
        parse_elf64_phdr_at(elf_buf + (size_t)e_phoff +
                            (size_t)i * KIRA_ELR_ELF64_PHDR_SIZE,
                            &ph);

        if (ph.p_offset > UINT64_MAX - ph.p_filesz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (ph.p_vaddr > UINT64_MAX - ph.p_memsz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (ph.p_filesz > 0ULL) {
            if (ph.p_offset > (uint64_t)elf_sz ||
                ph.p_filesz > (uint64_t)elf_sz - ph.p_offset) {
                return KIRA_ELR_ERR_BOUNDS;
            }
        }

        if (ph.p_type == KIRA_ELR_PT_LOAD) {
            if ((ph.p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                return KIRA_ELR_ERR_WX;
            }
            if (ph.p_memsz == 0ULL || ph.p_filesz > ph.p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (ph.p_align != 0ULL && (ph.p_align & (ph.p_align - 1ULL)) != 0ULL) {
                return KIRA_ELR_ERR_ALIGN;
            }
            if ((ph.p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (ph.p_offset & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }
        } else if (ph.p_type == KIRA_ELR_PT_GNU_STACK) {
            if ((ph.p_flags & KIRA_ELR_PF_X) != 0U) {
                return KIRA_ELR_ERR_EXEC_STACK;
            }
        } else if (ph.p_type == KIRA_ELR_PT_INTERP) {
            if (seen_interp) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_interp = true;
            if (ph.p_filesz < 2ULL || ph.p_filesz > KIRA_ELR_MAX_INTERP_LEN ||
                ph.p_filesz > ph.p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            int rc = validate_pt_interp_string(elf_buf + (size_t)ph.p_offset,
                                               (size_t)ph.p_filesz);
            if (rc != KIRA_ELR_OK) {
                return rc;
            }
        } else if (ph.p_type == KIRA_ELR_PT_PHDR) {
            if (ph.p_filesz > ph.p_memsz || ph.p_filesz < table_bytes) {
                return KIRA_ELR_ERR_MALFORMED;
            }
        } else if (ph.p_memsz > 0ULL && ph.p_filesz > ph.p_memsz) {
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
 * Score ELF64 program header anomalies using 0-float INT8 arithmetic.
 *
 * Contract:
 *   requires:   phdrs == NULL || phdrs[0..phnum-1] is readable.
 *   ensures:    0-float deterministic INT8 anomaly guard returning [0, 127]
 *               (fail-closed 127 on NULL/empty/overflow/W^X/malformed inputs).
 *               Returns 0 for a clean W^X-compliant, NX-stack program header set.
 *   terminates: Always terminates in O(phnum) time (bounded by KIRA_ELR_MAX_PHNUM).
 *   effects:    Pure; zero floating-point operations, zero memory mutations.
 */
static int8_t elr_phdr_anomaly_guard_i8(const kira_elr_phdr_t *phdrs, size_t phnum) {
    if (phdrs == NULL || phnum == 0U || phnum > KIRA_ELR_MAX_PHNUM) {
        return (int8_t)127;
    }

    int32_t score = 0;
    bool has_load = false;
    bool has_gnu_stack = false;

    for (size_t i = 0U; i < phnum; ++i) {
        const kira_elr_phdr_t *ph = &phdrs[i];
        if (ph->p_offset > UINT64_MAX - ph->p_filesz ||
            ph->p_vaddr > UINT64_MAX - ph->p_memsz) {
            return (int8_t)127;
        }
        if (ph->p_type == KIRA_ELR_PT_LOAD) {
            has_load = true;
            if (ph->p_memsz == 0ULL || ph->p_filesz > ph->p_memsz) {
                return (int8_t)127;
            }
            if ((ph->p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                score += 64;
            }
            if ((ph->p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (ph->p_offset & KIRA_ELR_PAGE_MASK)) {
                score += 32;
            }
        } else if (ph->p_type == KIRA_ELR_PT_GNU_STACK) {
            has_gnu_stack = true;
            if ((ph->p_flags & KIRA_ELR_PF_X) != 0U) {
                score += 48;
            }
        }
    }

    if (!has_load) {
        return (int8_t)127;
    }
    if (!has_gnu_stack) {
        score += 16;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Validate and materialize a PT_LOAD mapping plan into mem_buf.
 * When already_zeroed is true (fresh anonymous mmap arena), skips redundant
 * zero-fills on untouched BSS pages to minimize Peak RSS and cold-start latency.
 *
 * Contract:
 *   requires:   plan == NULL || readable; elf_buf == NULL || elf_buf[0..elf_sz-1]
 *               is readable; mem_buf == NULL || mem_buf[0..mem_sz-1] is writable.
 *   ensures:    Verifies mem_base_vaddr + mem_sz, optional ELF64 headers,
 *               segment map_vaddr + map_size alignment and overflow/bounds,
 *               raw_file_offset + copy_bytes bounds, and non-overlap before
 *               mutating mem_buf. Returns KIRA_ELR_OK iff mapped pages are
 *               zeroed, file bytes copied, and BSS zeroed; on error mem_buf is untouched.
 *   terminates: Always terminates in O(plan->count^2 + mem_sz) time
 *               (plan->count <= KIRA_ELR_MAX_SEGMENTS).
 *   effects:    Mutates mem_buf[0..mem_sz-1] only after all checks pass.
 */
static int elr_apply_segments_impl(const kira_elr_plan_t *plan,
                                   const uint8_t *elf_buf,
                                   size_t elf_sz,
                                   uint8_t *mem_buf,
                                   size_t mem_sz,
                                   uint64_t mem_base_vaddr,
                                   bool already_zeroed) {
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
        if ((seg->map_vaddr & KIRA_ELR_PAGE_MASK) != 0ULL ||
            (seg->map_size & KIRA_ELR_PAGE_MASK) != 0ULL) {
            return KIRA_ELR_ERR_ALIGN;
        }
        if (seg->map_size > (uint64_t)SIZE_MAX ||
            seg->copy_bytes > (uint64_t)SIZE_MAX ||
            seg->bss_zero_len > (uint64_t)SIZE_MAX) {
            return KIRA_ELR_ERR_OVERFLOW;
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
            if (seg->raw_file_offset > UINT64_MAX - seg->copy_bytes ||
                seg->vaddr > UINT64_MAX - seg->copy_bytes) {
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
            if (!already_zeroed) {
                memset(mem_buf + map_off, 0, map_len);
            }
        } else {
            size_t dst_off = (size_t)(seg->vaddr - mem_base_vaddr);
            size_t copy_len = (size_t)seg->copy_bytes;
            size_t seg_end_off = map_off + map_len;
            size_t copy_end_off = dst_off + copy_len;

            if (!already_zeroed && dst_off > map_off) {
                memset(mem_buf + map_off, 0, dst_off - map_off);
            }
            memmove(mem_buf + dst_off,
                    elf_buf + (size_t)seg->raw_file_offset,
                    copy_len);
            if (!already_zeroed && copy_end_off < seg_end_off) {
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
 * Validate and materialize a PT_LOAD mapping plan into mem_buf.
 *
 * Contract:
 *   requires:   plan == NULL || readable; elf_buf == NULL || elf_buf[0..elf_sz-1]
 *               is readable; mem_buf == NULL || mem_buf[0..mem_sz-1] is writable.
 *   ensures:    Delegates to elr_apply_segments_impl with already_zeroed=false.
 *   terminates: Always terminates in O(plan->count^2 + mem_sz) time.
 *   effects:    Mutates mem_buf[0..mem_sz-1] only after all checks pass.
 */
int kira_elr_apply_segments(const kira_elr_plan_t *plan,
                            const uint8_t *elf_buf,
                            size_t elf_sz,
                            uint8_t *mem_buf,
                            size_t mem_sz,
                            uint64_t mem_base_vaddr) {
    return elr_apply_segments_impl(plan, elf_buf, elf_sz, mem_buf, mem_sz,
                                   mem_base_vaddr, false);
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
        size_t slen = strlen(s);
        if (slen >= (size_t)(cursor - stack_base_vaddr)) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        size_t len = slen + 1U;
        cursor -= (uint64_t)len;
        memcpy(stack_buf + (size_t)(cursor - stack_base_vaddr), s, len);
        envp_vaddrs[i - 1U] = cursor;
    }

    /* Place argv strings top-down so memory order matches argv[0..argc-1] */
    for (size_t i = argc; i > 0U; --i) {
        const char *s = argv[i - 1U];
        size_t slen = strlen(s);
        if (slen >= (size_t)(cursor - stack_base_vaddr)) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        size_t len = slen + 1U;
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
            uint64_t rng = stack_top_vaddr ^ (uint64_t)(uintptr_t)stack_buf ^
                           ((uint64_t)argc << 32) ^ (uint64_t)envc ^ 0x4B4952414F533239ULL;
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
        case KIRA_ELR_ERR_NOMEM:          return "out of memory";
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
 * Map a W^X-validated ELF64 execution arena backed by kira_huge_alloc
 * (2 MiB MADV_HUGEPAGE when prefer_hugepage is true or total_span >= 2 MiB,
 * with no 4 MiB cap).
 *
 * Contract:
 *   requires:   arena != NULL is writable; elf_buf == NULL || elf_buf[0..elf_sz-1]
 *               is readable; phdrs == NULL || phdrs[0..phnum-1] is readable;
 *               out_plan == NULL || out_plan is writable.
 *   ensures:    On KIRA_ELR_OK, validates W^X, PT_GNU_STACK, ELF64 headers/PT_INTERP,
 *               plans and materializes all PT_LOAD segments into a newly allocated
 *               arena (with 2 MiB MADV_HUGEPAGE when prefer_hugepage || span >= 2 MiB),
 *               populates *arena (and *out_plan if non-NULL) with wx_enforced == true.
 *               On error, *arena is zeroed and no allocation is leaked.
 *   terminates: Always terminates in O(phnum^2 + arena_size) time.
 *   effects:    Allocates memory via kira_huge_alloc and mutates *arena (and *out_plan).
 */
int kira_elr_map_elf_arena(const uint8_t *elf_buf,
                           size_t elf_sz,
                           const kira_elr_phdr_t *phdrs,
                           size_t phnum,
                           uint64_t pie_base,
                           bool prefer_hugepage,
                           kira_elr_arena_t *arena,
                           kira_elr_plan_t *out_plan) {
    if (arena == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    memset(arena, 0, sizeof(*arena));
    if (out_plan != NULL) {
        memset(out_plan, 0, sizeof(*out_plan));
    }

    kira_elr_phdr_t stack_phdrs[KIRA_ELR_MAX_SEGMENTS];
    kira_huge_buf_t tmp_phdr_buf = { NULL, 0U, false };
    const kira_elr_phdr_t *use_phdrs = phdrs;
    size_t use_phnum = phnum;

    if (use_phdrs == NULL) {
        if (use_phnum != 0U || elf_buf == NULL || elf_sz < KIRA_ELR_ELF64_EHDR_SIZE) {
            return KIRA_ELR_ERR_ARGS;
        }
        if (elf_buf[0] != 0x7FU || elf_buf[1] != 'E' ||
            elf_buf[2] != 'L'  || elf_buf[3] != 'F') {
            return KIRA_ELR_ERR_MALFORMED;
        }
        int hdr_rc = validate_elf64_image_headers(elf_buf, elf_sz);
        if (hdr_rc != KIRA_ELR_OK) {
            return hdr_rc;
        }
        uint64_t e_phoff = read_u64_le(elf_buf + 32U);
        uint16_t e_phnum = read_u16_le(elf_buf + 56U);
        if (e_phnum == 0U) {
            return KIRA_ELR_ERR_NO_LOAD;
        }
        use_phnum = (size_t)e_phnum;
        kira_elr_phdr_t *parsed = stack_phdrs;
        if (use_phnum > KIRA_ELR_MAX_SEGMENTS) {
            size_t need = use_phnum * sizeof(kira_elr_phdr_t);
            if (!kira_huge_alloc(need, true, &tmp_phdr_buf)) {
                return KIRA_ELR_ERR_NOMEM;
            }
            parsed = (kira_elr_phdr_t *)tmp_phdr_buf.ptr;
        }
        for (size_t i = 0U; i < use_phnum; ++i) {
            parse_elf64_phdr_at(elf_buf + (size_t)e_phoff +
                                i * KIRA_ELR_ELF64_PHDR_SIZE,
                                &parsed[i]);
        }
        use_phdrs = parsed;
    }

    int wx_rc = kira_elr_validate_wx_phdrs(use_phdrs, use_phnum);
    if (wx_rc != KIRA_ELR_OK) {
        kira_huge_free(&tmp_phdr_buf);
        return wx_rc;
    }

    kira_elr_plan_t local_plan;
    int plan_rc = kira_elr_plan_segments(use_phdrs, use_phnum, pie_base, &local_plan);
    kira_huge_free(&tmp_phdr_buf);
    if (plan_rc != KIRA_ELR_OK) {
        return plan_rc;
    }
    if (local_plan.has_wx_segment) {
        return KIRA_ELR_ERR_WX;
    }
    if (local_plan.total_span == 0ULL ||
        local_plan.total_span > (uint64_t)SIZE_MAX) {
        return KIRA_ELR_ERR_OVERFLOW;
    }

    size_t alloc_size = (size_t)local_plan.total_span;
    if (prefer_hugepage && alloc_size < KIRA_HUGEPAGE_SIZE) {
        alloc_size = KIRA_HUGEPAGE_SIZE;
    }
    if (local_plan.min_vaddr > UINT64_MAX - (uint64_t)alloc_size) {
        return KIRA_ELR_ERR_OVERFLOW;
    }

    kira_huge_buf_t hbuf;
    if (!kira_huge_alloc(alloc_size, true, &hbuf)) {
        return KIRA_ELR_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&hbuf, alloc_size)) {
        kira_huge_free(&hbuf);
        return KIRA_ELR_ERR_NOMEM;
    }

    int apply_rc = elr_apply_segments_impl(&local_plan,
                                           elf_buf,
                                           elf_sz,
                                           (uint8_t *)hbuf.ptr,
                                           alloc_size,
                                           local_plan.min_vaddr,
                                           (hbuf.mapped_len > 0U));
    if (apply_rc != KIRA_ELR_OK) {
        kira_huge_free(&hbuf);
        return apply_rc;
    }

    arena->base = (uint8_t *)hbuf.ptr;
    arena->arena_size = alloc_size;
    arena->mapped_len = hbuf.mapped_len;
    arena->base_vaddr = local_plan.min_vaddr;
    arena->end_vaddr = local_plan.min_vaddr + (uint64_t)alloc_size;
    arena->hugepage_hint = hbuf.hugepage_hint;
    arena->wx_enforced = true;

    if (out_plan != NULL) {
        *out_plan = local_plan;
    }
    return KIRA_ELR_OK;
}

/*
 * Release an execution arena mapped by kira_elr_map_elf_arena().
 *
 * Contract:
 *   requires:   arena == NULL || arena is writable and was zero-initialized
 *               or populated by kira_elr_map_elf_arena().
 *   ensures:    Frees underlying hugepage/heap allocation when arena != NULL
 *               and zeroes *arena.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Unmaps/frees arena->base and zeroes *arena.
 */
void kira_elr_unmap_arena(kira_elr_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    if (arena->base != NULL) {
        kira_huge_buf_t hbuf;
        hbuf.ptr = arena->base;
        hbuf.mapped_len = arena->mapped_len;
        hbuf.hugepage_hint = arena->hugepage_hint;
        kira_huge_free(&hbuf);
    }
    memset(arena, 0, sizeof(*arena));
}

/*
 * Populate a minimal little-endian ELF64 header and phdr table for selftests.
 *
 * Contract:
 *   requires:   buf[0..KIRA_ELR_ELF64_EHDR_SIZE + phnum * 56 - 1] is writable
 *               and phdrs[0..phnum-1] is readable.
 *   ensures:    Writes a valid ELF64/LSB header at buf[0..63] and phnum
 *               little-endian Elf64_Phdr entries starting at offset 64.
 *   terminates: Always terminates in O(phnum) time.
 *   effects:    Mutates buf only.
 */
static void selftest_write_elf64_image(uint8_t *buf,
                                       const kira_elr_phdr_t *phdrs,
                                       uint16_t phnum) {
    memset(buf, 0, KIRA_ELR_ELF64_EHDR_SIZE + (size_t)phnum * KIRA_ELR_ELF64_PHDR_SIZE);
    buf[0] = 0x7FU;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = KIRA_ELR_ELFCLASS64;
    buf[5] = KIRA_ELR_ELFDATA2LSB;
    buf[6] = KIRA_ELR_EV_CURRENT;

    /* e_type = ET_DYN (3), e_machine = EM_X86_64 (62), e_version = 1 */
    buf[16] = 3U;
    buf[18] = 62U;
    buf[20] = 1U;
    write_u64_le(buf + 32U, KIRA_ELR_ELF64_EHDR_SIZE); /* e_phoff */
    buf[52] = (uint8_t)KIRA_ELR_ELF64_EHDR_SIZE;       /* e_ehsize */
    buf[54] = (uint8_t)KIRA_ELR_ELF64_PHDR_SIZE;       /* e_phentsize */
    buf[56] = (uint8_t)(phnum & 0xFFU);
    buf[57] = (uint8_t)((phnum >> 8) & 0xFFU);

    for (uint16_t i = 0U; i < phnum; ++i) {
        uint8_t *p = buf + KIRA_ELR_ELF64_EHDR_SIZE +
                     (size_t)i * KIRA_ELR_ELF64_PHDR_SIZE;
        p[0] = (uint8_t)(phdrs[i].p_type & 0xFFU);
        p[1] = (uint8_t)((phdrs[i].p_type >> 8) & 0xFFU);
        p[2] = (uint8_t)((phdrs[i].p_type >> 16) & 0xFFU);
        p[3] = (uint8_t)((phdrs[i].p_type >> 24) & 0xFFU);
        p[4] = (uint8_t)(phdrs[i].p_flags & 0xFFU);
        p[5] = (uint8_t)((phdrs[i].p_flags >> 8) & 0xFFU);
        p[6] = (uint8_t)((phdrs[i].p_flags >> 16) & 0xFFU);
        p[7] = (uint8_t)((phdrs[i].p_flags >> 24) & 0xFFU);
        write_u64_le(p + 8U,  phdrs[i].p_offset);
        write_u64_le(p + 16U, phdrs[i].p_vaddr);
        write_u64_le(p + 24U, phdrs[i].p_paddr);
        write_u64_le(p + 32U, phdrs[i].p_filesz);
        write_u64_le(p + 40U, phdrs[i].p_memsz);
        write_u64_le(p + 48U, phdrs[i].p_align);
    }
}

/*
 * Run self-tests covering W^X, PT_GNU_STACK, PT_INTERP, AT_RANDOM stack-build,
 * and 2 MiB MADV_HUGEPAGE execution-arena mapping (>4 MiB span, no cap).
 *
 * Contract:
 *   requires:   None.
 *   ensures:    Returns 0 iff all W^X, PT_INTERP, ELF64 header, stack/AT_RANDOM,
 *               and 2 MiB MADV_HUGEPAGE arena tests pass; otherwise returns a
 *               negative step index.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Temporarily allocates test arenas via kira_huge_alloc and frees them.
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

    /* Real ELF64 image + PT_INTERP + 2 MiB MADV_HUGEPAGE arena test */
    uint8_t elf_img[1024];
    memset(elf_img, 0, sizeof(elf_img));
    static const char interp_ok[] = "/lib64/ld-linux-x86-64.so.2";
    const kira_elr_phdr_t img_phdrs[3] = {
        { KIRA_ELR_PT_INTERP, KIRA_ELR_PF_R, 0x200ULL, 0x200ULL, 0x200ULL,
          sizeof(interp_ok), sizeof(interp_ok), 1ULL },
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x0ULL, 0x0ULL, 0x0ULL,
          0x300ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_GNU_STACK, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0ULL, 0ULL, 0ULL,
          0ULL, 0ULL, 16ULL }
    };
    selftest_write_elf64_image(elf_img, img_phdrs, 3U);
    memcpy(elf_img + 0x200U, interp_ok, sizeof(interp_ok));
    elf_img[0x280U] = 0xC3U; /* ret */

    kira_elr_arena_t arena;
    kira_elr_plan_t plan;
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), NULL, 0U,
                               0x10000000ULL, true, &arena, &plan) != KIRA_ELR_OK) {
        return -10;
    }
    if (arena.base == NULL || arena.arena_size < KIRA_HUGEPAGE_SIZE ||
        !arena.wx_enforced || arena.base_vaddr != 0x10000000ULL ||
        arena.base[0x280U] != 0xC3U || arena.base[0x300U] != 0U) {
        kira_elr_unmap_arena(&arena);
        return -11;
    }
    if (arena.mapped_len >= KIRA_HUGEPAGE_SIZE &&
        (((uintptr_t)arena.base) & (KIRA_HUGEPAGE_SIZE - 1U)) != 0U) {
        kira_elr_unmap_arena(&arena);
        return -12;
    }
    kira_elr_unmap_arena(&arena);
    if (arena.base != NULL || arena.arena_size != 0U) {
        return -13;
    }

    /* Verify >4 MiB span works without any 4 MiB cap */
    const kira_elr_phdr_t large_phdrs[2] = {
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x0ULL, 0x0ULL, 0x0ULL,
          0x300ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0x0ULL, 0x600000ULL, 0x600000ULL,
          0ULL, 0x1000ULL, 0x1000ULL }
    };
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), large_phdrs, 2U,
                               0x20000000ULL, true, &arena, &plan) != KIRA_ELR_OK) {
        return -14;
    }
    if (arena.arena_size < (size_t)0x601000ULL || plan.total_span != 0x601000ULL) {
        kira_elr_unmap_arena(&arena);
        return -15;
    }
    kira_elr_unmap_arena(&arena);

    /* Reject malformed PT_INTERP (".." component and trailing non-NUL) */
    memcpy(elf_img + 0x200U, "/lib/../ld-linux-x86-64.so", sizeof("/lib/../ld-linux-x86-64.so"));
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), NULL, 0U,
                               0x10000000ULL, false, &arena, NULL) != KIRA_ELR_ERR_MALFORMED) {
        kira_elr_unmap_arena(&arena);
        return -16;
    }
    memcpy(elf_img + 0x200U, interp_ok, sizeof(interp_ok));
    elf_img[0x200U + sizeof(interp_ok) - 2U] = 'X';
    elf_img[0x200U + sizeof(interp_ok) - 1U] = '\0';
    elf_img[0x200U + 4U] = '\0'; /* hidden trailing non-NUL after first NUL */
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), NULL, 0U,
                               0x10000000ULL, false, &arena, NULL) != KIRA_ELR_ERR_MALFORMED) {
        kira_elr_unmap_arena(&arena);
        return -17;
    }

    /* Reject W^X in arena mapper */
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), &wx_bad, 1U,
                               0ULL, true, &arena, NULL) != KIRA_ELR_ERR_WX) {
        return -18;
    }

    /* AT_RANDOM + 16-byte aligned stack-build selftest */
    uint8_t stack_buf[4096];
    const char *argv_test[] = { "/bin/kira", "--verify", NULL };
    const char *envp_test[] = { "KIRA=1", NULL };
    const kira_elr_auxv_t auxv_test[] = {
        { KIRA_ELR_AT_PAGESZ, KIRA_ELR_PAGE_SIZE },
        { KIRA_ELR_AT_RANDOM, 0ULL },
        { KIRA_ELR_AT_NULL, 0ULL }
    };
    uint64_t sp = 0ULL;
    const uint64_t stack_top = 0x7FFFFFFFE000ULL;
    if (kira_elr_build_stack(stack_buf, sizeof(stack_buf), stack_top,
                             argv_test, envp_test, auxv_test, 3U, &sp) != KIRA_ELR_OK) {
        return -19;
    }
    if ((sp & (KIRA_ELR_STACK_ALIGN - 1ULL)) != 0ULL) {
        return -20;
    }
    size_t sp_off = (size_t)(sp - (stack_top - sizeof(stack_buf)));
    if (read_u64_le(stack_buf + sp_off) != 2ULL) {
        return -21;
    }
    /* Verify AT_RANDOM was populated with a non-zero in-bounds vaddr */
    size_t rand_entry_off = sp_off + (1U + 2U + 1U + 1U + 1U + 2U) * 8U;
    if (read_u64_le(stack_buf + rand_entry_off) != KIRA_ELR_AT_RANDOM) {
        return -22;
    }
    uint64_t rand_vaddr = read_u64_le(stack_buf + rand_entry_off + 8U);
    if (rand_vaddr < (stack_top - sizeof(stack_buf)) ||
        rand_vaddr + KIRA_ELR_RANDOM_SIZE > stack_top) {
        return -23;
    }

    /* 0-float INT8 anomaly guard selftest */
    if (elr_phdr_anomaly_guard_i8(valid, 3U) != 0 ||
        elr_phdr_anomaly_guard_i8(&wx_bad, 1U) < 64 ||
        elr_phdr_anomaly_guard_i8(xstack_bad, 2U) < 48 ||
        elr_phdr_anomaly_guard_i8(NULL, 1U) != (int8_t)127) {
        return -24;
    }

    return 0;
}
