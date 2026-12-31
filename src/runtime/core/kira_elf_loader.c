#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_elf_loader.h"
#include "kira_hugepage.h"

#if defined(__unix__) || defined(__APPLE__)
#include <errno.h>
#include <fcntl.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#include <unistd.h>
#else
#include <stdio.h>
#endif
#include <string.h>

#define KIRA_ELR_MAX_PHNUM        65535U
#define KIRA_ELR_MAX_INTERP_LEN   4096U
#define KIRA_ELR_ELF32_EHDR_SIZE  52U
#define KIRA_ELR_ELF32_PHDR_SIZE  32U
#define KIRA_ELR_ELF32_SHDR_SIZE  40U
#define KIRA_ELR_ELF64_EHDR_SIZE  64U
#define KIRA_ELR_ELF64_PHDR_SIZE  56U
#define KIRA_ELR_ELF64_SHDR_SIZE  64U
#define KIRA_ELR_ELFCLASS32       1U
#define KIRA_ELR_ELFCLASS64       2U
#define KIRA_ELR_ELFDATA2LSB      1U
#define KIRA_ELR_EV_CURRENT       1U
#define KIRA_ELR_PN_XNUM          0xFFFFU
#define KIRA_ELR_SHN_XINDEX       0xFFFFU
#define KIRA_ELR_DEFAULT_CLKTCK   100ULL

_Static_assert(sizeof(kira_elr_ehdr_t) <= 64U,
               "kira_elr_ehdr_t must stay compact");
_Static_assert(sizeof(kira_elr_phdr_t) == KIRA_ELR_ELF64_PHDR_SIZE,
               "Elf64_Phdr ABI size must be 56 bytes");
_Static_assert(sizeof(kira_elr_auxv_t) == 16U,
               "Elf64_auxv_t ABI size must be 16 bytes");
_Static_assert(KIRA_ELR_ELF32_EHDR_SIZE == 52U && KIRA_ELR_ELF32_PHDR_SIZE == 32U,
               "ELF32 header and phdr ABI sizes must be 52 and 32 bytes");
_Static_assert((KIRA_ELR_MAX_ARGV + KIRA_ELR_MAX_ENVP) * sizeof(uint64_t) +
               KIRA_ELR_RANDOM_SIZE < 65536U,
               "kira_elr_build_stack stack frame must remain < 64 KiB");
_Static_assert(sizeof(kira_elr_plan_t) +
               KIRA_ELR_MAX_SEGMENTS * sizeof(kira_elr_phdr_t) < 65536U,
               "kira_elr_map_elf_arena stack frame must remain < 64 KiB");
_Static_assert(KIRA_HUGEPAGE_SIZE == (2U * 1024U * 1024U),
               "Hugepage arena tier must be 2 MiB");

/*
 * Write a 64-bit unsigned integer in little-endian byte order.
 *
 * Contract:
 *   requires:   dst != NULL and dst[0..7] is writable.
 *   ensures:    dst[0..7] encodes val in little-endian order; no-op if dst == NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates dst[0..7] only.
 */
static void write_u64_le(uint8_t *dst, uint64_t val) {
    if (dst == NULL) {
        return;
    }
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
 *   requires:   src != NULL and src[0..1] is readable.
 *   ensures:    Returns the decoded 16-bit little-endian value (0 if src == NULL).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static uint16_t read_u16_le(const uint8_t *src) {
    if (src == NULL) {
        return 0U;
    }
    return (uint16_t)(((uint16_t)src[0]) |
                      ((uint16_t)src[1] << 8));
}

/*
 * Read a 32-bit unsigned integer in little-endian byte order.
 *
 * Contract:
 *   requires:   src != NULL and src[0..3] is readable.
 *   ensures:    Returns the decoded 32-bit little-endian value (0 if src == NULL).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static uint32_t read_u32_le(const uint8_t *src) {
    if (src == NULL) {
        return 0U;
    }
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

/*
 * Read a 64-bit unsigned integer in little-endian byte order.
 *
 * Contract:
 *   requires:   src != NULL and src[0..7] is readable.
 *   ensures:    Returns the decoded 64-bit little-endian value (0 if src == NULL).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static uint64_t read_u64_le(const uint8_t *src) {
    if (src == NULL) {
        return 0ULL;
    }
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
 * Fill dst[0..len-1] with OS CSPRNG bytes via getrandom(2) on Linux (or /dev/urandom
 * on non-Linux hosts), failing closed if entropy cannot be obtained.
 *
 * Contract:
 *   requires:   dst != NULL implies dst[0..len-1] is writable.
 *   ensures:    Returns true iff dst != NULL, len > 0, and exactly len bytes
 *               were obtained from the OS CSPRNG into dst[0..len-1]; else false.
 *   terminates: Always terminates after filling len bytes or failing closed on error.
 *   effects:    Invokes getrandom(2) (or reads /dev/urandom) and writes dst[0..len-1].
 */
static bool fill_os_random(uint8_t *dst, size_t len) {
    if (dst == NULL || len == 0U) {
        return false;
    }
#if defined(__linux__)
    size_t got = 0U;
    while (got < len) {
        ssize_t n = getrandom(dst + got, len - got, 0U);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        got += (size_t)n;
    }
    return true;
#elif defined(__unix__) || defined(__APPLE__)
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return false;
    }
    size_t got = 0U;
    while (got < len) {
        ssize_t n = read(fd, dst + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }
    (void)close(fd);
    return got == len;
#else
    FILE *fp = fopen("/dev/urandom", "rb");
    if (fp == NULL) {
        return false;
    }
    size_t n = fread(dst, 1U, len, fp);
    (void)fclose(fp);
    return n == len;
#endif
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
 *   requires:   ph_bytes != NULL (ph_bytes[0..KIRA_ELR_ELF64_PHDR_SIZE-1] readable)
 *               and out != NULL is writable.
 *   ensures:    Populates all fields of *out from ph_bytes in little-endian order;
 *               no-op if either pointer is NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out only.
 */
static void parse_elf64_phdr_at(const uint8_t *ph_bytes, kira_elr_phdr_t *out) {
    if (ph_bytes == NULL || out == NULL) {
        return;
    }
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
 * Decode one little-endian Elf32_Phdr from a raw ELF32 program header table.
 *
 * Contract:
 *   requires:   ph_bytes != NULL (ph_bytes[0..KIRA_ELR_ELF32_PHDR_SIZE-1] readable)
 *               and out != NULL is writable.
 *   ensures:    Populates all fields of *out (zero-extended from 32-bit fields)
 *               in little-endian order; no-op if either pointer is NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out only.
 */
static void parse_elf32_phdr_at(const uint8_t *ph_bytes, kira_elr_phdr_t *out) {
    if (ph_bytes == NULL || out == NULL) {
        return;
    }
    out->p_type   = read_u32_le(ph_bytes + 0U);
    out->p_offset = (uint64_t)read_u32_le(ph_bytes + 4U);
    out->p_vaddr  = (uint64_t)read_u32_le(ph_bytes + 8U);
    out->p_paddr  = (uint64_t)read_u32_le(ph_bytes + 12U);
    out->p_filesz = (uint64_t)read_u32_le(ph_bytes + 16U);
    out->p_memsz  = (uint64_t)read_u32_le(ph_bytes + 20U);
    out->p_flags  = read_u32_le(ph_bytes + 24U);
    out->p_align  = (uint64_t)read_u32_le(ph_bytes + 28U);
}

/*
 * Validate a little-endian ELF32 header, program/section header table bounds,
 * 32-bit segment arithmetic overflows, W^X/PT_GNU_STACK policy, PT_INTERP,
 * PT_PHDR, and e_entry containment within an executable PT_LOAD segment.
 *
 * Contract:
 *   requires:   elf_buf == NULL || elf_buf[0..elf_sz-1] is readable.
 *   ensures:    Returns KIRA_ELR_OK iff elf_buf represents a structurally valid,
 *               W^X-compliant, NX-stack ELF32/LSB/EV_CURRENT executable or DSO
 *               with overflow-safe 32-bit p_offset/p_filesz/p_vaddr/p_memsz.
 *   terminates: Always terminates in O(e_phnum + interp_len) time (e_phnum < 0xFFFF).
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
static int validate_elf32_image_headers(const uint8_t *elf_buf, size_t elf_sz) {
    if (elf_buf == NULL || elf_sz < KIRA_ELR_ELF32_EHDR_SIZE) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (elf_buf[0] != 0x7FU || elf_buf[1] != 'E' ||
        elf_buf[2] != 'L'  || elf_buf[3] != 'F') {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (elf_buf[4] != KIRA_ELR_ELFCLASS32 ||
        elf_buf[5] != KIRA_ELR_ELFDATA2LSB ||
        elf_buf[6] != KIRA_ELR_EV_CURRENT) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint16_t e_type      = read_u16_le(elf_buf + 16U);
    uint32_t e_version   = read_u32_le(elf_buf + 20U);
    uint32_t e_entry     = read_u32_le(elf_buf + 24U);
    uint32_t e_phoff     = read_u32_le(elf_buf + 28U);
    uint32_t e_shoff     = read_u32_le(elf_buf + 32U);
    uint16_t e_ehsize    = read_u16_le(elf_buf + 40U);
    uint16_t e_phentsize = read_u16_le(elf_buf + 42U);
    uint16_t e_phnum     = read_u16_le(elf_buf + 44U);
    uint16_t e_shentsize = read_u16_le(elf_buf + 46U);
    uint16_t e_shnum     = read_u16_le(elf_buf + 48U);
    uint16_t e_shstrndx  = read_u16_le(elf_buf + 50U);

    if (e_type != KIRA_ELR_ET_EXEC && e_type != KIRA_ELR_ET_DYN) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (e_version != KIRA_ELR_EV_CURRENT || e_ehsize != KIRA_ELR_ELF32_EHDR_SIZE) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint64_t table_bytes = 0ULL;
    if (e_phnum > 0U) {
        if (e_phnum == KIRA_ELR_PN_XNUM ||
            e_phentsize != KIRA_ELR_ELF32_PHDR_SIZE ||
            e_phoff < KIRA_ELR_ELF32_EHDR_SIZE) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        table_bytes = (uint64_t)e_phnum * (uint64_t)e_phentsize;
        if ((uint64_t)e_phoff > (uint64_t)UINT32_MAX - table_bytes) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if ((uint64_t)e_phoff > (uint64_t)elf_sz ||
            table_bytes > (uint64_t)elf_sz - (uint64_t)e_phoff) {
            return KIRA_ELR_ERR_BOUNDS;
        }
    }

    if (e_shoff != 0U && e_shnum > 0U) {
        if (e_shnum == KIRA_ELR_PN_XNUM ||
            e_shentsize != KIRA_ELR_ELF32_SHDR_SIZE ||
            e_shoff < KIRA_ELR_ELF32_EHDR_SIZE) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (e_shstrndx != 0U && e_shstrndx != KIRA_ELR_SHN_XINDEX &&
            e_shstrndx >= e_shnum) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        uint64_t sh_bytes = (uint64_t)e_shnum * (uint64_t)e_shentsize;
        if ((uint64_t)e_shoff > (uint64_t)UINT32_MAX - sh_bytes) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if ((uint64_t)e_shoff > (uint64_t)elf_sz ||
            sh_bytes > (uint64_t)elf_sz - (uint64_t)e_shoff) {
            return KIRA_ELR_ERR_BOUNDS;
        }
        if (table_bytes > 0ULL &&
            (uint64_t)e_phoff < (uint64_t)e_shoff + sh_bytes &&
            (uint64_t)e_shoff < (uint64_t)e_phoff + table_bytes) {
            return KIRA_ELR_ERR_MALFORMED;
        }
    }

    if (e_phnum == 0U) {
        return KIRA_ELR_OK;
    }

    bool seen_interp = false;
    bool seen_gnu_stack = false;
    bool seen_phdr = false;
    bool has_load = false;
    bool entry_covered = (e_entry == 0U);

    for (uint16_t i = 0U; i < e_phnum; ++i) {
        kira_elr_phdr_t ph;
        parse_elf32_phdr_at(elf_buf + (size_t)e_phoff +
                            (size_t)i * KIRA_ELR_ELF32_PHDR_SIZE,
                            &ph);

        if (ph.p_offset > (uint64_t)UINT32_MAX - ph.p_filesz ||
            ph.p_vaddr > (uint64_t)UINT32_MAX - ph.p_memsz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (ph.p_filesz > 0ULL) {
            if (ph.p_offset > (uint64_t)elf_sz ||
                ph.p_filesz > (uint64_t)elf_sz - ph.p_offset) {
                return KIRA_ELR_ERR_BOUNDS;
            }
        }

        if (ph.p_type == KIRA_ELR_PT_LOAD) {
            has_load = true;
            if ((ph.p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                return KIRA_ELR_ERR_WX;
            }
            if (ph.p_memsz == 0ULL || ph.p_filesz > ph.p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (ph.p_align != 0ULL) {
                if ((ph.p_align & (ph.p_align - 1ULL)) != 0ULL) {
                    return KIRA_ELR_ERR_ALIGN;
                }
                if (ph.p_align > 1ULL &&
                    (ph.p_vaddr % ph.p_align) != (ph.p_offset % ph.p_align)) {
                    return KIRA_ELR_ERR_ALIGN;
                }
            }
            if ((ph.p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (ph.p_offset & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }
            if (ph.p_offset < (ph.p_vaddr & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }
            if (!entry_covered &&
                (ph.p_flags & KIRA_ELR_PF_X) != 0U &&
                (uint64_t)e_entry >= ph.p_vaddr &&
                (uint64_t)e_entry < ph.p_vaddr + ph.p_filesz) {
                entry_covered = true;
            }
        } else if (ph.p_type == KIRA_ELR_PT_GNU_STACK) {
            if (seen_gnu_stack) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_gnu_stack = true;
            if ((ph.p_flags & KIRA_ELR_PF_X) != 0U) {
                return KIRA_ELR_ERR_EXEC_STACK;
            }
        } else if (ph.p_type == KIRA_ELR_PT_INTERP) {
            if (seen_interp) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_interp = true;
            if (ph.p_offset < (uint64_t)KIRA_ELR_ELF32_EHDR_SIZE ||
                ph.p_filesz < 2ULL || ph.p_filesz > KIRA_ELR_MAX_INTERP_LEN ||
                ph.p_filesz > ph.p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (table_bytes > 0ULL &&
                ph.p_offset < (uint64_t)e_phoff + table_bytes &&
                (uint64_t)e_phoff < ph.p_offset + ph.p_filesz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            int rc = validate_pt_interp_string(elf_buf + (size_t)ph.p_offset,
                                               (size_t)ph.p_filesz);
            if (rc != KIRA_ELR_OK) {
                return rc;
            }
        } else if (ph.p_type == KIRA_ELR_PT_PHDR) {
            if (seen_phdr) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_phdr = true;
            if (ph.p_offset < (uint64_t)KIRA_ELR_ELF32_EHDR_SIZE ||
                ph.p_filesz > ph.p_memsz || ph.p_filesz < table_bytes) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if ((ph.p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (ph.p_offset & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }
        } else if (ph.p_memsz > 0ULL && ph.p_filesz > ph.p_memsz) {
            return KIRA_ELR_ERR_MALFORMED;
        }
    }

    if (has_load && !entry_covered) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    return KIRA_ELR_OK;
}

/*
 * Parse and validate a little-endian ELF64 file header (Ehdr) and its
 * program/section header table bounds within elf_buf[0..elf_sz-1].
 *
 * Contract:
 *   requires:   elf_buf == NULL || elf_buf[0..elf_sz-1] is readable;
 *               out_ehdr == NULL || out_ehdr is writable.
 *   ensures:    On KIRA_ELR_OK, *out_ehdr holds decoded fields, ELF64/LSB/EV_CURRENT
 *               and ET_EXEC/ET_DYN checks pass, e_ehsize == 64, and program/section
 *               header tables do not overflow or exceed elf_sz.
 *               On error, *out_ehdr is zeroed when non-NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_ehdr only; no I/O or dynamic allocation.
 */
int kira_elr_parse_ehdr(const uint8_t *elf_buf,
                        size_t elf_sz,
                        kira_elr_ehdr_t *out_ehdr) {
    if (out_ehdr == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    memset(out_ehdr, 0, sizeof(*out_ehdr));

    if (elf_buf == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (elf_sz < KIRA_ELR_ELF64_EHDR_SIZE) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (elf_buf[0] != 0x7FU || elf_buf[1] != 'E' ||
        elf_buf[2] != 'L'  || elf_buf[3] != 'F') {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (elf_buf[4] != KIRA_ELR_ELFCLASS64 ||
        elf_buf[5] != KIRA_ELR_ELFDATA2LSB ||
        elf_buf[6] != KIRA_ELR_EV_CURRENT) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint16_t e_type      = read_u16_le(elf_buf + 16U);
    uint16_t e_machine   = read_u16_le(elf_buf + 18U);
    uint32_t e_version   = read_u32_le(elf_buf + 20U);
    uint64_t e_entry     = read_u64_le(elf_buf + 24U);
    uint64_t e_phoff     = read_u64_le(elf_buf + 32U);
    uint64_t e_shoff     = read_u64_le(elf_buf + 40U);
    uint32_t e_flags     = read_u32_le(elf_buf + 48U);
    uint16_t e_ehsize    = read_u16_le(elf_buf + 52U);
    uint16_t e_phentsize = read_u16_le(elf_buf + 54U);
    uint16_t e_phnum     = read_u16_le(elf_buf + 56U);
    uint16_t e_shentsize = read_u16_le(elf_buf + 58U);
    uint16_t e_shnum     = read_u16_le(elf_buf + 60U);
    uint16_t e_shstrndx  = read_u16_le(elf_buf + 62U);

    if (e_type != KIRA_ELR_ET_EXEC && e_type != KIRA_ELR_ET_DYN) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (e_version != KIRA_ELR_EV_CURRENT || e_ehsize != KIRA_ELR_ELF64_EHDR_SIZE) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint64_t ph_table_bytes = 0ULL;
    if (e_phnum > 0U) {
        if (e_phnum == KIRA_ELR_PN_XNUM ||
            e_phentsize != KIRA_ELR_ELF64_PHDR_SIZE ||
            e_phoff < (uint64_t)KIRA_ELR_ELF64_EHDR_SIZE) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        ph_table_bytes = (uint64_t)e_phnum * (uint64_t)e_phentsize;
        if (e_phoff > UINT64_MAX - ph_table_bytes) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (e_phoff > (uint64_t)elf_sz || ph_table_bytes > (uint64_t)elf_sz - e_phoff) {
            return KIRA_ELR_ERR_BOUNDS;
        }
    }

    if (e_shoff != 0ULL && e_shnum > 0U) {
        if (e_shnum == KIRA_ELR_PN_XNUM ||
            e_shentsize != KIRA_ELR_ELF64_SHDR_SIZE ||
            e_shoff < (uint64_t)KIRA_ELR_ELF64_EHDR_SIZE) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (e_shstrndx != 0U && e_shstrndx != KIRA_ELR_SHN_XINDEX &&
            e_shstrndx >= e_shnum) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        uint64_t sh_bytes = (uint64_t)e_shnum * (uint64_t)e_shentsize;
        if (e_shoff > UINT64_MAX - sh_bytes) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (e_shoff > (uint64_t)elf_sz || sh_bytes > (uint64_t)elf_sz - e_shoff) {
            return KIRA_ELR_ERR_BOUNDS;
        }
        if (ph_table_bytes > 0ULL &&
            e_phoff < e_shoff + sh_bytes &&
            e_shoff < e_phoff + ph_table_bytes) {
            return KIRA_ELR_ERR_MALFORMED;
        }
    }

    out_ehdr->e_type      = e_type;
    out_ehdr->e_machine   = e_machine;
    out_ehdr->e_version   = e_version;
    out_ehdr->e_entry     = e_entry;
    out_ehdr->e_phoff     = e_phoff;
    out_ehdr->e_shoff     = e_shoff;
    out_ehdr->e_flags     = e_flags;
    out_ehdr->e_ehsize    = e_ehsize;
    out_ehdr->e_phentsize = e_phentsize;
    out_ehdr->e_phnum     = e_phnum;
    out_ehdr->e_shentsize = e_shentsize;
    out_ehdr->e_shnum     = e_shnum;
    out_ehdr->e_shstrndx  = e_shstrndx;
    return KIRA_ELR_OK;
}

/*
 * Validate ELF64 little-endian header, program header table bounds,
 * segment size/offset/vaddr arithmetic, e_entry containment, W^X/PT_GNU_STACK
 * policy, and PT_INTERP payload when present.
 *
 * Contract:
 *   requires:   elf_buf == NULL || elf_buf[0..elf_sz-1] is readable.
 *   ensures:    Returns KIRA_ELR_OK if elf_buf == NULL, elf_sz < 4, or magic
 *               is not 0x7F 'E' 'L' 'F'. Otherwise verifies ELF64/LSB/EV_CURRENT,
 *               ET_EXEC/ET_DYN, e_ehsize == 64, e_phoff + e_phnum * 56 bounds,
 *               p_offset + p_filesz and p_vaddr + p_memsz overflow for every
 *               program header, p_offset + p_filesz <= elf_sz when p_filesz > 0,
 *               PT_LOAD W^X, page-rounding overflow, and alignment invariants,
 *               at most one non-executable PT_GNU_STACK, at most one valid
 *               non-executable non-WX PT_GNU_RELRO, at most one valid
 *               PT_PHDR not overlapping Ehdr, at most one valid PT_INTERP,
 *               and e_entry containment within a PT_LOAD segment when e_entry != 0.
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

    kira_elr_ehdr_t ehdr;
    int ehdr_rc = kira_elr_parse_ehdr(elf_buf, elf_sz, &ehdr);
    if (ehdr_rc != KIRA_ELR_OK) {
        return ehdr_rc;
    }
    if (ehdr.e_phnum == 0U) {
        return KIRA_ELR_OK;
    }

    uint64_t table_bytes = (uint64_t)ehdr.e_phnum * (uint64_t)ehdr.e_phentsize;
    bool seen_interp = false;
    bool seen_gnu_stack = false;
    bool seen_phdr = false;
    bool seen_gnu_relro = false;
    bool has_load = false;
    bool entry_covered = (ehdr.e_entry == 0ULL);

    for (uint16_t i = 0U; i < ehdr.e_phnum; ++i) {
        kira_elr_phdr_t ph;
        parse_elf64_phdr_at(elf_buf + (size_t)ehdr.e_phoff +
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
            has_load = true;
            if ((ph.p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                return KIRA_ELR_ERR_WX;
            }
            if (ph.p_memsz == 0ULL || ph.p_filesz > ph.p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (ph.p_vaddr + ph.p_memsz > UINT64_MAX - KIRA_ELR_PAGE_MASK) {
                return KIRA_ELR_ERR_OVERFLOW;
            }
            if (ph.p_align != 0ULL) {
                if ((ph.p_align & (ph.p_align - 1ULL)) != 0ULL) {
                    return KIRA_ELR_ERR_ALIGN;
                }
                if (ph.p_align > 1ULL &&
                    (ph.p_vaddr % ph.p_align) != (ph.p_offset % ph.p_align)) {
                    return KIRA_ELR_ERR_ALIGN;
                }
            }
            if ((ph.p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (ph.p_offset & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }
            if (ph.p_offset < (ph.p_vaddr & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }
            if (!entry_covered &&
                (ph.p_flags & KIRA_ELR_PF_X) != 0U &&
                ehdr.e_entry >= ph.p_vaddr &&
                ehdr.e_entry < ph.p_vaddr + ph.p_filesz) {
                entry_covered = true;
            }
        } else if (ph.p_type == KIRA_ELR_PT_GNU_STACK) {
            if (seen_gnu_stack) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_gnu_stack = true;
            if ((ph.p_flags & KIRA_ELR_PF_X) != 0U) {
                return KIRA_ELR_ERR_EXEC_STACK;
            }
        } else if (ph.p_type == KIRA_ELR_PT_GNU_RELRO) {
            if (seen_gnu_relro) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_gnu_relro = true;
            if ((ph.p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                return KIRA_ELR_ERR_WX;
            }
            if ((ph.p_flags & KIRA_ELR_PF_X) != 0U) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (ph.p_memsz == 0ULL || ph.p_filesz > ph.p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
        } else if (ph.p_type == KIRA_ELR_PT_INTERP) {
            if (seen_interp) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_interp = true;
            if (ph.p_offset < (uint64_t)KIRA_ELR_ELF64_EHDR_SIZE ||
                ph.p_filesz < 2ULL || ph.p_filesz > KIRA_ELR_MAX_INTERP_LEN ||
                ph.p_filesz > ph.p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (table_bytes > 0ULL &&
                ph.p_offset < ehdr.e_phoff + table_bytes &&
                ehdr.e_phoff < ph.p_offset + ph.p_filesz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            int rc = validate_pt_interp_string(elf_buf + (size_t)ph.p_offset,
                                               (size_t)ph.p_filesz);
            if (rc != KIRA_ELR_OK) {
                return rc;
            }
        } else if (ph.p_type == KIRA_ELR_PT_PHDR) {
            if (seen_phdr) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_phdr = true;
            if (ph.p_offset < (uint64_t)KIRA_ELR_ELF64_EHDR_SIZE ||
                ph.p_filesz > ph.p_memsz || ph.p_filesz < table_bytes) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (ph.p_align != 0ULL) {
                if ((ph.p_align & (ph.p_align - 1ULL)) != 0ULL) {
                    return KIRA_ELR_ERR_ALIGN;
                }
                if (ph.p_align > 1ULL &&
                    (ph.p_vaddr % ph.p_align) != (ph.p_offset % ph.p_align)) {
                    return KIRA_ELR_ERR_ALIGN;
                }
            }
            if ((ph.p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (ph.p_offset & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }
        } else if (ph.p_memsz > 0ULL && ph.p_filesz > ph.p_memsz) {
            return KIRA_ELR_ERR_MALFORMED;
        }
    }

    if (has_load && !entry_covered) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    return KIRA_ELR_OK;
}

/*
 * Extract and validate the canonical absolute PT_INTERP interpreter path
 * from elf_buf[0..elf_sz-1], if present.
 *
 * Contract:
 *   requires:   elf_buf == NULL || elf_buf[0..elf_sz-1] is readable;
 *               out_path == NULL || out_path[0..out_cap-1] is writable;
 *               out_has_interp == NULL || out_has_interp is writable.
 *   ensures:    On KIRA_ELR_OK, *out_has_interp is true iff a single valid
 *               PT_INTERP exists (and its NUL-terminated canonical path is
 *               copied into out_path[0..out_cap-1]); if no PT_INTERP exists,
 *               *out_has_interp is false and out_path[0] = '\0' when out_cap > 0.
 *   terminates: Always terminates in O(e_phnum + interp_len) time.
 *   effects:    Mutates *out_has_interp and out_path[0..out_cap-1] only.
 */
int kira_elr_extract_interp(const uint8_t *elf_buf,
                            size_t elf_sz,
                            char *out_path,
                            size_t out_cap,
                            bool *out_has_interp) {
    if (out_has_interp == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    *out_has_interp = false;
    if (out_path != NULL && out_cap > 0U) {
        out_path[0] = '\0';
    }
    if (elf_buf == NULL || (out_path == NULL && out_cap > 0U)) {
        return KIRA_ELR_ERR_ARGS;
    }

    kira_elr_ehdr_t ehdr;
    int ehdr_rc = kira_elr_parse_ehdr(elf_buf, elf_sz, &ehdr);
    if (ehdr_rc != KIRA_ELR_OK) {
        return ehdr_rc;
    }
    if (ehdr.e_phnum == 0U) {
        return KIRA_ELR_OK;
    }

    uint64_t ph_table_bytes = (uint64_t)ehdr.e_phnum * (uint64_t)ehdr.e_phentsize;
    bool seen_interp = false;
    uint64_t interp_off = 0ULL;
    size_t interp_len = 0U;

    for (uint16_t i = 0U; i < ehdr.e_phnum; ++i) {
        kira_elr_phdr_t ph;
        parse_elf64_phdr_at(elf_buf + (size_t)ehdr.e_phoff +
                            (size_t)i * KIRA_ELR_ELF64_PHDR_SIZE,
                            &ph);
        if (ph.p_type != KIRA_ELR_PT_INTERP) {
            continue;
        }
        if (seen_interp) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (ph.p_offset > UINT64_MAX - ph.p_filesz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (ph.p_offset < (uint64_t)KIRA_ELR_ELF64_EHDR_SIZE ||
            ph.p_filesz < 2ULL || ph.p_filesz > KIRA_ELR_MAX_INTERP_LEN ||
            ph.p_filesz > ph.p_memsz) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (ph_table_bytes > 0ULL &&
            ph.p_offset < ehdr.e_phoff + ph_table_bytes &&
            ehdr.e_phoff < ph.p_offset + ph.p_filesz) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (ph.p_offset > (uint64_t)elf_sz ||
            ph.p_filesz > (uint64_t)elf_sz - ph.p_offset) {
            return KIRA_ELR_ERR_BOUNDS;
        }
        int str_rc = validate_pt_interp_string(elf_buf + (size_t)ph.p_offset,
                                               (size_t)ph.p_filesz);
        if (str_rc != KIRA_ELR_OK) {
            return str_rc;
        }
        seen_interp = true;
        interp_off = ph.p_offset;
        interp_len = (size_t)ph.p_filesz;
    }

    if (!seen_interp) {
        return KIRA_ELR_OK;
    }

    const uint8_t *src = elf_buf + (size_t)interp_off;
    const uint8_t *nul = (const uint8_t *)memchr(src, '\0', interp_len);
    if (nul == NULL) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    size_t str_len = (size_t)(nul - src);
    if (out_path == NULL || out_cap <= str_len) {
        return KIRA_ELR_ERR_BOUNDS;
    }

    memcpy(out_path, src, str_len);
    out_path[str_len] = '\0';
    *out_has_interp = true;
    return KIRA_ELR_OK;
}

/*
 * Compute an aligned, overflow-safe PIE/ASLR load base for ET_DYN (or 0 for
 * ET_EXEC) within [aslr_min, aslr_max) for an image of size total_span.
 *
 * Contract:
 *   requires:   out_base != NULL is writable.
 *   ensures:    On KIRA_ELR_OK: for ET_EXEC sets *out_base = 0; for ET_DYN sets
 *               *out_base aligned to eff_align (default 4096, power-of-two >= 4096)
 *               such that aligned_min <= *out_base and
 *               *out_base + aligned_span <= aligned_max <= KIRA_ELR_USER_ADDR_MAX.
 *               Fails closed (KIRA_ELR_ERR_NOMEM) if ASLR entropy from getrandom(2)
 *               cannot be obtained. On error, *out_base = 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_base; invokes getrandom(2) when enable_aslr is true.
 */
int kira_elr_compute_pie_base(uint16_t e_type,
                              uint64_t total_span,
                              uint64_t align,
                              uint64_t aslr_min,
                              uint64_t aslr_max,
                              bool enable_aslr,
                              uint64_t *out_base) {
    if (out_base == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    *out_base = 0ULL;

    if (e_type == KIRA_ELR_ET_EXEC) {
        return KIRA_ELR_OK;
    }
    if (e_type != KIRA_ELR_ET_DYN) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (total_span == 0ULL) {
        return KIRA_ELR_ERR_ARGS;
    }

    uint64_t eff_align = (align == 0ULL) ? KIRA_ELR_PAGE_SIZE : align;
    if (eff_align < KIRA_ELR_PAGE_SIZE ||
        (eff_align & (eff_align - 1ULL)) != 0ULL) {
        return KIRA_ELR_ERR_ALIGN;
    }

    uint64_t eff_min = (aslr_min == 0ULL) ? KIRA_ELR_ASLR_MIN_DEFAULT : aslr_min;
    uint64_t eff_max = (aslr_max == 0ULL) ? KIRA_ELR_ASLR_MAX_DEFAULT : aslr_max;
    if (eff_max > KIRA_ELR_USER_ADDR_MAX || eff_min >= eff_max) {
        return KIRA_ELR_ERR_BOUNDS;
    }

    uint64_t align_mask = eff_align - 1ULL;
    if (eff_min > UINT64_MAX - align_mask ||
        total_span > UINT64_MAX - align_mask) {
        return KIRA_ELR_ERR_OVERFLOW;
    }

    uint64_t aligned_min = (eff_min + align_mask) & ~align_mask;
    uint64_t aligned_max = eff_max & ~align_mask;
    uint64_t aligned_span = (total_span + align_mask) & ~align_mask;

    if (aligned_min >= aligned_max || aligned_span > aligned_max - aligned_min) {
        return KIRA_ELR_ERR_BOUNDS;
    }

    uint64_t max_base = aligned_max - aligned_span;
    uint64_t slots = ((max_base - aligned_min) / eff_align) + 1ULL;

    if (!enable_aslr || slots <= 1ULL) {
        *out_base = aligned_min;
        return KIRA_ELR_OK;
    }

    uint64_t r = 0ULL;
    uint8_t rbytes[8];
    if (!fill_os_random(rbytes, sizeof(rbytes))) {
        *out_base = 0ULL;
        return KIRA_ELR_ERR_NOMEM;
    }
    r = read_u64_le(rbytes);

    uint64_t slot = r % slots;
    if (slot > (UINT64_MAX - aligned_min) / eff_align) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    *out_base = aligned_min + slot * eff_align;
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
    bool seen_phdr = false;
    bool seen_gnu_stack = false;
    bool seen_gnu_relro = false;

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

        if (p->p_type == KIRA_ELR_PT_GNU_STACK) {
            if (seen_gnu_stack) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_gnu_stack = true;
            if ((p->p_flags & KIRA_ELR_PF_X) != 0U) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_EXEC_STACK;
            }
            continue;
        }

        if (p->p_type == KIRA_ELR_PT_GNU_RELRO) {
            if (seen_gnu_relro) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_gnu_relro = true;
            if ((p->p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_WX;
            }
            if ((p->p_flags & KIRA_ELR_PF_X) != 0U ||
                p->p_memsz == 0ULL || p->p_filesz > p->p_memsz) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (pie_base > UINT64_MAX - p->p_vaddr ||
                (pie_base + p->p_vaddr) > UINT64_MAX - p->p_memsz) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_OVERFLOW;
            }
            continue;
        }

        if (p->p_type == KIRA_ELR_PT_PHDR) {
            if (seen_phdr) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_phdr = true;
            if (p->p_filesz > p->p_memsz ||
                p->p_filesz < (uint64_t)phdr_table_bytes) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_MALFORMED;
            }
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
            if ((p->p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (p->p_offset & KIRA_ELR_PAGE_MASK)) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_ELR_ERR_ALIGN;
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
    if ((uintptr_t)phdrs > UINTPTR_MAX - (uintptr_t)(phnum * sizeof(kira_elr_phdr_t))) {
        return (int8_t)127;
    }

    int32_t score = 0;
    bool has_load = false;
    bool has_gnu_stack = false;
    bool seen_interp = false;
    bool seen_phdr = false;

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
            if (ph->p_vaddr + ph->p_memsz > UINT64_MAX - KIRA_ELR_PAGE_MASK) {
                return (int8_t)127;
            }
            if (ph->p_offset < (ph->p_vaddr & KIRA_ELR_PAGE_MASK)) {
                return (int8_t)127;
            }
            if ((ph->p_flags & ~(KIRA_ELR_PF_R | KIRA_ELR_PF_W | KIRA_ELR_PF_X)) != 0U) {
                score += 16;
            }
            if ((ph->p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                score += 64;
            }
            if (ph->p_align != 0ULL && (ph->p_align & (ph->p_align - 1ULL)) != 0ULL) {
                score += 32;
            }
            if ((ph->p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (ph->p_offset & KIRA_ELR_PAGE_MASK)) {
                score += 32;
            }
        } else if (ph->p_type == KIRA_ELR_PT_GNU_STACK) {
            if (has_gnu_stack) {
                score += 48;
            }
            has_gnu_stack = true;
            if ((ph->p_flags & KIRA_ELR_PF_X) != 0U) {
                score += 48;
            }
        } else if (ph->p_type == KIRA_ELR_PT_INTERP) {
            if (seen_interp || ph->p_filesz < 2ULL ||
                ph->p_filesz > KIRA_ELR_MAX_INTERP_LEN ||
                ph->p_filesz > ph->p_memsz) {
                return (int8_t)127;
            }
            seen_interp = true;
        } else if (ph->p_type == KIRA_ELR_PT_PHDR) {
            if (seen_phdr) {
                return (int8_t)127;
            }
            seen_phdr = true;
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
 * Score a planned PT_LOAD mapping table using 0-float INT8 arithmetic for
 * LSM syscall admission gating prior to memory mutation or mprotect().
 *
 * Contract:
 *   requires:   plan == NULL || plan is readable.
 *   ensures:    0-float deterministic INT8 anomaly guard returning [0, 127]
 *               (fail-closed 127 on NULL, invalid count, unknown prot bits,
 *               misalignment, integer overflow, or overlapping segments;
 *               >= 64 on any W|X violation; 0 for a clean W^X plan).
 *   terminates: Always terminates in O(plan->count^2) time
 *               (plan->count <= KIRA_ELR_MAX_SEGMENTS).
 *   effects:    Pure; zero floating-point operations, zero memory mutations.
 */
static int8_t elr_plan_anomaly_guard_i8(const kira_elr_plan_t *plan) {
    if (plan == NULL || plan->count == 0U || plan->count > KIRA_ELR_MAX_SEGMENTS) {
        return (int8_t)127;
    }
    int32_t score = plan->has_wx_segment ? 64 : 0;
    for (size_t i = 0U; i < plan->count; ++i) {
        const kira_elr_seg_map_t *seg = &plan->segments[i];
        if ((seg->prot_flags & ~(KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) != 0U) {
            return (int8_t)127;
        }
        if ((seg->prot_flags & (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) ==
            (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) {
            score += 64;
        }
        if (seg->map_size == 0ULL ||
            (seg->map_vaddr & KIRA_ELR_PAGE_MASK) != 0ULL ||
            (seg->map_size & KIRA_ELR_PAGE_MASK) != 0ULL ||
            seg->map_vaddr > UINT64_MAX - seg->map_size) {
            return (int8_t)127;
        }
        if (seg->copy_bytes > 0ULL &&
            (seg->raw_file_offset > UINT64_MAX - seg->copy_bytes ||
             seg->vaddr > UINT64_MAX - seg->copy_bytes)) {
            return (int8_t)127;
        }
        uint64_t seg_end = seg->map_vaddr + seg->map_size;
        for (size_t j = 0U; j < i; ++j) {
            uint64_t other_start = plan->segments[j].map_vaddr;
            uint64_t other_end = other_start + plan->segments[j].map_size;
            if (seg->map_vaddr < other_end && other_start < seg_end) {
                return (int8_t)127;
            }
        }
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Evaluate arena RSS / memory-pressure ratio using zero-float INT8 arithmetic.
 *
 * Contract:
 *   requires:   Any unsigned arena_bytes, budget_bytes, and seg_count values.
 *   ensures:    Returns [0..126] scaled by integer utilization percentage plus
 *               normalized segment density when 0 < arena_bytes <= budget_bytes,
 *               arena_bytes <= min(SIZE_MAX, INT64_MAX), and
 *               1 <= seg_count <= KIRA_ELR_MAX_SEGMENTS.
 *               Returns 127 (fail-closed) on zero, over-budget, or overflow inputs.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; zero floating-point operations, zero memory mutations.
 */
static int8_t elr_rss_pressure_guard_i8(uint64_t arena_bytes,
                                        uint64_t budget_bytes,
                                        size_t seg_count) {
    if (arena_bytes == 0ULL || budget_bytes == 0ULL) {
        return (int8_t)127;
    }
    if (seg_count == 0U || seg_count > KIRA_ELR_MAX_SEGMENTS) {
        return (int8_t)127;
    }
    if (arena_bytes > (uint64_t)SIZE_MAX ||
        arena_bytes > (uint64_t)INT64_MAX ||
        arena_bytes > budget_bytes) {
        return (int8_t)127;
    }

    uint64_t pct = 0ULL;
    if (arena_bytes == budget_bytes) {
        pct = 100ULL;
    } else if (arena_bytes <= UINT64_MAX / 100ULL) {
        pct = (arena_bytes * 100ULL) / budget_bytes;
    } else {
        uint64_t denom = budget_bytes / 100ULL;
        pct = (denom > 0ULL) ? (arena_bytes / denom) : 100ULL;
    }
    if (pct > 100ULL) {
        pct = 100ULL;
    }

    uint64_t density = ((uint64_t)seg_count * 26ULL) / (uint64_t)KIRA_ELR_MAX_SEGMENTS;
    uint64_t total = pct + density;
    if (total > 126ULL) {
        total = 126ULL;
    }
    return (int8_t)total;
}

/*
 * Validate and compute the mTHP / 2 MiB MADV_HUGEPAGE staging tier and aligned
 * allocation size for an execution arena without any artificial multi-MiB cap.
 *
 * Contract:
 *   requires:   out_tier != NULL and out_aligned_bytes != NULL are writable.
 *   ensures:    On true, *out_tier is KIRA_HUGE_TIER_2M whenever prefer_hugepage
 *               is true or span_bytes >= KIRA_HUGEPAGE_SIZE (otherwise selected
 *               by kira_huge_select_tier), and *out_aligned_bytes satisfies
 *               span_bytes <= *out_aligned_bytes <= INT64_MAX with tier alignment.
 *               On false, outputs are zeroed and no allocation should proceed.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_tier and *out_aligned_bytes only; zero allocations.
 */
static bool elr_hugepage_stage_check(size_t span_bytes,
                                     bool prefer_hugepage,
                                     kira_huge_tier_t *out_tier,
                                     size_t *out_aligned_bytes) {
    if (out_tier == NULL || out_aligned_bytes == NULL) {
        return false;
    }
    *out_tier = KIRA_HUGE_TIER_NONE;
    *out_aligned_bytes = 0U;

    if (span_bytes == 0U || span_bytes > (size_t)INT64_MAX) {
        return false;
    }

    kira_huge_tier_t tier = prefer_hugepage ? KIRA_HUGE_TIER_2M
                                            : kira_huge_select_tier(span_bytes);
    size_t tier_bytes = kira_huge_tier_bytes(tier);
    size_t aligned_bytes = span_bytes;

    if (tier_bytes >= KIRA_MTHP_64K_SIZE) {
        aligned_bytes = kira_huge_align_up(span_bytes, tier_bytes);
        if (aligned_bytes == 0U ||
            aligned_bytes < span_bytes ||
            aligned_bytes > (size_t)INT64_MAX) {
            return false;
        }
    }

    *out_tier = tier;
    *out_aligned_bytes = aligned_bytes;
    return true;
}

/*
 * Validate ELF64 execution readiness across W^X, PT_GNU_STACK, PT_GNU_RELRO,
 * non-zero entry containment, and non-overlapping/non-overflowing PT_LOAD segments.
 *
 * Contract:
 *   requires:   ehdr == NULL || ehdr is readable;
 *               phdrs == NULL || phdrs[0..phnum-1] is readable.
 *   ensures:    Returns KIRA_ELR_OK iff ehdr != NULL, phdrs != NULL,
 *               1 <= phnum <= KIRA_ELR_MAX_PHNUM, e_type is ET_EXEC or ET_DYN,
 *               e_entry != 0 falls inside a PF_X PT_LOAD segment's file bytes,
 *               1..KIRA_ELR_MAX_SEGMENTS non-overlapping overflow-safe W^X
 *               PT_LOAD segments exist, at most one non-executable PT_GNU_STACK
 *               exists, and any PT_GNU_RELRO (at most one, non-executable) is
 *               contained within a non-executable PT_LOAD segment.
 *   terminates: Always terminates in O(phnum + KIRA_ELR_MAX_SEGMENTS^2) time.
 *   effects:    Pure read-only inspection; zero floating-point, zero allocations.
 */
static int elr_validate_exec_readiness(const kira_elr_ehdr_t *ehdr,
                                       const kira_elr_phdr_t *phdrs,
                                       size_t phnum) {
    if (ehdr == NULL || phdrs == NULL || phnum == 0U) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (phnum > KIRA_ELR_MAX_PHNUM) {
        return KIRA_ELR_ERR_TOO_MANY;
    }
    if ((uintptr_t)phdrs > UINTPTR_MAX - (uintptr_t)(phnum * sizeof(kira_elr_phdr_t))) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (ehdr->e_type != KIRA_ELR_ET_EXEC && ehdr->e_type != KIRA_ELR_ET_DYN) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (ehdr->e_entry == 0ULL) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint64_t page_starts[KIRA_ELR_MAX_SEGMENTS];
    uint64_t page_ends[KIRA_ELR_MAX_SEGMENTS];
    uint64_t raw_starts[KIRA_ELR_MAX_SEGMENTS];
    uint64_t raw_ends[KIRA_ELR_MAX_SEGMENTS];
    uint8_t  is_exec_seg[KIRA_ELR_MAX_SEGMENTS];
    size_t   load_count = 0U;

    bool seen_gnu_stack = false;
    bool seen_gnu_relro = false;
    bool entry_covered = false;
    uint64_t relro_start = 0ULL;
    uint64_t relro_end = 0ULL;

    for (size_t i = 0U; i < phnum; ++i) {
        const kira_elr_phdr_t *ph = &phdrs[i];
        if (ph->p_offset > UINT64_MAX - ph->p_filesz ||
            ph->p_vaddr > UINT64_MAX - ph->p_memsz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }

        if (ph->p_type == KIRA_ELR_PT_LOAD) {
            if (load_count >= KIRA_ELR_MAX_SEGMENTS) {
                return KIRA_ELR_ERR_TOO_MANY;
            }
            if ((ph->p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                return KIRA_ELR_ERR_WX;
            }
            if (ph->p_memsz == 0ULL || ph->p_filesz > ph->p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (ph->p_vaddr + ph->p_memsz > UINT64_MAX - KIRA_ELR_PAGE_MASK) {
                return KIRA_ELR_ERR_OVERFLOW;
            }
            if (ph->p_align != 0ULL) {
                if ((ph->p_align & (ph->p_align - 1ULL)) != 0ULL) {
                    return KIRA_ELR_ERR_ALIGN;
                }
                if (ph->p_align > 1ULL &&
                    (ph->p_vaddr % ph->p_align) != (ph->p_offset % ph->p_align)) {
                    return KIRA_ELR_ERR_ALIGN;
                }
            }
            if ((ph->p_vaddr & KIRA_ELR_PAGE_MASK) !=
                (ph->p_offset & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }
            if (ph->p_offset < (ph->p_vaddr & KIRA_ELR_PAGE_MASK)) {
                return KIRA_ELR_ERR_ALIGN;
            }

            uint64_t p_start = ph->p_vaddr & ~KIRA_ELR_PAGE_MASK;
            uint64_t p_end = (ph->p_vaddr + ph->p_memsz + KIRA_ELR_PAGE_MASK) & ~KIRA_ELR_PAGE_MASK;
            if (p_end <= p_start) {
                return KIRA_ELR_ERR_OVERFLOW;
            }
            for (size_t j = 0U; j < load_count; ++j) {
                if (p_start < page_ends[j] && page_starts[j] < p_end) {
                    return KIRA_ELR_ERR_OVERLAP;
                }
            }

            page_starts[load_count] = p_start;
            page_ends[load_count] = p_end;
            raw_starts[load_count] = ph->p_vaddr;
            raw_ends[load_count] = ph->p_vaddr + ph->p_memsz;
            is_exec_seg[load_count] = ((ph->p_flags & KIRA_ELR_PF_X) != 0U) ? 1U : 0U;
            ++load_count;

            if (!entry_covered &&
                (ph->p_flags & KIRA_ELR_PF_X) != 0U &&
                ehdr->e_entry >= ph->p_vaddr &&
                ehdr->e_entry < ph->p_vaddr + ph->p_filesz) {
                entry_covered = true;
            }
        } else if (ph->p_type == KIRA_ELR_PT_GNU_STACK) {
            if (seen_gnu_stack) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_gnu_stack = true;
            if ((ph->p_flags & KIRA_ELR_PF_X) != 0U) {
                return KIRA_ELR_ERR_EXEC_STACK;
            }
        } else if (ph->p_type == KIRA_ELR_PT_GNU_RELRO) {
            if (seen_gnu_relro) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            seen_gnu_relro = true;
            if ((ph->p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
                (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
                return KIRA_ELR_ERR_WX;
            }
            if ((ph->p_flags & KIRA_ELR_PF_X) != 0U) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            if (ph->p_memsz == 0ULL || ph->p_filesz > ph->p_memsz) {
                return KIRA_ELR_ERR_MALFORMED;
            }
            relro_start = ph->p_vaddr;
            relro_end = ph->p_vaddr + ph->p_memsz;
        }
    }

    if (load_count == 0U) {
        return KIRA_ELR_ERR_NO_LOAD;
    }
    if (!entry_covered) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    if (seen_gnu_relro) {
        bool relro_covered = false;
        for (size_t j = 0U; j < load_count; ++j) {
            if (is_exec_seg[j] == 0U &&
                relro_start >= raw_starts[j] &&
                relro_end <= raw_ends[j]) {
                relro_covered = true;
                break;
            }
        }
        if (!relro_covered) {
            return KIRA_ELR_ERR_BOUNDS;
        }
    }

    return KIRA_ELR_OK;
}

/*
 * Zero-float INT8 LSM syscall and ELF-load anomaly guard combining execution
 * readiness validation (W^X, PT_GNU_STACK, PT_GNU_RELRO, non-zero entry,
 * overlapping/overflowing PT_LOAD) with integer arena budget utilization.
 *
 * Contract:
 *   requires:   ehdr == NULL || ehdr is readable;
 *               phdrs == NULL || phdrs[0..phnum-1] is readable.
 *   ensures:    Returns [0..126] for valid, bounded ELF64 images (lower scores
 *               reflect stronger hardening such as ET_DYN, NX PT_GNU_STACK,
 *               PT_GNU_RELRO, and low memory utilization).
 *               Returns 127 (fail-closed) on NULL inputs, W^X violation,
 *               executable PT_GNU_STACK, zero e_entry, overlapping or
 *               overflowing PT_LOAD segments, invalid PT_GNU_RELRO, or
 *               zero/over-budget arena sizes.
 *   terminates: Always terminates in O(phnum + KIRA_ELR_MAX_SEGMENTS^2) time.
 *   effects:    Pure read-only inspection; zero floating-point, zero allocations.
 */
static int8_t elr_lsm_load_anomaly_guard_i8(const kira_elr_ehdr_t *ehdr,
                                            const kira_elr_phdr_t *phdrs,
                                            size_t phnum,
                                            uint64_t arena_bytes,
                                            uint64_t budget_bytes) {
    if (ehdr == NULL || phdrs == NULL || phnum == 0U || phnum > KIRA_ELR_MAX_PHNUM) {
        return (int8_t)127;
    }
    if (arena_bytes == 0ULL || budget_bytes == 0ULL ||
        arena_bytes > (uint64_t)INT64_MAX || arena_bytes > budget_bytes) {
        return (int8_t)127;
    }
    if (elr_validate_exec_readiness(ehdr, phdrs, phnum) != KIRA_ELR_OK) {
        return (int8_t)127;
    }

    bool has_gnu_stack = false;
    bool has_gnu_relro = false;
    for (size_t i = 0U; i < phnum; ++i) {
        if (phdrs[i].p_type == KIRA_ELR_PT_GNU_STACK) {
            has_gnu_stack = true;
        } else if (phdrs[i].p_type == KIRA_ELR_PT_GNU_RELRO) {
            has_gnu_relro = true;
        }
    }

    int32_t score = 0;
    if (!has_gnu_stack) {
        score += 24;
    }
    if (!has_gnu_relro) {
        score += 20;
    }
    if (ehdr->e_type == KIRA_ELR_ET_EXEC) {
        score += 12;
    }

    uint64_t rss_scaled = 0ULL;
    if (arena_bytes == budget_bytes) {
        rss_scaled = 64ULL;
    } else if (arena_bytes <= UINT64_MAX / 64ULL) {
        rss_scaled = (arena_bytes * 64ULL) / budget_bytes;
    } else {
        uint64_t denom = budget_bytes / 64ULL;
        rss_scaled = (denom > 0ULL) ? (arena_bytes / denom) : 64ULL;
    }
    if (rss_scaled > 64ULL) {
        rss_scaled = 64ULL;
    }

    int32_t total = score + (int32_t)rss_scaled;
    if (total > 126) {
        total = 126;
    }
    return (int8_t)total;
}



/*
 * Issue a 2 MiB MADV_HUGEPAGE advisory strictly on the maximal 2 MiB-aligned
 * interior sub-range of [base, base + len).
 *
 * Contract:
 *   requires:   base == NULL || base[0..len-1] is a valid mapped region.
 *   ensures:    Returns true iff an interior >= 2 MiB range exists, is 2 MiB-aligned,
 *               and kira_huge_advise_tier(..., KIRA_HUGE_TIER_2M) succeeds.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Best-effort madvise(MADV_HUGEPAGE) syscall only; never mutates bytes.
 */
static bool elr_advise_hugepage_aligned(uint8_t *base, size_t len) {
    if (!kira_huge_truss_range_valid(base, len) || len < KIRA_HUGEPAGE_SIZE) {
        return false;
    }
    uintptr_t start = (uintptr_t)base;
    uintptr_t end = start + (uintptr_t)len;
    uintptr_t mask = (uintptr_t)(KIRA_HUGEPAGE_SIZE - 1U);
    if (start > UINTPTR_MAX - mask) {
        return false;
    }
    uintptr_t aligned_start = (start + mask) & ~mask;
    uintptr_t aligned_end = end & ~mask;
    if (aligned_start >= aligned_end) {
        return false;
    }
    size_t aligned_len = (size_t)(aligned_end - aligned_start);
    if (aligned_len < KIRA_HUGEPAGE_SIZE) {
        return false;
    }
    return kira_huge_advise_tier((void *)aligned_start, aligned_len, KIRA_HUGE_TIER_2M);
}

/*
 * Validate and materialize a PT_LOAD mapping plan into mem_buf.
 * When already_zeroed is true (fresh anonymous mmap arena), skips redundant
 * zero-fills on untouched BSS pages to minimize Peak RSS and cold-start latency.
 * When headers_validated is true, skips re-running validate_elf64_image_headers
 * on the same elf_buf/elf_sz already validated by the caller.
 *
 * Contract:
 *   requires:   plan == NULL || readable; elf_buf == NULL || elf_buf[0..elf_sz-1]
 *               is readable; mem_buf == NULL || mem_buf[0..mem_sz-1] is writable;
 *               headers_validated == true implies validate_elf64_image_headers
 *               already returned KIRA_ELR_OK on the same (elf_buf, elf_sz).
 *   ensures:    Verifies W^X enforcement, mem_base_vaddr + mem_sz, optional ELF64
 *               headers (unless headers_validated is true), segment map_vaddr +
 *               map_size alignment and overflow/bounds, raw_file_offset + copy_bytes
 *               bounds, and non-overlap before mutating mem_buf. Returns KIRA_ELR_OK
 *               iff mapped pages are zeroed, file bytes copied, and BSS zeroed;
 *               on error mem_buf is untouched.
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
                                   bool already_zeroed,
                                   bool headers_validated) {
    if (plan == NULL || mem_buf == NULL || mem_sz == 0U || plan->count == 0U) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (plan->count > KIRA_ELR_MAX_SEGMENTS) {
        return KIRA_ELR_ERR_TOO_MANY;
    }
    if (plan->has_wx_segment) {
        return KIRA_ELR_ERR_WX;
    }
    if (mem_base_vaddr > UINT64_MAX - (uint64_t)mem_sz) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    uint64_t mem_end_vaddr = mem_base_vaddr + (uint64_t)mem_sz;

    /* Validate embedded ELF64 headers and PT_INTERP string when present */
    if (!headers_validated && elf_buf != NULL && elf_sz > 0U) {
        int hdr_rc = validate_elf64_image_headers(elf_buf, elf_sz);
        if (hdr_rc != KIRA_ELR_OK) {
            return hdr_rc;
        }
    }

    /* Validate all W^X, bounds, sub-ranges, and overlaps before mutating mem_buf */
    for (size_t i = 0U; i < plan->count; ++i) {
        const kira_elr_seg_map_t *seg = &plan->segments[i];
        if ((seg->prot_flags & ~(KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) != 0U) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if ((seg->prot_flags & (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) ==
            (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) {
            return KIRA_ELR_ERR_WX;
        }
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

    if (elr_plan_anomaly_guard_i8(plan) != 0) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    /* Materialize segments: advise 2 MiB THP on aligned >=2 MiB sub-ranges, zero padding/BSS, copy file bytes */
    for (size_t i = 0U; i < plan->count; ++i) {
        const kira_elr_seg_map_t *seg = &plan->segments[i];
        size_t map_off = (size_t)(seg->map_vaddr - mem_base_vaddr);
        size_t map_len = (size_t)seg->map_size;

        if (seg->map_size >= (uint64_t)KIRA_HUGEPAGE_SIZE) {
            (void)elr_advise_hugepage_aligned(mem_buf + map_off, map_len);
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
                                   mem_base_vaddr, false, false);
}

/*
 * Construct a standard Linux x86_64 auxiliary vector from validated Ehdr and
 * PT_LOAD mapping plan.
 *
 * Contract:
 *   requires:   ehdr != NULL and plan != NULL are readable; out_auxv != NULL
 *               has capacity for auxv_cap entries; out_count != NULL is writable.
 *   ensures:    On KIRA_ELR_OK, writes standard auxv entries (AT_PHDR, AT_PHENT,
 *               AT_PHNUM, AT_PAGESZ, AT_BASE, AT_FLAGS, AT_ENTRY, AT_CLKTCK,
 *               AT_SECURE, AT_RANDOM=0, AT_EXECFN=0, AT_NULL=0) into out_auxv
 *               and stores entry count in *out_count. On error, *out_count = 0.
 *   terminates: Always terminates in O(plan->count) time.
 *   effects:    Mutates out_auxv[0..auxv_cap-1] and *out_count only.
 */
int kira_elr_build_default_auxv(const kira_elr_ehdr_t *ehdr,
                                const kira_elr_plan_t *plan,
                                uint64_t interp_base,
                                bool is_secure,
                                kira_elr_auxv_t *out_auxv,
                                size_t auxv_cap,
                                size_t *out_count) {
    if (out_count == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    *out_count = 0U;

    if (ehdr == NULL || plan == NULL || out_auxv == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (auxv_cap < 12U) {
        return KIRA_ELR_ERR_BOUNDS;
    }
    if (plan->count == 0U || plan->count > KIRA_ELR_MAX_SEGMENTS) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (ehdr->e_type != KIRA_ELR_ET_EXEC && ehdr->e_type != KIRA_ELR_ET_DYN) {
        return KIRA_ELR_ERR_MALFORMED;
    }

    uint64_t at_entry = ehdr->e_entry;
    if (ehdr->e_type == KIRA_ELR_ET_DYN) {
        if (plan->pie_base > UINT64_MAX - ehdr->e_entry) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        at_entry = plan->pie_base + ehdr->e_entry;
    }

    uint64_t ph_table_bytes = (uint64_t)ehdr->e_phnum * (uint64_t)ehdr->e_phentsize;
    uint64_t at_phdr = 0ULL;
    bool phdr_found = false;
    for (size_t i = 0U; i < plan->count; ++i) {
        const kira_elr_seg_map_t *seg = &plan->segments[i];
        if (seg->copy_bytes > 0ULL &&
            ehdr->e_phoff >= seg->raw_file_offset &&
            ehdr->e_phoff - seg->raw_file_offset < seg->copy_bytes &&
            ph_table_bytes <= seg->copy_bytes - (ehdr->e_phoff - seg->raw_file_offset)) {
            uint64_t delta = ehdr->e_phoff - seg->raw_file_offset;
            if (seg->vaddr > UINT64_MAX - delta) {
                return KIRA_ELR_ERR_OVERFLOW;
            }
            at_phdr = seg->vaddr + delta;
            phdr_found = true;
            break;
        }
    }
    if (!phdr_found) {
        if (plan->pie_base > UINT64_MAX - ehdr->e_phoff) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        at_phdr = plan->pie_base + ehdr->e_phoff;
    }

    size_t idx = 0U;
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_PHDR,   at_phdr };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_PHENT,  (uint64_t)ehdr->e_phentsize };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_PHNUM,  (uint64_t)ehdr->e_phnum };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_PAGESZ, KIRA_ELR_PAGE_SIZE };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_BASE,   interp_base };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_FLAGS,  0ULL };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_ENTRY,  at_entry };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_CLKTCK, KIRA_ELR_DEFAULT_CLKTCK };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_SECURE, is_secure ? 1ULL : 0ULL };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_RANDOM, 0ULL };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_EXECFN, 0ULL };
    out_auxv[idx++] = (kira_elr_auxv_t){ KIRA_ELR_AT_NULL,   0ULL };

    *out_count = idx;
    return KIRA_ELR_OK;
}

/*
 * Populate a downward-growing initial process stack (argc, argv, envp, auxv).
 *
 * Contract:
 *   requires:   stack_buf != NULL implies stack_buf[0..stack_sz-1] is writable;
 *               argv, envp, and auxv[0..auxv_count-1] are readable when non-NULL.
 *   ensures:    On KIRA_ELR_OK, writes 16-byte-aligned SP to *out_sp and lays out
 *               strings, pointer tables, optional AT_RANDOM/AT_EXECFN payloads,
 *               and AT_NULL strictly within [stack_top_vaddr - stack_sz, stack_top_vaddr);
 *               fails closed (KIRA_ELR_ERR_NOMEM) if AT_RANDOM getrandom(2) fails;
 *               returns KIRA_ELR_ERR_* on invalid args, limits, or overflow.
 *   terminates: Always terminates in O(argc + envc + auxv_count) time.
 *   effects:    Writes stack_buf and *out_sp; invokes getrandom(2) for AT_RANDOM.
 */
int kira_elr_build_stack(uint8_t *stack_buf,
                         size_t stack_sz,
                         uint64_t stack_top_vaddr,
                         const char *const *argv,
                         const char *const *envp,
                         const kira_elr_auxv_t *auxv,
                         size_t auxv_count,
                         uint64_t *out_sp) {
    if (out_sp == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    *out_sp = 0ULL;

    if (stack_buf == NULL || stack_sz == 0U) {
        return KIRA_ELR_ERR_ARGS;
    }
    if ((uintptr_t)stack_buf > UINTPTR_MAX - (uintptr_t)stack_sz) {
        return KIRA_ELR_ERR_OVERFLOW;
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
        size_t rem = (size_t)(cursor - stack_base_vaddr);
        if (rem == 0U) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        const char *nul = (const char *)memchr(s, '\0', rem);
        if (nul == NULL) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        size_t len = (size_t)(nul - s) + 1U;
        cursor -= (uint64_t)len;
        memcpy(stack_buf + (size_t)(cursor - stack_base_vaddr), s, len);
        envp_vaddrs[i - 1U] = cursor;
    }

    /* Place argv strings top-down so memory order matches argv[0..argc-1] */
    for (size_t i = argc; i > 0U; --i) {
        const char *s = argv[i - 1U];
        size_t rem = (size_t)(cursor - stack_base_vaddr);
        if (rem == 0U) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        const char *nul = (const char *)memchr(s, '\0', rem);
        if (nul == NULL) {
            return KIRA_ELR_ERR_STACK_OVERFLOW;
        }
        size_t len = (size_t)(nul - s) + 1U;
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
        if (!fill_os_random(rand_bytes, sizeof(rand_bytes))) {
            return KIRA_ELR_ERR_NOMEM;
        }
        r0 = read_u64_le(rand_bytes);
        r1 = read_u64_le(rand_bytes + 8U);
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
        } else if (a_type == KIRA_ELR_AT_EXECFN && a_val == 0ULL && argc > 0U) {
            a_val = argv_vaddrs[0];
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
    if ((uintptr_t)phdrs > UINTPTR_MAX - (uintptr_t)(phnum * sizeof(kira_elr_phdr_t))) {
        return KIRA_ELR_ERR_OVERFLOW;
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
            if (p->p_vaddr + p->p_memsz > UINT64_MAX - KIRA_ELR_PAGE_MASK) {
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
 * (2 MiB MADV_HUGEPAGE when prefer_hugepage is true or total_span >= 2 MiB
 * across arbitrarily large multi-MiB spans).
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
    bool headers_validated = false;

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
        headers_validated = true;
        uint64_t e_phoff = read_u64_le(elf_buf + 32U);
        uint16_t e_phnum = read_u16_le(elf_buf + 56U);
        if (e_phnum == 0U) {
            return KIRA_ELR_ERR_NO_LOAD;
        }
        use_phnum = (size_t)e_phnum;
        kira_elr_phdr_t *parsed = stack_phdrs;
        if (use_phnum > KIRA_ELR_MAX_SEGMENTS) {
            size_t need = use_phnum * sizeof(kira_elr_phdr_t);
            if (!kira_huge_alloc_tier(need, kira_huge_select_tier(need), true, &tmp_phdr_buf)) {
                return KIRA_ELR_ERR_NOMEM;
            }
            if (!kira_huge_truss_buf_valid(&tmp_phdr_buf, need)) {
                kira_huge_free(&tmp_phdr_buf);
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

    int8_t anomaly_score = elr_phdr_anomaly_guard_i8(use_phdrs, use_phnum);

    kira_elr_plan_t local_plan;
    int plan_rc = kira_elr_plan_segments(use_phdrs, use_phnum, pie_base, &local_plan);
    kira_huge_free(&tmp_phdr_buf);
    if (plan_rc != KIRA_ELR_OK) {
        return plan_rc;
    }
    if (local_plan.has_wx_segment) {
        return KIRA_ELR_ERR_WX;
    }
    if (anomaly_score >= (int8_t)32) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (local_plan.total_span == 0ULL ||
        local_plan.total_span > (uint64_t)SIZE_MAX ||
        local_plan.total_span > (uint64_t)INT64_MAX) {
        return KIRA_ELR_ERR_OVERFLOW;
    }

    size_t alloc_size = (size_t)local_plan.total_span;
    kira_huge_tier_t min_tier = KIRA_HUGE_TIER_NONE;
    size_t staged_bytes = 0U;
    if (!elr_hugepage_stage_check(alloc_size, prefer_hugepage, &min_tier, &staged_bytes)) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (local_plan.min_vaddr > UINT64_MAX - (uint64_t)staged_bytes) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (elr_rss_pressure_guard_i8((uint64_t)staged_bytes,
                                  (uint64_t)INT64_MAX,
                                  local_plan.count) == (int8_t)127) {
        return KIRA_ELR_ERR_NOMEM;
    }
    alloc_size = staged_bytes;

    kira_huge_buf_t hbuf = { NULL, 0U, false };
    if (!kira_huge_alloc_tier(alloc_size, min_tier, true, &hbuf)) {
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
                                           true,
                                           headers_validated);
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
 * Enforce per-segment W^X memory protections (PROT_READ/WRITE/EXEC) on an
 * mmap-backed execution arena via mprotect().
 *
 * Contract:
 *   requires:   arena != NULL and plan != NULL are readable; arena->base != NULL.
 *   ensures:    Rejects any W|X, misaligned, overflowing, out-of-bounds, or
 *               overlapping segment with KIRA_ELR_ERR_* before applying mprotect().
 *   terminates: Always terminates in O(plan->count^2) time.
 *   effects:    Updates virtual memory page protections on arena->base when mmap-backed.
 */
int kira_elr_protect_arena(const kira_elr_arena_t *arena,
                           const kira_elr_plan_t *plan) {
    if (arena == NULL || plan == NULL || arena->base == NULL ||
        arena->arena_size == 0U || !arena->wx_enforced) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (plan->count == 0U || plan->count > KIRA_ELR_MAX_SEGMENTS) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (plan->has_wx_segment) {
        return KIRA_ELR_ERR_WX;
    }
    if ((arena->base_vaddr & KIRA_ELR_PAGE_MASK) != 0ULL) {
        return KIRA_ELR_ERR_ALIGN;
    }
    if (arena->base_vaddr > UINT64_MAX - (uint64_t)arena->arena_size ||
        arena->end_vaddr != arena->base_vaddr + (uint64_t)arena->arena_size ||
        (uintptr_t)arena->base > UINTPTR_MAX - (uintptr_t)arena->arena_size) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (arena->mapped_len > 0U) {
        if (arena->mapped_len < arena->arena_size) {
            return KIRA_ELR_ERR_BOUNDS;
        }
        if (((uint64_t)arena->arena_size & KIRA_ELR_PAGE_MASK) != 0ULL) {
            return KIRA_ELR_ERR_ALIGN;
        }
    }

    for (size_t i = 0U; i < plan->count; ++i) {
        const kira_elr_seg_map_t *seg = &plan->segments[i];
        if ((seg->prot_flags & ~(KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) != 0U) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if ((seg->prot_flags & (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) ==
            (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) {
            return KIRA_ELR_ERR_WX;
        }
        if (seg->map_size == 0ULL ||
            (seg->map_vaddr & KIRA_ELR_PAGE_MASK) != 0ULL ||
            (seg->map_size & KIRA_ELR_PAGE_MASK) != 0ULL) {
            return KIRA_ELR_ERR_ALIGN;
        }
        if (seg->map_vaddr > UINT64_MAX - seg->map_size) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        uint64_t seg_end = seg->map_vaddr + seg->map_size;
        if (seg->map_vaddr < arena->base_vaddr || seg_end > arena->end_vaddr) {
            return KIRA_ELR_ERR_BOUNDS;
        }
        if (seg->map_size > (uint64_t)SIZE_MAX) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        for (size_t j = 0U; j < i; ++j) {
            uint64_t other_start = plan->segments[j].map_vaddr;
            uint64_t other_end = other_start + plan->segments[j].map_size;
            if (seg->map_vaddr < other_end && other_start < seg_end) {
                return KIRA_ELR_ERR_OVERLAP;
            }
        }
    }

    if (elr_plan_anomaly_guard_i8(plan) != 0) {
        return KIRA_ELR_ERR_MALFORMED;
    }

#if defined(__unix__) || defined(__APPLE__)
    if (arena->mapped_len > 0U) {
        if ((((uintptr_t)arena->base) & (uintptr_t)KIRA_ELR_PAGE_MASK) != 0U) {
            return KIRA_ELR_ERR_ALIGN;
        }
        for (size_t i = 0U; i < plan->count; ++i) {
            const kira_elr_seg_map_t *seg = &plan->segments[i];
            size_t map_off = (size_t)(seg->map_vaddr - arena->base_vaddr);
            int os_prot = PROT_NONE;
            if ((seg->prot_flags & KIRA_ELR_PROT_READ) != 0U) {
                os_prot |= PROT_READ;
            }
            if ((seg->prot_flags & KIRA_ELR_PROT_WRITE) != 0U) {
                os_prot |= PROT_WRITE;
            }
            if ((seg->prot_flags & KIRA_ELR_PROT_EXEC) != 0U) {
                os_prot |= PROT_EXEC;
            }
            if (mprotect(arena->base + map_off, (size_t)seg->map_size, os_prot) != 0) {
                /* Fail closed: revoke permissions on already-protected segments */
                for (size_t j = 0U; j < i; ++j) {
                    const kira_elr_seg_map_t *prev = &plan->segments[j];
                    size_t prev_off = (size_t)(prev->map_vaddr - arena->base_vaddr);
                    (void)mprotect(arena->base + prev_off, (size_t)prev->map_size, PROT_NONE);
                }
                return KIRA_ELR_ERR_ARGS;
            }
        }
    }
#endif

    return KIRA_ELR_OK;
}

typedef struct {
    uint64_t file_offset;  /* Source PT_TLS p_offset in ELF image */
    uint64_t vaddr;        /* Source PT_TLS p_vaddr */
    uint64_t filesz;       /* Initialized TLS data size (p_filesz) */
    uint64_t memsz;        /* Total TLS template size (p_memsz >= p_filesz) */
    uint64_t align;        /* Effective power-of-two alignment (>= 1) */
    uint64_t slab_offset;  /* Aligned offset within contiguous TLS slab */
    uint64_t slab_size;    /* Overflow-safe total aligned slab size */
    uint32_t phdr_index;   /* Source program header index */
    uint8_t  present;      /* 1 iff a PT_TLS segment was found */
    uint8_t  reserved[3];  /* Explicit zero padding */
} kira_elr_tls_plan_t;

typedef struct {
    uint64_t seal_vaddr;   /* 4096-byte page-aligned start virtual address */
    uint64_t seal_size;    /* 4096-byte page-aligned span length */
    uint64_t raw_vaddr;    /* Original PT_GNU_RELRO p_vaddr */
    uint64_t raw_memsz;    /* Original PT_GNU_RELRO p_memsz */
    uint32_t phdr_index;   /* Source program header index */
    uint8_t  present;      /* 1 iff a PT_GNU_RELRO segment was found */
    uint8_t  sealed;       /* 1 iff PROT_READ seal succeeded */
    uint8_t  rolled_back;  /* 1 iff fail-closed PROT_NONE rollback ran */
    uint8_t  reserved;     /* Explicit zero padding */
} kira_elr_relro_seal_t;

_Static_assert(sizeof(kira_elr_tls_plan_t) == 64U,
               "kira_elr_tls_plan_t must be exactly 64 bytes");
_Static_assert(sizeof(kira_elr_relro_seal_t) == 40U,
               "kira_elr_relro_seal_t must be exactly 40 bytes");

/*
 * Check whether a 64-bit value is an exact power of two.
 *
 * Contract:
 *   requires:   Any 64-bit unsigned integer v.
 *   ensures:    Returns true iff v != 0 and v has exactly one bit set.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static bool elr_is_pow2_u64(uint64_t v) {
    return (v != 0ULL) && ((v & (v - 1ULL)) == 0ULL);
}

/*
 * Overflow-safe round-up of v to a power-of-two alignment boundary.
 *
 * Contract:
 *   requires:   align is a power of two; out != NULL is writable.
 *   ensures:    On KIRA_ELR_OK, *out is the smallest multiple of align >= v.
 *               Returns KIRA_ELR_ERR_ALIGN if align is not a power of two,
 *               or KIRA_ELR_ERR_OVERFLOW if rounding would wrap uint64_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out only.
 */
static int elr_align_up_u64(uint64_t v, uint64_t align, uint64_t *out) {
    if (out == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (!elr_is_pow2_u64(align)) {
        return KIRA_ELR_ERR_ALIGN;
    }
    uint64_t mask = align - 1ULL;
    if (v > UINT64_MAX - mask) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    *out = (v + mask) & ~mask;
    return KIRA_ELR_OK;
}

/*
 * Plan a static, contiguous PT_TLS slab from program headers with power-of-two
 * alignment and overflow-safe slab sizing.
 *
 * Contract:
 *   requires:   out_plan != NULL is writable;
 *               phdrs == NULL || phdrs[0..phnum-1] is readable.
 *   ensures:    On KIRA_ELR_OK: if a single valid PT_TLS exists, out_plan->present == 1
 *               with power-of-two align, filesz <= memsz, and non-overflowing
 *               slab_offset / slab_size; if absent, *out_plan is zeroed (present == 0).
 *               On error, *out_plan is zeroed.
 *   terminates: Always terminates in O(phnum) time.
 *   effects:    Mutates *out_plan only; no dynamic allocation or I/O.
 */
int kira_elr_plan_tls(const kira_elr_phdr_t *phdrs,
                      size_t phnum,
                      uint64_t base_offset,
                      kira_elr_tls_plan_t *out_plan) {
    if (out_plan == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    memset(out_plan, 0, sizeof(*out_plan));

    if (phdrs == NULL || phnum == 0U) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (phnum > KIRA_ELR_MAX_PHNUM) {
        return KIRA_ELR_ERR_TOO_MANY;
    }
    if (phnum > (SIZE_MAX / sizeof(kira_elr_phdr_t)) ||
        (uintptr_t)phdrs > UINTPTR_MAX - (uintptr_t)(phnum * sizeof(kira_elr_phdr_t))) {
        return KIRA_ELR_ERR_OVERFLOW;
    }

    bool seen_tls = false;
    for (size_t i = 0U; i < phnum; ++i) {
        const kira_elr_phdr_t *ph = &phdrs[i];
        if (ph->p_type != KIRA_ELR_PT_TLS) {
            continue;
        }
        if (seen_tls) {
            memset(out_plan, 0, sizeof(*out_plan));
            return KIRA_ELR_ERR_MALFORMED;
        }
        seen_tls = true;

        if (ph->p_filesz > ph->p_memsz) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (ph->p_offset > UINT64_MAX - ph->p_filesz ||
            ph->p_vaddr > UINT64_MAX - ph->p_memsz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }

        uint64_t eff_align = (ph->p_align == 0ULL) ? 1ULL : ph->p_align;
        if (!elr_is_pow2_u64(eff_align)) {
            return KIRA_ELR_ERR_ALIGN;
        }

        uint64_t slab_offset = 0ULL;
        int rc = elr_align_up_u64(base_offset, eff_align, &slab_offset);
        if (rc != KIRA_ELR_OK) {
            return rc;
        }

        uint64_t aligned_memsz = 0ULL;
        rc = elr_align_up_u64(ph->p_memsz, eff_align, &aligned_memsz);
        if (rc != KIRA_ELR_OK) {
            return rc;
        }

        if (slab_offset > UINT64_MAX - aligned_memsz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }

        out_plan->file_offset = ph->p_offset;
        out_plan->vaddr       = ph->p_vaddr;
        out_plan->filesz      = ph->p_filesz;
        out_plan->memsz       = ph->p_memsz;
        out_plan->align       = eff_align;
        out_plan->slab_offset = slab_offset;
        out_plan->slab_size   = slab_offset + aligned_memsz;
        out_plan->phdr_index  = (uint32_t)i;
        out_plan->present     = 1U;
    }

    return KIRA_ELR_OK;
}

/*
 * Materialize a validated PT_TLS plan into a single contiguous caller-provided
 * slab buffer: copies filesz bytes from elf_buf and zeroes (memsz - filesz) bytes.
 *
 * Contract:
 *   requires:   tls_plan != NULL is readable;
 *               elf_buf == NULL || elf_buf[0..elf_sz-1] is readable;
 *               slab_buf == NULL || slab_buf[0..slab_sz-1] is writable.
 *   ensures:    No-op returning KIRA_ELR_OK when tls_plan->present == 0.
 *               Otherwise validates alignment, overflow, and bounds before
 *               copying filesz bytes and zeroing (memsz - filesz) BSS bytes
 *               inside slab_buf[slab_offset .. slab_offset + memsz - 1].
 *   terminates: Always terminates in O(memsz) time.
 *   effects:    Mutates slab_buf[slab_offset .. slab_offset + memsz - 1] only.
 */
int kira_elr_materialize_tls(const kira_elr_tls_plan_t *tls_plan,
                             const uint8_t *elf_buf,
                             size_t elf_sz,
                             uint8_t *slab_buf,
                             size_t slab_sz) {
    if (tls_plan == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (tls_plan->present == 0U) {
        return KIRA_ELR_OK;
    }
    if (slab_buf == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (!elr_is_pow2_u64(tls_plan->align)) {
        return KIRA_ELR_ERR_ALIGN;
    }
    if ((tls_plan->slab_offset & (tls_plan->align - 1ULL)) != 0ULL) {
        return KIRA_ELR_ERR_ALIGN;
    }
    if (tls_plan->filesz > tls_plan->memsz) {
        return KIRA_ELR_ERR_MALFORMED;
    }
    if (tls_plan->slab_offset > UINT64_MAX - tls_plan->memsz) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (tls_plan->slab_offset + tls_plan->memsz > tls_plan->slab_size) {
        return KIRA_ELR_ERR_BOUNDS;
    }
    if (tls_plan->slab_size > (uint64_t)slab_sz) {
        return KIRA_ELR_ERR_BOUNDS;
    }
    if ((uintptr_t)slab_buf > UINTPTR_MAX - (uintptr_t)slab_sz) {
        return KIRA_ELR_ERR_OVERFLOW;
    }

    if (tls_plan->filesz > 0ULL) {
        if (elf_buf == NULL) {
            return KIRA_ELR_ERR_ARGS;
        }
        if ((uintptr_t)elf_buf > UINTPTR_MAX - (uintptr_t)elf_sz ||
            tls_plan->file_offset > UINT64_MAX - tls_plan->filesz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if (tls_plan->file_offset > (uint64_t)elf_sz ||
            tls_plan->filesz > (uint64_t)elf_sz - tls_plan->file_offset) {
            return KIRA_ELR_ERR_BOUNDS;
        }
        memmove(slab_buf + (size_t)tls_plan->slab_offset,
                elf_buf + (size_t)tls_plan->file_offset,
                (size_t)tls_plan->filesz);
    }

    uint64_t bss_len = tls_plan->memsz - tls_plan->filesz;
    if (bss_len > 0ULL) {
        memset(slab_buf + (size_t)(tls_plan->slab_offset + tls_plan->filesz),
               0,
               (size_t)bss_len);
    }

    return KIRA_ELR_OK;
}

/*
 * Plan a strict page-aligned PT_GNU_RELRO PROT_READ seal range verified to
 * lie within a non-executable mapped segment of plan.
 *
 * Contract:
 *   requires:   out_seal != NULL is writable;
 *               phdrs == NULL || phdrs[0..phnum-1] is readable;
 *               plan == NULL || plan is readable.
 *   ensures:    On KIRA_ELR_OK: if a single valid, page-aligned PT_GNU_RELRO
 *               exists inside a non-executable PT_LOAD segment, out_seal->present == 1
 *               with page-aligned seal_vaddr and seal_size; if absent, *out_seal
 *               is zeroed (present == 0). On error, *out_seal is zeroed.
 *   terminates: Always terminates in O(phnum + plan->count) time.
 *   effects:    Mutates *out_seal only; no memory protection syscalls or I/O.
 */
int kira_elr_plan_relro_seal(const kira_elr_phdr_t *phdrs,
                             size_t phnum,
                             uint64_t pie_base,
                             const kira_elr_plan_t *plan,
                             kira_elr_relro_seal_t *out_seal) {
    if (out_seal == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    memset(out_seal, 0, sizeof(*out_seal));

    if (phdrs == NULL || phnum == 0U || plan == NULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (phnum > KIRA_ELR_MAX_PHNUM) {
        return KIRA_ELR_ERR_TOO_MANY;
    }
    if (phnum > (SIZE_MAX / sizeof(kira_elr_phdr_t)) ||
        (uintptr_t)phdrs > UINTPTR_MAX - (uintptr_t)(phnum * sizeof(kira_elr_phdr_t))) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (plan->count == 0U || plan->count > KIRA_ELR_MAX_SEGMENTS) {
        return KIRA_ELR_ERR_ARGS;
    }

    bool seen_relro = false;
    for (size_t i = 0U; i < phnum; ++i) {
        const kira_elr_phdr_t *ph = &phdrs[i];
        if (ph->p_type != KIRA_ELR_PT_GNU_RELRO) {
            continue;
        }
        if (seen_relro) {
            memset(out_seal, 0, sizeof(*out_seal));
            return KIRA_ELR_ERR_MALFORMED;
        }
        seen_relro = true;

        if ((ph->p_flags & (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) ==
            (KIRA_ELR_PF_W | KIRA_ELR_PF_X)) {
            return KIRA_ELR_ERR_WX;
        }
        if ((ph->p_flags & KIRA_ELR_PF_X) != 0U) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (ph->p_memsz == 0ULL || ph->p_filesz > ph->p_memsz) {
            return KIRA_ELR_ERR_MALFORMED;
        }
        if (ph->p_vaddr > UINT64_MAX - pie_base) {
            return KIRA_ELR_ERR_OVERFLOW;
        }

        uint64_t raw_vaddr = pie_base + ph->p_vaddr;
        if (raw_vaddr > UINT64_MAX - ph->p_memsz) {
            return KIRA_ELR_ERR_OVERFLOW;
        }
        if ((raw_vaddr & KIRA_ELR_PAGE_MASK) != 0ULL ||
            (ph->p_memsz & KIRA_ELR_PAGE_MASK) != 0ULL) {
            return KIRA_ELR_ERR_ALIGN;
        }

        uint64_t seal_end = raw_vaddr + ph->p_memsz;
        bool covered = false;
        for (size_t j = 0U; j < plan->count; ++j) {
            const kira_elr_seg_map_t *seg = &plan->segments[j];
            if ((seg->prot_flags & KIRA_ELR_PROT_EXEC) != 0U) {
                continue;
            }
            if (seg->map_vaddr > UINT64_MAX - seg->map_size) {
                continue;
            }
            if (raw_vaddr >= seg->map_vaddr &&
                seal_end <= seg->map_vaddr + seg->map_size) {
                covered = true;
                break;
            }
        }
        if (!covered) {
            return KIRA_ELR_ERR_BOUNDS;
        }

        out_seal->seal_vaddr  = raw_vaddr;
        out_seal->seal_size   = ph->p_memsz;
        out_seal->raw_vaddr   = ph->p_vaddr;
        out_seal->raw_memsz   = ph->p_memsz;
        out_seal->phdr_index  = (uint32_t)i;
        out_seal->present     = 1U;
        out_seal->sealed      = 0U;
        out_seal->rolled_back = 0U;
    }

    return KIRA_ELR_OK;
}

/*
 * Apply a page-aligned PT_GNU_RELRO PROT_READ seal with fail-closed PROT_NONE
 * rollback when the protection transition fails.
 *
 * Contract:
 *   requires:   arena != NULL is readable; seal != NULL is writable.
 *   ensures:    No-op returning KIRA_ELR_OK when seal->present == 0.
 *               Validates alignment, overflow, and arena bounds prior to mprotect().
 *               On KIRA_ELR_OK, sets seal->sealed = 1 and seal->rolled_back = 0.
 *               On seal failure (or force_fail), attempts PROT_NONE rollback,
 *               sets seal->sealed = 0 and seal->rolled_back = 1, and returns error.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Updates virtual page protections on arena->base when mmap-backed
 *               and mutates seal->sealed / seal->rolled_back.
 */
static int elr_seal_relro_impl(const kira_elr_arena_t *arena,
                               kira_elr_relro_seal_t *seal,
                               bool force_fail) {
    if (arena == NULL || seal == NULL || arena->base == NULL ||
        arena->arena_size == 0U || !arena->wx_enforced) {
        return KIRA_ELR_ERR_ARGS;
    }
    if (seal->present == 0U) {
        return KIRA_ELR_OK;
    }
    if (seal->seal_size == 0ULL ||
        (seal->seal_vaddr & KIRA_ELR_PAGE_MASK) != 0ULL ||
        (seal->seal_size & KIRA_ELR_PAGE_MASK) != 0ULL) {
        return KIRA_ELR_ERR_ALIGN;
    }
    if (seal->seal_vaddr > UINT64_MAX - seal->seal_size ||
        seal->seal_size > (uint64_t)SIZE_MAX ||
        arena->base_vaddr > UINT64_MAX - (uint64_t)arena->arena_size ||
        arena->end_vaddr != arena->base_vaddr + (uint64_t)arena->arena_size ||
        (uintptr_t)arena->base > UINTPTR_MAX - (uintptr_t)arena->arena_size) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    if (seal->seal_vaddr < arena->base_vaddr ||
        (seal->seal_vaddr + seal->seal_size) > arena->end_vaddr) {
        return KIRA_ELR_ERR_BOUNDS;
    }

#if defined(__unix__) || defined(__APPLE__)
    if (arena->mapped_len > 0U) {
        if (arena->mapped_len < arena->arena_size) {
            return KIRA_ELR_ERR_BOUNDS;
        }
        if ((((uintptr_t)arena->base) & (uintptr_t)KIRA_ELR_PAGE_MASK) != 0U) {
            return KIRA_ELR_ERR_ALIGN;
        }
        size_t map_off = (size_t)(seal->seal_vaddr - arena->base_vaddr);
        if (force_fail ||
            mprotect(arena->base + map_off, (size_t)seal->seal_size, PROT_READ) != 0) {
            (void)mprotect(arena->base + map_off, (size_t)seal->seal_size, PROT_NONE);
            seal->sealed = 0U;
            seal->rolled_back = 1U;
            return KIRA_ELR_ERR_ARGS;
        }
    } else if (force_fail) {
        seal->sealed = 0U;
        seal->rolled_back = 1U;
        return KIRA_ELR_ERR_ARGS;
    }
#else
    if (force_fail) {
        seal->sealed = 0U;
        seal->rolled_back = 1U;
        return KIRA_ELR_ERR_ARGS;
    }
#endif

    seal->sealed = 1U;
    seal->rolled_back = 0U;
    return KIRA_ELR_OK;
}

/*
 * Seal a planned page-aligned PT_GNU_RELRO region to strict PROT_READ inside
 * an execution arena, rolling back to PROT_NONE on failure.
 *
 * Contract:
 *   requires:   arena != NULL is readable; seal != NULL is writable.
 *   ensures:    Delegates to elr_seal_relro_impl with force_fail = false.
 *               On KIRA_ELR_OK, seal->sealed == 1 and region is PROT_READ
 *               (when mmap-backed). On failure, rolls back to PROT_NONE.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Updates virtual page protections on arena->base when mmap-backed
 *               and mutates seal->sealed / seal->rolled_back.
 */
int kira_elr_seal_relro(const kira_elr_arena_t *arena,
                        kira_elr_relro_seal_t *seal) {
    return elr_seal_relro_impl(arena, seal, false);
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
 * Non-mutating AVL Virtual Address Descriptor (VAD) tree for ELF segment mapping.
 * Replaces splay-tree lookup mutation and fixed 64 KiB granularity with strict
 * AVL balance and selectable 16 KiB or 2 MiB alignment.
 */
#define KIRA_VAD_ALIGN_16K (16ULL * 1024ULL)
#define KIRA_VAD_ALIGN_2M  ((uint64_t)KIRA_HUGEPAGE_SIZE)

_Static_assert(KIRA_VAD_ALIGN_16K == 16384ULL &&
               KIRA_VAD_ALIGN_2M == 2097152ULL,
               "VAD alignment tiers must be 16 KiB and 2 MiB");

typedef struct KiraVadNode {
    uint64_t start;
    uint64_t end;
    uint32_t prot;
    uint32_t height;
    struct KiraVadNode *left;
    struct KiraVadNode *right;
} KiraVadNode;

typedef struct KiraElfCtx {
    KiraVadNode *vad_root;
    uint64_t     node_count;
} KiraElfCtx;

/*
 * Return the cached subtree height of an AVL VAD node.
 *
 * Contract:
 *   requires:   n == NULL || n points to a valid KiraVadNode.
 *   ensures:    Returns n->height when n != NULL, else 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static uint32_t vad_height(const KiraVadNode *n) {
    return (n != NULL) ? n->height : 0U;
}

/*
 * Recompute an AVL VAD node's cached height from its children.
 *
 * Contract:
 *   requires:   n == NULL || n points to a writable KiraVadNode.
 *   ensures:    When n != NULL, sets n->height = max(height(left), height(right)) + 1;
 *               no-op when n == NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates n->height only.
 */
static void vad_update_height(KiraVadNode *n) {
    if (n == NULL) {
        return;
    }
    uint32_t hl = vad_height(n->left);
    uint32_t hr = vad_height(n->right);
    n->height = ((hl > hr) ? hl : hr) + 1U;
}

/*
 * Compute the AVL balance factor (left height minus right height).
 *
 * Contract:
 *   requires:   n == NULL || n points to a valid KiraVadNode.
 *   ensures:    Returns height(left) - height(right) when n != NULL, else 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static int vad_balance_factor(const KiraVadNode *n) {
    if (n == NULL) {
        return 0;
    }
    return (int)vad_height(n->left) - (int)vad_height(n->right);
}

/*
 * Perform an AVL right rotation around y.
 *
 * Contract:
 *   requires:   y == NULL || (y and y->left point to valid writable KiraVadNodes).
 *   ensures:    Returns the rotated subtree root with updated heights; returns y
 *               unchanged if y == NULL || y->left == NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Rewires child pointers and updates heights of y and its left child.
 */
static KiraVadNode *vad_rotate_right(KiraVadNode *y) {
    if (y == NULL || y->left == NULL) {
        return y;
    }
    KiraVadNode *x = y->left;
    KiraVadNode *t2 = x->right;
    x->right = y;
    y->left = t2;
    vad_update_height(y);
    vad_update_height(x);
    return x;
}

/*
 * Perform an AVL left rotation around x.
 *
 * Contract:
 *   requires:   x == NULL || (x and x->right point to valid writable KiraVadNodes).
 *   ensures:    Returns the rotated subtree root with updated heights; returns x
 *               unchanged if x == NULL || x->right == NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Rewires child pointers and updates heights of x and its right child.
 */
static KiraVadNode *vad_rotate_left(KiraVadNode *x) {
    if (x == NULL || x->right == NULL) {
        return x;
    }
    KiraVadNode *y = x->right;
    KiraVadNode *t2 = y->left;
    y->left = x;
    x->right = t2;
    vad_update_height(x);
    vad_update_height(y);
    return y;
}

/*
 * Non-mutating O(log n) overlap probe against [start, end).
 *
 * Contract:
 *   requires:   start < end; root may be NULL or a valid BST of disjoint VADs.
 *   ensures:    Returns true iff some node satisfies start < node->end &&
 *               node->start < end; never mutates the tree.
 *   terminates: Always terminates in O(height) = O(log n) time.
 *   effects:    Pure read-only traversal.
 */
static bool vad_has_overlap(const KiraVadNode *root, uint64_t start, uint64_t end) {
    const KiraVadNode *cur = root;
    while (cur != NULL) {
        if (start < cur->end && cur->start < end) {
            return true;
        }
        if (end <= cur->start) {
            cur = cur->left;
        } else {
            cur = cur->right;
        }
    }
    return false;
}

/*
 * Non-mutating O(log n) point lookup for a virtual address.
 *
 * Contract:
 *   requires:   ctx may be NULL or hold a valid BST of disjoint VADs.
 *   ensures:    Returns the unique node with start <= addr < end, or NULL.
 *   terminates: Always terminates in O(height) = O(log n) time.
 *   effects:    Pure read-only traversal.
 */
static const KiraVadNode *kira_elf_vad_find(const KiraElfCtx *ctx, uint64_t addr) {
    if (ctx == NULL) {
        return NULL;
    }
    const KiraVadNode *cur = ctx->vad_root;
    while (cur != NULL) {
        if (addr < cur->start) {
            cur = cur->left;
        } else if (addr >= cur->end) {
            cur = cur->right;
        } else {
            return cur;
        }
    }
    return NULL;
}

/*
 * Insert a disjoint KiraVadNode into an AVL subtree and rebalance.
 *
 * Contract:
 *   requires:   node == NULL || valid AVL subtree; fresh != NULL with disjoint
 *               [fresh->start, fresh->end) range and height == 1.
 *   ensures:    Returns the rebalanced AVL subtree root containing fresh;
 *               returns node unchanged if fresh == NULL.
 *   terminates: Always terminates in O(height) = O(log n) time.
 *   effects:    Mutates subtree child pointers and cached node heights.
 */
static KiraVadNode *vad_insert_avl(KiraVadNode *node, KiraVadNode *fresh) {
    if (fresh == NULL) {
        return node;
    }
    if (node == NULL) {
        return fresh;
    }
    if (fresh->start < node->start) {
        node->left = vad_insert_avl(node->left, fresh);
    } else {
        node->right = vad_insert_avl(node->right, fresh);
    }
    vad_update_height(node);

    int bf = vad_balance_factor(node);
    if (bf > 1) {
        if (fresh->start < node->left->start) {
            return vad_rotate_right(node);
        }
        node->left = vad_rotate_left(node->left);
        return vad_rotate_right(node);
    }
    if (bf < -1) {
        if (fresh->start > node->right->start) {
            return vad_rotate_left(node);
        }
        node->right = vad_rotate_right(node->right);
        return vad_rotate_left(node);
    }
    return node;
}

/*
 * Recursively free all nodes in a KiraVadNode subtree.
 *
 * Contract:
 *   requires:   node == NULL || heap-allocated tree of unique KiraVadNodes.
 *   ensures:    Every node in the subtree is freed; no-op when node == NULL.
 *   terminates: Always terminates in O(n) time (tree is finite and acyclic).
 *   effects:    Calls free() on each node in post-order.
 */
static void vad_free_nodes(KiraVadNode *node) {
    if (node == NULL) {
        return;
    }
    vad_free_nodes(node->left);
    vad_free_nodes(node->right);
    free(node);
}

/*
 * Release all VAD nodes owned by ctx and reset the context to empty.
 *
 * Contract:
 *   requires:   ctx == NULL || ctx points to a writable initialized KiraElfCtx.
 *   ensures:    When ctx != NULL, frees all nodes and sets vad_root = NULL and
 *               node_count = 0; no-op when ctx == NULL.
 *   terminates: Always terminates in O(node_count) time.
 *   effects:    Frees heap-allocated VAD nodes and zeroes ctx fields.
 */
static void kira_elf_vad_free(KiraElfCtx *ctx) {
    if (ctx == NULL) {
        return;
    }
    vad_free_nodes(ctx->vad_root);
    ctx->vad_root = NULL;
    ctx->node_count = 0ULL;
}

/*
 * Map a virtual address segment into the context's strict AVL VAD tree.
 *
 * Contract:
 *   requires:   ctx != NULL; seg_sz > 0; align is KIRA_VAD_ALIGN_16K or
 *               KIRA_VAD_ALIGN_2M; prot uses only KIRA_ELR_PROT_{READ,WRITE,EXEC}
 *               and does not set both WRITE and EXEC.
 *   ensures:    Computes aligned [start, end) without uint64_t overflow (no
 *               artificial 4 MiB ceiling), rejects overlap via non-mutating
 *               search, inserts a balanced AVL node, and increments node_count.
 *               On any error, the tree is left unmodified.
 *   terminates: Always terminates in O(log n) time.
 *   effects:    Allocates one KiraVadNode on success and updates ctx->vad_root.
 */
int kira_elf_vad_map_segment(KiraElfCtx *ctx, uint64_t vaddr, uint64_t seg_sz,
                             uint32_t prot, uint64_t align) {
    const uint32_t valid_prot =
        KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC;

    if (ctx == NULL || seg_sz == 0ULL) {
        return KIRA_ELR_ERR_ARGS;
    }
    if ((prot & ~valid_prot) != 0U) {
        return KIRA_ELR_ERR_ARGS;
    }
    if ((prot & (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) ==
        (KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC)) {
        return KIRA_ELR_ERR_WX;
    }
    if (align != KIRA_VAD_ALIGN_16K && align != KIRA_VAD_ALIGN_2M) {
        return KIRA_ELR_ERR_ALIGN;
    }

    uint64_t mask = align - 1ULL;
    uint64_t start = vaddr & ~mask;
    if (vaddr > UINT64_MAX - seg_sz) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    uint64_t raw_end = vaddr + seg_sz;
    if (raw_end > UINT64_MAX - mask) {
        return KIRA_ELR_ERR_OVERFLOW;
    }
    uint64_t end = (raw_end + mask) & ~mask;
    if (end <= start) {
        return KIRA_ELR_ERR_OVERFLOW;
    }

    if (vad_has_overlap(ctx->vad_root, start, end)) {
        return KIRA_ELR_ERR_OVERLAP;
    }

    KiraVadNode *fresh = (KiraVadNode *)calloc(1U, sizeof(*fresh));
    if (fresh == NULL) {
        return KIRA_ELR_ERR_NOMEM;
    }
    fresh->start = start;
    fresh->end = end;
    fresh->prot = prot;
    fresh->height = 1U;

    ctx->vad_root = vad_insert_avl(ctx->vad_root, fresh);
    ctx->node_count += 1ULL;
    return KIRA_ELR_OK;
}


/*
 * Populate a minimal little-endian ELF64 header and phdr table for selftests.
 *
 * Contract:
 *   requires:   buf != NULL and buf[0..KIRA_ELR_ELF64_EHDR_SIZE + phnum * 56 - 1]
 *               is writable; phdrs != NULL and phdrs[0..phnum-1] is readable.
 *   ensures:    Writes a valid ELF64/LSB header at buf[0..63] and phnum
 *               little-endian Elf64_Phdr entries starting at offset 64; no-op on NULL.
 *   terminates: Always terminates in O(phnum) time.
 *   effects:    Mutates buf only.
 */
static void selftest_write_elf64_image(uint8_t *buf,
                                       const kira_elr_phdr_t *phdrs,
                                       uint16_t phnum) {
    if (buf == NULL || (phnum > 0U && phdrs == NULL)) {
        return;
    }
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
 * Run self-tests covering Ehdr parsing, W^X, PT_GNU_STACK, PT_INTERP extraction,
 * ASLR/PIE base calculation, auxv/AT_RANDOM/AT_EXECFN stack-build, mprotect,
 * and 2 MiB MADV_HUGEPAGE execution-arena mapping (6 MiB+ multi-MiB span).
 *
 * Contract:
 *   requires:   None.
 *   ensures:    Returns 0 iff all ELF64 loader, ASLR, auxv/stack, W^X, PT_INTERP,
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

    /* Real ELF64 image + Ehdr + PT_INTERP + ASLR + 2 MiB MADV_HUGEPAGE arena test */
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
    write_u64_le(elf_img + 24U, 0x280ULL); /* e_entry inside PT_LOAD */
    memcpy(elf_img + 0x200U, interp_ok, sizeof(interp_ok));
    elf_img[0x280U] = 0xC3U; /* ret */

    kira_elr_ehdr_t ehdr;
    if (kira_elr_parse_ehdr(elf_img, sizeof(elf_img), &ehdr) != KIRA_ELR_OK) {
        return -25;
    }
    if (ehdr.e_type != KIRA_ELR_ET_DYN || ehdr.e_entry != 0x280ULL || ehdr.e_phnum != 3U) {
        return -26;
    }

    char interp_buf[128];
    bool has_interp = false;
    if (kira_elr_extract_interp(elf_img, sizeof(elf_img), interp_buf,
                                sizeof(interp_buf), &has_interp) != KIRA_ELR_OK ||
        !has_interp || strcmp(interp_buf, interp_ok) != 0) {
        return -27;
    }

    uint64_t exec_base = 123ULL;
    uint64_t pie_base = 0ULL;
    if (kira_elr_compute_pie_base(KIRA_ELR_ET_EXEC, 0x10000ULL, KIRA_ELR_PAGE_SIZE,
                                  0ULL, 0ULL, true, &exec_base) != KIRA_ELR_OK ||
        exec_base != 0ULL) {
        return -28;
    }
    if (kira_elr_compute_pie_base(KIRA_ELR_ET_DYN, 0x601000ULL, KIRA_HUGEPAGE_SIZE,
                                  0ULL, 0ULL, true, &pie_base) != KIRA_ELR_OK ||
        pie_base < KIRA_ELR_ASLR_MIN_DEFAULT ||
        (pie_base & (KIRA_HUGEPAGE_SIZE - 1ULL)) != 0ULL ||
        pie_base + 0x601000ULL > KIRA_ELR_ASLR_MAX_DEFAULT) {
        return -29;
    }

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
    if (kira_elr_protect_arena(&arena, &plan) != KIRA_ELR_OK) {
        kira_elr_unmap_arena(&arena);
        return -30;
    }
    kira_elr_unmap_arena(&arena);
    if (arena.base != NULL || arena.arena_size != 0U) {
        return -13;
    }

    /* Verify multi-MiB span (6 MiB+) maps cleanly via hugepage arena */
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

    /* Default auxv + AT_RANDOM + AT_EXECFN + 16-byte aligned stack-build selftest */
    uint8_t stack_buf[4096];
    const char *argv_test[] = { "/bin/kira", "--verify", NULL };
    const char *envp_test[] = { "KIRA=1", NULL };
    kira_elr_auxv_t auxv_def[16];
    size_t auxv_def_cnt = 0U;
    if (kira_elr_build_default_auxv(&ehdr, &plan, 0x7F000000ULL, false,
                                    auxv_def, 16U, &auxv_def_cnt) != KIRA_ELR_OK ||
        auxv_def_cnt != 12U) {
        return -31;
    }
    uint64_t sp = 0ULL;
    const uint64_t stack_top = 0x7FFFFFFFE000ULL;
    if (kira_elr_build_stack(stack_buf, sizeof(stack_buf), stack_top,
                             argv_test, envp_test, auxv_def, auxv_def_cnt, &sp) != KIRA_ELR_OK) {
        return -19;
    }
    if ((sp & (KIRA_ELR_STACK_ALIGN - 1ULL)) != 0ULL) {
        return -20;
    }
    size_t sp_off = (size_t)(sp - (stack_top - sizeof(stack_buf)));
    if (read_u64_le(stack_buf + sp_off) != 2ULL) {
        return -21;
    }
    /* Verify AT_RANDOM (index 9 in auxv_def) and AT_EXECFN (index 10 in auxv_def) */
    size_t rand_entry_off = sp_off + (1U + 2U + 1U + 1U + 1U + 9U * 2U) * 8U;
    if (read_u64_le(stack_buf + rand_entry_off) != KIRA_ELR_AT_RANDOM) {
        return -22;
    }
    uint64_t rand_vaddr = read_u64_le(stack_buf + rand_entry_off + 8U);
    if (rand_vaddr < (stack_top - sizeof(stack_buf)) ||
        rand_vaddr + KIRA_ELR_RANDOM_SIZE > stack_top) {
        return -23;
    }
    size_t execfn_entry_off = sp_off + (1U + 2U + 1U + 1U + 1U + 10U * 2U) * 8U;
    if (read_u64_le(stack_buf + execfn_entry_off) != KIRA_ELR_AT_EXECFN ||
        read_u64_le(stack_buf + execfn_entry_off + 8U) == 0ULL) {
        return -32;
    }

    /* 0-float INT8 anomaly guard selftest */
    if (elr_phdr_anomaly_guard_i8(valid, 3U) != 0 ||
        elr_phdr_anomaly_guard_i8(&wx_bad, 1U) < 64 ||
        elr_phdr_anomaly_guard_i8(xstack_bad, 2U) < 48 ||
        elr_phdr_anomaly_guard_i8(NULL, 1U) != (int8_t)127) {
        return -24;
    }

    /* Negative/regression checks: phoff overflow/bounds */
    uint8_t bad_ehdr_buf[128];
    memcpy(bad_ehdr_buf, elf_img, sizeof(bad_ehdr_buf));
    write_u64_le(bad_ehdr_buf + 32U, UINT64_MAX - 16ULL);
    if (kira_elr_parse_ehdr(bad_ehdr_buf, sizeof(bad_ehdr_buf), &ehdr) != KIRA_ELR_ERR_OVERFLOW) {
        return -33;
    }
    write_u64_le(bad_ehdr_buf + 32U, sizeof(bad_ehdr_buf));
    if (kira_elr_parse_ehdr(bad_ehdr_buf, sizeof(bad_ehdr_buf), &ehdr) != KIRA_ELR_ERR_BOUNDS) {
        return -33;
    }

    /* Negative/regression checks: p_offset + p_filesz overflow, p_vaddr + p_memsz overflow, overlap */
    const kira_elr_phdr_t off_ovf_phdr = {
        KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R, UINT64_MAX - 0x100ULL, 0x1000ULL, 0x1000ULL, 0x200ULL, 0x1000ULL, 0x1000ULL
    };
    const kira_elr_phdr_t overlap_phdrs[2] = {
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x1000ULL, 0x401000ULL, 0ULL, 0x1000ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0x2800ULL, 0x401800ULL, 0ULL, 0x800ULL,  0x1000ULL, 0x1000ULL }
    };
    if (kira_elr_plan_segments(&off_ovf_phdr, 1U, 0ULL, &plan) != KIRA_ELR_ERR_OVERFLOW ||
        kira_elr_plan_segments(&ovf_bad, 1U, 0ULL, &plan) != KIRA_ELR_ERR_OVERFLOW ||
        kira_elr_plan_segments(overlap_phdrs, 2U, 0ULL, &plan) != KIRA_ELR_ERR_OVERLAP) {
        return -34;
    }

    /* Negative/regression checks: exec PT_GNU_STACK in arena mapper & invalid e_type in auxv */
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), xstack_bad, 2U,
                               0ULL, false, &arena, NULL) != KIRA_ELR_ERR_EXEC_STACK) {
        return -35;
    }
    kira_elr_ehdr_t bad_etype_ehdr;
    memset(&bad_etype_ehdr, 0, sizeof(bad_etype_ehdr));
    bad_etype_ehdr.e_type = KIRA_ELR_ET_NONE;
    if (kira_elr_plan_segments(valid, 3U, 0ULL, &plan) != KIRA_ELR_OK ||
        kira_elr_build_default_auxv(&bad_etype_ehdr, &plan, 0ULL, false,
                                    auxv_def, 16U, &auxv_def_cnt) != KIRA_ELR_ERR_MALFORMED) {
        return -35;
    }

    /* Negative/regression checks: forged prot_flags and mapped_len in protect_arena */
    kira_elr_arena_t forged_arena;
    memset(&forged_arena, 0, sizeof(forged_arena));
    forged_arena.base = stack_buf;
    forged_arena.arena_size = sizeof(stack_buf);
    forged_arena.mapped_len = sizeof(stack_buf);
    forged_arena.base_vaddr = plan.min_vaddr;
    forged_arena.end_vaddr = plan.min_vaddr + (uint64_t)sizeof(stack_buf);
    forged_arena.wx_enforced = true;

    kira_elr_plan_t forged_plan = plan;
    forged_plan.segments[0].prot_flags |= 0x80U;
    if (kira_elr_protect_arena(&forged_arena, &forged_plan) != KIRA_ELR_ERR_MALFORMED) {
        return -36;
    }
    forged_arena.mapped_len = sizeof(stack_buf) - 1U;
    if (kira_elr_protect_arena(&forged_arena, &plan) != KIRA_ELR_ERR_BOUNDS) {
        return -36;
    }
    forged_arena.mapped_len = sizeof(stack_buf);
    forged_arena.base_vaddr = plan.min_vaddr + 16ULL;
    forged_arena.end_vaddr = forged_arena.base_vaddr + (uint64_t)sizeof(stack_buf);
    if (kira_elr_protect_arena(&forged_arena, &plan) != KIRA_ELR_ERR_ALIGN) {
        return -37;
    }

    /* Negative/regression checks: section header overlapping Ehdr & unaligned arena_size */
    memcpy(bad_ehdr_buf, elf_img, sizeof(bad_ehdr_buf));
    bad_ehdr_buf[56] = 0U;                   /* e_phnum = 0 so phdr bounds pass */
    bad_ehdr_buf[57] = 0U;
    write_u64_le(bad_ehdr_buf + 40U, 32ULL); /* e_shoff inside 64-byte Ehdr */
    bad_ehdr_buf[58] = 64U;                  /* e_shentsize = 64 */
    bad_ehdr_buf[60] = 1U;                   /* e_shnum = 1 */
    if (kira_elr_parse_ehdr(bad_ehdr_buf, sizeof(bad_ehdr_buf), &ehdr) != KIRA_ELR_ERR_MALFORMED) {
        return -38;
    }
    forged_arena.base_vaddr = plan.min_vaddr;
    forged_arena.arena_size = sizeof(stack_buf) - 16U;
    forged_arena.end_vaddr = forged_arena.base_vaddr + (uint64_t)forged_arena.arena_size;
    if (kira_elr_protect_arena(&forged_arena, &plan) != KIRA_ELR_ERR_ALIGN) {
        return -39;
    }

    /* Duplicate PT_GNU_STACK, duplicate PT_PHDR, and duplicate PT_INTERP checks */
    const kira_elr_phdr_t dup_stack_phdrs[3] = {
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x0ULL, 0x0ULL, 0x0ULL,
          0x300ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_GNU_STACK, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0ULL, 0ULL, 0ULL,
          0ULL, 0ULL, 16ULL },
        { KIRA_ELR_PT_GNU_STACK, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0ULL, 0ULL, 0ULL,
          0ULL, 0ULL, 16ULL }
    };
    const kira_elr_phdr_t dup_interp_phdrs[3] = {
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x0ULL, 0x0ULL, 0x0ULL,
          0x300ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_INTERP, KIRA_ELR_PF_R, 0x200ULL, 0x200ULL, 0x200ULL,
          sizeof(interp_ok), sizeof(interp_ok), 1ULL },
        { KIRA_ELR_PT_INTERP, KIRA_ELR_PF_R, 0x200ULL, 0x200ULL, 0x200ULL,
          sizeof(interp_ok), sizeof(interp_ok), 1ULL }
    };
    if (elr_phdr_anomaly_guard_i8(dup_stack_phdrs, 3U) < 48 ||
        elr_phdr_anomaly_guard_i8(dup_interp_phdrs, 3U) != (int8_t)127) {
        return -40;
    }
    selftest_write_elf64_image(elf_img, dup_stack_phdrs, 3U);
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), NULL, 0U,
                               0x10000000ULL, false, &arena, NULL) != KIRA_ELR_ERR_MALFORMED) {
        kira_elr_unmap_arena(&arena);
        return -41;
    }
    const kira_elr_phdr_t dup_phdr_imgs[3] = {
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x0ULL, 0x0ULL, 0x0ULL,
          0x300ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_PHDR, KIRA_ELR_PF_R, 0x40ULL, 0x40ULL, 0x40ULL,
          3U * KIRA_ELR_ELF64_PHDR_SIZE, 3U * KIRA_ELR_ELF64_PHDR_SIZE, 8ULL },
        { KIRA_ELR_PT_PHDR, KIRA_ELR_PF_R, 0x40ULL, 0x40ULL, 0x40ULL,
          3U * KIRA_ELR_ELF64_PHDR_SIZE, 3U * KIRA_ELR_ELF64_PHDR_SIZE, 8ULL }
    };
    selftest_write_elf64_image(elf_img, dup_phdr_imgs, 3U);
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), NULL, 0U,
                               0x10000000ULL, false, &arena, NULL) != KIRA_ELR_ERR_MALFORMED) {
        kira_elr_unmap_arena(&arena);
        return -42;
    }

    /* Planner and guard regression checks: duplicate PT_PHDR, exec PT_GNU_STACK, page-round overflow */
    if (kira_elr_plan_segments(dup_phdr_imgs, 3U, 0ULL, &plan) != KIRA_ELR_ERR_MALFORMED ||
        kira_elr_plan_segments(xstack_bad, 2U, 0ULL, &plan) != KIRA_ELR_ERR_EXEC_STACK ||
        elr_phdr_anomaly_guard_i8(dup_phdr_imgs, 3U) != (int8_t)127) {
        return -43;
    }
    const kira_elr_phdr_t page_round_ovf = {
        KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R, 0x0ULL, UINT64_MAX - 0x500ULL, 0ULL,
        0x100ULL, 0x100ULL, 0x1000ULL
    };
    if (kira_elr_validate_wx_phdrs(&page_round_ovf, 1U) != KIRA_ELR_ERR_OVERFLOW ||
        elr_phdr_anomaly_guard_i8(&page_round_ovf, 1U) != (int8_t)127) {
        return -44;
    }

    /* Plan anomaly guard checks */
    if (kira_elr_plan_segments(valid, 3U, 0ULL, &plan) != KIRA_ELR_OK ||
        elr_plan_anomaly_guard_i8(&plan) != 0 ||
        elr_plan_anomaly_guard_i8(NULL) != (int8_t)127) {
        return -45;
    }
    forged_plan = plan;
    forged_plan.segments[0].prot_flags = KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC;
    if (elr_plan_anomaly_guard_i8(&forged_plan) < 64) {
        return -46;
    }

    /* ELF32 header + program header validation tests */
    uint8_t elf32_img[256];
    memset(elf32_img, 0, sizeof(elf32_img));
    elf32_img[0] = 0x7FU;
    elf32_img[1] = 'E';
    elf32_img[2] = 'L';
    elf32_img[3] = 'F';
    elf32_img[4] = KIRA_ELR_ELFCLASS32;
    elf32_img[5] = KIRA_ELR_ELFDATA2LSB;
    elf32_img[6] = KIRA_ELR_EV_CURRENT;
    elf32_img[16] = 2U; /* ET_EXEC */
    elf32_img[20] = 1U; /* EV_CURRENT */
    elf32_img[24] = 0x80U; /* e_entry = 0x80 */
    elf32_img[28] = (uint8_t)KIRA_ELR_ELF32_EHDR_SIZE; /* e_phoff = 52 */
    elf32_img[40] = (uint8_t)KIRA_ELR_ELF32_EHDR_SIZE; /* e_ehsize = 52 */
    elf32_img[42] = (uint8_t)KIRA_ELR_ELF32_PHDR_SIZE; /* e_phentsize = 32 */
    elf32_img[44] = 1U; /* e_phnum = 1 */
    /* Elf32_Phdr[0]: PT_LOAD, p_offset=0, p_vaddr=0, p_filesz=0x100, p_memsz=0x100, PF_R|PF_X, p_align=0x1000 */
    uint8_t *p32 = elf32_img + KIRA_ELR_ELF32_EHDR_SIZE;
    p32[0] = 1U;  /* PT_LOAD */
    p32[17] = 1U; /* p_filesz = 0x100 */
    p32[21] = 1U; /* p_memsz  = 0x100 */
    p32[24] = (uint8_t)(KIRA_ELR_PF_R | KIRA_ELR_PF_X);
    p32[29] = 0x10U; /* p_align = 0x1000 */
    if (validate_elf32_image_headers(elf32_img, sizeof(elf32_img)) != KIRA_ELR_OK) {
        return -47;
    }
    p32[24] = (uint8_t)(KIRA_ELR_PF_R | KIRA_ELR_PF_W | KIRA_ELR_PF_X);
    if (validate_elf32_image_headers(elf32_img, sizeof(elf32_img)) != KIRA_ELR_ERR_WX) {
        return -48;
    }
    p32[24] = (uint8_t)(KIRA_ELR_PF_R | KIRA_ELR_PF_X);
    p32[4] = 0xF0U; p32[5] = 0xFFU; p32[6] = 0xFFU; p32[7] = 0xFFU; /* p_offset = 0xFFFFFFF0 -> 32-bit overflow */
    if (validate_elf32_image_headers(elf32_img, sizeof(elf32_img)) != KIRA_ELR_ERR_OVERFLOW) {
        return -49;
    }

    /* Zero-float INT8 RSS pressure guard and 2 MiB HugePage staging self-check */
    if (elr_rss_pressure_guard_i8(0ULL, 1024ULL, 1U) != (int8_t)127 ||
        elr_rss_pressure_guard_i8(1024ULL, 0ULL, 1U) != (int8_t)127 ||
        elr_rss_pressure_guard_i8(1025ULL, 1024ULL, 1U) != (int8_t)127 ||
        elr_rss_pressure_guard_i8(1024ULL, 2048ULL, 0U) != (int8_t)127 ||
        elr_rss_pressure_guard_i8(1024ULL, 2048ULL, KIRA_ELR_MAX_SEGMENTS + 1U) != (int8_t)127 ||
        elr_rss_pressure_guard_i8(UINT64_MAX, UINT64_MAX, 1U) != (int8_t)127) {
        return -50;
    }
    int8_t rss_ok = elr_rss_pressure_guard_i8(KIRA_HUGEPAGE_SIZE,
                                              (uint64_t)(8U * KIRA_HUGEPAGE_SIZE),
                                              2U);
    int8_t rss_eq = elr_rss_pressure_guard_i8(KIRA_HUGEPAGE_SIZE,
                                              KIRA_HUGEPAGE_SIZE,
                                              KIRA_ELR_MAX_SEGMENTS);
    if (rss_ok < 0 || rss_ok >= (int8_t)32 ||
        rss_eq < (int8_t)100 || rss_eq > (int8_t)126) {
        return -51;
    }

    kira_huge_tier_t st_tier = KIRA_HUGE_TIER_NONE;
    size_t st_bytes = 0U;
    if (!elr_hugepage_stage_check(4096U, true, &st_tier, &st_bytes) ||
        st_tier != KIRA_HUGE_TIER_2M || st_bytes != KIRA_HUGEPAGE_SIZE) {
        return -52;
    }
    if (!elr_hugepage_stage_check((size_t)0x601000ULL, false, &st_tier, &st_bytes) ||
        st_tier != KIRA_HUGE_TIER_2M || st_bytes != (4U * KIRA_HUGEPAGE_SIZE)) {
        return -53;
    }
    if (elr_hugepage_stage_check(0U, true, &st_tier, &st_bytes) ||
        elr_hugepage_stage_check(SIZE_MAX, true, &st_tier, &st_bytes) ||
        elr_hugepage_stage_check(4096U, true, NULL, &st_bytes)) {
        return -54;
    }

    /* Execution-readiness (W^X, PT_GNU_STACK, PT_GNU_RELRO) and LSM guard self-checks */
    kira_elr_ehdr_t ready_ehdr;
    memset(&ready_ehdr, 0, sizeof(ready_ehdr));
    ready_ehdr.e_type = KIRA_ELR_ET_DYN;
    ready_ehdr.e_entry = 0x401100ULL;
    const kira_elr_phdr_t ready_phdrs[4] = {
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x1000ULL, 0x401000ULL, 0ULL, 0x1000ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0x2000ULL, 0x402000ULL, 0ULL, 0x0800ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_GNU_STACK, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 16ULL },
        { KIRA_ELR_PT_GNU_RELRO, KIRA_ELR_PF_R, 0x2000ULL, 0x402000ULL, 0ULL, 0x0400ULL, 0x0400ULL, 1ULL }
    };
    const kira_elr_phdr_t relro_bad_phdrs[3] = {
        ready_phdrs[0],
        ready_phdrs[2],
        { KIRA_ELR_PT_GNU_RELRO, KIRA_ELR_PF_R, 0x2000ULL, 0x405000ULL, 0ULL, 0x0400ULL, 0x0400ULL, 1ULL }
    };
    kira_elr_ehdr_t zero_entry_ehdr = ready_ehdr;
    zero_entry_ehdr.e_entry = 0ULL;

    if (elr_validate_exec_readiness(&ready_ehdr, ready_phdrs, 4U) != KIRA_ELR_OK ||
        elr_validate_exec_readiness(&zero_entry_ehdr, ready_phdrs, 4U) != KIRA_ELR_ERR_MALFORMED ||
        elr_validate_exec_readiness(&ready_ehdr, &wx_bad, 1U) != KIRA_ELR_ERR_WX ||
        elr_validate_exec_readiness(&ready_ehdr, xstack_bad, 2U) != KIRA_ELR_ERR_EXEC_STACK ||
        elr_validate_exec_readiness(&ready_ehdr, overlap_phdrs, 2U) != KIRA_ELR_ERR_OVERLAP ||
        elr_validate_exec_readiness(&ready_ehdr, &ovf_bad, 1U) != KIRA_ELR_ERR_OVERFLOW ||
        elr_validate_exec_readiness(&ready_ehdr, relro_bad_phdrs, 3U) != KIRA_ELR_ERR_BOUNDS) {
        return -55;
    }

    int8_t lsm_clean = elr_lsm_load_anomaly_guard_i8(&ready_ehdr, ready_phdrs, 4U,
                                                     KIRA_HUGEPAGE_SIZE,
                                                     (uint64_t)(8U * KIRA_HUGEPAGE_SIZE));
    int8_t lsm_no_relro = elr_lsm_load_anomaly_guard_i8(&ready_ehdr, valid, 3U,
                                                        KIRA_HUGEPAGE_SIZE,
                                                        (uint64_t)(8U * KIRA_HUGEPAGE_SIZE));
    if (lsm_clean < 0 || lsm_clean >= (int8_t)16 ||
        lsm_no_relro <= lsm_clean || lsm_no_relro > (int8_t)126 ||
        elr_lsm_load_anomaly_guard_i8(&zero_entry_ehdr, ready_phdrs, 4U, 4096ULL, 8192ULL) != (int8_t)127 ||
        elr_lsm_load_anomaly_guard_i8(&ready_ehdr, &wx_bad, 1U, 4096ULL, 8192ULL) != (int8_t)127 ||
        elr_lsm_load_anomaly_guard_i8(&ready_ehdr, xstack_bad, 2U, 4096ULL, 8192ULL) != (int8_t)127 ||
        elr_lsm_load_anomaly_guard_i8(&ready_ehdr, overlap_phdrs, 2U, 4096ULL, 8192ULL) != (int8_t)127 ||
        elr_lsm_load_anomaly_guard_i8(&ready_ehdr, &ovf_bad, 1U, 4096ULL, 8192ULL) != (int8_t)127 ||
        elr_lsm_load_anomaly_guard_i8(&ready_ehdr, ready_phdrs, 4U, 8193ULL, 8192ULL) != (int8_t)127 ||
        elr_lsm_load_anomaly_guard_i8(NULL, ready_phdrs, 4U, 4096ULL, 8192ULL) != (int8_t)127) {
        return -56;
    }

    /* Static PT_TLS planner/materializer and PT_GNU_RELRO seal gate selftests */
    kira_elr_tls_plan_t tls_plan;
    const kira_elr_phdr_t tls_non_pow2 = {
        KIRA_ELR_PT_TLS, KIRA_ELR_PF_R | KIRA_ELR_PF_W,
        0x100ULL, 0x402000ULL, 0ULL, 0x10ULL, 0x20ULL, 24ULL
    };
    if (kira_elr_plan_tls(&tls_non_pow2, 1U, 0ULL, &tls_plan) != KIRA_ELR_ERR_ALIGN ||
        tls_plan.present != 0U) {
        return -57;
    }

    const kira_elr_phdr_t tls_overflow = {
        KIRA_ELR_PT_TLS, KIRA_ELR_PF_R | KIRA_ELR_PF_W,
        0x100ULL, UINT64_MAX - 0x10ULL, 0ULL, 0x10ULL, 0x40ULL, 16ULL
    };
    if (kira_elr_plan_tls(&tls_overflow, 1U, 0ULL, &tls_plan) != KIRA_ELR_ERR_OVERFLOW ||
        kira_elr_plan_tls(&tls_non_pow2, 1U, UINT64_MAX, &tls_plan) != KIRA_ELR_ERR_ALIGN) {
        return -58;
    }
    const kira_elr_phdr_t tls_base_ovf = {
        KIRA_ELR_PT_TLS, KIRA_ELR_PF_R | KIRA_ELR_PF_W,
        0x100ULL, 0x402000ULL, 0ULL, 0x10ULL, 0x20ULL, 64ULL
    };
    if (kira_elr_plan_tls(&tls_base_ovf, 1U, UINT64_MAX - 8ULL, &tls_plan) != KIRA_ELR_ERR_OVERFLOW) {
        return -58;
    }

    uint8_t tls_src[128];
    uint8_t tls_slab[256];
    memset(tls_src, 0x5AU, sizeof(tls_src));
    memset(tls_slab, 0xAAU, sizeof(tls_slab));
    const kira_elr_phdr_t tls_valid = {
        KIRA_ELR_PT_TLS, KIRA_ELR_PF_R | KIRA_ELR_PF_W,
        0x20ULL, 0x402000ULL, 0ULL, 24ULL, 56ULL, 32ULL
    };
    if (kira_elr_plan_tls(&tls_valid, 1U, 8ULL, &tls_plan) != KIRA_ELR_OK ||
        tls_plan.present != 1U || tls_plan.slab_offset != 32ULL ||
        tls_plan.slab_size != 96ULL || tls_plan.align != 32ULL) {
        return -59;
    }
    if (kira_elr_materialize_tls(&tls_plan, tls_src, sizeof(tls_src),
                                 tls_slab, sizeof(tls_slab)) != KIRA_ELR_OK) {
        return -59;
    }
    for (size_t k = 0U; k < 24U; ++k) {
        if (tls_slab[32U + k] != 0x5AU) {
            return -59;
        }
    }
    for (size_t k = 24U; k < 56U; ++k) {
        if (tls_slab[32U + k] != 0x00U) {
            return -59;
        }
    }

    const kira_elr_phdr_t relro_seal_phdrs[3] = {
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_X, 0x0ULL, 0x0ULL, 0x0ULL,
          0x300ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_LOAD, KIRA_ELR_PF_R | KIRA_ELR_PF_W, 0x0ULL, 0x1000ULL, 0x1000ULL,
          0x200ULL, 0x1000ULL, 0x1000ULL },
        { KIRA_ELR_PT_GNU_RELRO, KIRA_ELR_PF_R, 0x0ULL, 0x1000ULL, 0x1000ULL,
          0x200ULL, 0x1000ULL, 0x1000ULL }
    };
    kira_elr_arena_t relro_arena;
    kira_elr_plan_t relro_plan;
    kira_elr_relro_seal_t relro_seal;
    selftest_write_elf64_image(elf_img, relro_seal_phdrs, 3U);
    if (kira_elr_map_elf_arena(elf_img, sizeof(elf_img), relro_seal_phdrs, 3U,
                               0x30000000ULL, false, &relro_arena, &relro_plan) != KIRA_ELR_OK) {
        return -60;
    }
    if (kira_elr_plan_relro_seal(relro_seal_phdrs, 3U, 0x30000000ULL,
                                 &relro_plan, &relro_seal) != KIRA_ELR_OK ||
        relro_seal.present != 1U ||
        relro_seal.seal_vaddr != 0x30001000ULL ||
        relro_seal.seal_size != 0x1000ULL ||
        kira_elr_seal_relro(&relro_arena, &relro_seal) != KIRA_ELR_OK ||
        relro_seal.sealed != 1U || relro_seal.rolled_back != 0U) {
        kira_elr_unmap_arena(&relro_arena);
        return -60;
    }

    const kira_elr_phdr_t relro_misaligned[3] = {
        relro_seal_phdrs[0],
        relro_seal_phdrs[1],
        { KIRA_ELR_PT_GNU_RELRO, KIRA_ELR_PF_R, 0x0ULL, 0x1080ULL, 0x1080ULL,
          0x800ULL, 0x800ULL, 16ULL }
    };
    kira_elr_relro_seal_t relro_bad_seal;
    if (kira_elr_plan_relro_seal(relro_misaligned, 3U, 0x30000000ULL,
                                 &relro_plan, &relro_bad_seal) != KIRA_ELR_ERR_ALIGN ||
        relro_bad_seal.present != 0U) {
        kira_elr_unmap_arena(&relro_arena);
        return -61;
    }

    if (elr_seal_relro_impl(&relro_arena, &relro_seal, true) != KIRA_ELR_ERR_ARGS ||
        relro_seal.sealed != 0U || relro_seal.rolled_back != 1U) {
        kira_elr_unmap_arena(&relro_arena);
        return -62;
    }
    kira_elr_unmap_arena(&relro_arena);

    /* Strict AVL VAD tree checks: 16 KiB / 2 MiB align, >4 MiB span, W^X, overlap, overflow */
    KiraElfCtx vad_ctx;
    memset(&vad_ctx, 0, sizeof(vad_ctx));
    if (kira_elf_vad_map_segment(&vad_ctx, 0x400000ULL, 0x1000ULL,
                                 KIRA_ELR_PROT_READ | KIRA_ELR_PROT_EXEC,
                                 KIRA_VAD_ALIGN_16K) != KIRA_ELR_OK ||
        kira_elf_vad_map_segment(&vad_ctx, 0x800000ULL, 0x800000ULL, /* 8 MiB, no 4 MiB cap */
                                 KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE,
                                 KIRA_VAD_ALIGN_2M) != KIRA_ELR_OK ||
        kira_elf_vad_map_segment(&vad_ctx, 0x200000ULL, 0x1000ULL,
                                 KIRA_ELR_PROT_READ,
                                 KIRA_VAD_ALIGN_16K) != KIRA_ELR_OK ||
        kira_elf_vad_map_segment(&vad_ctx, 0x100000ULL, 0x1000ULL,
                                 KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE,
                                 KIRA_VAD_ALIGN_16K) != KIRA_ELR_OK ||
        kira_elf_vad_map_segment(&vad_ctx, 0x180000ULL, 0x1000ULL,
                                 KIRA_ELR_PROT_READ,
                                 KIRA_VAD_ALIGN_16K) != KIRA_ELR_OK) {
        kira_elf_vad_free(&vad_ctx);
        return -63;
    }
    /* Reject W^X, overlap, bad alignment, and uint64_t overflow without mutating tree */
    if (kira_elf_vad_map_segment(&vad_ctx, 0x2000000ULL, 0x4000ULL,
                                 KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC,
                                 KIRA_VAD_ALIGN_16K) != KIRA_ELR_ERR_WX ||
        kira_elf_vad_map_segment(&vad_ctx, 0x402000ULL, 0x1000ULL,
                                 KIRA_ELR_PROT_READ,
                                 KIRA_VAD_ALIGN_16K) != KIRA_ELR_ERR_OVERLAP ||
        kira_elf_vad_map_segment(&vad_ctx, 0x3000000ULL, 0x1000ULL,
                                 KIRA_ELR_PROT_READ,
                                 4096ULL) != KIRA_ELR_ERR_ALIGN ||
        kira_elf_vad_map_segment(&vad_ctx, UINT64_MAX - 0x100ULL, 0x2000ULL,
                                 KIRA_ELR_PROT_READ,
                                 KIRA_VAD_ALIGN_16K) != KIRA_ELR_ERR_OVERFLOW ||
        kira_elf_vad_map_segment(&vad_ctx, 0x3000000ULL, 0ULL,
                                 KIRA_ELR_PROT_READ,
                                 KIRA_VAD_ALIGN_16K) != KIRA_ELR_ERR_ARGS) {
        kira_elf_vad_free(&vad_ctx);
        return -64;
    }
    const KiraVadNode *found_rx = kira_elf_vad_find(&vad_ctx, 0x401234ULL);
    const KiraVadNode *found_big = kira_elf_vad_find(&vad_ctx, 0xF00000ULL);
    const KiraVadNode *found_miss = kira_elf_vad_find(&vad_ctx, 0x5000000ULL);
    if (vad_ctx.node_count != 5ULL ||
        found_rx == NULL || found_rx->start != 0x400000ULL || found_rx->end != 0x404000ULL ||
        found_big == NULL || found_big->start != 0x800000ULL || found_big->end != 0x1000000ULL ||
        found_miss != NULL ||
        vad_balance_factor(vad_ctx.vad_root) < -1 ||
        vad_balance_factor(vad_ctx.vad_root) > 1) {
        kira_elf_vad_free(&vad_ctx);
        return -65;
    }
    kira_elf_vad_free(&vad_ctx);

    return 0;
}
