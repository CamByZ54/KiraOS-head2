#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_exec_elf64.h"
#include "kira_hugepage.h"

#include <elf.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef struct {
    uint64_t offset;
    uint64_t vaddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t page_start;
    uint64_t page_end;
    uint32_t flags;
} parsed_load_seg_t;

typedef int64_t (*kira_exec_elf64_entry_fn)(int64_t a0,
                                            int64_t a1,
                                            int64_t a2,
                                            int64_t a3);

/*
 * requires:   none
 * ensures:    returns a non-zero power-of-two host page size (default 4096).
 * terminates: O(1) syscall
 * effects:    queries sysconf(_SC_PAGESIZE).
 */
static uint64_t query_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        return 4096ULL;
    }
    uint64_t ups = (uint64_t)ps;
    if (ups > (uint64_t)SIZE_MAX || !kira_huge_truss_is_pow2((size_t)ups)) {
        return 4096ULL;
    }
    return ups;
}

/*
 * requires:   none
 * ensures:    maps ELF PF_R/PF_W/PF_X bits to corresponding POSIX PROT_* flags.
 * terminates: O(1)
 * effects:    none (pure)
 */
static int elf_flags_to_prot(uint32_t p_flags) {
    int prot = PROT_NONE;
    if ((p_flags & PF_R) != 0U) {
        prot |= PROT_READ;
    }
    if ((p_flags & PF_W) != 0U) {
        prot |= PROT_WRITE;
    }
    if ((p_flags & PF_X) != 0U) {
        prot |= PROT_EXEC;
    }
    return prot;
}

/*
 * requires:   elf_bytes points to at least elf_len readable bytes (checked
 *             against NULL); out_img != NULL.
 * ensures:    on KIRA_EXEC_ELF64_OK, out_img->loaded == true, all PT_LOAD
 *             segments are mapped without overlap, satisfy strict W^X, have
 *             non-wrapping file/virtual bounds, BSS tails are zero-filled, and
 *             out_img->auxv is populated. On error, any partial mappings are
 *             unmapped and out_img is zeroed.
 * terminates: bounded by ehdr.e_phnum <= UINT16_MAX and seg_count <= KIRA_EXEC_ELF64_MAX_SEGMENTS.
 * effects:    reserves/maps/protects/unmaps virtual memory, issues best-effort
 *             mTHP advisory, and populates *out_img.
 */
int kira_exec_elf64_load(const uint8_t *elf_bytes,
                         size_t elf_len,
                         kira_exec_elf64_image_t *out_img) {
    if (elf_bytes == NULL || out_img == NULL) {
        return KIRA_EXEC_ELF64_ERR_ARGS;
    }

    memset(out_img, 0, sizeof(*out_img));

    if (elf_len < sizeof(Elf64_Ehdr)) {
        return KIRA_EXEC_ELF64_ERR_TRUNCATED;
    }

    Elf64_Ehdr ehdr;
    memcpy(&ehdr, elf_bytes, sizeof(ehdr));

    if (ehdr.e_ident[EI_MAG0] != ELFMAG0 ||
        ehdr.e_ident[EI_MAG1] != ELFMAG1 ||
        ehdr.e_ident[EI_MAG2] != ELFMAG2 ||
        ehdr.e_ident[EI_MAG3] != ELFMAG3) {
        return KIRA_EXEC_ELF64_ERR_BAD_MAGIC;
    }

    if (ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_ident[EI_VERSION] != EV_CURRENT ||
        ehdr.e_version != EV_CURRENT ||
        ehdr.e_machine != EM_X86_64 ||
        (ehdr.e_type != ET_DYN && ehdr.e_type != ET_EXEC)) {
        return KIRA_EXEC_ELF64_ERR_UNSUPPORTED;
    }

    if (ehdr.e_phnum == 0U) {
        return KIRA_EXEC_ELF64_ERR_NO_LOAD;
    }
    if (ehdr.e_phentsize != sizeof(Elf64_Phdr)) {
        return KIRA_EXEC_ELF64_ERR_UNSUPPORTED;
    }

    uint64_t ph_table_size = 0;
    if (__builtin_mul_overflow((uint64_t)ehdr.e_phnum,
                               (uint64_t)ehdr.e_phentsize,
                               &ph_table_size)) {
        return KIRA_EXEC_ELF64_ERR_OVERFLOW;
    }

    uint64_t ph_table_end = 0;
    if (__builtin_add_overflow(ehdr.e_phoff, ph_table_size, &ph_table_end)) {
        return KIRA_EXEC_ELF64_ERR_OVERFLOW;
    }
    if (ph_table_end > (uint64_t)elf_len) {
        return KIRA_EXEC_ELF64_ERR_TRUNCATED;
    }

    const uint64_t page_size = query_page_size();
    const uint64_t page_mask = page_size - 1ULL;

    parsed_load_seg_t segs[KIRA_EXEC_ELF64_MAX_SEGMENTS];
    size_t seg_count = 0;
    uint64_t min_vaddr = UINT64_MAX;
    uint64_t max_vaddr = 0;
    bool entry_valid = false;
    bool has_phdr_vaddr = false;
    uint64_t phdr_vaddr = 0;

    for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        uint64_t ph_off = ehdr.e_phoff +
                          (uint64_t)i * (uint64_t)ehdr.e_phentsize;
        Elf64_Phdr ph;
        memcpy(&ph, elf_bytes + ph_off, sizeof(ph));

        if (ph.p_type != PT_LOAD) {
            continue;
        }

        /* Enforce strict W^X: reject any writable + executable segment. */
        if ((ph.p_flags & PF_W) != 0U && (ph.p_flags & PF_X) != 0U) {
            return KIRA_EXEC_ELF64_ERR_WX;
        }

        if (ph.p_filesz > ph.p_memsz) {
            return KIRA_EXEC_ELF64_ERR_FILESZ_GT_MEMSZ;
        }

        uint64_t file_end = 0;
        if (__builtin_add_overflow(ph.p_offset, ph.p_filesz, &file_end)) {
            return KIRA_EXEC_ELF64_ERR_OVERFLOW;
        }
        if (file_end > (uint64_t)elf_len) {
            return KIRA_EXEC_ELF64_ERR_TRUNCATED;
        }

        uint64_t vaddr_end = 0;
        if (__builtin_add_overflow(ph.p_vaddr, ph.p_memsz, &vaddr_end)) {
            return KIRA_EXEC_ELF64_ERR_OVERFLOW;
        }

        if (ph.p_memsz == 0ULL) {
            continue;
        }

        if (seg_count >= KIRA_EXEC_ELF64_MAX_SEGMENTS) {
            return KIRA_EXEC_ELF64_ERR_TOO_MANY;
        }

        uint64_t page_start = ph.p_vaddr & ~page_mask;
        uint64_t page_end = 0;
        if (__builtin_add_overflow(vaddr_end, page_mask, &page_end)) {
            return KIRA_EXEC_ELF64_ERR_OVERFLOW;
        }
        page_end &= ~page_mask;
        if (page_end <= page_start) {
            return KIRA_EXEC_ELF64_ERR_OVERFLOW;
        }

        for (size_t j = 0; j < seg_count; ++j) {
            if (page_start < segs[j].page_end &&
                segs[j].page_start < page_end) {
                return KIRA_EXEC_ELF64_ERR_OVERLAP;
            }
        }

        segs[seg_count].offset = ph.p_offset;
        segs[seg_count].vaddr = ph.p_vaddr;
        segs[seg_count].filesz = ph.p_filesz;
        segs[seg_count].memsz = ph.p_memsz;
        segs[seg_count].page_start = page_start;
        segs[seg_count].page_end = page_end;
        segs[seg_count].flags = ph.p_flags;
        seg_count++;

        if (page_start < min_vaddr) {
            min_vaddr = page_start;
        }
        if (page_end > max_vaddr) {
            max_vaddr = page_end;
        }

        if ((ph.p_flags & PF_X) != 0U &&
            ehdr.e_entry >= ph.p_vaddr &&
            ehdr.e_entry < vaddr_end) {
            entry_valid = true;
        }

        if (!has_phdr_vaddr &&
            ph.p_offset <= ehdr.e_phoff &&
            ph_table_end <= file_end) {
            phdr_vaddr = ph.p_vaddr + (ehdr.e_phoff - ph.p_offset);
            has_phdr_vaddr = true;
        }
    }

    if (seg_count == 0U) {
        return KIRA_EXEC_ELF64_ERR_NO_LOAD;
    }
    if (!entry_valid) {
        return KIRA_EXEC_ELF64_ERR_BAD_ENTRY;
    }

    uint64_t total_span = max_vaddr - min_vaddr;
    if (total_span == 0ULL || total_span > KIRA_EXEC_ELF64_MAX_IMAGE_SIZE) {
        return KIRA_EXEC_ELF64_ERR_IMAGE_TOO_BIG;
    }

    void *reservation = mmap(NULL,
                             (size_t)total_span,
                             PROT_NONE,
                             MAP_PRIVATE | MAP_ANONYMOUS,
                             -1,
                             0);
    if (reservation == MAP_FAILED) {
        return KIRA_EXEC_ELF64_ERR_MMAP;
    }
    if (!kira_huge_truss_range_valid(reservation, (size_t)total_span)) {
        (void)munmap(reservation, (size_t)total_span);
        return KIRA_EXEC_ELF64_ERR_MMAP;
    }

    out_img->reservation_base = reservation;
    out_img->reservation_size = (size_t)total_span;

    for (size_t i = 0; i < seg_count; ++i) {
        const parsed_load_seg_t *s = &segs[i];
        void *seg_base = (uint8_t *)reservation + (size_t)(s->page_start - min_vaddr);
        size_t seg_map_size = (size_t)(s->page_end - s->page_start);

        void *mapped = mmap(seg_base,
                            seg_map_size,
                            PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                            -1,
                            0);
        if (mapped == MAP_FAILED || mapped != seg_base ||
            !kira_huge_truss_range_valid(mapped, seg_map_size)) {
            kira_exec_elf64_unload(out_img);
            return KIRA_EXEC_ELF64_ERR_MMAP;
        }
        if (seg_map_size >= KIRA_MTHP_64K_SIZE) {
            (void)kira_huge_advise_tier(mapped, seg_map_size,
                                        kira_huge_select_tier(seg_map_size));
        }

        size_t page_offset = (size_t)(s->vaddr - s->page_start);
        uint8_t *dst = (uint8_t *)seg_base + page_offset;
        if (s->filesz > 0ULL) {
            memcpy(dst, elf_bytes + s->offset, (size_t)s->filesz);
        }
        if (s->memsz > s->filesz) {
            memset(dst + s->filesz, 0, (size_t)(s->memsz - s->filesz));
        }

        int final_prot = elf_flags_to_prot(s->flags);
        if (mprotect(seg_base, seg_map_size, final_prot) != 0) {
            kira_exec_elf64_unload(out_img);
            return KIRA_EXEC_ELF64_ERR_MPROTECT;
        }

        kira_exec_elf64_region_t *reg = &out_img->regions[out_img->region_count++];
        reg->addr = seg_base;
        reg->size = seg_map_size;
        reg->vaddr = s->vaddr;
        reg->memsz = s->memsz;
        reg->filesz = s->filesz;
        reg->elf_flags = s->flags;
        reg->prot = final_prot;
    }

    uintptr_t entry_addr = (uintptr_t)((uint8_t *)reservation +
                                       (size_t)(ehdr.e_entry - min_vaddr));
    uint64_t at_phdr = 0ULL;
    if (has_phdr_vaddr) {
        at_phdr = (uint64_t)(uintptr_t)((uint8_t *)reservation +
                                        (size_t)(phdr_vaddr - min_vaddr));
    }

    out_img->load_bias = (uintptr_t)reservation - (uintptr_t)min_vaddr;
    out_img->entry_addr = entry_addr;

    out_img->auxv.at_phdr = at_phdr;
    out_img->auxv.at_phnum = (uint64_t)ehdr.e_phnum;
    out_img->auxv.at_entry = (uint64_t)entry_addr;
    out_img->auxv.at_pagesz = page_size;
    out_img->auxv.entries[0].type = AT_PHDR;
    out_img->auxv.entries[0].value = at_phdr;
    out_img->auxv.entries[1].type = AT_PHNUM;
    out_img->auxv.entries[1].value = (uint64_t)ehdr.e_phnum;
    out_img->auxv.entries[2].type = AT_ENTRY;
    out_img->auxv.entries[2].value = (uint64_t)entry_addr;
    out_img->auxv.entries[3].type = AT_PAGESZ;
    out_img->auxv.entries[3].value = page_size;
    out_img->auxv.entries[4].type = AT_NULL;
    out_img->auxv.entries[4].value = 0ULL;
    out_img->auxv.count = 5U;

    out_img->loaded = true;
    return KIRA_EXEC_ELF64_OK;
}

/*
 * requires:   img != NULL, img->loaded == true, img->entry_addr != 0.
 * ensures:    invokes img->entry_addr(arg0, arg1, arg2, arg3) and writes the
 *             result to *out_ret when out_ret != NULL.
 * terminates: depends on loaded entry code.
 * effects:    executes mapped code; writes *out_ret if non-NULL.
 */
int kira_exec_elf64_run_fn(const kira_exec_elf64_image_t *img,
                           int64_t arg0,
                           int64_t arg1,
                           int64_t arg2,
                           int64_t arg3,
                           int64_t *out_ret) {
    if (img == NULL || !img->loaded || img->entry_addr == 0U) {
        return KIRA_EXEC_ELF64_ERR_ARGS;
    }

    kira_exec_elf64_entry_fn fn = NULL;
    uintptr_t addr = img->entry_addr;
    memcpy(&fn, &addr, sizeof(fn));

    int64_t rv = fn(arg0, arg1, arg2, arg3);
    if (out_ret != NULL) {
        *out_ret = rv;
    }
    return KIRA_EXEC_ELF64_OK;
}

/*
 * requires:   none (safe when img == NULL or already unloaded).
 * ensures:    if reservation_base != NULL and reservation_size > 0, unmaps the
 *             full virtual reservation and zeroes *img.
 * terminates: O(1) syscall
 * effects:    unmaps virtual memory and zeroes *img.
 */
void kira_exec_elf64_unload(kira_exec_elf64_image_t *img) {
    if (img == NULL) {
        return;
    }

    if (img->reservation_base != NULL && img->reservation_size > 0U) {
        (void)munmap(img->reservation_base, img->reservation_size);
    }

    memset(img, 0, sizeof(*img));
}

/*
 * requires:   none
 * ensures:    returns a non-NULL static NUL-terminated description for rc.
 * terminates: O(1)
 * effects:    none (pure)
 */
const char *kira_exec_elf64_strerror(int rc) {
    switch (rc) {
    case KIRA_EXEC_ELF64_OK:                  return "ok";
    case KIRA_EXEC_ELF64_ERR_ARGS:            return "invalid arguments";
    case KIRA_EXEC_ELF64_ERR_TRUNCATED:       return "truncated ELF64 image";
    case KIRA_EXEC_ELF64_ERR_BAD_MAGIC:       return "invalid ELF magic";
    case KIRA_EXEC_ELF64_ERR_UNSUPPORTED:     return "unsupported ELF64 target or header";
    case KIRA_EXEC_ELF64_ERR_OVERFLOW:        return "integer overflow in ELF64 bounds";
    case KIRA_EXEC_ELF64_ERR_WX:              return "W^X violation (writable and executable segment)";
    case KIRA_EXEC_ELF64_ERR_FILESZ_GT_MEMSZ: return "segment p_filesz exceeds p_memsz";
    case KIRA_EXEC_ELF64_ERR_NO_LOAD:         return "no PT_LOAD segments";
    case KIRA_EXEC_ELF64_ERR_TOO_MANY:        return "too many PT_LOAD segments";
    case KIRA_EXEC_ELF64_ERR_OVERLAP:         return "overlapping PT_LOAD segments";
    case KIRA_EXEC_ELF64_ERR_BAD_ENTRY:       return "entry point not inside executable PT_LOAD";
    case KIRA_EXEC_ELF64_ERR_MMAP:            return "mmap failed";
    case KIRA_EXEC_ELF64_ERR_MPROTECT:        return "mprotect failed";
    case KIRA_EXEC_ELF64_ERR_IMAGE_TOO_BIG:   return "image virtual span exceeds limit";
    default:                                  return "unknown error";
    }
}
