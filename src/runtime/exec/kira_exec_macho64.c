#define _POSIX_C_SOURCE 200809L

#include "kira_exec_macho64.h"
#include "kira_hugepage.h"

#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS 0x20
#endif

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)read_u32_le(p) |
           ((uint64_t)read_u32_le(p + 4) << 32);
}

static size_t get_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        return 4096U;
    }
    return (size_t)ps;
}

/*
 * requires:   out != NULL; align is a non-zero power of two.
 * ensures:    returns true iff val rounds up to *out without size_t overflow;
 *             on false, *out is unmodified.
 * terminates: O(1)
 * effects:    writes *out on success.
 */
static bool align_up_size(size_t val, size_t align, size_t *out) {
    if (out == NULL || !kira_huge_truss_is_pow2(align)) {
        return false;
    }
    if (val > SIZE_MAX - (align - 1U)) {
        return false;
    }
    *out = kira_huge_align_up(val, align);
    return true;
}

static int vm_prot_to_mmap_prot(uint32_t vm_prot) {
    int prot = PROT_NONE;
    if ((vm_prot & KIRA_MACHO64_VM_PROT_READ) != 0U) {
        prot |= PROT_READ;
    }
    if ((vm_prot & KIRA_MACHO64_VM_PROT_WRITE) != 0U) {
        prot |= PROT_WRITE;
    }
    if ((vm_prot & KIRA_MACHO64_VM_PROT_EXECUTE) != 0U) {
        prot |= PROT_EXEC;
    }
    return prot;
}

static bool segname_equals(const char segname[16], const char *expected) {
    size_t exp_len = strlen(expected);
    if (exp_len > 16U) {
        return false;
    }
    if (memcmp(segname, expected, exp_len) != 0) {
        return false;
    }
    for (size_t i = exp_len; i < 16U; ++i) {
        if (segname[i] != '\0') {
            return false;
        }
    }
    return true;
}

/*
 * requires:   buf != NULL, cmd_ptr != NULL, img != NULL, page_size is a power
 *             of two, cmd_ptr points to at least cmdsize readable bytes.
 * ensures:    on KIRA_MACHO64_OK, img->segments[old_count] is populated and
 *             mapped (when vmsize > 0 and not __PAGEZERO) with strict W^X on
 *             both initprot and maxprot, non-overlapping VM range, and
 *             non-wrapping [vmaddr, vmaddr+vmsize) and [fileoff, fileoff+filesize).
 *             On error, no new mapping is retained and img->segment_count is unchanged.
 * terminates: bounded by img->segment_count <= KIRA_MACHO64_MAX_SEGMENTS.
 * effects:    allocates anonymous memory via mmap(), copies segment bytes,
 *             issues best-effort mTHP advisory, updates page protections via
 *             mprotect(), and appends to img->segments.
 */
static int validate_and_map_segment(const uint8_t *buf,
                                    size_t len,
                                    const uint8_t *cmd_ptr,
                                    uint32_t cmdsize,
                                    size_t page_size,
                                    kira_exec_macho64_image_t *img) {
    if (cmdsize < sizeof(kira_macho64_segment_cmd_t)) {
        return KIRA_MACHO64_ERR_TRUNCATED;
    }
    if (img->segment_count >= KIRA_MACHO64_MAX_SEGMENTS) {
        return KIRA_MACHO64_ERR_LIMIT;
    }

    char segname[16];
    memcpy(segname, cmd_ptr + 8, sizeof(segname));

    uint64_t vmaddr   = read_u64_le(cmd_ptr + 24);
    uint64_t vmsize   = read_u64_le(cmd_ptr + 32);
    uint64_t fileoff  = read_u64_le(cmd_ptr + 40);
    uint64_t filesize = read_u64_le(cmd_ptr + 48);
    uint32_t maxprot  = read_u32_le(cmd_ptr + 56);
    uint32_t initprot = read_u32_le(cmd_ptr + 60);
    uint32_t nsects   = read_u32_le(cmd_ptr + 64);

    /* Validate section table bounds inside the load command */
    uint64_t sects_bytes = (uint64_t)nsects * (uint64_t)sizeof(kira_macho64_section_t);
    if (sects_bytes > (uint64_t)cmdsize - sizeof(kira_macho64_segment_cmd_t)) {
        return KIRA_MACHO64_ERR_TRUNCATED;
    }

    /* Validate protection bits, strict W^X on initprot/maxprot, and subset invariant */
    if ((initprot & ~KIRA_MACHO64_VM_PROT_MASK) != 0U ||
        (maxprot & ~KIRA_MACHO64_VM_PROT_MASK) != 0U) {
        return KIRA_MACHO64_ERR_BAD_SEGMENT;
    }
    if (((initprot & KIRA_MACHO64_VM_PROT_WRITE) != 0U &&
         (initprot & KIRA_MACHO64_VM_PROT_EXECUTE) != 0U) ||
        ((maxprot & KIRA_MACHO64_VM_PROT_WRITE) != 0U &&
         (maxprot & KIRA_MACHO64_VM_PROT_EXECUTE) != 0U)) {
        return KIRA_MACHO64_ERR_WX_VIOLATION;
    }
    /* Reject duplicate __PAGEZERO or invalid __PAGEZERO permissions/backing */
    bool is_pagezero = segname_equals(segname, "__PAGEZERO");
    if (is_pagezero) {
        if (img->has_pagezero ||
            initprot != KIRA_MACHO64_VM_PROT_NONE ||
            maxprot != KIRA_MACHO64_VM_PROT_NONE ||
            filesize != 0U) {
            return KIRA_MACHO64_ERR_BAD_PAGEZERO;
        }
    }

    if ((initprot & ~maxprot) != 0U) {
        return KIRA_MACHO64_ERR_BAD_SEGMENT;
    }

    /* Validate address and file range arithmetic against integer overflow */
    if (vmaddr > UINT64_MAX - vmsize) {
        return KIRA_MACHO64_ERR_BAD_SEGMENT;
    }
    if (fileoff > UINT64_MAX - filesize) {
        return KIRA_MACHO64_ERR_BAD_SEGMENT;
    }
    if (fileoff > (uint64_t)len || filesize > (uint64_t)len - fileoff) {
        return KIRA_MACHO64_ERR_TRUNCATED;
    }
    if (filesize > vmsize) {
        return KIRA_MACHO64_ERR_BAD_SEGMENT;
    }

    /* Fail closed on overlapping virtual memory ranges across segments */
    if (vmsize > 0U) {
        uint64_t seg_end = vmaddr + vmsize;
        for (uint32_t j = 0U; j < img->segment_count; ++j) {
            const kira_exec_macho64_segment_t *prev = &img->segments[j];
            if (prev->vmsize == 0U) {
                continue;
            }
            uint64_t prev_end = prev->vmaddr + prev->vmsize;
            if (vmaddr < prev_end && prev->vmaddr < seg_end) {
                return KIRA_MACHO64_ERR_BAD_SEGMENT;
            }
        }
    }

    kira_exec_macho64_segment_t *seg = &img->segments[img->segment_count];
    memset(seg, 0, sizeof(*seg));
    memcpy(seg->segname, segname, 16U);
    seg->segname[16] = '\0';
    seg->vmaddr   = vmaddr;
    seg->vmsize   = vmsize;
    seg->fileoff  = fileoff;
    seg->filesize = filesize;
    seg->initprot = initprot;
    seg->maxprot  = maxprot;

    if (is_pagezero) {
        img->has_pagezero = true;
        seg->is_mapped = false;
        img->segment_count++;
        return KIRA_MACHO64_OK;
    }

    if (vmsize == 0U) {
        seg->is_mapped = false;
        img->segment_count++;
        return KIRA_MACHO64_OK;
    }

    if (vmsize > (uint64_t)SIZE_MAX) {
        return KIRA_MACHO64_ERR_BAD_SEGMENT;
    }

    size_t map_size = 0U;
    if (!align_up_size((size_t)vmsize, page_size, &map_size) || map_size == 0U) {
        return KIRA_MACHO64_ERR_BAD_SEGMENT;
    }

    /* Always map initially as RW (never RWX), copy payload, then mprotect to target */
    void *mapped = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        return KIRA_MACHO64_ERR_MMAP;
    }
    if (!kira_huge_truss_range_valid(mapped, map_size)) {
        (void)munmap(mapped, map_size);
        return KIRA_MACHO64_ERR_MMAP;
    }
    if (map_size >= KIRA_MTHP_64K_SIZE) {
        (void)kira_huge_advise_tier(mapped, map_size, kira_huge_select_tier(map_size));
    }

    if (filesize > 0U) {
        memcpy(mapped, buf + (size_t)fileoff, (size_t)filesize);
    }

    int target_prot = vm_prot_to_mmap_prot(initprot);
    if (target_prot != (PROT_READ | PROT_WRITE)) {
        if (mprotect(mapped, map_size, target_prot) != 0) {
            (void)munmap(mapped, map_size);
            return KIRA_MACHO64_ERR_MPROTECT;
        }
    }

    seg->mapped_base = mapped;
    seg->mapped_size = map_size;
    seg->is_mapped   = true;
    img->segment_count++;
    return KIRA_MACHO64_OK;
}

/*
 * requires:   cmd_ptr != NULL, img != NULL, cmd_ptr points to cmdsize readable bytes.
 * ensures:    on KIRA_MACHO64_OK, copies a NUL-terminated non-empty dylib path
 *             (< KIRA_MACHO64_DYLIB_PATH_MAX) into img->dylibs and increments
 *             img->dylib_count. On error, img is unmodified.
 * terminates: O(cmdsize) via memchr.
 * effects:    mutates img->dylibs and img->dylib_count on success.
 */
static int parse_load_dylib(const uint8_t *cmd_ptr,
                            uint32_t cmdsize,
                            kira_exec_macho64_image_t *img) {
    if (cmdsize < sizeof(kira_macho64_dylib_cmd_t)) {
        return KIRA_MACHO64_ERR_TRUNCATED;
    }
    uint32_t name_off = read_u32_le(cmd_ptr + 8);
    if (name_off < sizeof(kira_macho64_dylib_cmd_t) || name_off >= cmdsize) {
        return KIRA_MACHO64_ERR_BAD_DYLIB;
    }

    size_t avail = (size_t)(cmdsize - name_off);
    const char *str = (const char *)(cmd_ptr + name_off);
    const void *nul = memchr(str, '\0', avail);
    if (nul == NULL) {
        return KIRA_MACHO64_ERR_BAD_DYLIB;
    }

    size_t slen = (size_t)((const char *)nul - str);
    if (slen == 0U || slen >= KIRA_MACHO64_DYLIB_PATH_MAX) {
        return KIRA_MACHO64_ERR_BAD_DYLIB;
    }
    if (img->dylib_count >= KIRA_MACHO64_MAX_DYLIBS) {
        return KIRA_MACHO64_ERR_LIMIT;
    }

    memcpy(img->dylibs[img->dylib_count], str, slen + 1U);
    img->dylib_count++;
    return KIRA_MACHO64_OK;
}

/*
 * requires:   cmd_ptr != NULL, img != NULL, cmd_ptr points to cmdsize readable bytes.
 * ensures:    on KIRA_MACHO64_OK, sets img->entryoff, img->stacksize, and
 *             img->has_main = true. Rejects duplicate LC_MAIN commands.
 * terminates: O(1)
 * effects:    mutates img entry metadata on success.
 */
static int parse_lc_main(const uint8_t *cmd_ptr,
                         uint32_t cmdsize,
                         kira_exec_macho64_image_t *img) {
    if (cmdsize < sizeof(kira_macho64_entry_point_cmd_t)) {
        return KIRA_MACHO64_ERR_TRUNCATED;
    }
    if (img->has_main) {
        return KIRA_MACHO64_ERR_BAD_ENTRY;
    }
    img->entryoff  = read_u64_le(cmd_ptr + 8);
    img->stacksize = read_u64_le(cmd_ptr + 16);
    img->has_main  = true;
    return KIRA_MACHO64_OK;
}

/*
 * requires:   img != NULL.
 * ensures:    on KIRA_MACHO64_OK, if img->has_main is true then img->entry_addr
 *             points inside a mapped executable segment covering img->entryoff.
 * terminates: bounded by img->segment_count <= KIRA_MACHO64_MAX_SEGMENTS.
 * effects:    sets img->entry_addr on match.
 */
static int resolve_entry_point(kira_exec_macho64_image_t *img) {
    if (!img->has_main) {
        return KIRA_MACHO64_OK;
    }

    for (uint32_t i = 0U; i < img->segment_count; ++i) {
        const kira_exec_macho64_segment_t *seg = &img->segments[i];
        if (!seg->is_mapped || seg->mapped_base == NULL) {
            continue;
        }
        if ((seg->initprot & KIRA_MACHO64_VM_PROT_EXECUTE) == 0U) {
            continue;
        }
        if (img->entryoff >= seg->fileoff &&
            (img->entryoff - seg->fileoff) < seg->filesize) {
            uint64_t rel = img->entryoff - seg->fileoff;
            if (rel >= (uint64_t)seg->mapped_size) {
                return KIRA_MACHO64_ERR_BAD_ENTRY;
            }
            img->entry_addr = (uint8_t *)seg->mapped_base + (size_t)rel;
            return KIRA_MACHO64_OK;
        }
    }

    return KIRA_MACHO64_ERR_BAD_ENTRY;
}

/*
 * requires:   buf points to at least len readable bytes (checked against NULL);
 *             out_img != NULL.
 * ensures:    on KIRA_MACHO64_OK, out_img->loaded == true, all mapped segments
 *             satisfy strict W^X on initprot/maxprot with non-overlapping VM
 *             ranges, and LC_MAIN (if present) resolves to an executable segment.
 *             On error, any partial mappings are unmapped and out_img is zeroed.
 * terminates: bounded by ncmds <= KIRA_MACHO64_MAX_NCMDS.
 * effects:    allocates/protects/unmaps virtual memory and populates *out_img.
 */
int kira_exec_macho64_load(const uint8_t *buf,
                           size_t len,
                           kira_exec_macho64_image_t *out_img) {
    if (buf == NULL || out_img == NULL) {
        return KIRA_MACHO64_ERR_INVALID_ARG;
    }

    memset(out_img, 0, sizeof(*out_img));

    if (len < sizeof(kira_macho64_header_t)) {
        return KIRA_MACHO64_ERR_TRUNCATED;
    }

    uint32_t magic      = read_u32_le(buf + 0);
    uint32_t cputype    = read_u32_le(buf + 4);
    uint32_t cpusubtype = read_u32_le(buf + 8);
    uint32_t filetype   = read_u32_le(buf + 12);
    uint32_t ncmds      = read_u32_le(buf + 16);
    uint32_t sizeofcmds = read_u32_le(buf + 20);
    uint32_t flags      = read_u32_le(buf + 24);

    if (magic != KIRA_MACHO64_MAGIC) {
        return KIRA_MACHO64_ERR_BAD_MAGIC;
    }

    if (cputype != KIRA_MACHO64_CPU_TYPE_X86_64 &&
        cputype != KIRA_MACHO64_CPU_TYPE_ARM64) {
        return KIRA_MACHO64_ERR_UNSUPPORTED_CPU;
    }

    if (ncmds > KIRA_MACHO64_MAX_NCMDS) {
        return KIRA_MACHO64_ERR_LIMIT;
    }

    if ((size_t)sizeofcmds > len - sizeof(kira_macho64_header_t)) {
        return KIRA_MACHO64_ERR_TRUNCATED;
    }

    out_img->cputype    = cputype;
    out_img->cpusubtype = cpusubtype;
    out_img->filetype   = filetype;
    out_img->flags      = flags;

    size_t page_size = get_page_size();
    size_t cmds_end  = sizeof(kira_macho64_header_t) + (size_t)sizeofcmds;
    size_t cursor    = sizeof(kira_macho64_header_t);

    for (uint32_t i = 0U; i < ncmds; ++i) {
        if (cursor > cmds_end || cmds_end - cursor < sizeof(kira_macho64_load_cmd_t)) {
            kira_exec_macho64_unload(out_img);
            return KIRA_MACHO64_ERR_TRUNCATED;
        }

        const uint8_t *cmd_ptr = buf + cursor;
        uint32_t cmd     = read_u32_le(cmd_ptr + 0);
        uint32_t cmdsize = read_u32_le(cmd_ptr + 4);

        if (cmdsize < sizeof(kira_macho64_load_cmd_t) ||
            (size_t)cmdsize > cmds_end - cursor) {
            kira_exec_macho64_unload(out_img);
            return KIRA_MACHO64_ERR_TRUNCATED;
        }

        int rc = KIRA_MACHO64_OK;
        switch (cmd) {
        case KIRA_MACHO64_LC_SEGMENT_64:
            rc = validate_and_map_segment(buf, len, cmd_ptr, cmdsize, page_size, out_img);
            break;
        case KIRA_MACHO64_LC_MAIN:
            rc = parse_lc_main(cmd_ptr, cmdsize, out_img);
            break;
        case KIRA_MACHO64_LC_LOAD_DYLIB:
            rc = parse_load_dylib(cmd_ptr, cmdsize, out_img);
            break;
        default:
            /* Unknown but well-bounded load commands are skipped cleanly */
            break;
        }

        if (rc != KIRA_MACHO64_OK) {
            kira_exec_macho64_unload(out_img);
            return rc;
        }

        cursor += (size_t)cmdsize;
    }

    int entry_rc = resolve_entry_point(out_img);
    if (entry_rc != KIRA_MACHO64_OK) {
        kira_exec_macho64_unload(out_img);
        return entry_rc;
    }

    out_img->loaded = true;
    return KIRA_MACHO64_OK;
}

/*
 * requires:   img != NULL, img->loaded == true, img->has_main == true,
 *             img->entry_addr != NULL, and img->cputype matches host CPU.
 * ensures:    invokes img->entry_addr(arg0) and stores its return value in
 *             *out_result when out_result != NULL.
 * terminates: depends on loaded entry code.
 * effects:    executes mapped code; writes *out_result if non-NULL.
 */
int kira_exec_macho64_run(const kira_exec_macho64_image_t *img,
                          int64_t arg0,
                          int64_t *out_result) {
    if (img == NULL || !img->loaded) {
        return KIRA_MACHO64_ERR_INVALID_ARG;
    }
    if (!img->has_main || img->entry_addr == NULL) {
        return KIRA_MACHO64_ERR_NO_ENTRY;
    }

#if defined(__x86_64__)
    if (img->cputype != KIRA_MACHO64_CPU_TYPE_X86_64) {
        return KIRA_MACHO64_ERR_ARCH_MISMATCH;
    }
#elif defined(__aarch64__)
    if (img->cputype != KIRA_MACHO64_CPU_TYPE_ARM64) {
        return KIRA_MACHO64_ERR_ARCH_MISMATCH;
    }
#else
    return KIRA_MACHO64_ERR_ARCH_MISMATCH;
#endif

    typedef int64_t (*kira_macho64_entry_fn)(int64_t);
    kira_macho64_entry_fn fn = NULL;
    memcpy(&fn, &img->entry_addr, sizeof(fn));

    int64_t ret = fn(arg0);
    if (out_result != NULL) {
        *out_result = ret;
    }
    return KIRA_MACHO64_OK;
}

/*
 * requires:   none (safe when img == NULL or already unloaded).
 * ensures:    all mapped segments in *img are released via munmap() and *img
 *             is zero-initialized.
 * terminates: bounded by min(img->segment_count, KIRA_MACHO64_MAX_SEGMENTS).
 * effects:    unmaps virtual memory and zeroes *img.
 */
void kira_exec_macho64_unload(kira_exec_macho64_image_t *img) {
    if (img == NULL) {
        return;
    }
    for (uint32_t i = 0U; i < img->segment_count && i < KIRA_MACHO64_MAX_SEGMENTS; ++i) {
        if (img->segments[i].is_mapped &&
            img->segments[i].mapped_base != NULL &&
            img->segments[i].mapped_size > 0U) {
            (void)munmap(img->segments[i].mapped_base, img->segments[i].mapped_size);
        }
    }
    memset(img, 0, sizeof(*img));
}
