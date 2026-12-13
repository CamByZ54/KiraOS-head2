#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_exec_pe64.h"

#include <ctype.h>
#include <setjmp.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Little-endian binary helpers (alignment-safe, strict-aliasing-safe)
 * ========================================================================= */

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
    uint64_t lo = (uint64_t)read_u32_le(p);
    uint64_t hi = (uint64_t)read_u32_le(p + 4);
    return lo | (hi << 32);
}

static void write_u64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
    p[4] = (uint8_t)((v >> 32) & 0xFFU);
    p[5] = (uint8_t)((v >> 40) & 0xFFU);
    p[6] = (uint8_t)((v >> 48) & 0xFFU);
    p[7] = (uint8_t)((v >> 56) & 0xFFU);
}

static size_t host_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        return 4096U;
    }
    return (size_t)ps;
}

static bool is_power_of_two(uint32_t v) {
    return v != 0U && (v & (v - 1U)) == 0U;
}

static bool align_up_checked(size_t val, size_t align, size_t *out) {
    if (align == 0U) {
        return false;
    }
    size_t rem = val % align;
    if (rem == 0U) {
        *out = val;
        return true;
    }
    size_t add = align - rem;
    if (val > SIZE_MAX - add) {
        return false;
    }
    *out = val + add;
    return true;
}

static bool str_eq_ascii_ci(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)tolower((unsigned char)*a);
        unsigned char cb = (unsigned char)tolower((unsigned char)*b);
        if (ca != cb) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool read_cstr_bounded(const uint8_t *base,
                              size_t image_size,
                              uint32_t rva,
                              char *dst,
                              size_t dst_cap) {
    if (dst_cap == 0U || (size_t)rva >= image_size) {
        return false;
    }
    size_t max_scan = image_size - (size_t)rva;
    if (max_scan > dst_cap - 1U) {
        max_scan = dst_cap - 1U;
    }
    const uint8_t *src = base + rva;
    for (size_t i = 0; i < max_scan; i++) {
        if (src[i] == 0U) {
            dst[i] = '\0';
            return true;
        }
        dst[i] = (char)src[i];
    }
    if ((size_t)rva + max_scan < image_size && src[max_scan] == 0U) {
        dst[max_scan] = '\0';
        return true;
    }
    return false;
}

/* =========================================================================
 * Win64-to-SysV ABI trampoline & built-in IAT stub table
 * ========================================================================= */

typedef struct {
    jmp_buf  env;
    uint32_t exit_code;
    bool     active;
    bool     exited;
} kira_pe64_exit_ctx_t;

static _Thread_local kira_pe64_exit_ctx_t g_pe64_exit_ctx;

#if defined(__x86_64__)

static uint32_t __attribute__((ms_abi)) kira_win64_GetCurrentProcessId(void) {
    pid_t pid = getpid();
    return (uint32_t)pid;
}

static uint64_t __attribute__((ms_abi)) kira_win64_GetTickCount64(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void __attribute__((ms_abi)) kira_win64_ExitProcess(uint32_t exit_code) {
    if (g_pe64_exit_ctx.active) {
        g_pe64_exit_ctx.exit_code = exit_code;
        g_pe64_exit_ctx.exited = true;
        longjmp(g_pe64_exit_ctx.env, 1);
    }
    _exit((int)(exit_code & 0xFFU));
}

typedef struct {
    const char *dll_name;
    const char *func_name;
    uintptr_t   stub_addr;
} kira_pe64_iat_stub_t;

static kira_pe64_status_t lookup_builtin_stub(const char *dll_name,
                                              const char *func_name,
                                              uint64_t *out_addr) {
    const kira_pe64_iat_stub_t table[] = {
        { "kernel32.dll", "GetCurrentProcessId", (uintptr_t)&kira_win64_GetCurrentProcessId },
        { "kernel32.dll", "GetTickCount64",      (uintptr_t)&kira_win64_GetTickCount64 },
        { "kernel32.dll", "ExitProcess",         (uintptr_t)&kira_win64_ExitProcess }
    };
    const size_t count = sizeof(table) / sizeof(table[0]);

    for (size_t i = 0; i < count; i++) {
        if (str_eq_ascii_ci(dll_name, table[i].dll_name) &&
            strcmp(func_name, table[i].func_name) == 0) {
            *out_addr = (uint64_t)table[i].stub_addr;
            return KIRA_PE64_OK;
        }
    }
    return KIRA_PE64_ERR_IMPORT;
}

#else

static kira_pe64_status_t lookup_builtin_stub(const char *dll_name,
                                              const char *func_name,
                                              uint64_t *out_addr) {
    (void)dll_name;
    (void)func_name;
    (void)out_addr;
    return KIRA_PE64_ERR_UNSUPPORTED_ARCH;
}

#endif /* defined(__x86_64__) */

kira_pe64_status_t kira_exec_pe64_resolve_import(const char *dll_name,
                                                 const char *func_name,
                                                 uint64_t *out_addr) {
    if (dll_name == NULL || func_name == NULL || out_addr == NULL) {
        return KIRA_PE64_ERR_INVALID_ARG;
    }
    if (dll_name[0] == '\0' || func_name[0] == '\0') {
        return KIRA_PE64_ERR_INVALID_ARG;
    }
    *out_addr = 0U;
    return lookup_builtin_stub(dll_name, func_name, out_addr);
}

/* =========================================================================
 * Relocation and Import Directory processing
 * ========================================================================= */

static bool rva_range_in_any_section(const kira_pe64_image_t *img,
                                     uint64_t rva,
                                     uint64_t len) {
    if (len == 0U || rva > (uint64_t)img->size_of_image ||
        len > (uint64_t)img->size_of_image - rva) {
        return false;
    }
    for (uint16_t i = 0; i < img->section_count; i++) {
        const kira_pe64_section_t *s = &img->sections[i];
        uint64_t span = (s->virtual_size > s->raw_size) ? s->virtual_size : s->raw_size;
        uint64_t start = (uint64_t)s->virtual_address;
        if (rva >= start && rva + len <= start + span) {
            return true;
        }
    }
    return false;
}

static kira_pe64_status_t apply_base_relocations(kira_pe64_image_t *img,
                                                 uint32_t reloc_rva,
                                                 uint32_t reloc_size) {
    if (reloc_rva == 0U || reloc_size == 0U) {
        return KIRA_PE64_OK;
    }
    if ((size_t)reloc_rva > img->size_of_image ||
        (size_t)reloc_size > img->size_of_image - (size_t)reloc_rva) {
        return KIRA_PE64_ERR_RELOC;
    }

    uint8_t *base = (uint8_t *)img->base;
    uint64_t delta = (uint64_t)(uintptr_t)base - img->preferred_base;
    uint32_t pos = 0U;

    while (pos < reloc_size) {
        if (reloc_size - pos < 8U) {
            return KIRA_PE64_ERR_RELOC;
        }
        const uint8_t *blk = base + reloc_rva + pos;
        uint32_t page_rva = read_u32_le(blk);
        uint32_t block_size = read_u32_le(blk + 4);

        if (block_size < 8U || (block_size & 1U) != 0U ||
            block_size > reloc_size - pos) {
            return KIRA_PE64_ERR_RELOC;
        }

        uint32_t entry_count = (block_size - 8U) / 2U;
        for (uint32_t i = 0; i < entry_count; i++) {
            uint16_t entry = read_u16_le(blk + 8U + (size_t)i * 2U);
            uint16_t rtype = (uint16_t)(entry >> 12);
            uint16_t roff = (uint16_t)(entry & 0x0FFFU);

            if (rtype == KIRA_PE64_REL_BASED_ABSOLUTE) {
                continue;
            }
            if (rtype == KIRA_PE64_REL_BASED_DIR64) {
                uint64_t target_rva = (uint64_t)page_rva + (uint64_t)roff;
                if (!rva_range_in_any_section(img, target_rva, 8U)) {
                    return KIRA_PE64_ERR_RELOC;
                }
                uint8_t *slot = base + target_rva;
                uint64_t cur = read_u64_le(slot);
                write_u64_le(slot, cur + delta);
                img->relocs_applied++;
            } else {
                return KIRA_PE64_ERR_RELOC;
            }
        }
        pos += block_size;
    }

    return KIRA_PE64_OK;
}

static kira_pe64_status_t resolve_import_directory(kira_pe64_image_t *img,
                                                   uint32_t imp_rva,
                                                   uint32_t imp_size) {
    if (imp_rva == 0U || imp_size == 0U) {
        return KIRA_PE64_OK;
    }
    if ((size_t)imp_rva > img->size_of_image ||
        (size_t)imp_size > img->size_of_image - (size_t)imp_rva) {
        return KIRA_PE64_ERR_IMPORT;
    }

    uint8_t *base = (uint8_t *)img->base;
    uint32_t pos = 0U;

    while (pos + 20U <= imp_size) {
        const uint8_t *desc = base + imp_rva + pos;
        uint32_t orig_first_thunk = read_u32_le(desc + 0);
        uint32_t time_date_stamp  = read_u32_le(desc + 4);
        uint32_t forwarder_chain  = read_u32_le(desc + 8);
        uint32_t name_rva         = read_u32_le(desc + 12);
        uint32_t first_thunk      = read_u32_le(desc + 16);

        if (orig_first_thunk == 0U && time_date_stamp == 0U &&
            forwarder_chain == 0U && name_rva == 0U && first_thunk == 0U) {
            break;
        }
        if (name_rva == 0U || first_thunk == 0U) {
            return KIRA_PE64_ERR_IMPORT;
        }

        char dll_name[256];
        if (!read_cstr_bounded(base, img->size_of_image, name_rva,
                               dll_name, sizeof(dll_name))) {
            return KIRA_PE64_ERR_IMPORT;
        }

        uint32_t ilt_rva = (orig_first_thunk != 0U) ? orig_first_thunk : first_thunk;
        uint32_t iat_rva = first_thunk;

        for (uint32_t idx = 0; idx < KIRA_PE64_MAX_IMPORTS; idx++) {
            if (!rva_range_in_any_section(img, (uint64_t)ilt_rva, 8U) ||
                !rva_range_in_any_section(img, (uint64_t)iat_rva, 8U)) {
                return KIRA_PE64_ERR_IMPORT;
            }
            uint64_t thunk = read_u64_le(base + ilt_rva);
            if (thunk == 0U) {
                break;
            }
            if ((thunk & (1ULL << 63)) != 0U) {
                /* Ordinal imports are not supported by the built-in stub table. */
                return KIRA_PE64_ERR_IMPORT;
            }
            if (thunk > (uint64_t)img->size_of_image - 3U) {
                return KIRA_PE64_ERR_IMPORT;
            }

            char func_name[256];
            if (!read_cstr_bounded(base, img->size_of_image,
                                   (uint32_t)thunk + 2U,
                                   func_name, sizeof(func_name))) {
                return KIRA_PE64_ERR_IMPORT;
            }

            uint64_t resolved = 0U;
            kira_pe64_status_t st = kira_exec_pe64_resolve_import(
                dll_name, func_name, &resolved);
            if (st != KIRA_PE64_OK) {
                return st;
            }

            write_u64_le(base + iat_rva, resolved);
            img->imports_resolved++;

            if (ilt_rva > UINT32_MAX - 8U || iat_rva > UINT32_MAX - 8U) {
                return KIRA_PE64_ERR_IMPORT;
            }
            ilt_rva += 8U;
            iat_rva += 8U;
        }

        pos += 20U;
    }

    return KIRA_PE64_OK;
}

/* =========================================================================
 * Loader & Unloader
 * ========================================================================= */

kira_pe64_status_t kira_exec_pe64_load(const uint8_t *pe_bytes,
                                       size_t pe_len,
                                       kira_pe64_image_t *out_img) {
    if (pe_bytes == NULL || out_img == NULL) {
        return KIRA_PE64_ERR_INVALID_ARG;
    }
    memset(out_img, 0, sizeof(*out_img));

    /* 1. Validate DOS header */
    if (pe_len < 64U) {
        return KIRA_PE64_ERR_TRUNCATED;
    }
    if (read_u16_le(pe_bytes) != KIRA_PE64_DOS_MAGIC) {
        return KIRA_PE64_ERR_BAD_DOS_MAGIC;
    }

    uint32_t e_lfanew = read_u32_le(pe_bytes + 0x3C);
    if (e_lfanew < 64U || (size_t)e_lfanew >= pe_len) {
        return KIRA_PE64_ERR_BAD_LFANEW;
    }
    if (pe_len - (size_t)e_lfanew < 24U) {
        return KIRA_PE64_ERR_TRUNCATED;
    }

    /* 2. Validate PE signature & COFF File Header */
    const uint8_t *nt = pe_bytes + e_lfanew;
    if (read_u32_le(nt) != KIRA_PE64_PE_SIGNATURE) {
        return KIRA_PE64_ERR_BAD_PE_SIG;
    }

    const uint8_t *coff = nt + 4U;
    uint16_t machine = read_u16_le(coff + 0);
    if (machine != KIRA_PE64_MACHINE_AMD64) {
        return KIRA_PE64_ERR_BAD_MACHINE;
    }

    uint16_t num_sections = read_u16_le(coff + 2);
    if (num_sections == 0U || num_sections > KIRA_PE64_MAX_SECTIONS) {
        return KIRA_PE64_ERR_BAD_SECTIONS;
    }

    uint16_t opt_size = read_u16_le(coff + 16);
    if (opt_size < 112U) {
        return KIRA_PE64_ERR_TRUNCATED;
    }

    size_t opt_off = (size_t)e_lfanew + 24U;
    if (opt_off > pe_len || pe_len - opt_off < (size_t)opt_size) {
        return KIRA_PE64_ERR_TRUNCATED;
    }

    /* 3. Validate PE32+ Optional Header */
    const uint8_t *opt = pe_bytes + opt_off;
    if (read_u16_le(opt) != KIRA_PE64_OPT_MAGIC_PE32PLUS) {
        return KIRA_PE64_ERR_BAD_OPT_MAGIC;
    }

    uint32_t entry_rva        = read_u32_le(opt + 16);
    uint64_t preferred_base   = read_u64_le(opt + 24);
    uint32_t section_align    = read_u32_le(opt + 32);
    uint32_t size_of_image    = read_u32_le(opt + 56);
    uint32_t size_of_headers  = read_u32_le(opt + 60);
    uint16_t subsystem        = read_u16_le(opt + 68);
    uint16_t dll_chars        = read_u16_le(opt + 70);
    uint32_t num_data_dirs    = read_u32_le(opt + 108);

    if (num_data_dirs > KIRA_PE64_MAX_DATA_DIRS ||
        112U + (size_t)num_data_dirs * 8U > (size_t)opt_size) {
        return KIRA_PE64_ERR_TRUNCATED;
    }

    size_t page_sz = host_page_size();
    if (!is_power_of_two(section_align) || (size_t)section_align < page_sz) {
        return KIRA_PE64_ERR_BOUNDS;
    }
    if (size_of_image < page_sz || size_of_image > KIRA_PE64_MAX_IMAGE_SIZE) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    size_t sec_table_off = opt_off + (size_t)opt_size;
    size_t sec_table_bytes = (size_t)num_sections * 40U;
    if (sec_table_off > pe_len || pe_len - sec_table_off < sec_table_bytes) {
        return KIRA_PE64_ERR_TRUNCATED;
    }

    size_t min_headers = sec_table_off + sec_table_bytes;
    if (size_of_headers < min_headers ||
        (size_t)size_of_headers > pe_len ||
        size_of_headers > size_of_image) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    size_t headers_page_end = 0U;
    if (!align_up_checked((size_t)size_of_headers, page_sz, &headers_page_end)) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    /* Extract relevant data directories */
    uint32_t imp_rva = 0U, imp_size = 0U;
    uint32_t reloc_rva = 0U, reloc_size = 0U;
    if (num_data_dirs > KIRA_PE64_DIR_IMPORT) {
        const uint8_t *d = opt + 112U + (size_t)KIRA_PE64_DIR_IMPORT * 8U;
        imp_rva = read_u32_le(d);
        imp_size = read_u32_le(d + 4);
    }
    if (num_data_dirs > KIRA_PE64_DIR_BASERELOC) {
        const uint8_t *d = opt + 112U + (size_t)KIRA_PE64_DIR_BASERELOC * 8U;
        reloc_rva = read_u32_le(d);
        reloc_size = read_u32_le(d + 4);
    }

    /* 4. Parse & validate sections (strict W^X + page isolation + bounds) */
    size_t mapped_size = 0U;
    if (!align_up_checked((size_t)size_of_image, page_sz, &mapped_size)) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    bool entry_in_exec_section = (entry_rva == 0U);

    for (uint16_t i = 0; i < num_sections; i++) {
        const uint8_t *sh = pe_bytes + sec_table_off + (size_t)i * 40U;
        kira_pe64_section_t *sec = &out_img->sections[i];

        memcpy(sec->name, sh, 8U);
        sec->name[8] = '\0';
        sec->virtual_size    = read_u32_le(sh + 8);
        sec->virtual_address = read_u32_le(sh + 12);
        sec->raw_size        = read_u32_le(sh + 16);
        sec->raw_offset      = read_u32_le(sh + 20);
        sec->characteristics = read_u32_le(sh + 36);

        /* Enforce strict W^X: reject any writable + executable section */
        if ((sec->characteristics & KIRA_PE64_SCN_MEM_WRITE) != 0U &&
            (sec->characteristics & KIRA_PE64_SCN_MEM_EXECUTE) != 0U) {
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_WX_VIOLATION;
        }

        /* Section must be page-aligned and not overlap PE headers */
        if ((size_t)sec->virtual_address < headers_page_end ||
            ((size_t)sec->virtual_address % page_sz) != 0U) {
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_BOUNDS;
        }

        uint32_t span = (sec->virtual_size > sec->raw_size)
                            ? sec->virtual_size
                            : sec->raw_size;
        if (span == 0U ||
            sec->virtual_address > size_of_image ||
            span > size_of_image - sec->virtual_address) {
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_BOUNDS;
        }

        if (sec->raw_size > 0U) {
            if ((size_t)sec->raw_offset > pe_len ||
                (size_t)sec->raw_size > pe_len - (size_t)sec->raw_offset) {
                memset(out_img, 0, sizeof(*out_img));
                return KIRA_PE64_ERR_BOUNDS;
            }
        }

        size_t sec_end_aligned = 0U;
        if (!align_up_checked((size_t)sec->virtual_address + (size_t)span,
                              page_sz, &sec_end_aligned) ||
            sec_end_aligned > mapped_size) {
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_BOUNDS;
        }

        /* Ensure page-level non-overlap with all prior sections */
        for (uint16_t j = 0; j < i; j++) {
            const kira_pe64_section_t *prev = &out_img->sections[j];
            uint32_t prev_span = (prev->virtual_size > prev->raw_size)
                                     ? prev->virtual_size
                                     : prev->raw_size;
            size_t prev_end_aligned = 0U;
            if (!align_up_checked((size_t)prev->virtual_address + (size_t)prev_span,
                                  page_sz, &prev_end_aligned)) {
                memset(out_img, 0, sizeof(*out_img));
                return KIRA_PE64_ERR_BOUNDS;
            }
            size_t a_start = (size_t)sec->virtual_address;
            size_t b_start = (size_t)prev->virtual_address;
            if (a_start < prev_end_aligned && b_start < sec_end_aligned) {
                memset(out_img, 0, sizeof(*out_img));
                return KIRA_PE64_ERR_BOUNDS;
            }
        }

        int prot = PROT_NONE;
        if ((sec->characteristics & KIRA_PE64_SCN_MEM_READ) != 0U) {
            prot |= PROT_READ;
        }
        if ((sec->characteristics & KIRA_PE64_SCN_MEM_WRITE) != 0U) {
            prot |= PROT_WRITE;
        }
        if ((sec->characteristics & KIRA_PE64_SCN_MEM_EXECUTE) != 0U) {
            prot |= PROT_EXEC;
        }
        sec->mmap_prot = prot;

        if (entry_rva != 0U &&
            (sec->characteristics & KIRA_PE64_SCN_MEM_EXECUTE) != 0U &&
            entry_rva >= sec->virtual_address &&
            entry_rva < sec->virtual_address + span) {
            entry_in_exec_section = true;
        }
    }

    if (!entry_in_exec_section) {
        memset(out_img, 0, sizeof(*out_img));
        return KIRA_PE64_ERR_BOUNDS;
    }

    /* 5. Map anonymous RW pages and populate headers + sections */
    void *base = mmap(NULL, mapped_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        memset(out_img, 0, sizeof(*out_img));
        return KIRA_PE64_ERR_MMAP;
    }

    memcpy(base, pe_bytes, (size_t)size_of_headers);
    for (uint16_t i = 0; i < num_sections; i++) {
        const kira_pe64_section_t *sec = &out_img->sections[i];
        if (sec->raw_size > 0U) {
            memcpy((uint8_t *)base + sec->virtual_address,
                   pe_bytes + sec->raw_offset,
                   (size_t)sec->raw_size);
        }
    }

    out_img->base                = base;
    out_img->mapped_size         = mapped_size;
    out_img->preferred_base      = preferred_base;
    out_img->size_of_image       = size_of_image;
    out_img->size_of_headers     = size_of_headers;
    out_img->entry_rva           = entry_rva;
    out_img->section_alignment   = section_align;
    out_img->subsystem           = subsystem;
    out_img->dll_characteristics = dll_chars;
    out_img->section_count       = num_sections;

    /* 6. Apply DIR64 base relocations while pages are still RW */
    kira_pe64_status_t st = apply_base_relocations(out_img, reloc_rva, reloc_size);
    if (st != KIRA_PE64_OK) {
        munmap(base, mapped_size);
        memset(out_img, 0, sizeof(*out_img));
        return st;
    }

    /* 7. Resolve IAT imports while pages are still RW */
    st = resolve_import_directory(out_img, imp_rva, imp_size);
    if (st != KIRA_PE64_OK) {
        munmap(base, mapped_size);
        memset(out_img, 0, sizeof(*out_img));
        return st;
    }

    /* 8. Transition memory protections under strict W^X */
    if (mprotect(base, mapped_size, PROT_NONE) != 0) {
        munmap(base, mapped_size);
        memset(out_img, 0, sizeof(*out_img));
        return KIRA_PE64_ERR_MPROTECT;
    }
    if (mprotect(base, headers_page_end, PROT_READ) != 0) {
        munmap(base, mapped_size);
        memset(out_img, 0, sizeof(*out_img));
        return KIRA_PE64_ERR_MPROTECT;
    }
    for (uint16_t i = 0; i < num_sections; i++) {
        const kira_pe64_section_t *sec = &out_img->sections[i];
        uint32_t span = (sec->virtual_size > sec->raw_size)
                            ? sec->virtual_size
                            : sec->raw_size;
        size_t sec_len = 0U;
        if (!align_up_checked((size_t)span, page_sz, &sec_len) ||
            mprotect((uint8_t *)base + sec->virtual_address,
                     sec_len, sec->mmap_prot) != 0) {
            munmap(base, mapped_size);
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_MPROTECT;
        }
    }

    out_img->loaded = true;
    return KIRA_PE64_OK;
}

kira_pe64_status_t kira_exec_pe64_call_entry(const kira_pe64_image_t *img,
                                             uint64_t arg0,
                                             uint64_t arg1,
                                             uint64_t arg2,
                                             uint64_t arg3,
                                             uint64_t *out_return_value) {
    if (img == NULL || !img->loaded || img->base == NULL) {
        return KIRA_PE64_ERR_INVALID_ARG;
    }
    if (img->entry_rva == 0U || img->entry_rva >= img->size_of_image) {
        return KIRA_PE64_ERR_NO_ENTRY;
    }

#if defined(__x86_64__)
    typedef uint64_t (__attribute__((ms_abi)) *pe64_entry_fn)(
        uint64_t, uint64_t, uint64_t, uint64_t);

    uintptr_t entry_addr = (uintptr_t)((const uint8_t *)img->base + img->entry_rva);
    pe64_entry_fn entry_fn = (pe64_entry_fn)entry_addr;

    kira_pe64_exit_ctx_t prev_ctx = g_pe64_exit_ctx;
    g_pe64_exit_ctx.active = true;
    g_pe64_exit_ctx.exited = false;
    g_pe64_exit_ctx.exit_code = 0U;

    uint64_t result = 0U;
    if (setjmp(g_pe64_exit_ctx.env) == 0) {
        result = entry_fn(arg0, arg1, arg2, arg3);
    } else {
        result = (uint64_t)g_pe64_exit_ctx.exit_code;
    }

    g_pe64_exit_ctx = prev_ctx;

    if (out_return_value != NULL) {
        *out_return_value = result;
    }
    return KIRA_PE64_OK;
#else
    (void)arg0;
    (void)arg1;
    (void)arg2;
    (void)arg3;
    (void)out_return_value;
    return KIRA_PE64_ERR_UNSUPPORTED_ARCH;
#endif
}

void kira_exec_pe64_unload(kira_pe64_image_t *img) {
    if (img == NULL) {
        return;
    }
    if (img->loaded && img->base != NULL && img->mapped_size > 0U) {
        (void)munmap(img->base, img->mapped_size);
    }
    memset(img, 0, sizeof(*img));
}

const char *kira_exec_pe64_strerror(kira_pe64_status_t status) {
    switch (status) {
        case KIRA_PE64_OK:                   return "ok";
        case KIRA_PE64_ERR_INVALID_ARG:      return "invalid argument";
        case KIRA_PE64_ERR_TRUNCATED:        return "truncated PE image";
        case KIRA_PE64_ERR_BAD_DOS_MAGIC:    return "invalid DOS MZ signature";
        case KIRA_PE64_ERR_BAD_LFANEW:       return "invalid e_lfanew offset";
        case KIRA_PE64_ERR_BAD_PE_SIG:       return "invalid PE signature";
        case KIRA_PE64_ERR_BAD_MACHINE:      return "unsupported COFF machine (expected AMD64)";
        case KIRA_PE64_ERR_BAD_OPT_MAGIC:    return "invalid optional header magic (expected PE32+)";
        case KIRA_PE64_ERR_BAD_SECTIONS:     return "invalid section count";
        case KIRA_PE64_ERR_WX_VIOLATION:     return "W^X policy violation (writable and executable section)";
        case KIRA_PE64_ERR_BOUNDS:           return "section or header bounds violation";
        case KIRA_PE64_ERR_RELOC:            return "invalid base relocation table";
        case KIRA_PE64_ERR_IMPORT:           return "import resolution failed";
        case KIRA_PE64_ERR_MMAP:             return "mmap failed";
        case KIRA_PE64_ERR_MPROTECT:         return "mprotect failed";
        case KIRA_PE64_ERR_NO_ENTRY:         return "image has no valid entry point";
        case KIRA_PE64_ERR_UNSUPPORTED_ARCH: return "unsupported host CPU architecture";
        default:                             return "unknown error";
    }
}
