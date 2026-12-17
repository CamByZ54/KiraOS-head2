#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_exec_pe64.h"
#include "kira_hugepage.h"
#include "kira_pe.h"

#include <ctype.h>
#include <setjmp.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

extern int8_t   kira_pe_truss_anomaly_score_i8(const kira_pe_info_t *info);
extern uint64_t kira_pe_hash_bytes_fast(const uint8_t *data, size_t len);

_Static_assert(sizeof(kira_pe_info_t) + sizeof(kira_pe_map_plan_t) < 32768U,
               "PE64 loader stack structures must remain well below 64 KiB");

/* =========================================================================
 * Little-endian binary helpers (alignment-safe, strict-aliasing-safe)
 * ========================================================================= */

/*
 * Contract: read_u16_le
 *   requires:   p != NULL and p[0..1] readable.
 *   ensures:    returns little-endian uint16_t at p.
 *   terminates: constant time.
 *   effects:    reads p[0..1].
 */
static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Contract: read_u32_le
 *   requires:   p != NULL and p[0..3] readable.
 *   ensures:    returns little-endian uint32_t at p.
 *   terminates: constant time.
 *   effects:    reads p[0..3].
 */
static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: read_u64_le
 *   requires:   p != NULL and p[0..7] readable.
 *   ensures:    returns little-endian uint64_t at p.
 *   terminates: constant time.
 *   effects:    reads p[0..7].
 */
static uint64_t read_u64_le(const uint8_t *p) {
    uint64_t lo = (uint64_t)read_u32_le(p);
    uint64_t hi = (uint64_t)read_u32_le(p + 4);
    return lo | (hi << 32);
}

/*
 * Contract: write_u64_le
 *   requires:   p != NULL and p[0..7] writable.
 *   ensures:    writes v in little-endian byte order at p[0..7].
 *   terminates: constant time.
 *   effects:    mutates p[0..7].
 */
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

/*
 * Contract: host_page_size
 *   requires:   true.
 *   ensures:    returns host OS page size (>= 4096, power of two fallback).
 *   terminates: constant time.
 *   effects:    queries sysconf(_SC_PAGESIZE).
 */
static size_t host_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        return 4096U;
    }
    return (size_t)ps;
}

/*
 * Contract: align_up_checked
 *   requires:   out != NULL.
 *   ensures:    returns true and writes smallest multiple of align >= val to *out
 *               iff align > 0 and no size_t overflow occurs.
 *   terminates: constant time.
 *   effects:    writes *out on success.
 */
static bool align_up_checked(size_t val, size_t align, size_t *out) {
    if (align == 0U || out == NULL) {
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

/*
 * Contract: str_eq_ascii_ci
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff a and b are non-NULL and match case-insensitively.
 *   terminates: bounded by min(strlen(a), strlen(b)).
 *   effects:    none (pure).
 */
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

/*
 * Contract: read_cstr_bounded
 *   requires:   base != NULL && dst != NULL && dst_cap > 0.
 *   ensures:    copies NUL-terminated string from base + rva into dst[0..dst_cap)
 *               within image_size; returns false on truncation or out-of-bounds.
 *   terminates: bounded by min(image_size - rva, dst_cap).
 *   effects:    writes dst[0..dst_cap - 1].
 */
static bool read_cstr_bounded(const uint8_t *base,
                              size_t image_size,
                              uint32_t rva,
                              char *dst,
                              size_t dst_cap) {
    if (base == NULL || dst == NULL || dst_cap == 0U || (size_t)rva >= image_size) {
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
 * Win64-to-SysV ABI trampoline & KnownDlls built-in IAT stub table
 * ========================================================================= */

typedef struct {
    jmp_buf  env;
    uint32_t exit_code;
    bool     active;
    bool     exited;
} kira_pe64_exit_ctx_t;

static _Thread_local kira_pe64_exit_ctx_t g_pe64_exit_ctx;
static _Thread_local uint32_t             g_pe64_last_error;

#if defined(__x86_64__)

/*
 * Contract: kira_win64_GetCurrentProcessId
 *   requires:   called under Microsoft x64 ABI.
 *   ensures:    returns current POSIX PID truncated to Win32 DWORD.
 *   terminates: constant time syscall.
 *   effects:    none.
 */
static uint32_t __attribute__((ms_abi)) kira_win64_GetCurrentProcessId(void) {
    return (uint32_t)getpid();
}

/*
 * Contract: kira_win64_GetCurrentThreadId
 *   requires:   called under Microsoft x64 ABI.
 *   ensures:    returns stable non-zero thread identifier.
 *   terminates: constant time.
 *   effects:    none.
 */
static uint32_t __attribute__((ms_abi)) kira_win64_GetCurrentThreadId(void) {
    uintptr_t tid_addr = (uintptr_t)&g_pe64_exit_ctx;
    uint32_t id = (uint32_t)(tid_addr ^ (tid_addr >> 32));
    return (id == 0U) ? 1U : id;
}

/*
 * Contract: kira_win64_GetTickCount64
 *   requires:   called under Microsoft x64 ABI.
 *   ensures:    returns monotonic millisecond counter via CLOCK_MONOTONIC.
 *   terminates: constant time syscall.
 *   effects:    none.
 */
static uint64_t __attribute__((ms_abi)) kira_win64_GetTickCount64(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/*
 * Contract: kira_win64_QueryPerformanceCounter
 *   requires:   out_cnt != NULL (Microsoft x64 ABI).
 *   ensures:    writes monotonic nanosecond counter to *out_cnt and returns 1.
 *   terminates: constant time syscall.
 *   effects:    writes *out_cnt.
 */
static int32_t __attribute__((ms_abi)) kira_win64_QueryPerformanceCounter(int64_t *out_cnt) {
    if (out_cnt == NULL) {
        return 0;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        *out_cnt = 0;
        return 0;
    }
    *out_cnt = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return 1;
}

/*
 * Contract: kira_win64_QueryPerformanceFrequency
 *   requires:   out_freq != NULL (Microsoft x64 ABI).
 *   ensures:    writes 1000000000 (1 ns tick resolution) to *out_freq and returns 1.
 *   terminates: constant time.
 *   effects:    writes *out_freq.
 */
static int32_t __attribute__((ms_abi)) kira_win64_QueryPerformanceFrequency(int64_t *out_freq) {
    if (out_freq == NULL) {
        return 0;
    }
    *out_freq = 1000000000LL;
    return 1;
}

/*
 * Contract: kira_win64_GetLastError / SetLastError
 *   requires:   called under Microsoft x64 ABI.
 *   ensures:    gets/sets thread-local Win32 last-error code.
 *   terminates: constant time.
 *   effects:    reads/mutates thread-local g_pe64_last_error.
 */
static uint32_t __attribute__((ms_abi)) kira_win64_GetLastError(void) {
    return g_pe64_last_error;
}

static void __attribute__((ms_abi)) kira_win64_SetLastError(uint32_t err) {
    g_pe64_last_error = err;
}

/*
 * Contract: kira_win64_ExitProcess
 *   requires:   called under Microsoft x64 ABI.
 *   ensures:    traps cleanly via longjmp if kira_exec_pe64_call_entry is active;
 *               otherwise exits process with exit_code & 0xFF.
 *   terminates: non-local jump or process termination.
 *   effects:    updates g_pe64_exit_ctx and transfers control.
 */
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
    uint16_t    ordinal;
    uintptr_t   stub_addr;
} kira_pe64_iat_stub_t;

/*
 * Contract: lookup_builtin_stub
 *   requires:   dll_name != NULL && func_name != NULL && out_addr != NULL.
 *   ensures:    resolves KnownDlls named or ordinal ("#N") import against
 *               the static read-only stub table; returns KIRA_PE64_OK or
 *               KIRA_PE64_ERR_IMPORT.
 *   terminates: bounded by static stub table length.
 *   effects:    writes *out_addr on match.
 */
static kira_pe64_status_t lookup_builtin_stub(const char *dll_name,
                                              const char *func_name,
                                              uint64_t *out_addr) {
    static const kira_pe64_iat_stub_t table[] = {
        { "kernel32.dll",   "GetCurrentProcessId",       1U, (uintptr_t)&kira_win64_GetCurrentProcessId },
        { "kernel32.dll",   "GetTickCount64",            2U, (uintptr_t)&kira_win64_GetTickCount64 },
        { "kernel32.dll",   "ExitProcess",               3U, (uintptr_t)&kira_win64_ExitProcess },
        { "kernel32.dll",   "GetCurrentThreadId",        4U, (uintptr_t)&kira_win64_GetCurrentThreadId },
        { "kernel32.dll",   "GetLastError",              5U, (uintptr_t)&kira_win64_GetLastError },
        { "kernel32.dll",   "SetLastError",              6U, (uintptr_t)&kira_win64_SetLastError },
        { "kernel32.dll",   "QueryPerformanceCounter",   7U, (uintptr_t)&kira_win64_QueryPerformanceCounter },
        { "kernel32.dll",   "QueryPerformanceFrequency", 8U, (uintptr_t)&kira_win64_QueryPerformanceFrequency },
        { "kernelbase.dll", "GetCurrentProcessId",       1U, (uintptr_t)&kira_win64_GetCurrentProcessId },
        { "kernelbase.dll", "GetTickCount64",            2U, (uintptr_t)&kira_win64_GetTickCount64 },
        { "kernelbase.dll", "GetLastError",              5U, (uintptr_t)&kira_win64_GetLastError },
        { "kernelbase.dll", "SetLastError",              6U, (uintptr_t)&kira_win64_SetLastError },
        { "ntdll.dll",      "RtlExitUserProcess",        3U, (uintptr_t)&kira_win64_ExitProcess }
    };
    const size_t count = sizeof(table) / sizeof(table[0]);

    uint16_t ord = 0U;
    bool by_ordinal = false;
    if (func_name[0] == '#' && func_name[1] >= '0' && func_name[1] <= '9') {
        uint32_t acc = 0U;
        by_ordinal = true;
        for (size_t k = 1U; func_name[k] != '\0'; k++) {
            if (func_name[k] < '0' || func_name[k] > '9' || acc > 6553U) {
                by_ordinal = false;
                break;
            }
            acc = acc * 10U + (uint32_t)(func_name[k] - '0');
        }
        if (by_ordinal && acc > 0U && acc <= 65535U) {
            ord = (uint16_t)acc;
        } else {
            by_ordinal = false;
        }
    }

    for (size_t i = 0; i < count; i++) {
        if (!str_eq_ascii_ci(dll_name, table[i].dll_name)) {
            continue;
        }
        if (by_ordinal) {
            if (table[i].ordinal == ord) {
                *out_addr = (uint64_t)table[i].stub_addr;
                return KIRA_PE64_OK;
            }
        } else if (strcmp(func_name, table[i].func_name) == 0) {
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

/*
 * Contract: kira_exec_pe64_resolve_import
 *   requires:   dll_name != NULL && func_name != NULL && out_addr != NULL.
 *   ensures:    resolves named or ordinal ("#N") Win64 KnownDlls import into
 *               *out_addr, or returns KIRA_PE64_ERR_INVALID_ARG / _IMPORT.
 *   terminates: bounded by static stub table length.
 *   effects:    writes *out_addr.
 */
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

/*
 * Contract: rva_range_in_any_section
 *   requires:   img != NULL.
 *   ensures:    returns true iff [rva, rva + len) lies within img->size_of_image
 *               and is fully contained within a single section.
 *   terminates: bounded by img->section_count <= KIRA_PE64_MAX_SECTIONS.
 *   effects:    none (pure).
 */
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

/*
 * Contract: apply_base_relocations
 *   requires:   img != NULL && img->base != NULL (RW mapping).
 *   ensures:    applies all IMAGE_REL_BASED_DIR64 / ABSOLUTE fixups within
 *               [reloc_rva, reloc_rva + reloc_size) and updates relocs_applied.
 *   terminates: bounded by reloc_size / 8 blocks and block_size / 2 entries.
 *   effects:    mutates relocated 64-bit slots in img->base and img->relocs_applied.
 */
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

/*
 * Contract: format_ordinal_name
 *   requires:   dst != NULL && dst_cap >= 8.
 *   ensures:    writes "#<ord>" NUL-terminated ASCII string into dst.
 *   terminates: constant time (<= 5 digits).
 *   effects:    writes dst[0..7].
 */
static void format_ordinal_name(uint16_t ord, char *dst, size_t dst_cap) {
    char rev[8];
    size_t n = 0U;
    uint16_t v = ord;
    if (v == 0U) {
        rev[n++] = '0';
    } else {
        while (v > 0U && n < sizeof(rev)) {
            rev[n++] = (char)('0' + (v % 10U));
            v /= 10U;
        }
    }
    size_t pos = 0U;
    if (pos + 1U < dst_cap) {
        dst[pos++] = '#';
    }
    while (n > 0U && pos + 1U < dst_cap) {
        dst[pos++] = rev[--n];
    }
    dst[pos] = '\0';
}

/*
 * Contract: resolve_import_directory
 *   requires:   img != NULL && img->base != NULL (RW mapping).
 *   ensures:    snaps all ILT/IAT thunks (named and bit-63 ordinal imports)
 *               against KnownDlls stubs; fails closed on any OOB RVA or
 *               unresolved symbol.
 *   terminates: bounded by imp_size / 20 descriptors and KIRA_PE64_MAX_IMPORTS.
 *   effects:    writes IAT slots in img->base and increments img->imports_resolved.
 */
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

            char func_name[256];
            if ((thunk & (1ULL << 63)) != 0U) {
                uint16_t ordinal = (uint16_t)(thunk & 0xFFFFULL);
                if (ordinal == 0U) {
                    return KIRA_PE64_ERR_IMPORT;
                }
                format_ordinal_name(ordinal, func_name, sizeof(func_name));
            } else {
                if (thunk > (uint64_t)img->size_of_image - 3U) {
                    return KIRA_PE64_ERR_IMPORT;
                }
                if (!read_cstr_bounded(base, img->size_of_image,
                                       (uint32_t)thunk + 2U,
                                       func_name, sizeof(func_name))) {
                    return KIRA_PE64_ERR_IMPORT;
                }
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
 * Unified Layer-3 Loader & Unloader
 * ========================================================================= */

/*
 * Contract: kira_exec_pe64_load
 *   requires:   pe_bytes != NULL && out_img != NULL.
 *   ensures:    validates PE32+ image via kira_pe_parse(), checks 0-float INT8
 *               anomaly guard (score < 64), builds strict-W^X map plan via
 *               kira_pe_build_map_plan(), allocates >= 64 KiB / >= 2 MiB images
 *               via kira_huge_alloc_tier (NO 4 MiB cap), applies DIR64 relocs
 *               and IAT snapping, and seals RO/RX sections via
 *               kira_pe_apply_map_plan(..., true).
 *   terminates: bounded by section count, relocation count, and import count.
 *   effects:    maps memory, mutates *out_img, applies mprotect/madvise/mseal.
 */
kira_pe64_status_t kira_exec_pe64_load(const uint8_t *pe_bytes,
                                       size_t pe_len,
                                       kira_pe64_image_t *out_img) {
    if (pe_bytes == NULL || out_img == NULL) {
        return KIRA_PE64_ERR_INVALID_ARG;
    }
    memset(out_img, 0, sizeof(*out_img));

    /* 1. Fast pre-checks for exact PE32+ error taxonomy */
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
    const uint8_t *nt = pe_bytes + e_lfanew;
    if (read_u32_le(nt) != KIRA_PE64_PE_SIGNATURE) {
        return KIRA_PE64_ERR_BAD_PE_SIG;
    }
    const uint8_t *coff = nt + 4U;
    if (read_u16_le(coff + 0) != KIRA_PE64_MACHINE_AMD64) {
        return KIRA_PE64_ERR_BAD_MACHINE;
    }
    uint16_t num_sections = read_u16_le(coff + 2);
    if (num_sections == 0U || num_sections > KIRA_PE64_MAX_SECTIONS) {
        return KIRA_PE64_ERR_BAD_SECTIONS;
    }
    uint16_t opt_size = read_u16_le(coff + 16);
    size_t opt_off = (size_t)e_lfanew + 24U;
    if (opt_size < 112U || opt_off > pe_len || pe_len - opt_off < (size_t)opt_size) {
        return KIRA_PE64_ERR_TRUNCATED;
    }
    if (read_u16_le(pe_bytes + opt_off) != KIRA_PE64_OPT_MAGIC_PE32PLUS) {
        return KIRA_PE64_ERR_BAD_OPT_MAGIC;
    }
    size_t sec_table_off = opt_off + (size_t)opt_size;
    size_t sec_table_bytes = (size_t)num_sections * 40U;
    if (sec_table_off > pe_len || pe_len - sec_table_off < sec_table_bytes) {
        return KIRA_PE64_ERR_TRUNCATED;
    }

    /* 2. Unified Layer-3 parse & directory validation (Export/Import/LoadConfig/.pdata/Reloc) */
    kira_pe_info_t pe_info;
    int parse_rc = kira_pe_parse(pe_bytes, pe_len, &pe_info);
    if (parse_rc != KIRA_PE_OK) {
        switch (parse_rc) {
            case KIRA_PE_ERR_TRUNCATED:  return KIRA_PE64_ERR_TRUNCATED;
            case KIRA_PE_ERR_DOS_MAGIC:  return KIRA_PE64_ERR_BAD_DOS_MAGIC;
            case KIRA_PE_ERR_PE_OFFSET:  return KIRA_PE64_ERR_BAD_LFANEW;
            case KIRA_PE_ERR_PE_MAGIC:   return KIRA_PE64_ERR_BAD_PE_SIG;
            case KIRA_PE_ERR_OPT_MAGIC:  return KIRA_PE64_ERR_BAD_OPT_MAGIC;
            case KIRA_PE_ERR_SECTIONS:   return KIRA_PE64_ERR_BOUNDS;
            default:                     return KIRA_PE64_ERR_BOUNDS;
        }
    }

    size_t page_sz = host_page_size();
    if (!kira_huge_truss_is_pow2((size_t)pe_info.section_alignment) ||
        (size_t)pe_info.section_alignment < page_sz) {
        return KIRA_PE64_ERR_BOUNDS;
    }
    if (pe_info.size_of_image < page_sz || pe_info.size_of_image > KIRA_PE64_MAX_IMAGE_SIZE) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    size_t min_headers = sec_table_off + sec_table_bytes;
    if (pe_info.size_of_headers < min_headers ||
        (size_t)pe_info.size_of_headers > pe_len ||
        pe_info.size_of_headers > pe_info.size_of_image) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    size_t headers_page_end = 0U;
    if (!align_up_checked((size_t)pe_info.size_of_headers, page_sz, &headers_page_end)) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    /* 3. Build strict-W^X map plan (rejects W+X sections and non-isolated IAT) */
    kira_pe_map_plan_t plan;
    int plan_rc = kira_pe_build_map_plan(&pe_info, (uint32_t)page_sz, &plan);
    if (plan_rc == KIRA_PE_ERR_WX_VIOLATION) {
        return KIRA_PE64_ERR_WX_VIOLATION;
    }
    if (plan_rc != KIRA_PE_OK) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    /* 4. 0-float INT8 truss anomaly guard */
    int8_t anomaly = kira_pe_truss_anomaly_score_i8(&pe_info);
    if (anomaly >= 64) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    size_t mapped_size = 0U;
    if (!align_up_checked((size_t)pe_info.size_of_image, page_sz, &mapped_size)) {
        return KIRA_PE64_ERR_BOUNDS;
    }

    /* 5. Validate page alignment, non-overlap, and entry-point containment */
    bool entry_in_exec_section = (pe_info.entry_rva == 0U);
    for (uint16_t i = 0; i < num_sections; i++) {
        const kira_pe_section_t *ps = &pe_info.sections[i];
        kira_pe64_section_t *sec = &out_img->sections[i];
        memcpy(sec->name, ps->name, 9U);
        sec->virtual_address = ps->virtual_address;
        sec->virtual_size    = ps->virtual_size;
        sec->raw_offset      = ps->raw_offset;
        sec->raw_size        = ps->raw_size;
        sec->characteristics = ps->characteristics;

        if ((size_t)sec->virtual_address < headers_page_end ||
            ((size_t)sec->virtual_address % page_sz) != 0U) {
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_BOUNDS;
        }
        uint32_t span = (sec->virtual_size > sec->raw_size) ? sec->virtual_size : sec->raw_size;
        if (span == 0U ||
            sec->virtual_address > pe_info.size_of_image ||
            span > pe_info.size_of_image - sec->virtual_address) {
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_BOUNDS;
        }
        size_t sec_end_aligned = 0U;
        if (!align_up_checked((size_t)sec->virtual_address + (size_t)span,
                              page_sz, &sec_end_aligned) ||
            sec_end_aligned > mapped_size) {
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_BOUNDS;
        }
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
            if ((size_t)sec->virtual_address < prev_end_aligned &&
                (size_t)prev->virtual_address < sec_end_aligned) {
                memset(out_img, 0, sizeof(*out_img));
                return KIRA_PE64_ERR_BOUNDS;
            }
        }
        sec->mmap_prot = (int)plan.regions[i].final_prot;
        if (pe_info.entry_rva != 0U &&
            (sec->characteristics & KIRA_PE64_SCN_MEM_EXECUTE) != 0U &&
            pe_info.entry_rva >= sec->virtual_address &&
            pe_info.entry_rva < sec->virtual_address + span) {
            entry_in_exec_section = true;
        }
    }
    if (!entry_in_exec_section) {
        memset(out_img, 0, sizeof(*out_img));
        return KIRA_PE64_ERR_BOUNDS;
    }

    /* 6. Allocate via 2 MiB / mTHP HugePage tier when >= 64 KiB (no 4 MiB cap) */
    void *base = MAP_FAILED;
    size_t alloc_size = mapped_size;
    kira_huge_buf_t hbuf;
    memset(&hbuf, 0, sizeof(hbuf));

    if (mapped_size >= KIRA_MTHP_64K_SIZE) {
        kira_huge_tier_t tier = (mapped_size >= KIRA_HUGEPAGE_SIZE)
                                    ? KIRA_HUGE_TIER_2M
                                    : kira_huge_select_tier(mapped_size);
        if (kira_huge_alloc_tier(mapped_size, tier, true, &hbuf)) {
            if (hbuf.mapped_len > 0U && kira_huge_truss_buf_valid(&hbuf, mapped_size)) {
                base = hbuf.ptr;
                alloc_size = hbuf.mapped_len;
            } else {
                kira_huge_free(&hbuf);
            }
        }
    }
    if (base == MAP_FAILED || base == NULL) {
        base = mmap(NULL, mapped_size, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) {
            memset(out_img, 0, sizeof(*out_img));
            return KIRA_PE64_ERR_MMAP;
        }
        alloc_size = mapped_size;
    }

    /* 7. Populate headers + sections and compute integrity digest */
    memcpy(base, pe_bytes, (size_t)pe_info.size_of_headers);
    for (uint16_t i = 0; i < num_sections; i++) {
        const kira_pe64_section_t *sec = &out_img->sections[i];
        if (sec->raw_size > 0U) {
            memcpy((uint8_t *)base + sec->virtual_address,
                   pe_bytes + sec->raw_offset,
                   (size_t)sec->raw_size);
        }
    }
    (void)kira_pe_hash_bytes_fast(pe_bytes, (size_t)pe_info.size_of_headers);

    out_img->base                = base;
    out_img->mapped_size         = alloc_size;
    out_img->preferred_base      = pe_info.image_base;
    out_img->size_of_image       = pe_info.size_of_image;
    out_img->size_of_headers     = pe_info.size_of_headers;
    out_img->entry_rva           = pe_info.entry_rva;
    out_img->section_alignment   = pe_info.section_alignment;
    out_img->subsystem           = pe_info.subsystem;
    out_img->dll_characteristics = pe_info.dll_characteristics;
    out_img->section_count       = num_sections;

    /* 8. Apply DIR64 base relocations & IAT snapping while RW */
    uint32_t reloc_rva  = (pe_info.num_data_dirs > KIRA_PE_DIR_BASERELOC)
                              ? pe_info.data_dirs[KIRA_PE_DIR_BASERELOC].rva : 0U;
    uint32_t reloc_size = (pe_info.num_data_dirs > KIRA_PE_DIR_BASERELOC)
                              ? pe_info.data_dirs[KIRA_PE_DIR_BASERELOC].size : 0U;
    kira_pe64_status_t st = apply_base_relocations(out_img, reloc_rva, reloc_size);
    if (st != KIRA_PE64_OK) {
        munmap(base, alloc_size);
        memset(out_img, 0, sizeof(*out_img));
        return st;
    }

    uint32_t imp_rva  = (pe_info.num_data_dirs > KIRA_PE_DIR_IMPORT)
                            ? pe_info.data_dirs[KIRA_PE_DIR_IMPORT].rva : 0U;
    uint32_t imp_size = (pe_info.num_data_dirs > KIRA_PE_DIR_IMPORT)
                            ? pe_info.data_dirs[KIRA_PE_DIR_IMPORT].size : 0U;
    st = resolve_import_directory(out_img, imp_rva, imp_size);
    if (st != KIRA_PE64_OK) {
        munmap(base, alloc_size);
        memset(out_img, 0, sizeof(*out_img));
        return st;
    }

    /* 9. Enforce strict W^X transitions + 2 MiB MADV_HUGEPAGE + mseal(2) */
    if (mprotect(base, alloc_size, PROT_NONE) != 0 ||
        mprotect(base, headers_page_end, PROT_READ) != 0) {
        munmap(base, alloc_size);
        memset(out_img, 0, sizeof(*out_img));
        return KIRA_PE64_ERR_MPROTECT;
    }
    if (kira_pe_apply_map_plan(&plan, base, alloc_size, true) != KIRA_PE_OK) {
        if (!plan.mseal_applied) {
            munmap(base, alloc_size);
        }
        memset(out_img, 0, sizeof(*out_img));
        return KIRA_PE64_ERR_MPROTECT;
    }

    kira_pe_proof_t proof;
    if (kira_pe_emit_proof(&pe_info, &plan, pe_bytes, pe_len, &proof) != KIRA_PE_OK ||
        !kira_pe_verify_proof(&proof)) {
        if (!plan.mseal_applied) {
            munmap(base, alloc_size);
        }
        memset(out_img, 0, sizeof(*out_img));
        return KIRA_PE64_ERR_BOUNDS;
    }

    out_img->mseal_applied    = plan.mseal_applied;
    out_img->hugepage_advised = plan.hugepage_advised || hbuf.hugepage_hint;
    out_img->proof_digest     = proof.proof_chain_digest;
    out_img->loaded           = true;
    return KIRA_PE64_OK;
}

/*
 * Contract: kira_exec_pe64_call_entry
 *   requires:   img != NULL && img->loaded && img->base != NULL.
 *   ensures:    invokes PE32+ entry point via Microsoft x64 ABI (ms_abi) with
 *               setjmp/longjmp ExitProcess() trapping and writes return value
 *               to *out_return_value (if non-NULL).
 *   terminates: depends on guest PE32+ entry point.
 *   effects:    executes guest code; saves/restores g_pe64_exit_ctx.
 */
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

/*
 * Contract: kira_exec_pe64_unload
 *   requires:   true (NULL-safe).
 *   ensures:    unmaps img->base (unless sealed by mseal(2)) and zeroes *img.
 *   terminates: constant time.
 *   effects:    calls munmap(2) and zeroes *img.
 */
void kira_exec_pe64_unload(kira_pe64_image_t *img) {
    if (img == NULL) {
        return;
    }
    if (img->loaded && img->base != NULL && img->mapped_size > 0U && !img->mseal_applied) {
        (void)munmap(img->base, img->mapped_size);
    }
    memset(img, 0, sizeof(*img));
}

/*
 * Contract: kira_exec_pe64_strerror
 *   requires:   true.
 *   ensures:    returns static NUL-terminated error string for status.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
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
