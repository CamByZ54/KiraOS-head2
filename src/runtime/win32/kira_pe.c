#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_pe.h"
#include "kira_hugepage.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#include <immintrin.h>
#endif

/*
 * Resolve Linux mseal(2) syscall number:
 *   1. Prefer <sys/syscall.h> SYS_mseal / __NR_mseal when available.
 *   2. Fall back to syscall 462 on x86_64 and arm64 (Linux 6.10+ ABI).
 */
#ifndef KIRA_PE_SYS_MSEAL
#  ifdef SYS_mseal
#    define KIRA_PE_SYS_MSEAL SYS_mseal
#  elif defined(__NR_mseal)
#    define KIRA_PE_SYS_MSEAL __NR_mseal
#  elif defined(__x86_64__) || defined(__aarch64__)
#    define KIRA_PE_SYS_MSEAL 462
#  else
#    define KIRA_PE_SYS_MSEAL (-1)
#  endif
#endif

#if defined(__linux__)
#  if defined(__has_include)
#    if __has_include(<linux/openat2.h>)
#      include <linux/openat2.h>
#      define KIRA_PE_HAS_LINUX_OPENAT2_H 1
#    endif
#  endif
#  ifndef RESOLVE_NO_MAGICLINKS
#    define RESOLVE_NO_MAGICLINKS 0x02ULL
#  endif
#  ifndef RESOLVE_NO_SYMLINKS
#    define RESOLVE_NO_SYMLINKS 0x04ULL
#  endif
#endif

/* -------------------------------------------------------------------------- */
/* Internal safe binary readers & ASCII helpers                               */
/* -------------------------------------------------------------------------- */

/*
 * Contract: range_ok
 *   requires:   true.
 *   ensures:    returns true iff [off, off + need) lies within [0, total]
 *               without integer overflow.
 *   terminates: constant time.
 *   effects:    none.
 */
static bool range_ok(size_t total, size_t off, size_t need) {
    return off <= total && need <= total - off;
}

/*
 * Contract: rd_u16_le
 *   requires:   buf != NULL && range_ok(buf_len, off, 2U).
 *   ensures:    returns little-endian uint16_t at buf + off.
 *   terminates: constant time.
 *   effects:    reads buf[off .. off + 1].
 */
static uint16_t rd_u16_le(const uint8_t *buf, size_t off) {
    return (uint16_t)((uint16_t)buf[off] |
                      ((uint16_t)buf[off + 1U] << 8));
}

/*
 * Contract: rd_u32_le
 *   requires:   buf != NULL && range_ok(buf_len, off, 4U).
 *   ensures:    returns little-endian uint32_t at buf + off.
 *   terminates: constant time.
 *   effects:    reads buf[off .. off + 3].
 */
static uint32_t rd_u32_le(const uint8_t *buf, size_t off) {
    return (uint32_t)buf[off] |
           ((uint32_t)buf[off + 1U] << 8) |
           ((uint32_t)buf[off + 2U] << 16) |
           ((uint32_t)buf[off + 3U] << 24);
}

/*
 * Contract: rd_u64_le
 *   requires:   buf != NULL && range_ok(buf_len, off, 8U).
 *   ensures:    returns little-endian uint64_t at buf + off.
 *   terminates: constant time.
 *   effects:    reads buf[off .. off + 7].
 */
static uint64_t rd_u64_le(const uint8_t *buf, size_t off) {
    uint64_t lo = (uint64_t)rd_u32_le(buf, off);
    uint64_t hi = (uint64_t)rd_u32_le(buf, off + 4U);
    return lo | (hi << 32);
}

/*
 * Contract: wr_u16_le
 *   requires:   buf != NULL and buf[off .. off + 1] is writable.
 *   ensures:    writes v in little-endian byte order at buf + off.
 *   terminates: constant time.
 *   effects:    mutates buf[off .. off + 1].
 */
static void wr_u16_le(uint8_t *buf, size_t off, uint16_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: wr_u32_le
 *   requires:   buf != NULL and buf[off .. off + 3] is writable.
 *   ensures:    writes v in little-endian byte order at buf + off.
 *   terminates: constant time.
 *   effects:    mutates buf[off .. off + 3].
 */
static void wr_u32_le(uint8_t *buf, size_t off, uint32_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2U] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3U] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: wr_u64_le
 *   requires:   buf != NULL and buf[off .. off + 7] is writable.
 *   ensures:    writes v in little-endian byte order at buf + off.
 *   terminates: constant time.
 *   effects:    mutates buf[off .. off + 7].
 */
static void wr_u64_le(uint8_t *buf, size_t off, uint64_t v) {
    wr_u32_le(buf, off + 0U, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_u32_le(buf, off + 4U, (uint32_t)(v >> 32));
}

/*
 * Contract: ascii_lower
 *   requires:   true.
 *   ensures:    returns lowercase ASCII equivalent if c in ['A','Z'], else c.
 *   terminates: constant time.
 *   effects:    none.
 */
static char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c - 'A' + 'a');
    }
    return c;
}

/*
 * Contract: ascii_ieq
 *   requires:   a != NULL && b != NULL (NUL-terminated strings).
 *   ensures:    returns true iff a and b match case-insensitively in ASCII.
 *   terminates: bounded by min(strlen(a), strlen(b)).
 *   effects:    none.
 */
static bool ascii_ieq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (ascii_lower(*a) != ascii_lower(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/*
 * Contract: ascii_istarts_with
 *   requires:   s != NULL && prefix != NULL (NUL-terminated strings).
 *   ensures:    returns true iff s begins with prefix (ASCII case-insensitive).
 *   terminates: bounded by strlen(prefix).
 *   effects:    none.
 */
static bool ascii_istarts_with(const char *s, const char *prefix) {
    while (*prefix != '\0') {
        if (*s == '\0' || ascii_lower(*s) != ascii_lower(*prefix)) {
            return false;
        }
        s++;
        prefix++;
    }
    return true;
}

/*
 * Contract: read_cstr_safe
 *   requires:   buf != NULL && out != NULL.
 *   ensures:    copies a non-empty printable ASCII NUL-terminated string from
 *               buf[off .. len) into out[0 .. out_cap), returning true iff
 *               found and NUL-terminated within both len and out_cap.
 *   terminates: bounded by min(len - off, out_cap).
 *   effects:    writes out[0 .. out_cap - 1].
 */
static bool read_cstr_safe(const uint8_t *buf, size_t len, size_t off,
                           char *out, size_t out_cap) {
    if (buf == NULL || out == NULL || off >= len || out_cap == 0U) {
        return false;
    }
    size_t avail = len - off;
    size_t i = 0U;
    while (i < avail && i + 1U < out_cap) {
        uint8_t ch = buf[off + i];
        if (ch == 0U) {
            out[i] = '\0';
            return i > 0U;
        }
        if (ch < 0x20U || ch > 0x7EU) {
            return false;
        }
        out[i] = (char)ch;
        i++;
    }
    if (i < avail && buf[off + i] == 0U && i > 0U) {
        out[i] = '\0';
        return true;
    }
    return false;
}

/*
 * Contract: check_cstr_terminated
 *   requires:   buf != NULL.
 *   ensures:    returns true iff a NUL terminator exists in buf[off .. len)
 *               with printable ASCII bytes and length <= max_len.
 *   terminates: bounded by min(len - off, max_len).
 *   effects:    none.
 */
static bool check_cstr_terminated(const uint8_t *buf, size_t len, size_t off, size_t max_len) {
    if (buf == NULL || off >= len || max_len == 0U) {
        return false;
    }
    size_t limit = len - off;
    if (limit > max_len) {
        limit = max_len;
    }
    for (size_t i = 0U; i < limit; i++) {
        uint8_t ch = buf[off + i];
        if (ch == 0U) {
            return i > 0U;
        }
        if (ch < 0x20U || ch > 0x7EU) {
            return false;
        }
    }
    return false;
}

/*
 * Contract: kira_pe_invoke_mseal
 *   requires:   true.
 *   ensures:    invokes Linux mseal(2) if supported by the kernel ABI, or sets
 *               errno = ENOSYS and returns -1 on unsupported platforms.
 *   terminates: constant time syscall.
 *   effects:    seals VMA range [addr, addr + len) on success.
 */
static long kira_pe_invoke_mseal(void *addr, size_t len, unsigned long flags) {
#if KIRA_PE_SYS_MSEAL < 0
    (void)addr;
    (void)len;
    (void)flags;
    errno = ENOSYS;
    return -1;
#else
    return syscall(KIRA_PE_SYS_MSEAL, addr, len, flags);
#endif
}

/* -------------------------------------------------------------------------- */
/* KnownDlls pre-resolved bitmask, Import recording & Graphics API tagging    */
/* -------------------------------------------------------------------------- */

/*
 * Contract: kira_pe_known_dll_bit
 *   requires:   true (NULL-safe).
 *   ensures:    returns KIRA_PE_KNOWNDLL_* bit for recognized core Windows
 *               KnownDlls (case-insensitive ASCII), or KIRA_PE_KNOWNDLL_NONE.
 *   terminates: bounded by 27 static table entries.
 *   effects:    none.
 */
uint32_t kira_pe_known_dll_bit(const char *dll_name) {
    if (dll_name == NULL || dll_name[0] == '\0') {
        return KIRA_PE_KNOWNDLL_NONE;
    }
    static const struct {
        char     name[16];
        uint32_t bit;
    } k_known_dlls[] = {
        { "ntdll.dll",      KIRA_PE_KNOWNDLL_NTDLL },
        { "kernel32.dll",   KIRA_PE_KNOWNDLL_KERNEL32 },
        { "kernelbase.dll", KIRA_PE_KNOWNDLL_KERNELBASE },
        { "user32.dll",     KIRA_PE_KNOWNDLL_USER32 },
        { "gdi32.dll",      KIRA_PE_KNOWNDLL_GDI32 },
        { "advapi32.dll",   KIRA_PE_KNOWNDLL_ADVAPI32 },
        { "shell32.dll",    KIRA_PE_KNOWNDLL_SHELL32 },
        { "ole32.dll",      KIRA_PE_KNOWNDLL_OLE32 },
        { "oleaut32.dll",   KIRA_PE_KNOWNDLL_OLEAUT32 },
        { "msvcrt.dll",     KIRA_PE_KNOWNDLL_MSVCRT },
        { "ucrtbase.dll",   KIRA_PE_KNOWNDLL_UCRTBASE },
        { "ws2_32.dll",     KIRA_PE_KNOWNDLL_WS2_32 },
        { "rpcrt4.dll",     KIRA_PE_KNOWNDLL_RPCRT4 },
        { "sechost.dll",    KIRA_PE_KNOWNDLL_SECHOST },
        { "combase.dll",    KIRA_PE_KNOWNDLL_COMBASE },
        { "bcrypt.dll",     KIRA_PE_KNOWNDLL_BCRYPT },
        { "crypt32.dll",    KIRA_PE_KNOWNDLL_CRYPT32 },
        { "shlwapi.dll",    KIRA_PE_KNOWNDLL_SHLWAPI },
        { "winmm.dll",      KIRA_PE_KNOWNDLL_WINMM },
        { "imm32.dll",      KIRA_PE_KNOWNDLL_IMM32 },
        { "setupapi.dll",   KIRA_PE_KNOWNDLL_SETUPAPI },
        { "version.dll",    KIRA_PE_KNOWNDLL_VERSION },
        { "dxgi.dll",       KIRA_PE_KNOWNDLL_DXGI },
        { "d3d11.dll",      KIRA_PE_KNOWNDLL_D3D11 },
        { "d3d12.dll",      KIRA_PE_KNOWNDLL_D3D12 },
        { "vulkan-1.dll",   KIRA_PE_KNOWNDLL_VULKAN1 },
        { "opengl32.dll",   KIRA_PE_KNOWNDLL_OPENGL32 }
    };
    for (size_t i = 0U; i < sizeof(k_known_dlls) / sizeof(k_known_dlls[0]); i++) {
        if (ascii_ieq(dll_name, k_known_dlls[i].name)) {
            return k_known_dlls[i].bit;
        }
    }
    return KIRA_PE_KNOWNDLL_NONE;
}

/*
 * Contract: tag_imported_dll
 *   requires:   info != NULL && dll != NULL.
 *   ensures:    updates info->known_dlls_mask, info->gfx_api_mask, and
 *               subsystem feature flags for recognized DLL names.
 *   terminates: constant number of string comparisons.
 *   effects:    mutates info->known_dlls_mask, info->gfx_api_mask, and flags.
 */
static void tag_imported_dll(kira_pe_info_t *info, const char *dll) {
    uint32_t kd_bit = kira_pe_known_dll_bit(dll);
    if (kd_bit != KIRA_PE_KNOWNDLL_NONE) {
        info->known_dlls_mask |= kd_bit;
        if (kd_bit == KIRA_PE_KNOWNDLL_D3D12) {
            info->gfx_api_mask |= KIRA_PE_GFX_D3D12;
        } else if (kd_bit == KIRA_PE_KNOWNDLL_D3D11) {
            info->gfx_api_mask |= KIRA_PE_GFX_D3D11;
        } else if (kd_bit == KIRA_PE_KNOWNDLL_DXGI) {
            info->gfx_api_mask |= KIRA_PE_GFX_DXGI;
        } else if (kd_bit == KIRA_PE_KNOWNDLL_VULKAN1) {
            info->gfx_api_mask |= KIRA_PE_GFX_VULKAN;
        } else if (kd_bit == KIRA_PE_KNOWNDLL_OPENGL32) {
            info->gfx_api_mask |= KIRA_PE_GFX_OPENGL;
        } else if (kd_bit == KIRA_PE_KNOWNDLL_USER32 ||
                   kd_bit == KIRA_PE_KNOWNDLL_GDI32) {
            info->has_win32_gui = true;
        }
        return;
    }

    if (ascii_ieq(dll, "d3d12core.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D12;
    } else if (ascii_ieq(dll, "d3d10.dll") ||
               ascii_ieq(dll, "d3d10_1.dll") ||
               ascii_ieq(dll, "d3d10core.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D10;
    } else if (ascii_ieq(dll, "d3d9.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D9;
    } else if (ascii_ieq(dll, "d3d8.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D8;
    } else if (ascii_ieq(dll, "ddraw.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_DDRAW;
    } else if (ascii_istarts_with(dll, "xinput") ||
               ascii_ieq(dll, "dinput8.dll") ||
               ascii_ieq(dll, "dinput.dll")) {
        info->has_game_input = true;
    } else if (ascii_istarts_with(dll, "xaudio2") ||
               ascii_ieq(dll, "dsound.dll")) {
        info->has_game_audio = true;
    } else if (ascii_ieq(dll, "comdlg32.dll")) {
        info->has_win32_gui = true;
    } else if (ascii_ieq(dll, "mscoree.dll")) {
        info->has_clr_runtime = true;
    }
}

/*
 * Contract: record_import
 *   requires:   info != NULL && dll != NULL.
 *   ensures:    tags dll and appends unique name to info->imports if capacity
 *               (< KIRA_PE_MAX_IMPORTS) permits.
 *   terminates: bounded by info->import_count <= KIRA_PE_MAX_IMPORTS.
 *   effects:    mutates info->imports, info->import_count, and feature flags.
 */
static void record_import(kira_pe_info_t *info, const char *dll) {
    if (dll[0] == '\0') {
        return;
    }
    for (size_t i = 0U; i < info->import_count; i++) {
        if (ascii_ieq(info->imports[i], dll)) {
            return;
        }
    }
    tag_imported_dll(info, dll);
    if (info->import_count < KIRA_PE_MAX_IMPORTS) {
        size_t n = strlen(dll);
        if (n >= KIRA_PE_DLL_NAME_MAX) {
            n = KIRA_PE_DLL_NAME_MAX - 1U;
        }
        memcpy(info->imports[info->import_count], dll, n);
        info->imports[info->import_count][n] = '\0';
        info->import_count++;
    }
}

/* -------------------------------------------------------------------------- */
/* Fail-closed Data Directory parsers & validators                            */
/* -------------------------------------------------------------------------- */

/*
 * Contract: rva_range_in_nonexec_section
 *   requires:   info != NULL && range_len > 0U.
 *   ensures:    returns true iff [rva, rva + range_len) does not overflow
 *               uint32_t, lies within info->size_of_image, overlaps no
 *               executable section (KIRA_PE_SCN_MEM_EXECUTE), and is wholly
 *               contained in a valid non-executable section.
 *   terminates: bounded by info->section_count (<= KIRA_PE_MAX_SECTIONS).
 *   effects:    none.
 */
static bool rva_range_in_nonexec_section(const kira_pe_info_t *info,
                                         uint32_t rva, uint32_t range_len) {
    if (info == NULL || range_len == 0U || rva == 0U) {
        return false;
    }
    if (rva > UINT32_MAX - range_len) {
        return false;
    }
    uint32_t end_rva = rva + range_len;
    if (info->size_of_image == 0U || end_rva > info->size_of_image) {
        return false;
    }

    size_t count = info->section_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }
    bool contained = false;
    for (size_t i = 0U; i < count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        uint32_t span = (s->raw_size > s->virtual_size) ? s->raw_size : s->virtual_size;
        if (span == 0U || s->virtual_address > UINT32_MAX - span) {
            continue;
        }
        uint32_t s_start = s->virtual_address;
        uint32_t s_end   = s_start + span;
        if (end_rva <= s_start || rva >= s_end) {
            continue;
        }
        if ((s->characteristics & KIRA_PE_SCN_MEM_EXECUTE) != 0U) {
            return false;
        }
        if (rva >= s_start && end_rva <= s_end) {
            contained = true;
        }
    }
    return contained;
}

/*
 * Contract: validate_import_thunk_table
 *   requires:   buf != NULL && info != NULL && (thunk_sz == 4U || thunk_sz == 8U).
 *   ensures:    returns KIRA_PE_OK iff the ILT/IAT thunk table at table_rva
 *               starts within file bounds, every walked thunk entry lies within
 *               a non-executable section (no overlap with KIRA_PE_SCN_MEM_EXECUTE),
 *               every non-ordinal Hint/Name RVA validates cleanly, and the table
 *               terminates with a 0 entry within file bounds (no arbitrary fixed
 *               thunk cap).
 *   terminates: bounded by max_thunks = (len - table_off) / thunk_sz.
 *   effects:    none.
 */
static int validate_import_thunk_table(const uint8_t *buf, size_t len,
                                       const kira_pe_info_t *info,
                                       uint32_t table_rva, size_t thunk_sz) {
    if (buf == NULL || info == NULL || (thunk_sz != 4U && thunk_sz != 8U)) {
        return KIRA_PE_ERR_ARGS;
    }
    size_t table_off = 0U;
    if (!kira_pe_rva_to_offset(info, table_rva, &table_off) ||
        !range_ok(len, table_off, thunk_sz) ||
        !rva_range_in_nonexec_section(info, table_rva, (uint32_t)thunk_sz)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t max_thunks = (len - table_off) / thunk_sz;
    for (size_t i = 0U; i < max_thunks; i++) {
        size_t rel = i * thunk_sz;
        if (rel > (size_t)UINT32_MAX || table_rva > UINT32_MAX - (uint32_t)rel) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t cur_rva = table_rva + (uint32_t)rel;
        if (!rva_range_in_nonexec_section(info, cur_rva, (uint32_t)thunk_sz)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t entry_off = table_off + rel;
        uint64_t val = (thunk_sz == 8U)
                           ? rd_u64_le(buf, entry_off)
                           : (uint64_t)rd_u32_le(buf, entry_off);
        if (val == 0ULL) {
            return KIRA_PE_OK;
        }
        bool is_ordinal = (thunk_sz == 8U)
                              ? ((val & 0x8000000000000000ULL) != 0ULL)
                              : ((val & 0x80000000ULL) != 0ULL);
        if (!is_ordinal) {
            if (thunk_sz == 8U && (val >> 32) != 0ULL) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            uint32_t hint_rva = (uint32_t)(val & 0x7FFFFFFFULL);
            size_t hint_off = 0U;
            if (hint_rva == 0U ||
                !kira_pe_rva_to_offset(info, hint_rva, &hint_off) ||
                !range_ok(len, hint_off, 3U) ||
                !check_cstr_terminated(buf, len, hint_off + 2U, 512U)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
    }
    return KIRA_PE_ERR_OPT_HEADER;
}

/*
 * Contract: parse_import_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff import directory is absent or all walked
 *               descriptors (bounded strictly by dir_size / 20 when dir_size != 0
 *               or (len - desc_off) / 20 otherwise, with no arbitrary fixed
 *               descriptor cap) terminate via a null descriptor or exact
 *               dir_size boundary and all DLL names and non-executable
 *               orig_first_thunk/first_thunk RVAs and Hint/Name entries lie
 *               strictly within bounds; returns KIRA_PE_ERR_TRUNCATED on file
 *               truncation and KIRA_PE_ERR_OPT_HEADER on any invalid RVA,
 *               executable-section thunk table, partial trailing descriptor,
 *               missing/unterminated name, or invalid thunk table.
 *   terminates: bounded by max_descs = (dir_size != 0 ? dir_size : len - desc_off) / 20
 *               and per-table file bounds in validate_import_thunk_table.
 *   effects:    populates info->imports and graphics/feature flags.
 */
static int parse_import_directory(const uint8_t *buf, size_t len, kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_IMPORT) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_IMPORT].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_IMPORT].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t desc_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &desc_off) ||
        !range_ok(len, desc_off, 20U)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U && (dir_size < 20U || !range_ok(len, desc_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t thunk_sz = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 8U : 4U;
    size_t max_descs = (dir_size != 0U)
                           ? ((size_t)dir_size / 20U)
                           : ((len - desc_off) / 20U);

    /* Each IMAGE_IMPORT_DESCRIPTOR is 20 bytes; walk strictly within bounds */
    for (size_t i = 0U; i < max_descs; i++) {
        size_t step = i * 20U;
        if (!range_ok(len, desc_off, step + 20U)) {
            return KIRA_PE_ERR_TRUNCATED;
        }
        size_t cur = desc_off + step;

        uint32_t orig_first_thunk = rd_u32_le(buf, cur + 0U);
        uint32_t time_date_stamp  = rd_u32_le(buf, cur + 4U);
        uint32_t forwarder_chain  = rd_u32_le(buf, cur + 8U);
        uint32_t name_rva         = rd_u32_le(buf, cur + 12U);
        uint32_t first_thunk      = rd_u32_le(buf, cur + 16U);

        if (orig_first_thunk == 0U && time_date_stamp == 0U &&
            forwarder_chain == 0U && name_rva == 0U && first_thunk == 0U) {
            return KIRA_PE_OK;
        }
        if (name_rva == 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (orig_first_thunk != 0U) {
            int rc = validate_import_thunk_table(buf, len, info, orig_first_thunk, thunk_sz);
            if (rc != KIRA_PE_OK) {
                return rc;
            }
        }
        if (first_thunk != 0U) {
            size_t iat_off = 0U;
            if (!kira_pe_rva_to_offset(info, first_thunk, &iat_off) ||
                !range_ok(len, iat_off, thunk_sz) ||
                !rva_range_in_nonexec_section(info, first_thunk, (uint32_t)thunk_sz)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (orig_first_thunk == 0U && time_date_stamp == 0U) {
                int rc = validate_import_thunk_table(buf, len, info, first_thunk, thunk_sz);
                if (rc != KIRA_PE_OK) {
                    return rc;
                }
            }
        }
        size_t name_off = 0U;
        if (!kira_pe_rva_to_offset(info, name_rva, &name_off) || name_off >= len) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        char dll_name[KIRA_PE_DLL_NAME_MAX];
        if (!read_cstr_safe(buf, len, name_off, dll_name, sizeof(dll_name))) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        record_import(info, dll_name);
    }
    if (dir_size != 0U) {
        return (((size_t)dir_size % 20U) != 0U) ? KIRA_PE_ERR_OPT_HEADER : KIRA_PE_OK;
    }
    return KIRA_PE_ERR_OPT_HEADER;
}

/*
 * Contract: delay_addr_to_rva
 *   requires:   out_rva != NULL.
 *   ensures:    converts a delay-load descriptor address (RVA if attrs & 1, else
 *               32-bit VA relative to image_base) to a 32-bit RVA without
 *               underflow/overflow; returns false on invalid conversion.
 *   terminates: constant time.
 *   effects:    writes *out_rva on success.
 */
static bool delay_addr_to_rva(uint32_t val, uint32_t attrs, uint64_t image_base,
                              uint32_t *out_rva) {
    if (out_rva == NULL) {
        return false;
    }
    if ((attrs & 1U) != 0U) {
        *out_rva = val;
        return true;
    }
    if ((uint64_t)val < image_base) {
        return false;
    }
    uint64_t delta = (uint64_t)val - image_base;
    if (delta > 0xFFFFFFFFULL) {
        return false;
    }
    *out_rva = (uint32_t)delta;
    return true;
}

/*
 * Contract: validate_delay_slot_section
 *   requires:   info != NULL && slot_size > 0U && rva != 0U.
 *   ensures:    returns true iff [rva, rva + slot_size) is aligned to slot_size,
 *               does not overflow uint32_t, lies within info->size_of_image,
 *               overlaps no executable section, and is wholly contained in a
 *               section that is writable when require_write is true.
 *   terminates: bounded by info->section_count (<= KIRA_PE_MAX_SECTIONS).
 *   effects:    none.
 */
static bool validate_delay_slot_section(const kira_pe_info_t *info,
                                        uint32_t rva, uint32_t slot_size,
                                        bool require_write) {
    if (info == NULL || slot_size == 0U || rva == 0U) {
        return false;
    }
    if ((rva % slot_size) != 0U) {
        return false;
    }
    if (rva > UINT32_MAX - slot_size) {
        return false;
    }
    uint32_t end_rva = rva + slot_size;
    if (info->size_of_image == 0U || end_rva > info->size_of_image) {
        return false;
    }

    size_t count = info->section_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }
    bool contained = false;
    for (size_t i = 0U; i < count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        uint32_t span = (s->raw_size > s->virtual_size) ? s->raw_size : s->virtual_size;
        if (span == 0U || s->virtual_address > UINT32_MAX - span) {
            continue;
        }
        uint32_t s_start = s->virtual_address;
        uint32_t s_end   = s_start + span;
        if (end_rva <= s_start || rva >= s_end) {
            continue;
        }
        if ((s->characteristics & KIRA_PE_SCN_MEM_EXECUTE) != 0U) {
            return false;
        }
        if (rva >= s_start && end_rva <= s_end) {
            if (require_write && (s->characteristics & KIRA_PE_SCN_MEM_WRITE) == 0U) {
                return false;
            }
            contained = true;
        }
    }
    return contained;
}

/*
 * Contract: parse_delay_import_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff delay-import directory is absent or all
 *               walked descriptors (bounded strictly by dir_size / 32 when
 *               dir_size != 0 or (len - desc_off) / 32 otherwise, with no
 *               arbitrary fixed descriptor cap) terminate via a null descriptor
 *               or exact dir_size boundary; rejects reserved grAttrs bits
 *               ((attrs & ~1U) != 0U), partial-null sentinels with non-zero
 *               trailing fields, and PE32+ descriptors using 32-bit VA mode
 *               ((attrs & 1) == 0); validates phmod (writable, non-executable,
 *               aligned) and pIAT (non-executable, aligned) via
 *               validate_delay_slot_section, and validates non-zero pINT,
 *               pBoundIAT, and pUnloadIAT thunk tables; returns
 *               KIRA_PE_ERR_TRUNCATED on file truncation and
 *               KIRA_PE_ERR_OPT_HEADER on any invalid descriptor/RVA/VA/slot/
 *               name/thunk table or partial trailing descriptor.
 *   terminates: bounded by max_descs = (dir_size != 0 ? dir_size : len - desc_off) / 32.
 *   effects:    populates info->imports and graphics/feature flags.
 */
static int parse_delay_import_directory(const uint8_t *buf, size_t len, kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_DELAY_IMPORT) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t desc_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &desc_off) ||
        !range_ok(len, desc_off, 32U)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U && (dir_size < 32U || !range_ok(len, desc_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t thunk_sz = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 8U : 4U;
    size_t max_descs = (dir_size != 0U)
                           ? ((size_t)dir_size / 32U)
                           : ((len - desc_off) / 32U);

    /* Each ImgDelayDescr is 32 bytes:
     * 0 = grAttrs, 4 = szName, 8 = phmod, 12 = pIAT, 16 = pINT,
     * 20 = pBoundIAT, 24 = pUnloadIAT, 28 = dwTimeStamp */
    for (size_t i = 0U; i < max_descs; i++) {
        size_t step = i * 32U;
        if (!range_ok(len, desc_off, step + 32U)) {
            return KIRA_PE_ERR_TRUNCATED;
        }
        size_t cur = desc_off + step;

        uint32_t attrs           = rd_u32_le(buf, cur + 0U);
        uint32_t name_val        = rd_u32_le(buf, cur + 4U);
        uint32_t phmod_val       = rd_u32_le(buf, cur + 8U);
        uint32_t piat_val        = rd_u32_le(buf, cur + 12U);
        uint32_t pint_val        = rd_u32_le(buf, cur + 16U);
        uint32_t pbound_iat_val  = rd_u32_le(buf, cur + 20U);
        uint32_t punload_iat_val = rd_u32_le(buf, cur + 24U);
        uint32_t dw_timestamp    = rd_u32_le(buf, cur + 28U);
        if (attrs == 0U && name_val == 0U) {
            if (phmod_val != 0U || piat_val != 0U || pint_val != 0U ||
                pbound_iat_val != 0U || punload_iat_val != 0U ||
                dw_timestamp != 0U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            return KIRA_PE_OK;
        }
        if ((attrs & ~1U) != 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (info->format == KIRA_PE_FMT_PE32_PLUS && (attrs & 1U) == 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (name_val == 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t name_rva = 0U;
        if (!delay_addr_to_rva(name_val, attrs, info->image_base, &name_rva)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t name_off = 0U;
        if (!kira_pe_rva_to_offset(info, name_rva, &name_off) || name_off >= len) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (phmod_val != 0U) {
            uint32_t phmod_rva = 0U;
            if (!delay_addr_to_rva(phmod_val, attrs, info->image_base, &phmod_rva) ||
                !validate_delay_slot_section(info, phmod_rva, (uint32_t)thunk_sz, true)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
        if (piat_val != 0U) {
            uint32_t piat_rva = 0U;
            if (!delay_addr_to_rva(piat_val, attrs, info->image_base, &piat_rva) ||
                !validate_delay_slot_section(info, piat_rva, (uint32_t)thunk_sz, false)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
        if (pint_val != 0U) {
            uint32_t pint_rva = 0U;
            if (!delay_addr_to_rva(pint_val, attrs, info->image_base, &pint_rva)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            int rc = validate_import_thunk_table(buf, len, info, pint_rva, thunk_sz);
            if (rc != KIRA_PE_OK) {
                return rc;
            }
        }
        if (pbound_iat_val != 0U) {
            uint32_t pbound_rva = 0U;
            if (!delay_addr_to_rva(pbound_iat_val, attrs, info->image_base, &pbound_rva)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            int rc = validate_import_thunk_table(buf, len, info, pbound_rva, thunk_sz);
            if (rc != KIRA_PE_OK) {
                return rc;
            }
        }
        if (punload_iat_val != 0U) {
            uint32_t punload_rva = 0U;
            if (!delay_addr_to_rva(punload_iat_val, attrs, info->image_base, &punload_rva)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            int rc = validate_import_thunk_table(buf, len, info, punload_rva, thunk_sz);
            if (rc != KIRA_PE_OK) {
                return rc;
            }
        }
        char dll_name[KIRA_PE_DLL_NAME_MAX];
        if (!read_cstr_safe(buf, len, name_off, dll_name, sizeof(dll_name))) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        record_import(info, dll_name);
    }
    if (dir_size != 0U) {
        return ((dir_size % 32U) != 0U) ? KIRA_PE_ERR_OPT_HEADER : KIRA_PE_OK;
    }
    return KIRA_PE_ERR_TRUNCATED;
}

/*
 * Contract: parse_load_config_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff DIR_LOAD_CONFIG (10) is absent or its
 *               Size, GuardFlags, GuardCFFunctionTable/Count, and
 *               GuardXFGCheckFunctionPointer (when non-zero) map to valid file
 *               offsets strictly within [0, len); fails closed otherwise;
 *               populates info->guard_* fields on presence.
 *   terminates: constant time.
 *   effects:    mutates info->has_load_config and guard_* fields.
 */
static int parse_load_config_directory(const uint8_t *buf, size_t len, kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_LOAD_CONFIG) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_LOAD_CONFIG].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_LOAD_CONFIG].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t lc_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &lc_off) ||
        !range_ok(len, lc_off, 4U)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U && (dir_size < 4U || !range_ok(len, lc_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint32_t struct_size = rd_u32_le(buf, lc_off);
    if (struct_size < 4U ||
        (dir_size != 0U && struct_size > dir_size) ||
        !range_ok(len, lc_off, (size_t)struct_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint64_t gf_table_va = 0ULL;
    uint64_t gf_count    = 0ULL;
    uint32_t guard_flags = 0U;
    uint64_t xfg_chk_va  = 0ULL;
    size_t   ptr_sz      = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 8U : 4U;

    if (info->format == KIRA_PE_FMT_PE32_PLUS) {
        if (struct_size >= 0x88U) {
            gf_table_va = rd_u64_le(buf, lc_off + 0x80U);
        }
        if (struct_size >= 0x90U) {
            gf_count = rd_u64_le(buf, lc_off + 0x88U);
        }
        if (struct_size >= 0x94U) {
            guard_flags = rd_u32_le(buf, lc_off + 0x90U);
        }
        if (struct_size >= 0x120U) {
            xfg_chk_va = rd_u64_le(buf, lc_off + 0x118U);
        }
    } else {
        if (struct_size >= 0x54U) {
            gf_table_va = (uint64_t)rd_u32_le(buf, lc_off + 0x50U);
        }
        if (struct_size >= 0x58U) {
            gf_count = (uint64_t)rd_u32_le(buf, lc_off + 0x54U);
        }
        if (struct_size >= 0x5CU) {
            guard_flags = rd_u32_le(buf, lc_off + 0x58U);
        }
        if (struct_size >= 0xBCU) {
            xfg_chk_va = (uint64_t)rd_u32_le(buf, lc_off + 0xB8U);
        }
    }

    if (gf_table_va == 0ULL && gf_count > 0ULL) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint32_t gf_rva = 0U;
    if (gf_table_va != 0ULL) {
        if (gf_table_va < info->image_base) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint64_t delta = gf_table_va - info->image_base;
        if (delta > 0xFFFFFFFFULL) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        gf_rva = (uint32_t)delta;
        if (gf_count > 0ULL) {
            size_t extra = (size_t)((guard_flags & KIRA_PE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK) >>
                                    KIRA_PE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT);
            size_t stride = 4U + extra;
            if (gf_count > (uint64_t)(SIZE_MAX / stride)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            size_t gf_off = 0U;
            if (!kira_pe_rva_to_offset(info, gf_rva, &gf_off) ||
                !range_ok(len, gf_off, (size_t)gf_count * stride)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
    }

    uint32_t xfg_rva = 0U;
    if (xfg_chk_va != 0ULL) {
        if (xfg_chk_va < info->image_base) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint64_t delta = xfg_chk_va - info->image_base;
        if (delta > 0xFFFFFFFFULL) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        xfg_rva = (uint32_t)delta;
        if (info->size_of_image == 0U ||
            info->size_of_image < (uint32_t)ptr_sz ||
            xfg_rva > info->size_of_image - (uint32_t)ptr_sz) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t xfg_off = 0U;
        if (!kira_pe_rva_to_offset(info, xfg_rva, &xfg_off) ||
            !range_ok(len, xfg_off, ptr_sz)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    }

    info->has_load_config             = true;
    info->guard_flags                 = guard_flags;
    info->guard_cf_function_table_rva = gf_rva;
    info->guard_cf_function_count     = (gf_count > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)gf_count;
    info->guard_xfg_check_rva         = xfg_rva;
    info->guard_xfg_enabled           = (guard_flags & KIRA_PE_GUARD_XFG_ENABLED) != 0U;
    return KIRA_PE_OK;
}

/*
 * Contract: parse_bound_import_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff DIR_BOUND_IMPORT (11) is absent or all
 *               8-byte descriptors, forwarder refs, and module name strings
 *               fit strictly within [bi_off, bi_off + dir_size) and [0, len).
 *   terminates: bounded by dir_size / 8 iterations.
 *   effects:    populates info->has_bound_import, bound_import_count, and
 *               records bound DLL names / KnownDlls bits.
 */
static int parse_bound_import_directory(const uint8_t *buf, size_t len, kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_BOUND_IMPORT) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_BOUND_IMPORT].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_BOUND_IMPORT].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U || dir_size < 8U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t bi_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &bi_off)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (!range_ok(len, bi_off, (size_t)dir_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t total = (size_t)dir_size;
    size_t pos   = 0U;
    size_t bound_end = bi_off + total;

    while (total - pos >= 8U) {
        uint32_t tds      = rd_u32_le(buf, bi_off + pos + 0U);
        uint16_t mod_off  = rd_u16_le(buf, bi_off + pos + 4U);
        uint16_t num_fwds = rd_u16_le(buf, bi_off + pos + 6U);
        pos += 8U;

        if (tds == 0U && mod_off == 0U && num_fwds == 0U) {
            break;
        }
        if ((size_t)mod_off >= total) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        char dll_name[KIRA_PE_DLL_NAME_MAX];
        if (!read_cstr_safe(buf, bound_end, bi_off + (size_t)mod_off,
                            dll_name, sizeof(dll_name))) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        record_import(info, dll_name);
        info->bound_import_count++;

        uint64_t fwd_bytes = (uint64_t)num_fwds * 8ULL;
        if (fwd_bytes > (uint64_t)(total - pos)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        for (uint16_t f = 0U; f < num_fwds; f++) {
            uint16_t fwd_mod_off = rd_u16_le(buf, bi_off + pos + 4U);
            pos += 8U;
            if ((size_t)fwd_mod_off >= total) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (!check_cstr_terminated(buf, bound_end, bi_off + (size_t)fwd_mod_off,
                                       KIRA_PE_DLL_NAME_MAX)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
    }

    info->has_bound_import = true;
    return KIRA_PE_OK;
}

/*
 * Contract: validate_iat_directory
 *   requires:   info != NULL.
 *   ensures:    returns KIRA_PE_OK iff DIR_IAT (12) is absent or its RVA+size
 *               lie within image bounds (size_of_image > 0); sets
 *               info->iat_isolated iff the IAT resides strictly inside a
 *               single non-executable section.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    mutates info->has_iat_dir, iat_rva, iat_size, iat_isolated.
 */
static int validate_iat_directory(kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_IAT) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_IAT].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_IAT].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U || dir_size == 0U || info->size_of_image == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_rva > UINT32_MAX - dir_size) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    uint32_t dir_end = dir_rva + dir_size;
    if (dir_end > info->size_of_image) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t count = info->section_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }
    size_t containing = 0U;
    bool   exec_overlap = false;
    for (size_t i = 0U; i < count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        uint32_t span = (s->raw_size > s->virtual_size) ? s->raw_size : s->virtual_size;
        if (span == 0U || s->virtual_address > UINT32_MAX - span) {
            continue;
        }
        uint32_t s_start = s->virtual_address;
        uint32_t s_end   = s_start + span;
        if (dir_end <= s_start || dir_rva >= s_end) {
            continue;
        }
        if ((s->characteristics & KIRA_PE_SCN_MEM_EXECUTE) != 0U) {
            exec_overlap = true;
        }
        if (dir_rva >= s_start && dir_end <= s_end) {
            containing++;
        }
    }

    info->has_iat_dir  = true;
    info->iat_rva      = dir_rva;
    info->iat_size     = dir_size;
    info->iat_isolated = (containing == 1U) && !exec_overlap;
    return KIRA_PE_OK;
}

/*
 * Contract: validate_export_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff export directory is absent or its
 *               40-byte header, module name, EAT, ENT, and ordinal tables lie
 *               strictly within file bounds without integer overflow, and
 *               every ordinal index (up to KIRA_PE_EXPORT_LINEAR_CAP) is
 *               strictly less than num_funcs.
 *   terminates: bounded by module name scan (<= 256 bytes) and ordinal scan
 *               (<= min(num_names, KIRA_PE_EXPORT_LINEAR_CAP)).
 *   effects:    none.
 */
static int validate_export_directory(const uint8_t *buf, size_t len, const kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_EXPORT) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_EXPORT].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_EXPORT].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t exp_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &exp_off) ||
        !range_ok(len, exp_off, 40U)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U && (dir_size < 40U || !range_ok(len, exp_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint32_t name_rva       = rd_u32_le(buf, exp_off + 12U);
    uint32_t num_funcs      = rd_u32_le(buf, exp_off + 20U);
    uint32_t num_names      = rd_u32_le(buf, exp_off + 24U);
    uint32_t addr_funcs_rva = rd_u32_le(buf, exp_off + 28U);
    uint32_t addr_names_rva = rd_u32_le(buf, exp_off + 32U);
    uint32_t addr_ords_rva  = rd_u32_le(buf, exp_off + 36U);

    if (name_rva != 0U) {
        size_t name_off = 0U;
        if (!kira_pe_rva_to_offset(info, name_rva, &name_off) ||
            !check_cstr_terminated(buf, len, name_off, 256U)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    }

    if (num_names > 0U && num_funcs == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    if (num_funcs > 0U) {
        uint64_t funcs_bytes = (uint64_t)num_funcs * 4ULL;
        size_t funcs_off = 0U;
        if (addr_funcs_rva == 0U || funcs_bytes > (uint64_t)len ||
            funcs_bytes > (uint64_t)info->size_of_image ||
            (uint64_t)addr_funcs_rva + funcs_bytes > (uint64_t)info->size_of_image ||
            !kira_pe_rva_to_offset(info, addr_funcs_rva, &funcs_off) ||
            !range_ok(len, funcs_off, (size_t)funcs_bytes)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    }

    if (num_names > 0U) {
        uint64_t names_bytes = (uint64_t)num_names * 4ULL;
        uint64_t ords_bytes  = (uint64_t)num_names * 2ULL;
        size_t names_off = 0U;
        size_t ords_off  = 0U;
        if (addr_names_rva == 0U || addr_ords_rva == 0U ||
            names_bytes > (uint64_t)len || ords_bytes > (uint64_t)len ||
            names_bytes > (uint64_t)info->size_of_image ||
            ords_bytes > (uint64_t)info->size_of_image ||
            (uint64_t)addr_names_rva + names_bytes > (uint64_t)info->size_of_image ||
            (uint64_t)addr_ords_rva + ords_bytes > (uint64_t)info->size_of_image) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (!kira_pe_rva_to_offset(info, addr_names_rva, &names_off) ||
            !range_ok(len, names_off, (size_t)names_bytes)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (!kira_pe_rva_to_offset(info, addr_ords_rva, &ords_off) ||
            !range_ok(len, ords_off, (size_t)ords_bytes)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t ord_check_count = num_names;
        if (ord_check_count > 65536U) {
            ord_check_count = 65536U;
        }
        for (uint32_t i = 0U; i < ord_check_count; i++) {
            uint16_t ord = rd_u16_le(buf, ords_off + (size_t)i * 2U);
            if ((uint32_t)ord >= num_funcs) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
    }

    return KIRA_PE_OK;
}

#define KIRA_PE_FWD_MAX_LEN         128U
#define KIRA_PE_FWD_DLL_MAX         64U
#define KIRA_PE_FWD_SYM_MAX         64U
#define KIRA_PE_EXPORT_LINEAR_CAP   65536U

typedef struct kira_pe_export_res {
    uint32_t rva;
    uint32_t ordinal;
    uint32_t forward_ordinal;
    uint8_t  is_forwarded;
    uint8_t  forward_is_ordinal;
    uint8_t  used_linear_fallback;
    uint8_t  reserved;
    char     forward_dll[KIRA_PE_FWD_DLL_MAX];
    char     forward_sym[KIRA_PE_FWD_SYM_MAX];
} kira_pe_export_res_t;

_Static_assert(sizeof(kira_pe_export_res_t) <= 256U,
               "kira_pe_export_res_t must be <= 256 bytes");

/*
 * Contract: kira_pe_parse_forwarder
 *   requires:   fwd != NULL && out != NULL.
 *   ensures:    returns true iff fwd[0 .. fwd_len) is a well-formed bounded
 *               PE export forwarder of the form DLL.Symbol or DLL.#ord
 *               (1 <= ord <= 65535) with fwd_len < KIRA_PE_FWD_MAX_LEN,
 *               populating out->forward_dll and either out->forward_sym or
 *               out->forward_ordinal with out->forward_is_ordinal set.
 *   terminates: bounded by fwd_len < KIRA_PE_FWD_MAX_LEN.
 *   effects:    writes out->forward_dll, out->forward_sym,
 *               out->forward_ordinal, and out->forward_is_ordinal.
 */
static bool kira_pe_parse_forwarder(const char *fwd, size_t fwd_len,
                                    kira_pe_export_res_t *out) {
    if (fwd == NULL || out == NULL ||
        fwd_len == 0U || fwd_len >= KIRA_PE_FWD_MAX_LEN) {
        return false;
    }

    size_t dot = fwd_len;
    for (size_t i = 0U; i < fwd_len; i++) {
        unsigned char ch = (unsigned char)fwd[i];
        if (ch < 0x21U || ch > 0x7EU) {
            return false;
        }
        if (ch == (unsigned char)'.') {
            dot = i;
            break;
        }
        if (ch == (unsigned char)'/' || ch == (unsigned char)'\\' ||
            ch == (unsigned char)':' || ch == (unsigned char)'*' ||
            ch == (unsigned char)'?' || ch == (unsigned char)'"' ||
            ch == (unsigned char)'<' || ch == (unsigned char)'>' ||
            ch == (unsigned char)'|') {
            return false;
        }
    }

    if (dot == 0U || dot >= fwd_len || dot >= KIRA_PE_FWD_DLL_MAX) {
        return false;
    }
    size_t sym_off = dot + 1U;
    if (sym_off >= fwd_len) {
        return false;
    }
    size_t sym_len = fwd_len - sym_off;

    if (fwd[sym_off] == '#') {
        if (sym_len < 2U || sym_len > 6U) {
            return false;
        }
        uint32_t ord_val = 0U;
        for (size_t i = 1U; i < sym_len; i++) {
            unsigned char d = (unsigned char)fwd[sym_off + i];
            if (d < (unsigned char)'0' || d > (unsigned char)'9') {
                return false;
            }
            ord_val = ord_val * 10U + (uint32_t)(d - (unsigned char)'0');
            if (ord_val > 65535U) {
                return false;
            }
        }
        if (ord_val == 0U) {
            return false;
        }
        memcpy(out->forward_dll, fwd, dot);
        out->forward_dll[dot] = '\0';
        out->forward_sym[0] = '\0';
        out->forward_is_ordinal = 1U;
        out->forward_ordinal = ord_val;
        return true;
    }

    if (sym_len >= KIRA_PE_FWD_SYM_MAX) {
        return false;
    }
    for (size_t i = 0U; i < sym_len; i++) {
        unsigned char ch = (unsigned char)fwd[sym_off + i];
        if (ch < 0x21U || ch > 0x7EU || ch == (unsigned char)'.') {
            return false;
        }
    }

    memcpy(out->forward_dll, fwd, dot);
    out->forward_dll[dot] = '\0';
    memcpy(out->forward_sym, fwd + sym_off, sym_len);
    out->forward_sym[sym_len] = '\0';
    out->forward_is_ordinal = 0U;
    out->forward_ordinal = 0U;
    return true;
}

/*
 * Contract: kira_pe_resolve_export
 *   requires:   buf != NULL && info != NULL && out != NULL, and if !by_ordinal
 *               then name != NULL && name[0] != '\0'.
 *   ensures:    returns KIRA_PE_OK and populates *out with either a non-zero
 *               function RVA or a validated DLL.Symbol / DLL.#ord forwarder
 *               when the requested ordinal (biased by Base, < NumberOfFunctions)
 *               or name (overflow-safe binary search over ENT with bounded
 *               linear fallback for unsorted ENT) resolves strictly within
 *               image and file bounds; returns KIRA_PE_ERR_ARGS on invalid
 *               inputs or KIRA_PE_ERR_OPT_HEADER when absent or malformed.
 *   terminates: O(log NumberOfNames) binary search plus at most
 *               min(NumberOfNames, KIRA_PE_EXPORT_LINEAR_CAP) linear fallback;
 *               forwarder scan bounded by KIRA_PE_FWD_MAX_LEN; zero recursion.
 *   effects:    writes *out; zero heap allocation, zero floating-point.
 */
static int kira_pe_resolve_export(const uint8_t *buf, size_t len,
                                  const kira_pe_info_t *info,
                                  const char *name,
                                  bool by_ordinal,
                                  uint16_t ordinal,
                                  kira_pe_export_res_t *out) {
    if (buf == NULL || info == NULL || out == NULL) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (!by_ordinal && (name == NULL || name[0] == '\0')) {
        return KIRA_PE_ERR_ARGS;
    }
    if (info->num_data_dirs <= KIRA_PE_DIR_EXPORT) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_EXPORT].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_EXPORT].size;
    if (dir_rva == 0U || dir_size < 40U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t exp_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &exp_off) ||
        !range_ok(len, exp_off, (size_t)dir_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint32_t base           = rd_u32_le(buf, exp_off + 16U);
    uint32_t num_funcs      = rd_u32_le(buf, exp_off + 20U);
    uint32_t num_names      = rd_u32_le(buf, exp_off + 24U);
    uint32_t addr_funcs_rva = rd_u32_le(buf, exp_off + 28U);
    uint32_t addr_names_rva = rd_u32_le(buf, exp_off + 32U);
    uint32_t addr_ords_rva  = rd_u32_le(buf, exp_off + 36U);

    if (num_funcs == 0U || addr_funcs_rva == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    uint64_t funcs_bytes = (uint64_t)num_funcs * 4ULL;
    size_t funcs_off = 0U;
    if (funcs_bytes > (uint64_t)len ||
        funcs_bytes > (uint64_t)info->size_of_image ||
        (uint64_t)addr_funcs_rva + funcs_bytes > (uint64_t)info->size_of_image ||
        !kira_pe_rva_to_offset(info, addr_funcs_rva, &funcs_off) ||
        !range_ok(len, funcs_off, (size_t)funcs_bytes)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint32_t eat_idx = 0U;
    if (by_ordinal) {
        if ((uint32_t)ordinal < base) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t idx = (uint32_t)ordinal - base;
        if (idx >= num_funcs) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        eat_idx = idx;
    } else {
        if (num_names == 0U || addr_names_rva == 0U || addr_ords_rva == 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint64_t names_bytes = (uint64_t)num_names * 4ULL;
        uint64_t ords_bytes  = (uint64_t)num_names * 2ULL;
        size_t names_off = 0U;
        size_t ords_off  = 0U;
        if (names_bytes > (uint64_t)len || ords_bytes > (uint64_t)len ||
            names_bytes > (uint64_t)info->size_of_image ||
            ords_bytes > (uint64_t)info->size_of_image ||
            (uint64_t)addr_names_rva + names_bytes > (uint64_t)info->size_of_image ||
            (uint64_t)addr_ords_rva + ords_bytes > (uint64_t)info->size_of_image ||
            !kira_pe_rva_to_offset(info, addr_names_rva, &names_off) ||
            !range_ok(len, names_off, (size_t)names_bytes) ||
            !kira_pe_rva_to_offset(info, addr_ords_rva, &ords_off) ||
            !range_ok(len, ords_off, (size_t)ords_bytes)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }

        uint32_t lo = 0U;
        uint32_t hi = num_names;
        bool found = false;
        char ent_name[256];

        while (lo < hi) {
            uint32_t mid = lo + ((hi - lo) >> 1);
            uint32_t n_rva = rd_u32_le(buf, names_off + (size_t)mid * 4U);
            size_t n_off = 0U;
            if (!kira_pe_rva_to_offset(info, n_rva, &n_off) ||
                !read_cstr_safe(buf, len, n_off, ent_name, sizeof(ent_name))) {
                break;
            }
            int cmp = strcmp(ent_name, name);
            if (cmp == 0) {
                uint16_t ord_idx = rd_u16_le(buf, ords_off + (size_t)mid * 2U);
                if ((uint32_t)ord_idx >= num_funcs) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                eat_idx = (uint32_t)ord_idx;
                found = true;
                break;
            }
            if (cmp < 0) {
                lo = mid + 1U;
            } else {
                hi = mid;
            }
        }

        if (!found) {
            uint32_t scan_limit = (num_names > KIRA_PE_EXPORT_LINEAR_CAP)
                                      ? KIRA_PE_EXPORT_LINEAR_CAP
                                      : num_names;
            for (uint32_t i = 0U; i < scan_limit; i++) {
                uint32_t n_rva = rd_u32_le(buf, names_off + (size_t)i * 4U);
                size_t n_off = 0U;
                if (!kira_pe_rva_to_offset(info, n_rva, &n_off) ||
                    !read_cstr_safe(buf, len, n_off, ent_name, sizeof(ent_name))) {
                    continue;
                }
                if (strcmp(ent_name, name) == 0) {
                    uint16_t ord_idx = rd_u16_le(buf, ords_off + (size_t)i * 2U);
                    if ((uint32_t)ord_idx >= num_funcs) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                    eat_idx = (uint32_t)ord_idx;
                    out->used_linear_fallback = 1U;
                    found = true;
                    break;
                }
            }
        }

        if (!found) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    }

    if (eat_idx > UINT32_MAX - base) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    uint32_t fn_rva = rd_u32_le(buf, funcs_off + (size_t)eat_idx * 4U);
    if (fn_rva == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    out->ordinal = base + eat_idx;

    if (fn_rva >= dir_rva && (fn_rva - dir_rva) < dir_size) {
        size_t fwd_off = 0U;
        if (!kira_pe_rva_to_offset(info, fn_rva, &fwd_off)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t max_in_dir = (size_t)(dir_size - (fn_rva - dir_rva));
        size_t cap = (max_in_dir < KIRA_PE_FWD_MAX_LEN)
                         ? max_in_dir
                         : KIRA_PE_FWD_MAX_LEN;
        char fwd_buf[KIRA_PE_FWD_MAX_LEN];
        if (!read_cstr_safe(buf, len, fwd_off, fwd_buf, cap)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (!kira_pe_parse_forwarder(fwd_buf, strlen(fwd_buf), out)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        out->is_forwarded = 1U;
        out->rva = 0U;
    } else {
        out->is_forwarded = 0U;
        out->rva = fn_rva;
    }

    return KIRA_PE_OK;
}

/*
 * Contract: basereloc_type_spec
 *   requires:   out_width != NULL && out_align_mask != NULL.
 *   ensures:    returns true iff rel_type is a supported active base relocation
 *               type (HIGH=1, LOW=2, HIGHLOW=3, DIR64=10), writing its byte
 *               width and alignment mask; returns false otherwise.
 *               IMAGE_REL_BASED_ABSOLUTE (0) is treated as a no-op by callers.
 *   terminates: constant time.
 *   effects:    writes *out_width and *out_align_mask on true.
 */
static bool basereloc_type_spec(uint16_t rel_type,
                                uint32_t *out_width,
                                uint32_t *out_align_mask) {
    if (out_width == NULL || out_align_mask == NULL) {
        return false;
    }
    switch (rel_type) {
    case 1U: /* IMAGE_REL_BASED_HIGH */
    case 2U: /* IMAGE_REL_BASED_LOW */
        *out_width      = 2U;
        *out_align_mask = 1U;
        return true;
    case 3U: /* IMAGE_REL_BASED_HIGHLOW */
        *out_width      = 4U;
        *out_align_mask = 3U;
        return true;
    case 10U: /* IMAGE_REL_BASED_DIR64 */
        *out_width      = 8U;
        *out_align_mask = 7U;
        return true;
    default:
        return false;
    }
}

/*
 * Contract: validate_basereloc_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff base relocation directory is absent or
 *               every IMAGE_BASE_RELOCATION block has SizeOfBlock >= 8,
 *               4-byte alignment, fits strictly within dir_size and len, and
 *               every entry uses an accepted type (ABSOLUTE=0, HIGH=1, LOW=2,
 *               HIGHLOW=3, DIR64=10) targeting an RVA/width within image bounds;
 *               returns KIRA_PE_ERR_OPT_HEADER otherwise.
 *   terminates: bounded by dir_size / 2 TypeOffset entries.
 *   effects:    none.
 */
static int validate_basereloc_directory(const uint8_t *buf, size_t len, const kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_BASERELOC) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_BASERELOC].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_BASERELOC].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U || dir_size == 0U || info->size_of_image == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t reloc_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &reloc_off) ||
        !range_ok(len, reloc_off, (size_t)dir_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t total = (size_t)dir_size;
    size_t pos   = 0U;
    while (pos < total) {
        if (total - pos < 8U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t page_rva   = rd_u32_le(buf, reloc_off + pos + 0U);
        uint32_t block_size = rd_u32_le(buf, reloc_off + pos + 4U);
        if (block_size < 8U || (block_size & 3U) != 0U ||
            (size_t)block_size > total - pos) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (block_size > 8U) {
            if (page_rva >= info->size_of_image) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            size_t entry_count = ((size_t)block_size - 8U) / 2U;
            for (size_t e = 0U; e < entry_count; e++) {
                uint16_t raw_entry = rd_u16_le(buf, reloc_off + pos + 8U + e * 2U);
                uint16_t rel_type  = (uint16_t)(raw_entry >> 12U);
                uint32_t rel_off   = (uint32_t)(raw_entry & 0x0FFFU);
                if (rel_type == 0U) { /* IMAGE_REL_BASED_ABSOLUTE */
                    continue;
                }
                uint32_t width      = 0U;
                uint32_t align_mask = 0U;
                if (!basereloc_type_spec(rel_type, &width, &align_mask)) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                if (page_rva > UINT32_MAX - rel_off) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                uint32_t target_rva = page_rva + rel_off;
                if ((target_rva & align_mask) != 0U) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                if (info->size_of_image < width ||
                    target_rva > info->size_of_image - width) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
            }
        }
        pos += (size_t)block_size;
    }
    return KIRA_PE_OK;
}

/*
 * Contract: validate_tls_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff TLS directory is absent or its
 *               PE32 (24B) / PE32+ (40B) descriptor, raw data VA range,
 *               AddressOfIndex, and NUL-terminated callback pointer array lie
 *               strictly within image and file bounds.
 *   terminates: bounded by at most 64 TLS callback entries.
 *   effects:    none.
 */
static int validate_tls_directory(const uint8_t *buf, size_t len, const kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_TLS) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_TLS].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_TLS].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U || info->size_of_image == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t expected_sz = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 40U : 24U;
    size_t ptr_sz      = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 8U : 4U;

    size_t tls_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &tls_off) ||
        !range_ok(len, tls_off, expected_sz)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U &&
        (dir_size < expected_sz || !range_ok(len, tls_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint64_t start_va = 0ULL;
    uint64_t end_va   = 0ULL;
    uint64_t index_va = 0ULL;
    uint64_t cb_va    = 0ULL;
    if (info->format == KIRA_PE_FMT_PE32_PLUS) {
        start_va = rd_u64_le(buf, tls_off + 0U);
        end_va   = rd_u64_le(buf, tls_off + 8U);
        index_va = rd_u64_le(buf, tls_off + 16U);
        cb_va    = rd_u64_le(buf, tls_off + 24U);
    } else {
        start_va = (uint64_t)rd_u32_le(buf, tls_off + 0U);
        end_va   = (uint64_t)rd_u32_le(buf, tls_off + 4U);
        index_va = (uint64_t)rd_u32_le(buf, tls_off + 8U);
        cb_va    = (uint64_t)rd_u32_le(buf, tls_off + 12U);
    }

    if ((start_va != 0ULL) != (end_va != 0ULL)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (start_va != 0ULL) {
        if (start_va < info->image_base || end_va < start_va ||
            end_va - info->image_base > (uint64_t)info->size_of_image) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    }
    if (index_va != 0ULL) {
        if (index_va < info->image_base || info->size_of_image < 4U ||
            index_va - info->image_base > (uint64_t)(info->size_of_image - 4U)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    }

    if (cb_va != 0ULL) {
        if (cb_va < info->image_base) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint64_t cb_delta = cb_va - info->image_base;
        if (cb_delta > 0xFFFFFFFFULL || cb_delta >= (uint64_t)info->size_of_image) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t cb_off = 0U;
        if (!kira_pe_rva_to_offset(info, (uint32_t)cb_delta, &cb_off) ||
            !range_ok(len, cb_off, ptr_sz)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        bool terminated = false;
        for (size_t i = 0U; i < 64U; i++) {
            size_t rel = i * ptr_sz;
            if (!range_ok(len - cb_off, rel, ptr_sz)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            size_t entry_off = cb_off + rel;
            uint64_t fn_va = (ptr_sz == 8U)
                                 ? rd_u64_le(buf, entry_off)
                                 : (uint64_t)rd_u32_le(buf, entry_off);
            if (fn_va == 0ULL) {
                terminated = true;
                break;
            }
            if (fn_va < info->image_base) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            uint64_t fn_rva = fn_va - info->image_base;
            if (fn_rva >= (uint64_t)info->size_of_image ||
                (info->size_of_headers > 0U && fn_rva < (uint64_t)info->size_of_headers)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
        if (!terminated) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    }

    return KIRA_PE_OK;
}

/*
 * Contract: validate_exception_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff .pdata exception directory is absent or
 *               aligned to architecture entry size (12B x64 / 8B ARM) with
 *               all function/unwind RVAs strictly within image and file bounds.
 *   terminates: bounded by dir_size / 12 (AMD64) or dir_size / 8 (ARM/ARM64).
 *   effects:    none.
 */
static int validate_exception_directory(const uint8_t *buf, size_t len, const kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_EXCEPTION) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_EXCEPTION].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_EXCEPTION].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U || dir_size == 0U || info->size_of_image == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t exc_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &exc_off) ||
        !range_ok(len, exc_off, (size_t)dir_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    if (info->machine == KIRA_PE_MACHINE_AMD64) {
        if ((dir_size % 12U) != 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t count = (size_t)dir_size / 12U;
        for (size_t i = 0U; i < count; i++) {
            size_t cur = exc_off + i * 12U;
            uint32_t begin_rva  = rd_u32_le(buf, cur + 0U);
            uint32_t end_rva    = rd_u32_le(buf, cur + 4U);
            uint32_t unwind_rva = rd_u32_le(buf, cur + 8U);
            if (end_rva < begin_rva || begin_rva >= info->size_of_image ||
                end_rva > info->size_of_image) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (unwind_rva != 0U) {
                uint32_t u_rva = unwind_rva & ~1U;
                if (info->size_of_image < 4U || u_rva > info->size_of_image - 4U) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                size_t u_off = 0U;
                if (kira_pe_rva_to_offset(info, u_rva, &u_off) &&
                    !range_ok(len, u_off, 4U)) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
            }
        }
    } else if (info->machine == KIRA_PE_MACHINE_ARM64 ||
               info->machine == KIRA_PE_MACHINE_ARM64EC ||
               info->machine == KIRA_PE_MACHINE_ARMNT) {
        if ((dir_size % 8U) != 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t count = (size_t)dir_size / 8U;
        for (size_t i = 0U; i < count; i++) {
            size_t cur = exc_off + i * 8U;
            uint32_t begin_rva   = rd_u32_le(buf, cur + 0U);
            uint32_t unwind_data = rd_u32_le(buf, cur + 4U);
            if (begin_rva >= info->size_of_image) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (info->machine == KIRA_PE_MACHINE_ARM64 ||
                info->machine == KIRA_PE_MACHINE_ARM64EC) {
                uint32_t flag = unwind_data & 0x3U;
                if (flag == 0U) {
                    uint32_t xdata_rva = unwind_data & ~0x3U;
                    if (xdata_rva != 0U && xdata_rva >= info->size_of_image) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                } else {
                    uint32_t func_len = ((unwind_data >> 2U) & 0x7FFU) * 4U;
                    if (func_len > info->size_of_image - begin_rva) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                }
            }
        }
    }

    return KIRA_PE_OK;
}

/*
 * Contract: validate_security_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff Authenticode security directory is
 *               absent or its raw file offset (>= headers) and WIN_CERTIFICATE
 *               chain fit strictly within [0, len) without overflow.
 *   terminates: bounded by cert_size / 8 entries (pos advances by >= 8).
 *   effects:    none.
 */
static int validate_security_directory(const uint8_t *buf, size_t len, const kira_pe_info_t *info) {
    if (info->num_data_dirs <= KIRA_PE_DIR_SECURITY) {
        return KIRA_PE_OK;
    }
    /* Security directory VirtualAddress is a raw file offset, not an RVA */
    uint32_t cert_file_off = info->data_dirs[KIRA_PE_DIR_SECURITY].rva;
    uint32_t cert_file_sz  = info->data_dirs[KIRA_PE_DIR_SECURITY].size;
    if (cert_file_off == 0U && cert_file_sz == 0U) {
        return KIRA_PE_OK;
    }
    if (cert_file_off == 0U || cert_file_sz < 8U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t cert_off  = (size_t)cert_file_off;
    size_t cert_size = (size_t)cert_file_sz;
    if (cert_off < 64U ||
        (info->size_of_headers > 0U && cert_off < (size_t)info->size_of_headers) ||
        !range_ok(len, cert_off, cert_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t pos = 0U;
    while (pos < cert_size) {
        if (cert_size - pos < 8U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t dw_len = rd_u32_le(buf, cert_off + pos);
        if (dw_len < 8U || (size_t)dw_len > cert_size - pos) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t rem = cert_size - pos;
        size_t pad = ((size_t)dw_len & 7U) ? (8U - ((size_t)dw_len & 7U)) : 0U;
        if (pad >= rem - (size_t)dw_len) {
            break;
        }
        pos += (size_t)dw_len + pad;
    }

    return KIRA_PE_OK;
}

/* -------------------------------------------------------------------------- */
/* Public section & RVA helpers                                               */
/* -------------------------------------------------------------------------- */

/*
 * Contract: kira_pe_find_section
 *   requires:   true (NULL-safe).
 *   ensures:    returns pointer to matching section in info->sections or NULL.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none.
 */
const kira_pe_section_t *kira_pe_find_section(const kira_pe_info_t *info, const char *name) {
    if (info == NULL || name == NULL) {
        return NULL;
    }
    size_t count = info->section_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }
    for (size_t i = 0U; i < count; i++) {
        if (strcmp(info->sections[i].name, name) == 0) {
            return &info->sections[i];
        }
    }
    return NULL;
}

/*
 * Contract: kira_pe_rva_to_offset
 *   requires:   true (NULL-safe).
 *   ensures:    if rva lies within size_of_image and maps to a backed section
 *               byte (within virtual_size and raw_size) or PE header, writes
 *               raw file offset to *out_offset without overflow and returns
 *               true; otherwise leaves *out_offset unmodified and returns false.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    writes *out_offset on success.
 */
bool kira_pe_rva_to_offset(const kira_pe_info_t *info, uint32_t rva, size_t *out_offset) {
    if (info == NULL || out_offset == NULL) {
        return false;
    }
    if (info->size_of_image > 0U && rva >= info->size_of_image) {
        return false;
    }
    size_t count = info->section_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }
    for (size_t i = 0U; i < count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        uint32_t span = (s->virtual_size > 0U) ? s->virtual_size : s->raw_size;
        if (span == 0U || s->virtual_address > UINT32_MAX - span) {
            continue;
        }
        if (rva >= s->virtual_address && (rva - s->virtual_address) < span) {
            uint32_t delta = rva - s->virtual_address;
            if (delta >= s->raw_size) {
                return false;
            }
            size_t raw_off = (size_t)s->raw_offset;
            size_t delta_sz = (size_t)delta;
            if (delta_sz > SIZE_MAX - raw_off) {
                return false;
            }
            *out_offset = raw_off + delta_sz;
            return true;
        }
    }
    /* Fallback: RVA within PE headers */
    if (info->size_of_headers > 0U && rva < info->size_of_headers) {
        *out_offset = (size_t)rva;
        return true;
    }
    return false;
}

/* -------------------------------------------------------------------------- */
/* Classification, routing & security inspection                              */
/* -------------------------------------------------------------------------- */

/*
 * Contract: kira_pe_classify
 *   requires:   true (NULL-safe).
 *   ensures:    assigns info->app_class and info->route deterministically from
 *               subsystem, DLL flag, and detected graphics API bitmask.
 *   terminates: constant time.
 *   effects:    mutates info->app_class and info->route.
 */
void kira_pe_classify(kira_pe_info_t *info) {
    if (info == NULL) {
        return;
    }

    if (info->is_dll) {
        info->app_class = KIRA_PE_CLASS_DLL;
        info->route = KIRA_PE_ROUTE_NONE;
        return;
    }

    if (info->subsystem == KIRA_PE_SUBSYS_NATIVE ||
        info->subsystem == KIRA_PE_SUBSYS_EFI_APPLICATION ||
        info->subsystem == KIRA_PE_SUBSYS_EFI_BOOT_DRIVER ||
        info->subsystem == KIRA_PE_SUBSYS_EFI_RT_DRIVER) {
        info->app_class = KIRA_PE_CLASS_NATIVE_DRIVER;
        info->route = KIRA_PE_ROUTE_NONE;
        return;
    }

    if (info->gfx_api_mask != KIRA_PE_GFX_NONE) {
        info->app_class = KIRA_PE_CLASS_GAME_3D;
        if ((info->gfx_api_mask & KIRA_PE_GFX_D3D12) != 0U) {
            info->route = KIRA_PE_ROUTE_PROTON_VKD3D;
        } else if ((info->gfx_api_mask & (KIRA_PE_GFX_D3D11 | KIRA_PE_GFX_D3D10 |
                                          KIRA_PE_GFX_D3D9 | KIRA_PE_GFX_D3D8 |
                                          KIRA_PE_GFX_DXGI | KIRA_PE_GFX_DDRAW)) != 0U) {
            info->route = KIRA_PE_ROUTE_PROTON_DXVK;
        } else if ((info->gfx_api_mask & KIRA_PE_GFX_VULKAN) != 0U) {
            info->route = KIRA_PE_ROUTE_PROTON_VULKAN;
        } else if ((info->gfx_api_mask & KIRA_PE_GFX_OPENGL) != 0U) {
            info->route = KIRA_PE_ROUTE_PROTON_WINE_GL;
        } else {
            info->route = KIRA_PE_ROUTE_WINE_GUI;
        }
        return;
    }

    if (info->subsystem == KIRA_PE_SUBSYS_WINDOWS_GUI ||
        info->subsystem == KIRA_PE_SUBSYS_WINDOWS_CE_GUI ||
        info->subsystem == KIRA_PE_SUBSYS_XBOX) {
        info->app_class = KIRA_PE_CLASS_GUI_APP;
        info->route = KIRA_PE_ROUTE_WINE_GUI;
        return;
    }

    if (info->subsystem == KIRA_PE_SUBSYS_WINDOWS_CUI ||
        info->subsystem == KIRA_PE_SUBSYS_POSIX_CUI) {
        info->app_class = KIRA_PE_CLASS_CONSOLE_APP;
        info->route = KIRA_PE_ROUTE_WINE_CLI;
        return;
    }

    info->app_class = KIRA_PE_CLASS_UNKNOWN;
    info->route = KIRA_PE_ROUTE_NONE;
}

/*
 * Contract: kira_pe_get_security
 *   requires:   true (NULL-safe).
 *   ensures:    zero-initializes *out (if non-NULL) and populates mitigation
 *               flags (DEP/ASLR/CFG/XFG/RF/EH-Cont/IAT isolation) plus W+X
 *               section detection from *info.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    writes *out.
 */
void kira_pe_get_security(const kira_pe_info_t *info, kira_pe_security_t *out) {
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (info == NULL) {
        return;
    }

    out->nx_compat     = (info->dll_characteristics & KIRA_PE_DLLCHAR_NX_COMPAT) != 0U;
    out->dynamic_base  = (info->dll_characteristics & KIRA_PE_DLLCHAR_DYNAMIC_BASE) != 0U;
    out->high_entropy  = (info->dll_characteristics & KIRA_PE_DLLCHAR_HIGH_ENTROPY) != 0U;
    out->guard_cf      = (info->dll_characteristics & KIRA_PE_DLLCHAR_GUARD_CF) != 0U ||
                         ((info->guard_flags & KIRA_PE_GUARD_CF_INSTRUMENTED) != 0U);
    out->guard_xfg     = info->guard_xfg_enabled;
    out->guard_rf      = (info->guard_flags & KIRA_PE_GUARD_RF_INSTRUMENTED) != 0U;
    out->guard_eh_cont = (info->guard_flags & KIRA_PE_GUARD_EH_CONTINUATION_TABLE_PRESENT) != 0U;
    out->no_seh        = (info->dll_characteristics & KIRA_PE_DLLCHAR_NO_SEH) != 0U;
    out->iat_isolated  = info->iat_isolated;
    out->guard_flags   = info->guard_flags;

    size_t count = info->section_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }
    const uint32_t wx_mask = KIRA_PE_SCN_MEM_WRITE | KIRA_PE_SCN_MEM_EXECUTE;
    for (size_t i = 0U; i < count; i++) {
        if ((info->sections[i].characteristics & wx_mask) == wx_mask) {
            out->has_wx_section = true;
            break;
        }
    }
}

_Static_assert(sizeof(kira_pe_info_t) < 16384U,
               "kira_pe_info_t must stay well below 64 KiB stack limit");
_Static_assert(sizeof(kira_pe_map_plan_t) < 8192U,
               "kira_pe_map_plan_t must remain compact");

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
/*
 * Contract: kira_pe_cpu_has_avx2
 *   requires:   true.
 *   ensures:    returns true iff CPUID reports AVX2 and OSXSAVE + XGETBV(0)
 *               have XMM/YMM state enabled by the OS.
 *   terminates: constant time.
 *   effects:    none (pure CPUID/XGETBV query).
 */
static bool kira_pe_cpu_has_avx2(void) {
#if defined(__AVX2__)
    return true;
#else
    return __builtin_cpu_supports("avx2") != 0;
#endif
}

/*
 * Contract: kira_pe_hash_avx2
 *   requires:   data != NULL when len > 0; CPUID/XGETBV verified AVX2 support.
 *   ensures:    computes deterministic 64-bit digest over data[0..len).
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
__attribute__((target("avx2")))
static uint64_t kira_pe_hash_avx2(const uint8_t *data, size_t len) {
    __m256i acc = _mm256_set1_epi64x((long long)0xCBF29CE484222325ULL);
    const __m256i mix = _mm256_set1_epi64x((long long)0x9E3779B97F4A7C15ULL);
    size_t i = 0U;
    for (; i + 32U <= len; i += 32U) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(data + i));
        acc = _mm256_xor_si256(acc, v);
        acc = _mm256_add_epi64(acc, mix);
        acc = _mm256_xor_si256(_mm256_slli_epi64(acc, 13), _mm256_srli_epi64(acc, 7));
    }
    uint64_t lanes[4];
    _mm256_storeu_si256((__m256i *)(void *)lanes, acc);
    uint64_t h = lanes[0] ^ (lanes[1] * 0x100000001B3ULL) ^
                 (lanes[2] << 1) ^ (lanes[3] >> 1);
    for (; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}
#endif

/*
 * Contract: kira_pe_hash_scalar
 *   requires:   data != NULL && len >= 32U.
 *   ensures:    computes the exact same 4-lane 64-bit mixing digest and FNV-1a
 *               tail over data[0..len) as kira_pe_hash_avx2, bit-identical
 *               across CPU architectures and endianness.
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
static uint64_t kira_pe_hash_scalar(const uint8_t *data, size_t len) {
    uint64_t acc0 = 0xCBF29CE484222325ULL;
    uint64_t acc1 = 0xCBF29CE484222325ULL;
    uint64_t acc2 = 0xCBF29CE484222325ULL;
    uint64_t acc3 = 0xCBF29CE484222325ULL;
    const uint64_t mix = 0x9E3779B97F4A7C15ULL;
    size_t i = 0U;
    for (; i + 32U <= len; i += 32U) {
        acc0 = (acc0 ^ rd_u64_le(data, i + 0U)) + mix;
        acc0 = (acc0 << 13) ^ (acc0 >> 7);
        acc1 = (acc1 ^ rd_u64_le(data, i + 8U)) + mix;
        acc1 = (acc1 << 13) ^ (acc1 >> 7);
        acc2 = (acc2 ^ rd_u64_le(data, i + 16U)) + mix;
        acc2 = (acc2 << 13) ^ (acc2 >> 7);
        acc3 = (acc3 ^ rd_u64_le(data, i + 24U)) + mix;
        acc3 = (acc3 << 13) ^ (acc3 >> 7);
    }
    uint64_t h = acc0 ^ (acc1 * 0x100000001B3ULL) ^
                 (acc2 << 1) ^ (acc3 >> 1);
    for (; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

/*
 * Contract: kira_pe_hash_bytes_fast
 *   requires:   data != NULL when len > 0.
 *   ensures:    computes a deterministic 64-bit integrity digest over
 *               data[0 .. len) that is bit-identical across AVX2 and non-AVX2
 *               CPUs (4-lane mix + FNV-1a tail when len >= 32, pure FNV-1a
 *               when len < 32); 0 B .bss, 0-float.
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
uint64_t kira_pe_hash_bytes_fast(const uint8_t *data, size_t len) {
    if (data == NULL || len == 0U) {
        return 0ULL;
    }
    if (len >= 32U) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
        if (kira_pe_cpu_has_avx2()) {
            return kira_pe_hash_avx2(data, len);
        }
#endif
        return kira_pe_hash_scalar(data, len);
    }
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
/*
 * Contract: kira_pe_lsm_dot32_avx2
 *   requires:   feat != NULL && weights != NULL; CPUID/XGETBV verified AVX2.
 *   ensures:    returns 0-float INT8xINT8 dot product with pairwise int16_t
 *               saturation (each adjacent pair feat[2k]*weights[2k] +
 *               feat[2k+1]*weights[2k+1] clamped to [-32768, 32767] via
 *               _mm256_maddubs_epi16, then widened and summed via
 *               _mm256_madd_epi16), matching kira_pe_lsm_dot32_scalar.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
__attribute__((target("avx2")))
static int32_t kira_pe_lsm_dot32_avx2(const uint8_t feat[32], const int8_t weights[32]) {
    __m256i vf = _mm256_loadu_si256((const __m256i *)(const void *)feat);
    __m256i vw = _mm256_loadu_si256((const __m256i *)(const void *)weights);
    __m256i prod16 = _mm256_maddubs_epi16(vf, vw);
    __m256i ones16 = _mm256_set1_epi16(1);
    __m256i sum32  = _mm256_madd_epi16(prod16, ones16);
    int32_t lanes[8];
    _mm256_storeu_si256((__m256i *)(void *)lanes, sum32);
    int32_t total = 0;
    for (size_t i = 0U; i < 8U; i++) {
        total += lanes[i];
    }
    return total;
}
#endif

/*
 * Contract: kira_pe_lsm_dot32_scalar
 *   requires:   feat != NULL && weights != NULL.
 *   ensures:    portable ISO C11 0-float INT8xINT8 dot product matching
 *               _mm256_maddubs_epi16 + _mm256_madd_epi16 semantics.
 *   terminates: constant time (16 iterations).
 *   effects:    none (pure).
 */
static int32_t kira_pe_lsm_dot32_scalar(const uint8_t feat[32], const int8_t weights[32]) {
    int32_t total = 0;
    for (size_t i = 0U; i < 32U; i += 2U) {
        int32_t p0 = (int32_t)feat[i] * (int32_t)weights[i];
        int32_t p1 = (int32_t)feat[i + 1U] * (int32_t)weights[i + 1U];
        int32_t pair = p0 + p1;
        if (pair > 32767) {
            pair = 32767;
        } else if (pair < -32768) {
            pair = -32768;
        }
        total += pair;
    }
    return total;
}

/*
 * Contract: kira_pe_truss_anomaly_score_i8
 *   requires:   true (NULL-safe).
 *   ensures:    returns deterministic 0-float INT8 Q0.7 anomaly score in
 *               [0, 127] (0 = clean, >= 64 = high-risk/reject, 127 = fail-closed
 *               on NULL/empty input) using CPUID/XGETBV-gated AVX2 INT8xINT8
 *               (_mm256_maddubs_epi16 + _mm256_madd_epi16) or portable ISO C11
 *               fallback across W^X, IAT isolation, NX_COMPAT, DYNAMIC_BASE,
 *               section overlaps, CFG/XFG integrity, and entry containment.
 *   terminates: bounded by O(section_count^2) with section_count <= 64.
 *   effects:    none (pure).
 */
int8_t kira_pe_truss_anomaly_score_i8(const kira_pe_info_t *info) {
    if (info == NULL || info->section_count == 0U ||
        info->section_count > KIRA_PE_MAX_SECTIONS) {
        return 127;
    }

    size_t count = info->section_count;
    bool sec_align_ok = kira_huge_truss_is_pow2((size_t)info->section_alignment);
    uint32_t sec_align = sec_align_ok ? info->section_alignment : 0U;

    const uint32_t wx_mask = KIRA_PE_SCN_MEM_WRITE | KIRA_PE_SCN_MEM_EXECUTE;
    bool has_wx               = false;
    bool has_overlap          = false;
    bool entry_ok             = (info->entry_rva == 0U);
    bool has_discardable_exec = false;
    bool has_zero_raw_exec    = false;
    bool has_unaligned_sec    = false;

    for (size_t i = 0U; i < count; i++) {
        const kira_pe_section_t *a = &info->sections[i];
        bool a_exec = (a->characteristics & KIRA_PE_SCN_MEM_EXECUTE) != 0U;
        if ((a->characteristics & wx_mask) == wx_mask) {
            has_wx = true;
        }
        if (a_exec && (a->characteristics & KIRA_PE_SCN_MEM_DISCARDABLE) != 0U) {
            has_discardable_exec = true;
        }
        if (a_exec && a->raw_size == 0U && a->virtual_size > 0U) {
            has_zero_raw_exec = true;
        }
        if ((info->size_of_headers > 0U && a->virtual_address < info->size_of_headers) ||
            (sec_align_ok && (a->virtual_address & (sec_align - 1U)) != 0U)) {
            has_unaligned_sec = true;
        }
        uint32_t a_span = (a->virtual_size > a->raw_size) ? a->virtual_size : a->raw_size;
        if (a->virtual_address > UINT32_MAX - a_span) {
            has_overlap = true;
            has_unaligned_sec = true;
            continue;
        }
        if (a_span > 0U) {
            uint32_t a_end = a->virtual_address + a_span;
            if (info->entry_rva != 0U && a_exec &&
                info->entry_rva >= a->virtual_address &&
                info->entry_rva < a_end) {
                entry_ok = true;
            }
        }
        if (!has_overlap) {
            uint32_t a_ov_span = a_span;
            if (sec_align_ok) {
                if (a_ov_span == 0U) {
                    a_ov_span = sec_align;
                } else if (a_ov_span > UINT32_MAX - (sec_align - 1U)) {
                    has_overlap = true;
                    continue;
                } else {
                    a_ov_span = (a_ov_span + (sec_align - 1U)) & ~(sec_align - 1U);
                }
            }
            if (a_ov_span > 0U && a->virtual_address <= UINT32_MAX - a_ov_span) {
                uint32_t a_ov_end = a->virtual_address + a_ov_span;
                for (size_t j = i + 1U; j < count; j++) {
                    const kira_pe_section_t *b = &info->sections[j];
                    uint32_t b_span = (b->virtual_size > b->raw_size) ? b->virtual_size : b->raw_size;
                    if (b->virtual_address > UINT32_MAX - b_span) {
                        has_overlap = true;
                        break;
                    }
                    uint32_t b_ov_span = b_span;
                    if (sec_align_ok) {
                        if (b_ov_span == 0U) {
                            b_ov_span = sec_align;
                        } else if (b_ov_span > UINT32_MAX - (sec_align - 1U)) {
                            has_overlap = true;
                            break;
                        } else {
                            b_ov_span = (b_ov_span + (sec_align - 1U)) & ~(sec_align - 1U);
                        }
                    }
                    if (b_ov_span > 0U && b->virtual_address <= UINT32_MAX - b_ov_span) {
                        uint32_t b_ov_end = b->virtual_address + b_ov_span;
                        if (a->virtual_address < b_ov_end && b->virtual_address < a_ov_end) {
                            has_overlap = true;
                            break;
                        }
                    } else if (b_ov_span > 0U) {
                        has_overlap = true;
                        break;
                    }
                }
            } else if (a_ov_span > 0U) {
                has_overlap = true;
            }
        }
    }

    bool has_cfg_gap = false;
    if (info->has_load_config) {
        if ((info->guard_flags & KIRA_PE_GUARD_CF_FUNCTION_TABLE_PRESENT) != 0U &&
            (info->guard_cf_function_table_rva == 0U || info->guard_cf_function_count == 0U)) {
            has_cfg_gap = true;
        }
        if (info->guard_xfg_enabled && info->guard_xfg_check_rva == 0U) {
            has_cfg_gap = true;
        }
    }

    uint8_t feat[32];
    memset(feat, 0, sizeof(feat));
    feat[0]  = has_wx ? 1U : 0U;
    feat[1]  = has_overlap ? 1U : 0U;
    feat[2]  = !entry_ok ? 1U : 0U;
    feat[3]  = (info->has_iat_dir && !info->iat_isolated) ? 1U : 0U;
    feat[4]  = (info->size_of_image == 0U || info->size_of_headers > info->size_of_image) ? 1U : 0U;
    feat[5]  = ((info->dll_characteristics & KIRA_PE_DLLCHAR_NX_COMPAT) == 0U) ? 1U : 0U;
    feat[6]  = ((info->dll_characteristics & KIRA_PE_DLLCHAR_DYNAMIC_BASE) == 0U) ? 1U : 0U;
    feat[7]  = has_cfg_gap ? 1U : 0U;
    feat[8]  = has_discardable_exec ? 1U : 0U;
    feat[9]  = has_zero_raw_exec ? 1U : 0U;
    feat[10] = has_unaligned_sec ? 1U : 0U;

    static const int8_t k_weights[32] = {
        64, 48, 32, 32, 24, 24, 16, 16,
        16, 12, 24,  0,  0,  0,  0,  0,
         0,  0,  0,  0,  0,  0,  0,  0,
         0,  0,  0,  0,  0,  0,  0,  0
    };

    int32_t score = 0;
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (kira_pe_cpu_has_avx2()) {
        score = kira_pe_lsm_dot32_avx2(feat, k_weights);
    } else {
        score = kira_pe_lsm_dot32_scalar(feat, k_weights);
    }
#else
    score = kira_pe_lsm_dot32_scalar(feat, k_weights);
#endif

    if (score > 127) {
        score = 127;
    }
    if (score < 0) {
        score = 0;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_pe_lsm_guard_i8
 *   requires:   true (NULL-safe for info, image_bytes, out_score, out_digest).
 *   ensures:    packs section-entropy proxy (integer unique-byte & transition
 *               density, zero float/double, no fixed file-size cap), RWX flag,
 *               relocation density, and import/delay-import counts into a
 *               32-lane uint8_t vector; computes signed integer dot-product
 *               against signed policy weights via runtime-gated AVX2
 *               (_mm256_maddubs_epi16 + _mm256_madd_epi16) or portable ISO C11
 *               fallback; clamps score to [0, 127], folds features and score
 *               into a replayable 64-bit proof digest when out_digest != NULL,
 *               and returns KIRA_PE_ERR_WX_VIOLATION on anomaly (score >= 64)
 *               or KIRA_PE_OK otherwise.
 *   terminates: bounded by section_count (<= KIRA_PE_MAX_SECTIONS) and at most
 *               1024 strided samples of image_bytes.
 *   effects:    writes *out_score and *out_digest when non-NULL; stack < 1 KiB,
 *               zero heap allocation, zero syscalls.
 */
static int kira_pe_lsm_guard_i8(const kira_pe_info_t *info,
                                const uint8_t *image_bytes,
                                size_t image_len,
                                int8_t *out_score,
                                uint64_t *out_digest) {
    if (out_score != NULL) {
        *out_score = 127;
    }
    if (out_digest != NULL) {
        *out_digest = 0ULL;
    }
    if (info == NULL || info->section_count == 0U ||
        info->section_count > KIRA_PE_MAX_SECTIONS ||
        (image_len > 0U && image_bytes == NULL)) {
        return KIRA_PE_ERR_WX_VIOLATION;
    }

    const uint32_t wx_mask = KIRA_PE_SCN_MEM_WRITE | KIRA_PE_SCN_MEM_EXECUTE;
    uint32_t rwx_count = 0U;
    uint64_t total_span = 0ULL;
    for (size_t i = 0U; i < info->section_count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        if ((s->characteristics & wx_mask) == wx_mask) {
            rwx_count++;
        }
        uint32_t span = (s->virtual_size > s->raw_size) ? s->virtual_size : s->raw_size;
        total_span += (uint64_t)span;
    }

    /* Integer-only section-entropy proxy: unique-byte bitmap + transitions. */
    uint8_t seen[32];
    memset(seen, 0, sizeof(seen));
    uint32_t unique_bytes = 0U;
    uint32_t transitions = 0U;
    uint32_t samples = 0U;
    if (image_bytes != NULL && image_len > 0U) {
        const size_t max_samples = 1024U;
        size_t stride = (image_len > max_samples) ? (image_len / max_samples) : 1U;
        uint8_t prev = image_bytes[0];
        for (size_t off = 0U; off < image_len && samples < max_samples; off += stride) {
            uint8_t b = image_bytes[off];
            uint8_t bit = (uint8_t)(1U << (b & 7U));
            if ((seen[b >> 3] & bit) == 0U) {
                seen[b >> 3] |= bit;
                unique_bytes++;
            }
            if (samples > 0U && b != prev) {
                transitions++;
            }
            prev = b;
            samples++;
        }
    }
    uint32_t entropy_proxy = (samples > 0U) ? ((unique_bytes * 127U) / 256U) : 0U;
    uint32_t transition_proxy = (samples > 1U) ? ((transitions * 127U) / (samples - 1U)) : 0U;

    uint32_t reloc_density = 0U;
    if (info->num_data_dirs > KIRA_PE_DIR_BASERELOC && total_span > 0ULL) {
        uint64_t reloc_sz = (uint64_t)info->data_dirs[KIRA_PE_DIR_BASERELOC].size;
        uint64_t scaled = (reloc_sz * 127ULL) / total_span;
        reloc_density = (scaled > 127ULL) ? 127U : (uint32_t)scaled;
    }

    uint32_t import_cnt = (info->import_count > 127U) ? 127U : (uint32_t)info->import_count;
    uint32_t delay_imp = 0U;
    if (info->num_data_dirs > KIRA_PE_DIR_DELAY_IMPORT &&
        info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].rva != 0U &&
        info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].size > 0U) {
        uint32_t d_cnt = info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].size / 32U;
        delay_imp = (d_cnt > 127U) ? 127U : d_cnt;
    }

    uint8_t feat[32];
    memset(feat, 0, sizeof(feat));
    feat[0] = (rwx_count > 0U) ? 1U : 0U;
    feat[1] = (rwx_count > 127U) ? 127U : (uint8_t)rwx_count;
    feat[2] = (uint8_t)((entropy_proxy > 127U) ? 127U : entropy_proxy);
    feat[3] = (uint8_t)((transition_proxy > 127U) ? 127U : transition_proxy);
    feat[4] = (uint8_t)((reloc_density > 127U) ? 127U : reloc_density);
    feat[5] = (uint8_t)import_cnt;
    feat[6] = (uint8_t)delay_imp;
    feat[7] = (info->has_iat_dir && !info->iat_isolated) ? 1U : 0U;
    feat[8] = ((info->dll_characteristics & KIRA_PE_DLLCHAR_NX_COMPAT) == 0U) ? 1U : 0U;
    feat[9] = ((info->dll_characteristics & KIRA_PE_DLLCHAR_DYNAMIC_BASE) == 0U) ? 1U : 0U;

    static const int8_t k_weights[32] = {
        72, 16,  0,  0,  0,  0,  0, 32,
        24, 16,  0,  0,  0,  0,  0,  0,
         0,  0,  0,  0,  0,  0,  0,  0,
         0,  0,  0,  0,  0,  0,  0,  0
    };

    int32_t raw_score = 0;
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (kira_pe_cpu_has_avx2()) {
        raw_score = kira_pe_lsm_dot32_avx2(feat, k_weights);
    } else {
        raw_score = kira_pe_lsm_dot32_scalar(feat, k_weights);
    }
#else
    raw_score = kira_pe_lsm_dot32_scalar(feat, k_weights);
#endif

    if (raw_score > 127) {
        raw_score = 127;
    }
    if (raw_score < 0) {
        raw_score = 0;
    }
    int8_t score = (int8_t)raw_score;

    uint8_t digest_in[33];
    memcpy(digest_in, feat, 32U);
    digest_in[32] = (uint8_t)score;
    uint64_t digest = kira_pe_hash_bytes_fast(digest_in, sizeof(digest_in));

    if (out_score != NULL) {
        *out_score = score;
    }
    if (out_digest != NULL) {
        *out_digest = digest;
    }
    return (score >= 64) ? KIRA_PE_ERR_WX_VIOLATION : KIRA_PE_OK;
}

/* -------------------------------------------------------------------------- */
/* Strict W^X + mseal(2) mapping plan                                         */
/* -------------------------------------------------------------------------- */

/*
 * Contract: align_up_u32
 *   requires:   align is 0 or a power of two.
 *   ensures:    returns val rounded up to align, or 0 on align == 0 or uint32 overflow.
 *   terminates: constant time.
 *   effects:    none.
 */
static uint32_t align_up_u32(uint32_t val, uint32_t align) {
    if (!kira_huge_truss_is_pow2((size_t)align) || val > UINT32_MAX - (align - 1U)) {
        return 0U;
    }
    return (val + (align - 1U)) & ~(align - 1U);
}

/*
 * Contract: pe_truss_info_valid
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff info satisfies core PE loader postconditions:
 *               valid format, non-zero aligned size_of_image, power-of-two
 *               section/file alignments, bounded section_count/import_count,
 *               and non-overlapping in-bounds sections.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none (pure).
 */
static bool pe_truss_info_valid(const kira_pe_info_t *info) {
    if (info == NULL) {
        return false;
    }
    if (info->dos_magic != KIRA_PE_DOS_MAGIC ||
        (info->format != KIRA_PE_FMT_PE32 && info->format != KIRA_PE_FMT_PE32_PLUS)) {
        return false;
    }
    if (info->size_of_image == 0U || info->size_of_headers == 0U ||
        info->size_of_headers > info->size_of_image ||
        info->entry_rva >= info->size_of_image) {
        return false;
    }
    if (!kira_huge_truss_is_pow2((size_t)info->section_alignment) ||
        !kira_huge_truss_is_pow2((size_t)info->file_alignment) ||
        info->section_alignment < info->file_alignment ||
        (info->size_of_image % info->section_alignment) != 0U) {
        return false;
    }
    if (info->section_count > KIRA_PE_MAX_SECTIONS ||
        info->import_count > KIRA_PE_MAX_IMPORTS ||
        info->num_data_dirs > KIRA_PE_MAX_DATA_DIRS) {
        return false;
    }
    for (size_t i = 0U; i < info->section_count; i++) {
        const kira_pe_section_t *a = &info->sections[i];
        uint32_t a_span = (a->raw_size > a->virtual_size) ? a->raw_size : a->virtual_size;
        if (a_span > 0U && a->virtual_address == 0U) {
            return false;
        }
        if ((a->virtual_address & (info->section_alignment - 1U)) != 0U ||
            a->virtual_address < info->size_of_headers ||
            a->virtual_address > UINT32_MAX - a_span ||
            a->virtual_address >= info->size_of_image ||
            a->virtual_address + a_span > info->size_of_image) {
            return false;
        }
        uint32_t a_aligned = (a_span == 0U)
                                 ? info->section_alignment
                                 : align_up_u32(a_span, info->section_alignment);
        if (a_aligned == 0U || a->virtual_address > UINT32_MAX - a_aligned) {
            return false;
        }
        uint32_t a_end = a->virtual_address + a_aligned;
        for (size_t j = 0U; j < i; j++) {
            const kira_pe_section_t *b = &info->sections[j];
            uint32_t b_span = (b->raw_size > b->virtual_size) ? b->raw_size : b->virtual_size;
            uint32_t b_aligned = (b_span == 0U)
                                     ? info->section_alignment
                                     : align_up_u32(b_span, info->section_alignment);
            if (b_aligned == 0U || b->virtual_address > UINT32_MAX - b_aligned) {
                return false;
            }
            uint32_t b_end = b->virtual_address + b_aligned;
            if (a->virtual_address < b_end && b->virtual_address < a_end) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: pe_truss_plan_valid
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff plan satisfies strict W^X invariants:
 *               wx_enforced == true, power-of-two page_size >= 4096,
 *               image_size > 0, region_count <= KIRA_PE_MAX_SECTIONS, and no
 *               region has simultaneous PROT_WRITE | PROT_EXEC in init_prot
 *               or final_prot.
 *   terminates: bounded by plan->region_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none (pure).
 */
static bool pe_truss_plan_valid(const kira_pe_map_plan_t *plan) {
    if (plan == NULL || !plan->wx_enforced ||
        !kira_huge_truss_is_pow2((size_t)plan->page_size) ||
        plan->page_size < 4096U || plan->image_size == 0U ||
        plan->region_count > KIRA_PE_MAX_SECTIONS) {
        return false;
    }
    const uint32_t allowed_prot = PROT_READ | PROT_WRITE | PROT_EXEC;
    const uint32_t wx_prot = PROT_WRITE | PROT_EXEC;
    for (uint32_t i = 0U; i < plan->region_count; i++) {
        const kira_pe_map_region_t *r = &plan->regions[i];
        if ((r->init_prot & wx_prot) == wx_prot ||
            (r->final_prot & wx_prot) == wx_prot ||
            (r->init_prot & ~allowed_prot) != 0U ||
            (r->final_prot & ~allowed_prot) != 0U ||
            (r->final_prot & PROT_READ) == 0U) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_pe_effective_page_floor
 *   requires:   true.
 *   ensures:    returns max(page_size, 16384U) when strict_16k is true and
 *               page_size is 0U or a power of two >= 4096U; returns page_size
 *               (defaulting 0U to 4096U) when strict_16k is false; returns 0U
 *               when page_size is non-zero and not a power of two >= 4096U.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static uint32_t kira_pe_effective_page_floor(uint32_t page_size, bool strict_16k) {
    uint32_t eff = (page_size == 0U) ? 4096U : page_size;
    if (!kira_huge_truss_is_pow2((size_t)eff) || eff < 4096U) {
        return 0U;
    }
    if (strict_16k && eff < 16384U) {
        eff = 16384U;
    }
    return eff;
}

/*
 * Contract: kira_pe_build_map_plan_ex
 *   requires:   info != NULL && plan != NULL.
 *   ensures:    constructs a deterministic strict-W^X mapping plan in *plan
 *               (~3.1 KiB) with non-overlapping regions aligned to the effective
 *               page floor (max(page_size, 16384U) when strict_16k is true for
 *               Android 15-17 16 KiB alignment, else page_size defaulting 0U to
 *               4096U); rejects any W+X section or non-isolated executable IAT
 *               with KIRA_PE_ERR_WX_VIOLATION and satisfies
 *               pe_truss_plan_valid(plan).
 *   terminates: bounded by O(section_count^2) with section_count <= 64.
 *   effects:    writes *plan; zero heap allocation, zero syscalls.
 */
int kira_pe_build_map_plan_ex(const kira_pe_info_t *info, uint32_t page_size,
                              bool strict_16k, kira_pe_map_plan_t *plan) {
    if (info == NULL || plan == NULL) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(plan, 0, sizeof(*plan));

    page_size = kira_pe_effective_page_floor(page_size, strict_16k);
    if (page_size == 0U) {
        return KIRA_PE_ERR_ARGS;
    }
    if (info->has_iat_dir && !info->iat_isolated) {
        return KIRA_PE_ERR_WX_VIOLATION;
    }

    plan->image_base      = info->image_base;
    plan->image_size      = info->size_of_image;
    plan->page_size       = page_size;
    plan->entry_rva       = info->entry_rva;
    plan->known_dlls_mask = info->known_dlls_mask;
    plan->guard_flags     = info->guard_flags;
    plan->iat_rva         = info->iat_rva;
    plan->iat_size        = info->iat_size;
    plan->wx_enforced     = true;

    if (info->section_count > KIRA_PE_MAX_SECTIONS) {
        memset(plan, 0, sizeof(*plan));
        return KIRA_PE_ERR_SECTIONS;
    }
    size_t count = info->section_count;

    for (size_t i = 0U; i < count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        bool is_exec  = (s->characteristics & KIRA_PE_SCN_MEM_EXECUTE) != 0U;
        bool is_write = (s->characteristics & KIRA_PE_SCN_MEM_WRITE) != 0U;

        if (is_exec && is_write) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_PE_ERR_WX_VIOLATION;
        }

        uint32_t span = (s->virtual_size > s->raw_size) ? s->virtual_size : s->raw_size;
        uint32_t aligned_sz = (span == 0U) ? page_size : align_up_u32(span, page_size);
        if (aligned_sz == 0U) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_PE_ERR_SECTIONS;
        }

        if ((uint64_t)s->virtual_address > UINT64_MAX - info->image_base ||
            (uint64_t)s->virtual_address + (uint64_t)aligned_sz > (uint64_t)UINT32_MAX ||
            (uint64_t)aligned_sz > UINT64_MAX - (info->image_base + (uint64_t)s->virtual_address)) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_PE_ERR_SECTIONS;
        }

        /* Reject overlapping virtual section spans aligned to plan->page_size */
        uint32_t page_mask    = plan->page_size - 1U;
        uint32_t s_page_start = s->virtual_address & ~page_mask;
        uint32_t s_delta      = s->virtual_address - s_page_start;
        uint32_t s_raw_span   = (span == 0U) ? 1U : span;
        if (s_raw_span > UINT32_MAX - s_delta) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_PE_ERR_SECTIONS;
        }
        uint32_t s_page_len = align_up_u32(s_delta + s_raw_span, plan->page_size);
        if (s_page_len == 0U || s_page_start > UINT32_MAX - s_page_len) {
            memset(plan, 0, sizeof(*plan));
            return KIRA_PE_ERR_SECTIONS;
        }
        uint32_t s_page_end = s_page_start + s_page_len;
        for (size_t j = 0U; j < plan->region_count; j++) {
            const kira_pe_map_region_t *prev = &plan->regions[j];
            uint32_t p_page_start = prev->rva_start & ~page_mask;
            uint32_t p_delta      = prev->rva_start - p_page_start;
            if (prev->virt_size > UINT32_MAX - p_delta) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_PE_ERR_SECTIONS;
            }
            uint32_t p_page_len = align_up_u32(p_delta + prev->virt_size, plan->page_size);
            if (p_page_len == 0U || p_page_start > UINT32_MAX - p_page_len) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_PE_ERR_SECTIONS;
            }
            uint32_t p_page_end = p_page_start + p_page_len;
            if (s_page_start < p_page_end && p_page_start < s_page_end) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_PE_ERR_SECTIONS;
            }
        }

        kira_pe_map_region_t *r = &plan->regions[plan->region_count];
        r->va_start  = info->image_base + (uint64_t)s->virtual_address;
        r->rva_start = s->virtual_address;
        r->file_off  = s->raw_offset;
        r->virt_size = aligned_sz;
        r->raw_size  = s->raw_size;
        r->init_prot = PROT_READ | PROT_WRITE;

        if (is_exec) {
            if (aligned_sz > UINT32_MAX - plan->total_rx_bytes) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_PE_ERR_SECTIONS;
            }
            r->final_prot = PROT_READ | PROT_EXEC;
            r->flags     |= KIRA_PE_REGION_SEAL_RO_RX;
            if ((info->guard_flags & KIRA_PE_GUARD_CF_INSTRUMENTED) != 0U) {
                r->flags |= KIRA_PE_REGION_CFG_PROTECTED;
            }
            plan->total_rx_bytes += aligned_sz;
            plan->mseal_eligible  = true;
        } else if (is_write) {
            if (aligned_sz > UINT32_MAX - plan->total_rw_bytes) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_PE_ERR_SECTIONS;
            }
            r->final_prot = PROT_READ | PROT_WRITE;
            plan->total_rw_bytes += aligned_sz;
        } else {
            if (aligned_sz > UINT32_MAX - plan->total_ro_bytes) {
                memset(plan, 0, sizeof(*plan));
                return KIRA_PE_ERR_SECTIONS;
            }
            r->final_prot = PROT_READ;
            r->flags     |= KIRA_PE_REGION_SEAL_RO_RX;
            plan->total_ro_bytes += aligned_sz;
            plan->mseal_eligible  = true;
        }

        if ((s->characteristics & KIRA_PE_SCN_MEM_DISCARDABLE) != 0U) {
            r->flags |= KIRA_PE_REGION_DISCARDABLE;
        }
        if (info->has_iat_dir && info->iat_isolated &&
            info->iat_rva >= s->virtual_address &&
            (uint64_t)info->iat_rva + (uint64_t)info->iat_size <=
                (uint64_t)s->virtual_address + (uint64_t)span) {
            r->flags |= KIRA_PE_REGION_IAT_ISOLATED;
            /* Enforce RO sealing on isolated IAT region */
            r->final_prot = PROT_READ;
            r->flags     |= KIRA_PE_REGION_SEAL_RO_RX;
            plan->mseal_eligible = true;
        }

        memcpy(r->name, s->name, 9U);
        r->name[9] = '\0';
        plan->region_count++;
    }

    if (plan->image_size == 0U && plan->region_count > 0U) {
        uint32_t max_end = 0U;
        for (uint32_t i = 0U; i < plan->region_count; i++) {
            uint32_t rva = plan->regions[i].rva_start;
            uint32_t sz = plan->regions[i].virt_size;
            if (rva <= UINT32_MAX - sz && rva + sz > max_end) {
                max_end = rva + sz;
            }
        }
        plan->image_size = max_end;
    }

    if (!pe_truss_plan_valid(plan)) {
        memset(plan, 0, sizeof(*plan));
        return KIRA_PE_ERR_SECTIONS;
    }
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_build_map_plan
 *   requires:   info != NULL && plan != NULL.
 *   ensures:    constructs a deterministic strict-W^X mapping plan in *plan
 *               by delegating to kira_pe_build_map_plan_ex with
 *               strict_16k = false (defaulting 0U page_size to 4096U).
 *   terminates: bounded by O(section_count^2) with section_count <= 64.
 *   effects:    writes *plan; zero heap allocation, zero syscalls.
 */
int kira_pe_build_map_plan(const kira_pe_info_t *info, uint32_t page_size,
                           kira_pe_map_plan_t *plan) {
    return kira_pe_build_map_plan_ex(info, page_size, false, plan);
}

/*
 * Contract: compute_reloc_fixup
 *   requires:   image_buf != NULL && out_val != NULL &&
 *               rel_type in {1 (HIGH), 2 (LOW), 3 (HIGHLOW), 10 (DIR64)} &&
 *               range_ok(image_bytes, target_rva, width).
 *   ensures:    reads the current slot at image_buf + target_rva and computes
 *               the relocated value for (actual_base - preferred_base) in
 *               *out_val without integer overflow/underflow; returns KIRA_PE_OK
 *               on success or KIRA_PE_ERR_OPT_HEADER on overflow/underflow or
 *               unsupported type.
 *   terminates: constant time.
 *   effects:    reads image_buf[target_rva .. target_rva + width - 1] and
 *               writes *out_val on success; zero writes to image_buf.
 */
static int compute_reloc_fixup(const uint8_t *image_buf,
                               size_t target_rva,
                               uint16_t rel_type,
                               uint64_t actual_base,
                               uint64_t preferred_base,
                               uint64_t *out_val) {
    bool is_pos        = (actual_base >= preferred_base);
    uint64_t abs_delta = is_pos ? (actual_base - preferred_base)
                                : (preferred_base - actual_base);

    switch (rel_type) {
    case 10U: { /* IMAGE_REL_BASED_DIR64 */
        uint64_t orig_val = rd_u64_le(image_buf, target_rva);
        if (is_pos) {
            if (orig_val > UINT64_MAX - abs_delta) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            *out_val = orig_val + abs_delta;
        } else {
            if (orig_val < abs_delta) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            *out_val = orig_val - abs_delta;
        }
        return KIRA_PE_OK;
    }
    case 3U: { /* IMAGE_REL_BASED_HIGHLOW */
        if (abs_delta > (uint64_t)UINT32_MAX) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t orig_val32 = rd_u32_le(image_buf, target_rva);
        if (is_pos) {
            if ((uint64_t)orig_val32 > (uint64_t)UINT32_MAX - abs_delta) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            *out_val = (uint64_t)orig_val32 + abs_delta;
        } else {
            if (abs_delta > (uint64_t)orig_val32) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            *out_val = (uint64_t)(orig_val32 - (uint32_t)abs_delta);
        }
        return KIRA_PE_OK;
    }
    case 1U: { /* IMAGE_REL_BASED_HIGH */
        if (abs_delta > (uint64_t)UINT32_MAX) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t hi_delta   = (uint32_t)(abs_delta >> 16U);
        uint32_t orig_val16 = (uint32_t)rd_u16_le(image_buf, target_rva);
        if (is_pos) {
            if (orig_val16 > (uint32_t)UINT16_MAX - hi_delta) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            *out_val = (uint64_t)(orig_val16 + hi_delta);
        } else {
            if (orig_val16 < hi_delta) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            *out_val = (uint64_t)(orig_val16 - hi_delta);
        }
        return KIRA_PE_OK;
    }
    case 2U: { /* IMAGE_REL_BASED_LOW */
        if (abs_delta > (uint64_t)UINT32_MAX) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t lo_delta   = (uint32_t)(abs_delta & 0xFFFFU);
        uint32_t orig_val16 = (uint32_t)rd_u16_le(image_buf, target_rva);
        if (is_pos) {
            if (orig_val16 > (uint32_t)UINT16_MAX - lo_delta) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            *out_val = (uint64_t)(orig_val16 + lo_delta);
        } else {
            if (orig_val16 < lo_delta) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            *out_val = (uint64_t)(orig_val16 - lo_delta);
        }
        return KIRA_PE_OK;
    }
    default:
        return KIRA_PE_ERR_OPT_HEADER;
    }
}

/*
 * Contract: kira_pe_apply_relocations
 *   requires:   plan != NULL && image_buf != NULL &&
 *               image_bytes >= plan->image_size && plan->image_size > 0.
 *   ensures:    two-pass atomic base relocation engine with zero heap
 *               allocation and O(1) stack space. When
 *               (uint64_t)(uintptr_t)image_buf != plan->image_base and a base
 *               relocation directory (or .reloc region) is present:
 *                 Pass 1 validates every block header (>= 8, 4-byte aligned,
 *                   4 KiB-aligned page_rva), accepted relocation type
 *                   (ABSOLUTE=0, HIGH=1, LOW=2, HIGHLOW=3, DIR64=10 matching
 *                   validate_basereloc_directory), target alignment (2/4/8B),
 *                   image and RW/non-executable region bounds, and arithmetic
 *                   overflow/underflow with zero writes to image_buf.
 *                 Pass 2 applies HIGH, LOW, HIGHLOW, and DIR64 fixups in place
 *                   only after Pass 1 succeeds completely, writing the applied
 *                   count to *out_relocs_applied (if non-NULL).
 *               On any error, image_buf is completely unmodified and
 *               *out_relocs_applied (if non-NULL) is 0.
 *   terminates: bounded by 2 * (dir_size / 2) entries and plan->region_count.
 *   effects:    on KIRA_PE_OK, mutates relocated 16/32/64-bit slots within
 *               writable non-executable planned sections of
 *               image_buf[0 .. image_bytes) and *out_relocs_applied; on error,
 *               writes only *out_relocs_applied = 0.
 */
int kira_pe_apply_relocations(const kira_pe_map_plan_t *plan,
                              uint8_t *image_buf,
                              size_t image_bytes,
                              uint32_t *out_relocs_applied) {
    if (out_relocs_applied != NULL) {
        *out_relocs_applied = 0U;
    }
    if (plan == NULL || image_buf == NULL || plan->image_size == 0U ||
        image_bytes < (size_t)plan->image_size ||
        plan->region_count > KIRA_PE_MAX_SECTIONS) {
        return KIRA_PE_ERR_ARGS;
    }

    uint64_t actual_base = (uint64_t)(uintptr_t)image_buf;
    if (actual_base == plan->image_base) {
        return KIRA_PE_OK;
    }

    size_t count = plan->region_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }

    uint32_t dir_rva  = 0U;
    uint32_t dir_size = 0U;

    if (image_bytes >= 64U && rd_u16_le(image_buf, 0U) == KIRA_PE_DOS_MAGIC) {
        uint32_t pe_off = rd_u32_le(image_buf, 0x3CU);
        if (pe_off < 64U ||
            (pe_off & 0x80000000U) != 0U ||
            pe_off > (uint32_t)INT32_MAX - 24U ||
            !range_ok(image_bytes, (size_t)pe_off, 24U) ||
            rd_u32_le(image_buf, (size_t)pe_off) != KIRA_PE_NT_SIGNATURE) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint16_t opt_size = rd_u16_le(image_buf, (size_t)pe_off + 20U);
        size_t opt_off    = (size_t)pe_off + 24U;
        if (opt_size < 2U || !range_ok(image_bytes, opt_off, (size_t)opt_size)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint16_t opt_magic = rd_u16_le(image_buf, opt_off);
        uint32_t num_dirs  = 0U;
        size_t dirs_off    = 0U;
        if (opt_magic == KIRA_PE_MAGIC_PE32) {
            if (opt_size < 96U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            num_dirs = rd_u32_le(image_buf, opt_off + 92U);
            dirs_off = opt_off + 96U;
        } else if (opt_magic == KIRA_PE_MAGIC_PE32_PLUS) {
            if (opt_size < 112U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            num_dirs = rd_u32_le(image_buf, opt_off + 108U);
            dirs_off = opt_off + 112U;
        } else {
            return KIRA_PE_ERR_OPT_MAGIC;
        }
        if (num_dirs <= KIRA_PE_DIR_BASERELOC) {
            return KIRA_PE_OK;
        }
        size_t needed_dir_bytes = (size_t)(KIRA_PE_DIR_BASERELOC + 1U) * 8U;
        if ((size_t)opt_size < (dirs_off - opt_off) + needed_dir_bytes) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        dir_rva  = rd_u32_le(image_buf, dirs_off + (size_t)KIRA_PE_DIR_BASERELOC * 8U);
        dir_size = rd_u32_le(image_buf, dirs_off + (size_t)KIRA_PE_DIR_BASERELOC * 8U + 4U);
        if (dir_rva == 0U && dir_size == 0U) {
            return KIRA_PE_OK;
        }
        if (dir_rva == 0U || dir_size == 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    } else {
        bool found_reloc = false;
        for (size_t i = 0U; i < count; i++) {
            if (strcmp(plan->regions[i].name, ".reloc") == 0) {
                dir_rva = plan->regions[i].rva_start;
                dir_size = (plan->regions[i].raw_size > 0U &&
                            plan->regions[i].raw_size <= plan->regions[i].virt_size)
                               ? plan->regions[i].raw_size
                               : plan->regions[i].virt_size;
                found_reloc = true;
                break;
            }
        }
        if (!found_reloc || dir_size == 0U) {
            return KIRA_PE_OK;
        }
    }

    if (dir_rva > plan->image_size || dir_size > plan->image_size - dir_rva ||
        !range_ok(image_bytes, (size_t)dir_rva, (size_t)dir_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t reloc_base = (size_t)dir_rva;
    size_t total      = (size_t)dir_size;
    uint32_t applied  = 0U;

    /* pass == 0: validate all blocks & arithmetic (zero writes); pass == 1: apply */
    for (int pass = 0; pass < 2; pass++) {
        size_t pos = 0U;
        while (pos < total) {
            if (total - pos < 8U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            uint32_t page_rva   = rd_u32_le(image_buf, reloc_base + pos + 0U);
            uint32_t block_size = rd_u32_le(image_buf, reloc_base + pos + 4U);
            if (page_rva == 0U && block_size == 0U) {
                break; /* Zero-padded end of .reloc section */
            }
            if (block_size < 8U || (block_size & 3U) != 0U ||
                (size_t)block_size > total - pos) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (block_size > 8U) {
                if (page_rva >= plan->image_size || (page_rva & 0xFFFU) != 0U) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                size_t entry_count = ((size_t)block_size - 8U) / 2U;
                for (size_t e = 0U; e < entry_count; e++) {
                    uint16_t raw_entry = rd_u16_le(image_buf, reloc_base + pos + 8U + e * 2U);
                    uint16_t rel_type  = (uint16_t)(raw_entry >> 12U);
                    uint32_t rel_off   = (uint32_t)(raw_entry & 0x0FFFU);
                    if (rel_type == 0U) { /* IMAGE_REL_BASED_ABSOLUTE */
                        continue;
                    }
                    uint32_t width      = 0U;
                    uint32_t align_mask = 0U;
                    if (!basereloc_type_spec(rel_type, &width, &align_mask)) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                    if (page_rva > UINT32_MAX - rel_off) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                    uint32_t target_rva = page_rva + rel_off;
                    if ((target_rva & align_mask) != 0U) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                    if (plan->image_size < width ||
                        target_rva > plan->image_size - width ||
                        !range_ok(image_bytes, (size_t)target_rva, (size_t)width)) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }

                    if (pass == 0) {
                        bool in_valid_section = false;
                        for (size_t r_idx = 0U; r_idx < count; r_idx++) {
                            const kira_pe_map_region_t *sec = &plan->regions[r_idx];
                            if (target_rva >= sec->rva_start &&
                                sec->virt_size >= width &&
                                (target_rva - sec->rva_start) <= (sec->virt_size - width)) {
                                if ((sec->init_prot & (PROT_READ | PROT_WRITE)) !=
                                        (PROT_READ | PROT_WRITE) ||
                                    (sec->init_prot & PROT_EXEC) != 0U ||
                                    (sec->final_prot & PROT_EXEC) != 0U) {
                                    return KIRA_PE_ERR_WX_VIOLATION;
                                }
                                in_valid_section = true;
                                break;
                            }
                        }
                        if (!in_valid_section) {
                            return KIRA_PE_ERR_SECTIONS;
                        }
                    }

                    uint64_t new_val = 0ULL;
                    int rc = compute_reloc_fixup(image_buf, (size_t)target_rva,
                                                 rel_type, actual_base,
                                                 plan->image_base, &new_val);
                    if (rc != KIRA_PE_OK) {
                        return rc;
                    }

                    if (pass == 1) {
                        if (rel_type == 10U) {
                            wr_u64_le(image_buf, (size_t)target_rva, new_val);
                        } else if (rel_type == 3U) {
                            wr_u32_le(image_buf, (size_t)target_rva, (uint32_t)new_val);
                        } else {
                            wr_u16_le(image_buf, (size_t)target_rva, (uint16_t)new_val);
                        }
                        if (applied < UINT32_MAX) {
                            applied++;
                        }
                    }
                }
            }
            pos += (size_t)block_size;
        }
    }

    if (out_relocs_applied != NULL) {
        *out_relocs_applied = applied;
    }
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_apply_map_plan
 *   requires:   pe_truss_plan_valid(plan) && image_base_ptr != NULL &&
 *               image_bytes >= plan->image_size.
 *   ensures:    enforces strict W^X mprotect() transitions for every planned
 *               region within [image_base_ptr, image_base_ptr + image_bytes),
 *               issues 2 MiB MADV_HUGEPAGE advisory when eligible,
 *               and applies mseal(2) to non-discardable RO/RX regions when
 *               apply_mseal is true (degrading gracefully on ENOSYS/EPERM).
 *               Callers must apply base relocations while RW (e.g. via
 *               kira_pe_apply_relocations).
 *   terminates: bounded by plan->region_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    updates VMA protections and seals RO/RX VMAs.
 */
int kira_pe_apply_map_plan(kira_pe_map_plan_t *plan, void *image_base_ptr,
                           size_t image_bytes, bool apply_mseal) {
    if (plan == NULL || !plan->wx_enforced ||
        !kira_huge_truss_is_pow2((size_t)plan->page_size) ||
        plan->page_size < 4096U || plan->image_size == 0U ||
        plan->region_count > KIRA_PE_MAX_SECTIONS ||
        !kira_huge_truss_range_valid(image_base_ptr, image_bytes) ||
        image_bytes < (size_t)plan->image_size) {
        return KIRA_PE_ERR_ARGS;
    }

    if (!kira_huge_truss_is_aligned(image_base_ptr, (size_t)plan->page_size)) {
        return KIRA_PE_ERR_ARGS;
    }

    kira_huge_tier_t tier = kira_huge_select_tier(image_bytes);
    if (tier != KIRA_HUGE_TIER_NONE &&
        kira_huge_truss_is_aligned(image_base_ptr, kira_huge_tier_bytes(tier))) {
        plan->hugepage_advised = kira_huge_advise_tier(image_base_ptr, image_bytes, tier);
    } else {
        plan->hugepage_advised = kira_huge_advise_region(image_base_ptr, image_bytes);
    }
    plan->sealed_region_count = 0U;
    plan->mseal_applied       = false;

    size_t count = plan->region_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }

    for (size_t i = 0U; i < count; i++) {
        const kira_pe_map_region_t *r = &plan->regions[i];
        const uint32_t allowed_prot = PROT_READ | PROT_WRITE | PROT_EXEC;
        if ((r->init_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) ||
            (r->final_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) ||
            (r->init_prot & ~allowed_prot) != 0U ||
            (r->final_prot & ~allowed_prot) != 0U ||
            (r->final_prot & PROT_READ) == 0U) {
            return KIRA_PE_ERR_WX_VIOLATION;
        }
        if ((size_t)r->rva_start > image_bytes ||
            (size_t)r->virt_size > image_bytes - (size_t)r->rva_start) {
            return KIRA_PE_ERR_SECTIONS;
        }
        size_t page_mask = (size_t)plan->page_size - 1U;
        size_t off_down  = (size_t)r->rva_start & ~page_mask;
        size_t delta     = (size_t)r->rva_start - off_down;
        if ((size_t)r->virt_size > SIZE_MAX - delta - page_mask) {
            return KIRA_PE_ERR_SECTIONS;
        }
        size_t prot_len  = ((size_t)r->virt_size + delta + page_mask) & ~page_mask;
        if (prot_len == 0U || off_down > image_bytes || prot_len > image_bytes - off_down) {
            return KIRA_PE_ERR_SECTIONS;
        }

        void *region_addr = (void *)((uint8_t *)image_base_ptr + off_down);
        if (prot_len >= KIRA_HUGEPAGE_SIZE && !plan->hugepage_advised) {
            if (kira_huge_advise_region(region_addr, prot_len)) {
                plan->hugepage_advised = true;
            }
        }
        if (mprotect(region_addr, prot_len, (int)r->final_prot) != 0) {
            return KIRA_PE_ERR_IO;
        }

        if (apply_mseal && (r->flags & KIRA_PE_REGION_SEAL_RO_RX) != 0U &&
            (r->final_prot & PROT_WRITE) == 0U &&
            (r->flags & KIRA_PE_REGION_DISCARDABLE) == 0U) {
            if (kira_pe_invoke_mseal(region_addr, prot_len, 0UL) == 0) {
                plan->sealed_region_count++;
                plan->mseal_applied = true;
            } else if (errno != ENOSYS && errno != EPERM) {
                return KIRA_PE_ERR_IO;
            }
        }
    }

    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_release_discardable
 *   requires:   plan != NULL && plan->wx_enforced && image_base_ptr != NULL &&
 *               image_bytes >= plan->image_size.
 *   ensures:    transitions safe KIRA_PE_REGION_DISCARDABLE regions (non-exec,
 *               non-IAT, non-CFG, non-entry) to PROT_NONE + madvise(MADV_DONTNEED)
 *               and writes total discarded bytes to *out_discarded_bytes (if non-NULL).
 *   terminates: bounded by plan->region_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    issues mprotect(PROT_NONE) and madvise(MADV_DONTNEED) syscalls
 *               and writes *out_discarded_bytes.
 */
int kira_pe_release_discardable(const kira_pe_map_plan_t *plan,
                                void *image_base_ptr,
                                size_t image_bytes,
                                uint32_t *out_discarded_bytes) {
    if (out_discarded_bytes != NULL) {
        *out_discarded_bytes = 0U;
    }
    if (plan == NULL || !plan->wx_enforced ||
        !kira_huge_truss_is_pow2((size_t)plan->page_size) ||
        plan->page_size < 4096U || plan->image_size == 0U ||
        plan->region_count > KIRA_PE_MAX_SECTIONS ||
        !kira_huge_truss_range_valid(image_base_ptr, image_bytes) ||
        image_bytes < (size_t)plan->image_size) {
        return KIRA_PE_ERR_ARGS;
    }

    if (!kira_huge_truss_is_aligned(image_base_ptr, (size_t)plan->page_size)) {
        return KIRA_PE_ERR_ARGS;
    }

    size_t count = plan->region_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }

    uint32_t total_discarded = 0U;
    size_t   page_mask       = (size_t)plan->page_size - 1U;

    for (size_t i = 0U; i < count; i++) {
        const kira_pe_map_region_t *r = &plan->regions[i];
        if ((r->flags & KIRA_PE_REGION_DISCARDABLE) == 0U) {
            continue;
        }
        /* Safety gate: never discard executable, CFG-protected, or IAT regions */
        if ((r->final_prot & PROT_EXEC) != 0U ||
            (r->flags & (KIRA_PE_REGION_CFG_PROTECTED | KIRA_PE_REGION_IAT_ISOLATED)) != 0U) {
            continue;
        }
        /* Safety gate: never discard a region containing entry_rva or IAT */
        if (plan->entry_rva != 0U &&
            plan->entry_rva >= r->rva_start &&
            (uint64_t)plan->entry_rva < (uint64_t)r->rva_start + (uint64_t)r->virt_size) {
            continue;
        }
        if (plan->iat_size > 0U &&
            (uint64_t)plan->iat_rva < (uint64_t)r->rva_start + (uint64_t)r->virt_size &&
            (uint64_t)plan->iat_rva + (uint64_t)plan->iat_size > (uint64_t)r->rva_start) {
            continue;
        }

        if ((size_t)r->rva_start > image_bytes ||
            (size_t)r->virt_size > image_bytes - (size_t)r->rva_start) {
            return KIRA_PE_ERR_SECTIONS;
        }
        size_t off_down = (size_t)r->rva_start & ~page_mask;
        size_t delta    = (size_t)r->rva_start - off_down;
        if ((size_t)r->virt_size > SIZE_MAX - delta - page_mask) {
            return KIRA_PE_ERR_SECTIONS;
        }
        size_t prot_len = ((size_t)r->virt_size + delta + page_mask) & ~page_mask;
        if (prot_len == 0U || off_down > image_bytes || prot_len > image_bytes - off_down) {
            return KIRA_PE_ERR_SECTIONS;
        }

        void *region_addr = (void *)((uint8_t *)image_base_ptr + off_down);
        if (mprotect(region_addr, prot_len, PROT_NONE) != 0) {
            return KIRA_PE_ERR_IO;
        }
        (void)madvise(region_addr, prot_len, MADV_DONTNEED);

        if (prot_len <= (size_t)(UINT32_MAX - total_discarded)) {
            total_discarded += (uint32_t)prot_len;
        } else {
            total_discarded = UINT32_MAX;
        }
    }

    if (out_discarded_bytes != NULL) {
        *out_discarded_bytes = total_discarded;
    }
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_verify_cfg_target
 *   requires:   info != NULL (and image_base_ptr != NULL when CFG table present).
 *   ensures:    returns true iff target_rva is non-zero, within image bounds and
 *               an executable section, and (when GuardCFFunctionTable is present)
 *               matches an entry via O(log N) binary search with safe fallback
 *               for small or unsorted tables.
 *   terminates: O(log N) on sorted tables, bounded by guard_cf_function_count.
 *   effects:    none (pure).
 */
bool kira_pe_verify_cfg_target(const kira_pe_info_t *info,
                               const void *image_base_ptr,
                               size_t image_bytes,
                               uint32_t target_rva) {
    if (info == NULL || target_rva == 0U) {
        return false;
    }
    if (info->size_of_image > 0U && target_rva >= info->size_of_image) {
        return false;
    }

    if (info->section_count > 0U) {
        size_t sec_count = info->section_count;
        if (sec_count > KIRA_PE_MAX_SECTIONS) {
            sec_count = KIRA_PE_MAX_SECTIONS;
        }
        bool in_exec = false;
        for (size_t i = 0U; i < sec_count; i++) {
            const kira_pe_section_t *s = &info->sections[i];
            if ((s->characteristics & KIRA_PE_SCN_MEM_EXECUTE) == 0U) {
                continue;
            }
            uint32_t span = (s->virtual_size > s->raw_size) ? s->virtual_size : s->raw_size;
            if (span > 0U && target_rva >= s->virtual_address &&
                (uint64_t)target_rva < (uint64_t)s->virtual_address + (uint64_t)span) {
                in_exec = true;
                break;
            }
        }
        if (!in_exec) {
            return false;
        }
    }

    if (!info->has_load_config ||
        (info->guard_flags & KIRA_PE_GUARD_CF_FUNCTION_TABLE_PRESENT) == 0U) {
        return true;
    }
    if (info->guard_cf_function_table_rva == 0U ||
        info->guard_cf_function_count == 0U ||
        image_base_ptr == NULL) {
        return false;
    }

    size_t extra = (size_t)((info->guard_flags & KIRA_PE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK) >>
                            KIRA_PE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT);
    size_t stride = 4U + extra;
    size_t count  = (size_t)info->guard_cf_function_count;
    if (count > SIZE_MAX / stride) {
        return false;
    }
    size_t table_bytes = count * stride;
    if (!range_ok(image_bytes, (size_t)info->guard_cf_function_table_rva, table_bytes)) {
        return false;
    }

    const uint8_t *tbl = (const uint8_t *)image_base_ptr + info->guard_cf_function_table_rva;

    /* Small table fallback: direct linear scan */
    if (count <= 16U) {
        for (size_t i = 0U; i < count; i++) {
            if (rd_u32_le(tbl, i * stride) == target_rva) {
                return true;
            }
        }
        return false;
    }

    /* O(log N) binary search with monotonic check and unsorted fallback */
    uint32_t first_rva = rd_u32_le(tbl, 0U);
    uint32_t last_rva  = rd_u32_le(tbl, (count - 1U) * stride);
    bool     unsorted  = (first_rva > last_rva);

    if (!unsorted) {
        size_t lo = 0U;
        size_t hi = count;
        while (lo < hi) {
            size_t   mid     = lo + (hi - lo) / 2U;
            uint32_t mid_rva = rd_u32_le(tbl, mid * stride);
            if (mid_rva == target_rva) {
                return true;
            }
            if ((mid > 0U && rd_u32_le(tbl, (mid - 1U) * stride) > mid_rva) ||
                (mid + 1U < count && mid_rva > rd_u32_le(tbl, (mid + 1U) * stride))) {
                unsorted = true;
                break;
            }
            if (mid_rva < target_rva) {
                lo = mid + 1U;
            } else {
                hi = mid;
            }
        }
    }

    if (unsorted) {
        for (size_t i = 0U; i < count; i++) {
            if (rd_u32_le(tbl, i * stride) == target_rva) {
                return true;
            }
        }
    }

    return false;
}

/*
 * Contract: kira_pe_proof_wr_u16
 *   requires:   dst != NULL with at least 2 bytes of writable capacity.
 *   ensures:    writes canonical little-endian uint16_t for replayable hashing.
 *   terminates: constant time.
 *   effects:    mutates dst[0..1].
 */
static void kira_pe_proof_wr_u16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: kira_pe_proof_wr_u32
 *   requires:   dst != NULL with at least 4 bytes of writable capacity.
 *   ensures:    writes canonical little-endian uint32_t for replayable hashing.
 *   terminates: constant time.
 *   effects:    mutates dst[0..3].
 */
static void kira_pe_proof_wr_u32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: kira_pe_proof_wr_u64
 *   requires:   dst != NULL with at least 8 bytes of writable capacity.
 *   ensures:    writes canonical little-endian uint64_t for replayable hashing.
 *   terminates: constant time.
 *   effects:    mutates dst[0..7].
 */
static void kira_pe_proof_wr_u64(uint8_t *dst, uint64_t v) {
    kira_pe_proof_wr_u32(dst, (uint32_t)(v & 0xFFFFFFFFULL));
    kira_pe_proof_wr_u32(dst + 4, (uint32_t)(v >> 32));
}

/*
 * Contract: kira_pe_proof_compute_chain
 *   requires:   proof != NULL.
 *   ensures:    computes deterministic 64-bit chain digest over all canonical
 *               fields of *proof excluding proof_chain_digest.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static uint64_t kira_pe_proof_compute_chain(const kira_pe_proof_t *proof) {
    uint8_t ser[60];
    memset(ser, 0, sizeof(ser));
    kira_pe_proof_wr_u32(ser + 0U, proof->magic);
    kira_pe_proof_wr_u16(ser + 4U, proof->version);
    kira_pe_proof_wr_u16(ser + 6U, proof->machine);
    kira_pe_proof_wr_u32(ser + 8U, proof->format);
    kira_pe_proof_wr_u32(ser + 12U, proof->image_size);
    kira_pe_proof_wr_u32(ser + 16U, proof->page_size);
    kira_pe_proof_wr_u32(ser + 20U, proof->section_count);
    kira_pe_proof_wr_u32(ser + 24U, proof->region_count);
    kira_pe_proof_wr_u32(ser + 28U, proof->sealed_region_count);
    kira_pe_proof_wr_u32(ser + 32U, proof->guard_flags);
    ser[36U] = (uint8_t)proof->anomaly_score_i8;
    ser[37U] = proof->wx_enforced;
    ser[38U] = proof->mseal_eligible;
    ser[39U] = proof->mseal_applied;
    ser[40U] = proof->hugepage_advised;
    ser[41U] = proof->iat_isolated;
    ser[42U] = 0U;
    ser[43U] = 0U;
    kira_pe_proof_wr_u64(ser + 44U, proof->image_digest);
    kira_pe_proof_wr_u64(ser + 52U, proof->plan_digest);
    return kira_pe_hash_bytes_fast(ser, sizeof(ser));
}

/*
 * Contract: kira_pe_emit_proof
 *   requires:   info != NULL && plan != NULL && out_proof != NULL
 *               (image_bytes != NULL when image_len > 0).
 *   ensures:    zero-initializes *out_proof, validates info & plan invariants,
 *               records deterministic image/plan/chain digests and security
 *               posture, and returns KIRA_PE_OK or negative KIRA_PE_ERR_*.
 *   terminates: bounded by image_len and plan->region_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    mutates *out_proof only; zero heap allocation, zero syscalls.
 */
int kira_pe_emit_proof(const kira_pe_info_t *info,
                       const kira_pe_map_plan_t *plan,
                       const uint8_t *image_bytes,
                       size_t image_len,
                       kira_pe_proof_t *out_proof) {
    if (info == NULL || plan == NULL || out_proof == NULL ||
        (image_len > 0U && image_bytes == NULL)) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out_proof, 0, sizeof(*out_proof));

    if (!pe_truss_info_valid(info) || !pe_truss_plan_valid(plan)) {
        return KIRA_PE_ERR_SECTIONS;
    }

    int8_t score = kira_pe_truss_anomaly_score_i8(info);
    if (score >= 64) {
        return KIRA_PE_ERR_WX_VIOLATION;
    }

    int8_t guard_score = 0;
    uint64_t guard_digest = 0ULL;
    int guard_rc = kira_pe_lsm_guard_i8(info, image_bytes, image_len,
                                        &guard_score, &guard_digest);
    if (guard_rc != KIRA_PE_OK) {
        return guard_rc;
    }

    uint64_t img_digest = 0ULL;
    if (image_len > 0U) {
        img_digest = kira_pe_hash_bytes_fast(image_bytes, image_len);
    } else {
        uint8_t hdr_meta[24];
        kira_pe_proof_wr_u16(hdr_meta + 0U, info->machine);
        kira_pe_proof_wr_u16(hdr_meta + 2U, (uint16_t)info->format);
        kira_pe_proof_wr_u32(hdr_meta + 4U, info->size_of_image);
        kira_pe_proof_wr_u32(hdr_meta + 8U, info->size_of_headers);
        kira_pe_proof_wr_u32(hdr_meta + 12U, info->entry_rva);
        kira_pe_proof_wr_u32(hdr_meta + 16U, info->guard_flags);
        kira_pe_proof_wr_u32(hdr_meta + 20U, (uint32_t)info->section_count);
        img_digest = kira_pe_hash_bytes_fast(hdr_meta, sizeof(hdr_meta));
    }

    uint64_t p_digest = 0xCBF29CE484222325ULL;
    uint8_t plan_hdr[28];
    kira_pe_proof_wr_u64(plan_hdr + 0U, plan->image_base);
    kira_pe_proof_wr_u32(plan_hdr + 8U, plan->image_size);
    kira_pe_proof_wr_u32(plan_hdr + 12U, plan->page_size);
    kira_pe_proof_wr_u32(plan_hdr + 16U, plan->entry_rva);
    kira_pe_proof_wr_u32(plan_hdr + 20U, plan->region_count);
    kira_pe_proof_wr_u32(plan_hdr + 24U, plan->guard_flags);
    p_digest ^= kira_pe_hash_bytes_fast(plan_hdr, sizeof(plan_hdr));

    for (uint32_t i = 0U; i < plan->region_count; i++) {
        const kira_pe_map_region_t *r = &plan->regions[i];
        uint8_t reg_ser[28];
        kira_pe_proof_wr_u32(reg_ser + 0U, r->rva_start);
        kira_pe_proof_wr_u32(reg_ser + 4U, r->file_off);
        kira_pe_proof_wr_u32(reg_ser + 8U, r->virt_size);
        kira_pe_proof_wr_u32(reg_ser + 12U, r->raw_size);
        kira_pe_proof_wr_u32(reg_ser + 16U, r->init_prot);
        kira_pe_proof_wr_u32(reg_ser + 20U, r->final_prot);
        kira_pe_proof_wr_u32(reg_ser + 24U, r->flags);
        p_digest ^= kira_pe_hash_bytes_fast(reg_ser, sizeof(reg_ser));
        p_digest *= 0x100000001B3ULL;
    }
    p_digest ^= guard_digest;
    p_digest ^= (uint64_t)(uint8_t)guard_score;
    p_digest *= 0x100000001B3ULL;

    out_proof->magic               = KIRA_PE_PROOF_MAGIC;
    out_proof->version             = KIRA_PE_PROOF_VERSION;
    out_proof->machine             = info->machine;
    out_proof->format              = (uint32_t)info->format;
    out_proof->image_size          = plan->image_size;
    out_proof->page_size           = plan->page_size;
    out_proof->section_count       = (uint32_t)info->section_count;
    out_proof->region_count        = plan->region_count;
    out_proof->sealed_region_count = plan->sealed_region_count;
    out_proof->guard_flags         = plan->guard_flags;
    out_proof->anomaly_score_i8    = score;
    out_proof->wx_enforced         = plan->wx_enforced ? 1U : 0U;
    out_proof->mseal_eligible      = plan->mseal_eligible ? 1U : 0U;
    out_proof->mseal_applied       = plan->mseal_applied ? 1U : 0U;
    out_proof->hugepage_advised    = plan->hugepage_advised ? 1U : 0U;
    out_proof->iat_isolated        = info->iat_isolated ? 1U : 0U;
    out_proof->image_digest        = img_digest;
    out_proof->plan_digest         = p_digest;
    out_proof->proof_chain_digest  = kira_pe_proof_compute_chain(out_proof);

    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_verify_proof
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff proof != NULL, magic/version match, strict W^X
 *               and anomaly_score_i8 < 64 hold, and proof_chain_digest matches
 *               the recomputed canonical digest.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
bool kira_pe_verify_proof(const kira_pe_proof_t *proof) {
    if (proof == NULL) {
        return false;
    }
    if (proof->magic != KIRA_PE_PROOF_MAGIC ||
        proof->version != KIRA_PE_PROOF_VERSION) {
        return false;
    }
    if (proof->wx_enforced != 1U ||
        proof->anomaly_score_i8 < 0 ||
        proof->anomaly_score_i8 >= 64) {
        return false;
    }
    if (!kira_huge_truss_is_pow2((size_t)proof->page_size) ||
        proof->page_size < 4096U ||
        proof->image_size == 0U ||
        proof->region_count > KIRA_PE_MAX_SECTIONS ||
        proof->sealed_region_count > proof->region_count) {
        return false;
    }
    if (proof->reserved[0] != 0U || proof->reserved[1] != 0U) {
        return false;
    }
    return proof->proof_chain_digest == kira_pe_proof_compute_chain(proof);
}

/* -------------------------------------------------------------------------- */
/* Core PE parser                                                             */
/* -------------------------------------------------------------------------- */

/*
 * Contract: kira_pe_parse
 *   requires:   buf != NULL && out != NULL.
 *   ensures:    validates DOS/NT/COFF/Optional PE32/PE32+ headers, machine vs
 *               magic consistency, section table alignment & non-overlap, and
 *               export/import/delay-import/bound-import/IAT/load-config/reloc/
 *               TLS/.pdata/Authenticode directories fail-closed without integer
 *               overflow; returns KIRA_PE_OK (satisfying pe_truss_info_valid)
 *               or < 0 on reject.
 *   terminates: bounded by section count, directory bounds, and capped imports.
 *   effects:    writes *out only; zero heap allocation.
 */
int kira_pe_parse(const uint8_t *buf, size_t len, kira_pe_info_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    /* 1. DOS MZ Header (minimum 64 bytes; signed 32-bit e_lfanew at 0x3C) */
    if (len < 64U) {
        return KIRA_PE_ERR_TRUNCATED;
    }
    out->dos_magic = rd_u16_le(buf, 0U);
    if (out->dos_magic != KIRA_PE_DOS_MAGIC) {
        return KIRA_PE_ERR_DOS_MAGIC;
    }
    out->pe_offset = rd_u32_le(buf, 0x3CU);
    /* Reject e_lfanew inside DOS header, negative, overflowing, or out of bounds */
    if (out->pe_offset < 64U ||
        (out->pe_offset & 0x80000000U) != 0U ||
        out->pe_offset > (uint32_t)INT32_MAX - 24U ||
        (uint64_t)out->pe_offset + 24ULL > (uint64_t)len ||
        !range_ok(len, (size_t)out->pe_offset, 24U)) {
        return KIRA_PE_ERR_PE_OFFSET;
    }

    /* 2. PE Signature ("PE\0\0") */
    uint32_t pe_sig = rd_u32_le(buf, (size_t)out->pe_offset);
    if (pe_sig != KIRA_PE_NT_SIGNATURE) {
        return KIRA_PE_ERR_PE_MAGIC;
    }

    /* 3. COFF File Header (20 bytes) */
    size_t coff_off = (size_t)out->pe_offset + 4U;
    out->machine           = rd_u16_le(buf, coff_off + 0U);
    out->section_count_raw = rd_u16_le(buf, coff_off + 2U);
    out->timestamp         = rd_u32_le(buf, coff_off + 4U);
    out->opt_header_size   = rd_u16_le(buf, coff_off + 16U);
    out->characteristics   = rd_u16_le(buf, coff_off + 18U);
    out->is_dll            = (out->characteristics & KIRA_PE_CHAR_DLL) != 0U;
    out->is_executable     = (out->characteristics & KIRA_PE_CHAR_EXECUTABLE_IMAGE) != 0U;

    /* 4. Optional Header (PE32 vs PE32+) */
    size_t opt_off = coff_off + 20U;
    if (out->opt_header_size < 2U || !range_ok(len, opt_off, (size_t)out->opt_header_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    out->opt_magic = rd_u16_le(buf, opt_off);

    size_t dd_rel_off = 0U;
    if (out->opt_magic == KIRA_PE_MAGIC_PE32) {
        if (out->opt_header_size < 96U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        out->format        = KIRA_PE_FMT_PE32;
        out->image_base    = (uint64_t)rd_u32_le(buf, opt_off + 28U);
        out->num_data_dirs = rd_u32_le(buf, opt_off + 92U);
        dd_rel_off         = 96U;
    } else if (out->opt_magic == KIRA_PE_MAGIC_PE32_PLUS) {
        if (out->opt_header_size < 112U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        out->format        = KIRA_PE_FMT_PE32_PLUS;
        out->image_base    = rd_u64_le(buf, opt_off + 24U);
        out->num_data_dirs = rd_u32_le(buf, opt_off + 108U);
        dd_rel_off         = 112U;
    } else {
        return KIRA_PE_ERR_OPT_MAGIC;
    }

    if ((out->machine == KIRA_PE_MACHINE_AMD64 ||
         out->machine == KIRA_PE_MACHINE_ARM64 ||
         out->machine == KIRA_PE_MACHINE_ARM64EC ||
         out->machine == KIRA_PE_MACHINE_IA64) &&
        out->format != KIRA_PE_FMT_PE32_PLUS) {
        return KIRA_PE_ERR_OPT_MAGIC;
    }
    if ((out->machine == KIRA_PE_MACHINE_I386 ||
         out->machine == KIRA_PE_MACHINE_ARMNT) &&
        out->format != KIRA_PE_FMT_PE32) {
        return KIRA_PE_ERR_OPT_MAGIC;
    }

    out->linker_major        = buf[opt_off + 2U];
    out->linker_minor        = buf[opt_off + 3U];
    out->entry_rva           = rd_u32_le(buf, opt_off + 16U);
    out->base_of_code        = rd_u32_le(buf, opt_off + 20U);
    out->section_alignment   = rd_u32_le(buf, opt_off + 32U);
    out->file_alignment      = rd_u32_le(buf, opt_off + 36U);
    out->size_of_image       = rd_u32_le(buf, opt_off + 56U);
    out->size_of_headers     = rd_u32_le(buf, opt_off + 60U);
    out->subsystem           = rd_u16_le(buf, opt_off + 68U);
    out->dll_characteristics = rd_u16_le(buf, opt_off + 70U);

    if (out->image_base == 0ULL || (out->image_base & 0xFFFFULL) != 0ULL) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (out->size_of_image == 0U || out->size_of_headers == 0U ||
        (uint64_t)out->size_of_headers > (uint64_t)len ||
        out->size_of_headers > out->size_of_image ||
        out->entry_rva >= out->size_of_image) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (out->section_alignment == 0U || out->file_alignment == 0U ||
        !kira_huge_truss_is_pow2((size_t)out->section_alignment) ||
        !kira_huge_truss_is_pow2((size_t)out->file_alignment) ||
        out->section_alignment < out->file_alignment ||
        (out->size_of_image % out->section_alignment) != 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (out->section_alignment >= 4096U &&
        (out->file_alignment < 512U || out->file_alignment > 65536U)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (out->entry_rva != 0U && out->section_alignment >= 4096U &&
        out->entry_rva < out->size_of_headers) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    /* Data Directories inside Optional Header (overflow-safe bounds and count checks) */
    size_t dd_avail = (size_t)out->opt_header_size - dd_rel_off;
    size_t max_dirs = dd_avail / 8U;
    if (out->num_data_dirs > KIRA_PE_MAX_DATA_DIRS ||
        (size_t)out->num_data_dirs > max_dirs) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    size_t dir_count = (size_t)out->num_data_dirs;
    for (size_t i = 0U; i < dir_count; i++) {
        size_t off = opt_off + dd_rel_off + i * 8U;
        if (!range_ok(len, off, 8U)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t dir_rva  = rd_u32_le(buf, off);
        uint32_t dir_size = rd_u32_le(buf, off + 4U);
        if (dir_size > 0U && dir_rva > UINT32_MAX - dir_size) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (i == KIRA_PE_DIR_SECURITY) {
            if ((dir_rva == 0U) != (dir_size == 0U)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (dir_rva != 0U && !range_ok(len, (size_t)dir_rva, (size_t)dir_size)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        } else {
            if (dir_rva == 0U && dir_size != 0U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (dir_rva != 0U && dir_rva + dir_size > out->size_of_image) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
        out->data_dirs[i].rva  = dir_rva;
        out->data_dirs[i].size = dir_size;
    }
    if (dir_count > KIRA_PE_DIR_CLR_RUNTIME &&
        out->data_dirs[KIRA_PE_DIR_CLR_RUNTIME].rva != 0U &&
        out->data_dirs[KIRA_PE_DIR_CLR_RUNTIME].size != 0U) {
        out->has_clr_runtime = true;
    }

    /* 5. Section Table (40 bytes per section immediately after Optional Header) */
    if (out->section_count_raw > KIRA_PE_MAX_SECTIONS) {
        return KIRA_PE_ERR_SECTIONS;
    }
    size_t sec_off = opt_off + (size_t)out->opt_header_size;
    size_t raw_sections = (size_t)out->section_count_raw;
    if (raw_sections > SIZE_MAX / 40U ||
        !range_ok(len, sec_off, raw_sections * 40U)) {
        return KIRA_PE_ERR_SECTIONS;
    }
    size_t headers_end = sec_off + raw_sections * 40U;
    if ((size_t)out->size_of_headers < headers_end) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    out->section_count = 0U;

    for (size_t i = 0U; i < raw_sections; i++) {
        size_t entry = sec_off + i * 40U;
        if (!range_ok(len, entry, 40U)) {
            return KIRA_PE_ERR_SECTIONS;
        }
        uint32_t virtual_size    = rd_u32_le(buf, entry + 8U);
        uint32_t virtual_address = rd_u32_le(buf, entry + 12U);
        uint32_t raw_size        = rd_u32_le(buf, entry + 16U);
        uint32_t raw_offset      = rd_u32_le(buf, entry + 20U);
        uint32_t characteristics = rd_u32_le(buf, entry + 36U);

        /* Reject virtual or raw section ranges that wrap 32-bit space, misalign, or exceed image/file */
        uint32_t vspan = (raw_size > virtual_size) ? raw_size : virtual_size;
        if (vspan > 0U && virtual_address == 0U) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if ((virtual_address & (out->section_alignment - 1U)) != 0U ||
            virtual_address < out->size_of_headers) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (virtual_address > UINT32_MAX - vspan) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (virtual_address >= out->size_of_image ||
            virtual_address + vspan > out->size_of_image) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (raw_offset > UINT32_MAX - raw_size ||
            (uint64_t)raw_offset + (uint64_t)raw_size > (uint64_t)len ||
            !range_ok(len, (size_t)raw_offset, (size_t)raw_size)) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (raw_size > 0U) {
            if ((size_t)raw_offset < headers_end) {
                return KIRA_PE_ERR_SECTIONS;
            }
            if (out->section_alignment >= 4096U &&
                (raw_offset & (out->file_alignment - 1U)) != 0U) {
                return KIRA_PE_ERR_SECTIONS;
            }
        }

        /* Reject overlapping virtual address ranges against prior sections */
        uint32_t a_aligned = (vspan == 0U)
                                 ? out->section_alignment
                                 : align_up_u32(vspan, out->section_alignment);
        if (a_aligned == 0U || virtual_address > UINT32_MAX - a_aligned) {
            return KIRA_PE_ERR_SECTIONS;
        }
        uint32_t a_end = virtual_address + a_aligned;
        for (size_t j = 0U; j < i; j++) {
            const kira_pe_section_t *prev = &out->sections[j];
            uint32_t p_vspan = (prev->raw_size > prev->virtual_size) ? prev->raw_size : prev->virtual_size;
            uint32_t p_aligned = (p_vspan == 0U)
                                     ? out->section_alignment
                                     : align_up_u32(p_vspan, out->section_alignment);
            uint32_t b_end = prev->virtual_address + p_aligned;
            if (virtual_address < b_end && prev->virtual_address < a_end) {
                return KIRA_PE_ERR_SECTIONS;
            }
        }

        kira_pe_section_t *s = &out->sections[i];
        memcpy(s->name, buf + entry, 8U);
        s->name[8]         = '\0';
        s->virtual_size    = virtual_size;
        s->virtual_address = virtual_address;
        s->raw_size        = raw_size;
        s->raw_offset      = raw_offset;
        s->characteristics = characteristics;

        if (strcmp(s->name, ".text") == 0) {
            out->has_text_section = true;
        } else if (strcmp(s->name, ".rdata") == 0) {
            out->has_rdata_section = true;
        } else if (strcmp(s->name, ".rsrc") == 0) {
            out->has_rsrc_section = true;
        } else if (strcmp(s->name, ".idata") == 0) {
            out->has_idata_section = true;
        }
    }
    out->section_count = raw_sections;

    /* 6. Fail-closed Data Directory validation & parsing */
    int dir_rc = validate_export_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = parse_import_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = parse_delay_import_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = parse_load_config_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = parse_bound_import_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = validate_iat_directory(out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = validate_basereloc_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = validate_tls_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = validate_exception_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }
    dir_rc = validate_security_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        memset(out, 0, sizeof(*out));
        return dir_rc;
    }

    /* 7. Classify application & compute Proton/DXVK/VKD3D routing */
    kira_pe_classify(out);

    if (!pe_truss_info_valid(out)) {
        memset(out, 0, sizeof(*out));
        return KIRA_PE_ERR_OPT_HEADER;
    }

    return KIRA_PE_OK;
}

/*
 * Contract: pe_is_safe_path
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff path is non-empty, has no ASCII control chars,
 *               and contains no '..' path-traversal segments.
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure).
 */
static bool pe_is_safe_path(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    const char *seg = path;
    for (const char *cur = path; ; cur++) {
        unsigned char uc = (unsigned char)*cur;
        if (uc != '\0' && (uc < 0x20U || uc == 0x7FU)) {
            return false;
        }
        if (uc == '\0' || uc == '/' || uc == '\\') {
            size_t seg_len = (size_t)(cur - seg);
            if (seg_len == 2U && seg[0] == '.' && seg[1] == '.') {
                return false;
            }
            if (uc == '\0') {
                break;
            }
            seg = cur + 1;
        }
    }
    return true;
}

/*
 * Contract: kira_pe_open_pinned_ro
 *   requires:   path != NULL && path[0] != '\0'.
 *   ensures:    opens path read-only without following symlinks or magic links
 *               via SYS_openat2 (RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)
 *               on Linux when available; falls back to open(2) with
 *               O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK only when openat2 returns
 *               ENOSYS; fails closed (returns < 0) on all other errors.
 *   terminates: bounded by EINTR retries.
 *   effects:    opens a read-only file descriptor.
 */
static int kira_pe_open_pinned_ro(const char *path) {
    int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
#if defined(__linux__) && defined(SYS_openat2)
#  ifdef KIRA_PE_HAS_LINUX_OPENAT2_H
    struct open_how how;
#  else
    struct {
        uint64_t flags;
        uint64_t mode;
        uint64_t resolve;
    } how;
#  endif
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(unsigned int)flags;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    long res;
    do {
        res = syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
    } while (res < 0L && errno == EINTR);
    if (res >= 0L) {
        return (int)res;
    }
    if (errno != ENOSYS) {
        return -1;
    }
#endif
    int fd;
    do {
        fd = open(path, flags);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

/*
 * Contract: kira_pe_parse_file
 *   requires:   path != NULL && path[0] != '\0' && out != NULL.
 *   ensures:    opens regular file without following symlinks or magic links
 *               (openat2 with RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS), maps
 *               it read-only via mmap(2) with no artificial file-size cap,
 *               issues MADV_SEQUENTIAL and 2 MiB MADV_HUGEPAGE advisory via
 *               kira_huge_advise_region, and delegates to kira_pe_parse before
 *               unconditionally calling munmap(2) on all post-mmap paths.
 *   terminates: bounded by file size <= SIZE_MAX.
 *   effects:    reads filesystem via fd, maps & unmaps file, writes *out.
 */

int kira_pe_parse_file(const char *path, kira_pe_info_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!pe_is_safe_path(path) || out == NULL) {
        return KIRA_PE_ERR_ARGS;
    }

    int fd = kira_pe_open_pinned_ro(path);
    if (fd < 0) {
        return KIRA_PE_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return KIRA_PE_ERR_IO;
    }
    if ((uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        close(fd);
        return KIRA_PE_ERR_TOO_LARGE;
    }
    if (st.st_size == 0) {
        close(fd);
        return KIRA_PE_ERR_TRUNCATED;
    }

    size_t len = (size_t)st.st_size;
    void *mapped = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        return KIRA_PE_ERR_IO;
    }

#if defined(__linux__) && defined(MADV_SEQUENTIAL)
    (void)madvise(mapped, len, MADV_SEQUENTIAL);
#endif
    (void)kira_huge_advise_region(mapped, len);
    int rc = kira_pe_parse((const uint8_t *)mapped, len, out);
    (void)munmap(mapped, len);
    return rc;
}

/* -------------------------------------------------------------------------- */
/* Human-readable string helpers                                              */
/* -------------------------------------------------------------------------- */

/*
 * Contract: kira_pe_machine_str
 *   requires:   true.
 *   ensures:    returns static NUL-terminated label for COFF machine type.
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_pe_machine_str(uint16_t machine) {
    switch (machine) {
        case KIRA_PE_MACHINE_I386:    return "x86";
        case KIRA_PE_MACHINE_AMD64:   return "x64";
        case KIRA_PE_MACHINE_ARM64:   return "ARM64";
        case KIRA_PE_MACHINE_ARM64EC: return "ARM64EC";
        case KIRA_PE_MACHINE_ARMNT:   return "ARM";
        case KIRA_PE_MACHINE_IA64:    return "IA64";
        default:                      return "Unknown";
    }
}

/*
 * Contract: kira_pe_format_str
 *   requires:   true.
 *   ensures:    returns static NUL-terminated label for PE format enum.
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_pe_format_str(kira_pe_format_t format) {
    switch (format) {
        case KIRA_PE_FMT_PE32:      return "PE32";
        case KIRA_PE_FMT_PE32_PLUS: return "PE32+";
        default:                    return "Unknown";
    }
}

/*
 * Contract: kira_pe_subsystem_str
 *   requires:   true.
 *   ensures:    returns static NUL-terminated label for PE subsystem code.
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_pe_subsystem_str(uint16_t subsystem) {
    switch (subsystem) {
        case KIRA_PE_SUBSYS_NATIVE:          return "Native";
        case KIRA_PE_SUBSYS_WINDOWS_GUI:     return "Windows GUI";
        case KIRA_PE_SUBSYS_WINDOWS_CUI:     return "Windows CUI";
        case KIRA_PE_SUBSYS_POSIX_CUI:       return "POSIX CUI";
        case KIRA_PE_SUBSYS_WINDOWS_CE_GUI:  return "Windows CE GUI";
        case KIRA_PE_SUBSYS_EFI_APPLICATION: return "EFI Application";
        case KIRA_PE_SUBSYS_EFI_BOOT_DRIVER: return "EFI Boot Driver";
        case KIRA_PE_SUBSYS_EFI_RT_DRIVER:   return "EFI Runtime Driver";
        case KIRA_PE_SUBSYS_XBOX:            return "Xbox";
        default:                             return "Unknown";
    }
}

/*
 * Contract: kira_pe_class_str
 *   requires:   true.
 *   ensures:    returns static NUL-terminated label for application class.
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_pe_class_str(kira_pe_app_class_t app_class) {
    switch (app_class) {
        case KIRA_PE_CLASS_GAME_3D:       return "3D Game / GPU App";
        case KIRA_PE_CLASS_GUI_APP:       return "Windows GUI App";
        case KIRA_PE_CLASS_CONSOLE_APP:   return "Windows Console App";
        case KIRA_PE_CLASS_DLL:           return "Dynamic Link Library";
        case KIRA_PE_CLASS_NATIVE_DRIVER: return "Native / EFI Driver";
        default:                          return "Unknown";
    }
}

/*
 * Contract: kira_pe_route_str
 *   requires:   true.
 *   ensures:    returns static NUL-terminated label for compatibility route.
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_pe_route_str(kira_pe_route_t route) {
    switch (route) {
        case KIRA_PE_ROUTE_PROTON_VKD3D:   return "Proton + VKD3D-Proton";
        case KIRA_PE_ROUTE_PROTON_DXVK:    return "Proton + DXVK";
        case KIRA_PE_ROUTE_PROTON_VULKAN:  return "Proton Native Vulkan";
        case KIRA_PE_ROUTE_PROTON_WINE_GL: return "Proton + Wine OpenGL";
        case KIRA_PE_ROUTE_WINE_GUI:       return "Wine GUI";
        case KIRA_PE_ROUTE_WINE_CLI:       return "Wine Console";
        default:                           return "None";
    }
}

/*
 * Contract: kira_pe_strerror
 *   requires:   true.
 *   ensures:    returns static NUL-terminated description for KIRA_PE_ERR_* code.
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_pe_strerror(int err) {
    switch (err) {
        case KIRA_PE_OK:               return "OK";
        case KIRA_PE_ERR_ARGS:         return "Invalid arguments";
        case KIRA_PE_ERR_TRUNCATED:    return "Buffer truncated";
        case KIRA_PE_ERR_DOS_MAGIC:    return "Invalid DOS MZ header";
        case KIRA_PE_ERR_PE_OFFSET:    return "Invalid or out-of-bounds PE offset";
        case KIRA_PE_ERR_PE_MAGIC:     return "Invalid PE signature";
        case KIRA_PE_ERR_OPT_HEADER:   return "Invalid or truncated Optional Header";
        case KIRA_PE_ERR_OPT_MAGIC:    return "Unsupported Optional Header magic";
        case KIRA_PE_ERR_SECTIONS:     return "Section table out of bounds";
        case KIRA_PE_ERR_IO:           return "File I/O error";
        case KIRA_PE_ERR_TOO_LARGE:    return "File exceeds maximum size";
        case KIRA_PE_ERR_WX_VIOLATION: return "Strict W^X or IAT isolation violation";
        default:                       return "Unknown PE error";
    }
}

/*
 * Contract: kira_pe_format_gfx_apis
 *   requires:   true (NULL/zero-cap safe).
 *   ensures:    formats comma-separated graphics API labels into out_buf[0..out_cap)
 *               with guaranteed NUL termination; returns bytes written (< out_cap).
 *   terminates: bounded by 9 table entries.
 *   effects:    writes out_buf[0 .. out_cap - 1].
 */
size_t kira_pe_format_gfx_apis(uint32_t gfx_api_mask, char *out_buf, size_t out_cap) {
    if (out_buf == NULL || out_cap == 0U) {
        return 0U;
    }
    static const struct {
        uint32_t bit;
        char     label[12];
    } table[] = {
        { KIRA_PE_GFX_D3D12,  "D3D12" },
        { KIRA_PE_GFX_D3D11,  "D3D11" },
        { KIRA_PE_GFX_D3D10,  "D3D10" },
        { KIRA_PE_GFX_D3D9,   "D3D9" },
        { KIRA_PE_GFX_D3D8,   "D3D8" },
        { KIRA_PE_GFX_DXGI,   "DXGI" },
        { KIRA_PE_GFX_VULKAN, "Vulkan" },
        { KIRA_PE_GFX_OPENGL, "OpenGL" },
        { KIRA_PE_GFX_DDRAW,  "DirectDraw" }
    };

    out_buf[0] = '\0';
    if (gfx_api_mask == KIRA_PE_GFX_NONE) {
        int n = snprintf(out_buf, out_cap, "None");
        if (n < 0) {
            out_buf[0] = '\0';
            return 0U;
        }
        return ((size_t)n >= out_cap) ? (out_cap - 1U) : (size_t)n;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((gfx_api_mask & table[i].bit) == 0U) {
            continue;
        }
        int written = snprintf(out_buf + pos, out_cap - pos, "%s%s",
                               pos > 0U ? ", " : "", table[i].label);
        if (written < 0) {
            break;
        }
        if ((size_t)written >= out_cap - pos) {
            pos = out_cap - 1U;
            break;
        }
        pos += (size_t)written;
    }
    return pos;
}

/* -------------------------------------------------------------------------- */
/* Layer-3 Self-Test                                                          */
/* -------------------------------------------------------------------------- */
/* Contract-checked 2 MiB-aligned arena PE validation & replay digest         */
/* -------------------------------------------------------------------------- */

typedef struct {
    size_t   aligned_image_bytes;
    uint64_t base_bias;
    uint32_t reloc_count;
    uint32_t iat_count;
    uint64_t replay_digest;
    bool     iat_sealed_ro;
    bool     hugepage_aligned;
} kira_pe_arena_map_result_t;

/*
 * Contract: kira_pe_fnv1a64_replay_digest
 *   requires:   true.
 *   ensures:    returns deterministic 0-float FNV-1a 64-bit digest over
 *               little-endian (base_bias, reloc_count, iat_count).
 *   terminates: constant time (16 bytes).
 *   effects:    none (pure).
 */
static uint64_t kira_pe_fnv1a64_replay_digest(uint64_t base_bias,
                                              uint32_t reloc_count,
                                              uint32_t iat_count) {
    uint8_t raw[16];
    wr_u64_le(raw, 0U, base_bias);
    wr_u32_le(raw, 8U, reloc_count);
    wr_u32_le(raw, 12U, iat_count);

    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0U; i < sizeof(raw); i++) {
        hash ^= (uint64_t)raw[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

/*
 * Contract: kira_pe_validate_and_map_arena
 *   requires:   info != NULL && plan != NULL && arena_ptr != NULL && out != NULL.
 *   ensures:    verifies power-of-2 FileAlignment/SectionAlignment, overflow-safe
 *               2 MiB-aligned arena size (no 4 MiB cap), two-phase W^X IAT seal
 *               postcondition, and populates *out with deterministic FNV-1a
 *               replay digest of (base_bias, reloc_count, iat_count).
 *   terminates: bounded by plan->region_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    writes *out; does not mutate memory permissions.
 */
static int kira_pe_validate_and_map_arena(const kira_pe_info_t *info,
                                          const kira_pe_map_plan_t *plan,
                                          const void *arena_ptr,
                                          size_t arena_bytes,
                                          uint32_t reloc_count,
                                          uint32_t iat_count,
                                          bool iat_phase_sealed,
                                          kira_pe_arena_map_result_t *out) {
    if (info == NULL || plan == NULL || arena_ptr == NULL || out == NULL) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (info->file_alignment == 0U || info->section_alignment == 0U ||
        !kira_huge_truss_is_pow2((size_t)info->file_alignment) ||
        !kira_huge_truss_is_pow2((size_t)info->section_alignment) ||
        info->section_alignment < info->file_alignment) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (info->section_alignment >= 4096U &&
        (info->file_alignment < 512U || info->file_alignment > 65536U)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    if (info->size_of_image == 0U || plan->region_count > KIRA_PE_MAX_SECTIONS ||
        !plan->wx_enforced) {
        return KIRA_PE_ERR_ARGS;
    }

    /* Overflow-safe 2 MiB alignment with no artificial 4 MiB ceiling. */
    size_t aligned_bytes = kira_huge_align_up((size_t)info->size_of_image,
                                              KIRA_HUGEPAGE_SIZE);
    if (aligned_bytes == 0U || arena_bytes < aligned_bytes ||
        !kira_huge_truss_range_valid(arena_ptr, arena_bytes) ||
        !kira_huge_truss_is_aligned(arena_ptr, KIRA_HUGEPAGE_SIZE)) {
        return KIRA_PE_ERR_ARGS;
    }

    size_t iat_rva  = (size_t)plan->iat_rva;
    size_t iat_size = (size_t)plan->iat_size;
    bool has_iat = (iat_rva != 0U && iat_size != 0U);
    if (has_iat && !range_ok(aligned_bytes, iat_rva, iat_size)) {
        return KIRA_PE_ERR_SECTIONS;
    }
    size_t iat_end = has_iat ? (iat_rva + iat_size) : 0U;
    bool iat_covered = false;

    for (size_t i = 0U; i < (size_t)plan->region_count; i++) {
        const kira_pe_map_region_t *r = &plan->regions[i];
        if ((r->init_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) ||
            (r->final_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) ||
            (r->final_prot & PROT_READ) == 0U) {
            return KIRA_PE_ERR_WX_VIOLATION;
        }
        if (!range_ok(aligned_bytes, (size_t)r->rva_start, (size_t)r->virt_size)) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (has_iat && r->virt_size > 0U) {
            size_t reg_start = (size_t)r->rva_start;
            size_t reg_end   = reg_start + (size_t)r->virt_size;
            if (iat_rva < reg_end && iat_end > reg_start) {
                iat_covered = true;
                if (iat_phase_sealed &&
                    (r->final_prot & (PROT_WRITE | PROT_EXEC)) != 0U) {
                    return KIRA_PE_ERR_WX_VIOLATION;
                }
            }
        }
    }

    uint64_t base_bias = (uint64_t)(uintptr_t)arena_ptr - info->image_base;
    out->aligned_image_bytes = aligned_bytes;
    out->base_bias           = base_bias;
    out->reloc_count         = reloc_count;
    out->iat_count           = iat_count;
    out->replay_digest       = kira_pe_fnv1a64_replay_digest(base_bias, reloc_count, iat_count);
    out->iat_sealed_ro       = (!has_iat || (iat_phase_sealed && iat_covered));
    out->hugepage_aligned    = true;
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_section_pressure_i8
 *   requires:   true (NULL-safe).
 *   ensures:    returns deterministic 0-float INT8 Q0.7 pressure score in
 *               [0, 127] combining section-table occupancy, virtual-over-raw
 *               RSS expansion ratio, and 2 MiB HugePage alignment tail waste.
 *               Returns 127 (fail-closed) on NULL or out-of-range section_count.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none (pure, 0 B stack buffers).
 */
static int8_t kira_pe_section_pressure_i8(const kira_pe_info_t *info) {
    if (info == NULL || info->section_count > KIRA_PE_MAX_SECTIONS) {
        return 127;
    }

    uint32_t score = (uint32_t)(((uint64_t)info->section_count * 48ULL) /
                                (uint64_t)KIRA_PE_MAX_SECTIONS);

    uint64_t total_raw  = 0ULL;
    uint64_t total_virt = 0ULL;
    for (size_t i = 0U; i < (size_t)info->section_count; i++) {
        total_raw  += (uint64_t)info->sections[i].raw_size;
        total_virt += (uint64_t)info->sections[i].virtual_size;
    }
    if (total_virt > total_raw && total_virt > 0ULL) {
        uint64_t delta = total_virt - total_raw;
        score += (uint32_t)((delta * 48ULL) / total_virt);
    }

    if (info->size_of_image >= (uint32_t)KIRA_HUGEPAGE_SIZE) {
        uint64_t img = (uint64_t)info->size_of_image;
        uint64_t rem = img & (uint64_t)(KIRA_HUGEPAGE_SIZE - 1U);
        if (rem != 0ULL) {
            uint64_t tail_waste = (uint64_t)KIRA_HUGEPAGE_SIZE - rem;
            score += (uint32_t)((tail_waste * 31ULL) / (uint64_t)KIRA_HUGEPAGE_SIZE);
        }
    }

    if (score > 127U) {
        score = 127U;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_pe_section_density_guard_i8
 *   requires:   true (NULL-safe).
 *   ensures:    returns deterministic 0-float INT8 Q0.7 section-density and
 *               anomaly guard score in [0, 127] combining virtual-vs-raw bloat
 *               density, zero-raw executable section presence, W^X violation
 *               presence, and 2 MiB HugePage tail waste. Returns 127
 *               (fail-closed) on NULL, empty, or out-of-range section_count.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none (pure, 0 B stack buffers, 0 heap allocation).
 */
static int8_t kira_pe_section_density_guard_i8(const kira_pe_info_t *info) {
    if (info == NULL || info->section_count == 0U ||
        info->section_count > KIRA_PE_MAX_SECTIONS) {
        return 127;
    }

    const uint32_t wx_mask = KIRA_PE_SCN_MEM_WRITE | KIRA_PE_SCN_MEM_EXECUTE;
    uint64_t total_raw  = 0ULL;
    uint64_t total_virt = 0ULL;
    bool has_zero_raw_exec = false;
    bool has_wx = false;

    for (size_t i = 0U; i < (size_t)info->section_count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        total_raw  += (uint64_t)s->raw_size;
        total_virt += (uint64_t)s->virtual_size;
        if ((s->characteristics & wx_mask) == wx_mask) {
            has_wx = true;
        }
        if ((s->characteristics & KIRA_PE_SCN_MEM_EXECUTE) != 0U &&
            s->raw_size == 0U && s->virtual_size > 0U) {
            has_zero_raw_exec = true;
        }
    }

    uint32_t score = 0U;
    if (total_virt > total_raw && total_virt > 0ULL) {
        uint64_t bloat = total_virt - total_raw;
        score += (uint32_t)((bloat * 48ULL) / total_virt);
    }
    if (has_zero_raw_exec) {
        score += 24U;
    }
    if (has_wx) {
        score += 32U;
    }
    if (info->size_of_image >= (uint32_t)KIRA_HUGEPAGE_SIZE) {
        uint64_t rem = (uint64_t)info->size_of_image & (uint64_t)(KIRA_HUGEPAGE_SIZE - 1U);
        if (rem != 0ULL) {
            uint64_t tail_waste = (uint64_t)KIRA_HUGEPAGE_SIZE - rem;
            score += (uint32_t)((tail_waste * 23ULL) / (uint64_t)KIRA_HUGEPAGE_SIZE);
        }
    }

    if (score > 127U) {
        score = 127U;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_pe_section_rss_guard_i8
 *   requires:   true (NULL-safe).
 *   ensures:    returns deterministic 0-float INT8 Q0.7 section-pressure and
 *               RSS budget guard score in [0, 126] when section ranges are
 *               overflow-free and fit within rss_budget_bytes (0 disables the
 *               budget cap). Returns 127 (fail-closed) on NULL, empty or
 *               out-of-range section_count, integer overflow in any section's
 *               RVA or raw file range, or estimated image RSS exceeding
 *               rss_budget_bytes.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none (pure, 0 B stack buffers, 0 heap allocation).
 */
static int8_t kira_pe_section_rss_guard_i8(const kira_pe_info_t *info,
                                           size_t rss_budget_bytes) {
    if (info == NULL || info->section_count == 0U ||
        info->section_count > KIRA_PE_MAX_SECTIONS) {
        return 127;
    }

    uint64_t total_raw  = 0ULL;
    uint64_t total_virt = 0ULL;
    uint64_t max_end    = (uint64_t)info->size_of_image;

    for (size_t i = 0U; i < (size_t)info->section_count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        uint32_t span = (s->raw_size > s->virtual_size)
                            ? s->raw_size
                            : s->virtual_size;
        if (s->virtual_address > UINT32_MAX - span ||
            s->raw_offset > UINT32_MAX - s->raw_size) {
            return 127;
        }
        uint64_t sec_end = (uint64_t)s->virtual_address + (uint64_t)span;
        if (sec_end > max_end) {
            max_end = sec_end;
        }
        if (total_raw > UINT64_MAX - (uint64_t)s->raw_size ||
            total_virt > UINT64_MAX - (uint64_t)s->virtual_size) {
            return 127;
        }
        total_raw  += (uint64_t)s->raw_size;
        total_virt += (uint64_t)s->virtual_size;
    }

    if (rss_budget_bytes > 0U && max_end > (uint64_t)rss_budget_bytes) {
        return 127;
    }

    int8_t base_pressure = kira_pe_section_pressure_i8(info);
    if (base_pressure < 0 || base_pressure >= 127) {
        return 127;
    }

    uint32_t score = (uint32_t)base_pressure;
    if (rss_budget_bytes > 0U) {
        uint64_t budget_share = (max_end * 32ULL) / (uint64_t)rss_budget_bytes;
        score += (budget_share > 32ULL) ? 32U : (uint32_t)budget_share;
    }
    if (total_virt > total_raw && total_virt > 0ULL &&
        (total_virt - total_raw) > (total_raw + 1U)) {
        score += 16U;
    }
    if (score >= 127U) {
        score = 126U;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_pe_stage_section_hugepage
 *   requires:   info != NULL && out_arena != NULL && section_idx < info->section_count.
 *               If src_buf != NULL, src_len covers [raw_offset, raw_offset + raw_size).
 *   ensures:    validates section RVA/raw bounds without overflow and checks
 *               kira_pe_section_rss_guard_i8(info, rss_budget_bytes) < 127
 *               (no artificial 4 MiB cap), allocates a 2 MiB-aligned
 *               MADV_HUGEPAGE staging arena via kira_huge_alloc_tier, verifies
 *               kira_huge_truss_buf_valid and 2 MiB alignment, and copies raw
 *               section bytes when src_buf != NULL and raw_size > 0. Returns
 *               KIRA_PE_OK on success or a negative error code with *out_arena
 *               freed/zeroed.
 *   terminates: constant number of validations plus one bounded memcpy.
 *   effects:    allocates mmap staging arena in *out_arena; writes staged bytes.
 */
static int kira_pe_stage_section_hugepage(const kira_pe_info_t *info,
                                          size_t section_idx,
                                          const uint8_t *src_buf,
                                          size_t src_len,
                                          size_t rss_budget_bytes,
                                          kira_huge_buf_t *out_arena) {
    if (out_arena != NULL) {
        memset(out_arena, 0, sizeof(*out_arena));
    }
    if (info == NULL || out_arena == NULL ||
        info->section_count == 0U ||
        info->section_count > KIRA_PE_MAX_SECTIONS ||
        section_idx >= (size_t)info->section_count) {
        return KIRA_PE_ERR_ARGS;
    }
    if (kira_pe_section_rss_guard_i8(info, rss_budget_bytes) >= 127) {
        return KIRA_PE_ERR_TOO_LARGE;
    }

    const kira_pe_section_t *s = &info->sections[section_idx];
    uint32_t span = (s->raw_size > s->virtual_size)
                        ? s->raw_size
                        : s->virtual_size;
    if (span == 0U || s->virtual_address > UINT32_MAX - span ||
        s->raw_offset > UINT32_MAX - s->raw_size) {
        return KIRA_PE_ERR_SECTIONS;
    }
    if (src_buf != NULL && s->raw_size > 0U &&
        !range_ok(src_len, (size_t)s->raw_offset, (size_t)s->raw_size)) {
        return KIRA_PE_ERR_TRUNCATED;
    }

    size_t stage_req = kira_huge_align_up((size_t)span, KIRA_HUGEPAGE_SIZE);
    if (stage_req == 0U ||
        !kira_huge_alloc_tier(stage_req, KIRA_HUGE_TIER_2M, true, out_arena)) {
        return KIRA_PE_ERR_IO;
    }
    if (!kira_huge_truss_buf_valid(out_arena, stage_req) ||
        !kira_huge_truss_is_aligned(out_arena->ptr, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(out_arena);
        return KIRA_PE_ERR_IO;
    }
    if (src_buf != NULL && s->raw_size > 0U) {
        memcpy(out_arena->ptr, src_buf + (size_t)s->raw_offset, (size_t)s->raw_size);
    }
    return KIRA_PE_OK;
}

/* -------------------------------------------------------------------------- */
/* Per-section CRC32 proof records, stream-mapped PE loader & W^X/mseal freeze */
/* -------------------------------------------------------------------------- */

#define KIRA_PE_SEC_PROOF_VERSION 1U

typedef struct {
    char     name[12];
    uint32_t rva_start;
    uint32_t virt_size;
    uint32_t raw_size;
    uint32_t final_prot;
    uint32_t flags;
    uint32_t crc32_pre_seal;
    uint32_t crc32_post_seal;
} kira_pe_section_crc_record_t;

typedef struct {
    uint32_t                     magic;
    uint16_t                     version;
    uint16_t                     section_count;
    uint64_t                     image_base;
    uint32_t                     aligned_image_bytes;
    uint32_t                     page_size;
    uint32_t                     reloc_count;
    uint32_t                     iat_count;
    int8_t                       pressure_score_i8;
    int8_t                       anomaly_score_i8;
    uint8_t                      hugepage_aligned;
    uint8_t                      wx_frozen;
    uint8_t                      iat_sealed_ro;
    uint8_t                      mseal_applied;
    uint8_t                      reserved[2];
    uint32_t                     sealed_region_count;
    uint32_t                     record_crc32;
    uint64_t                     chain_digest;
    kira_pe_section_crc_record_t sections[KIRA_PE_MAX_SECTIONS];
} kira_pe_section_proof_record_t;

/*
 * Contract: kira_pe_crc32_update
 *   requires:   data != NULL when len > 0.
 *   ensures:    updates and returns the IEEE 802.3 CRC-32 (polynomial
 *               0xEDB88320, caller passes ~0U initially and inverts final result)
 *               over data[0 .. len) using a 256-entry byte lookup table.
 *   terminates: bounded by len (O(len), 0 heap allocation, 0 float).
 *   effects:    none (pure).
 */
static uint32_t kira_pe_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    static const uint32_t k_lut[256] = {
        0x00000000U, 0x77073096U, 0xEE0E612CU, 0x990951BAU,
        0x076DC419U, 0x706AF48FU, 0xE963A535U, 0x9E6495A3U,
        0x0EDB8832U, 0x79DCB8A4U, 0xE0D5E91EU, 0x97D2D988U,
        0x09B64C2BU, 0x7EB17CBDU, 0xE7B82D07U, 0x90BF1D91U,
        0x1DB71064U, 0x6AB020F2U, 0xF3B97148U, 0x84BE41DEU,
        0x1ADAD47DU, 0x6DDDE4EBU, 0xF4D4B551U, 0x83D385C7U,
        0x136C9856U, 0x646BA8C0U, 0xFD62F97AU, 0x8A65C9ECU,
        0x14015C4FU, 0x63066CD9U, 0xFA0F3D63U, 0x8D080DF5U,
        0x3B6E20C8U, 0x4C69105EU, 0xD56041E4U, 0xA2677172U,
        0x3C03E4D1U, 0x4B04D447U, 0xD20D85FDU, 0xA50AB56BU,
        0x35B5A8FAU, 0x42B2986CU, 0xDBBBC9D6U, 0xACBCF940U,
        0x32D86CE3U, 0x45DF5C75U, 0xDCD60DCFU, 0xABD13D59U,
        0x26D930ACU, 0x51DE003AU, 0xC8D75180U, 0xBFD06116U,
        0x21B4F4B5U, 0x56B3C423U, 0xCFBA9599U, 0xB8BDA50FU,
        0x2802B89EU, 0x5F058808U, 0xC60CD9B2U, 0xB10BE924U,
        0x2F6F7C87U, 0x58684C11U, 0xC1611DABU, 0xB6662D3DU,
        0x76DC4190U, 0x01DB7106U, 0x98D220BCU, 0xEFD5102AU,
        0x71B18589U, 0x06B6B51FU, 0x9FBFE4A5U, 0xE8B8D433U,
        0x7807C9A2U, 0x0F00F934U, 0x9609A88EU, 0xE10E9818U,
        0x7F6A0DBBU, 0x086D3D2DU, 0x91646C97U, 0xE6635C01U,
        0x6B6B51F4U, 0x1C6C6162U, 0x856530D8U, 0xF262004EU,
        0x6C0695EDU, 0x1B01A57BU, 0x8208F4C1U, 0xF50FC457U,
        0x65B0D9C6U, 0x12B7E950U, 0x8BBEB8EAU, 0xFCB9887CU,
        0x62DD1DDFU, 0x15DA2D49U, 0x8CD37CF3U, 0xFBD44C65U,
        0x4DB26158U, 0x3AB551CEU, 0xA3BC0074U, 0xD4BB30E2U,
        0x4ADFA541U, 0x3DD895D7U, 0xA4D1C46DU, 0xD3D6F4FBU,
        0x4369E96AU, 0x346ED9FCU, 0xAD678846U, 0xDA60B8D0U,
        0x44042D73U, 0x33031DE5U, 0xAA0A4C5FU, 0xDD0D7CC9U,
        0x5005713CU, 0x270241AAU, 0xBE0B1010U, 0xC90C2086U,
        0x5768B525U, 0x206F85B3U, 0xB966D409U, 0xCE61E49FU,
        0x5EDEF90EU, 0x29D9C998U, 0xB0D09822U, 0xC7D7A8B4U,
        0x59B33D17U, 0x2EB40D81U, 0xB7BD5C3BU, 0xC0BA6CADU,
        0xEDB88320U, 0x9ABFB3B6U, 0x03B6E20CU, 0x74B1D29AU,
        0xEAD54739U, 0x9DD277AFU, 0x04DB2615U, 0x73DC1683U,
        0xE3630B12U, 0x94643B84U, 0x0D6D6A3EU, 0x7A6A5AA8U,
        0xE40ECF0BU, 0x9309FF9DU, 0x0A00AE27U, 0x7D079EB1U,
        0xF00F9344U, 0x8708A3D2U, 0x1E01F268U, 0x6906C2FEU,
        0xF762575DU, 0x806567CBU, 0x196C3671U, 0x6E6B06E7U,
        0xFED41B76U, 0x89D32BE0U, 0x10DA7A5AU, 0x67DD4ACCU,
        0xF9B9DF6FU, 0x8EBEEFF9U, 0x17B7BE43U, 0x60B08ED5U,
        0xD6D6A3E8U, 0xA1D1937EU, 0x38D8C2C4U, 0x4FDFF252U,
        0xD1BB67F1U, 0xA6BC5767U, 0x3FB506DDU, 0x48B2364BU,
        0xD80D2BDAU, 0xAF0A1B4CU, 0x36034AF6U, 0x41047A60U,
        0xDF60EFC3U, 0xA867DF55U, 0x316E8EEFU, 0x4669BE79U,
        0xCB61B38CU, 0xBC66831AU, 0x256FD2A0U, 0x5268E236U,
        0xCC0C7795U, 0xBB0B4703U, 0x220216B9U, 0x5505262FU,
        0xC5BA3BBEU, 0xB2BD0B28U, 0x2BB45A92U, 0x5CB36A04U,
        0xC2D7FFA7U, 0xB5D0CF31U, 0x2CD99E8BU, 0x5BDEAE1DU,
        0x9B64C2B0U, 0xEC63F226U, 0x756AA39CU, 0x026D930AU,
        0x9C0906A9U, 0xEB0E363FU, 0x72076785U, 0x05005713U,
        0x95BF4A82U, 0xE2B87A14U, 0x7BB12BAEU, 0x0CB61B38U,
        0x92D28E9BU, 0xE5D5BE0DU, 0x7CDCEFB7U, 0x0BDBDF21U,
        0x86D3D2D4U, 0xF1D4E242U, 0x68DDB3F8U, 0x1FDA836EU,
        0x81BE16CDU, 0xF6B9265BU, 0x6FB077E1U, 0x18B74777U,
        0x88085AE6U, 0xFF0F6A70U, 0x66063BCAU, 0x11010B5CU,
        0x8F659EFFU, 0xF862AE69U, 0x616BFFD3U, 0x166CCF45U,
        0xA00AE278U, 0xD70DD2EEU, 0x4E048354U, 0x3903B3C2U,
        0xA7672661U, 0xD06016F7U, 0x4969474DU, 0x3E6E77DBU,
        0xAED16A4AU, 0xD9D65ADCU, 0x40DF0B66U, 0x37D83BF0U,
        0xA9BCAE53U, 0xDEBB9EC5U, 0x47B2CF7FU, 0x30B5FFE9U,
        0xBDBDF21CU, 0xCABAC28AU, 0x53B39330U, 0x24B4A3A6U,
        0xBAD03605U, 0xCDD70693U, 0x54DE5729U, 0x23D967BFU,
        0xB3667A2EU, 0xC4614AB8U, 0x5D681B02U, 0x2A6F2B94U,
        0xB40BBE37U, 0xC30C8EA1U, 0x5A05DF1BU, 0x2D02EF8DU
    };
    if (data == NULL || len == 0U) {
        return crc;
    }
    for (size_t i = 0U; i < len; i++) {
        crc = k_lut[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8U);
    }
    return crc;
}

/*
 * Contract: kira_pe_section_proof_compute_digests
 *   requires:   rec != NULL && rec->section_count <= KIRA_PE_MAX_SECTIONS &&
 *               out_crc32 != NULL && out_chain != NULL.
 *   ensures:    computes canonical IEEE 802.3 CRC-32 and 64-bit FNV-1a chain
 *               digest over *rec header fields and all active section entries
 *               (excluding record_crc32 and chain_digest).
 *   terminates: bounded by rec->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    writes *out_crc32 and *out_chain; 0 heap, 0 float.
 */
static void kira_pe_section_proof_compute_digests(
    const kira_pe_section_proof_record_t *rec,
    uint32_t *out_crc32,
    uint64_t *out_chain) {
    uint8_t hdr[44];
    memset(hdr, 0, sizeof(hdr));
    wr_u32_le(hdr, 0U, rec->magic);
    wr_u16_le(hdr, 4U, rec->version);
    wr_u16_le(hdr, 6U, rec->section_count);
    wr_u64_le(hdr, 8U, rec->image_base);
    wr_u32_le(hdr, 16U, rec->aligned_image_bytes);
    wr_u32_le(hdr, 20U, rec->page_size);
    wr_u32_le(hdr, 24U, rec->reloc_count);
    wr_u32_le(hdr, 28U, rec->iat_count);
    hdr[32U] = (uint8_t)rec->pressure_score_i8;
    hdr[33U] = (uint8_t)rec->anomaly_score_i8;
    hdr[34U] = rec->hugepage_aligned;
    hdr[35U] = rec->wx_frozen;
    hdr[36U] = rec->iat_sealed_ro;
    hdr[37U] = rec->mseal_applied;
    hdr[38U] = rec->reserved[0];
    hdr[39U] = rec->reserved[1];
    wr_u32_le(hdr, 40U, rec->sealed_region_count);

    uint32_t crc = kira_pe_crc32_update(0xFFFFFFFFU, hdr, sizeof(hdr));
    uint64_t fnv = 14695981039346656037ULL;
    for (size_t i = 0U; i < sizeof(hdr); i++) {
        fnv ^= (uint64_t)hdr[i];
        fnv *= 1099511628211ULL;
    }

    for (uint16_t s = 0U; s < rec->section_count; s++) {
        const kira_pe_section_crc_record_t *e = &rec->sections[s];
        uint8_t ent[40];
        memset(ent, 0, sizeof(ent));
        memcpy(ent, e->name, sizeof(e->name));
        wr_u32_le(ent, 12U, e->rva_start);
        wr_u32_le(ent, 16U, e->virt_size);
        wr_u32_le(ent, 20U, e->raw_size);
        wr_u32_le(ent, 24U, e->final_prot);
        wr_u32_le(ent, 28U, e->flags);
        wr_u32_le(ent, 32U, e->crc32_pre_seal);
        wr_u32_le(ent, 36U, e->crc32_post_seal);

        crc = kira_pe_crc32_update(crc, ent, sizeof(ent));
        for (size_t i = 0U; i < sizeof(ent); i++) {
            fnv ^= (uint64_t)ent[i];
            fnv *= 1099511628211ULL;
        }
    }

    uint32_t final_crc = crc ^ 0xFFFFFFFFU;
    uint8_t crc_bytes[4];
    wr_u32_le(crc_bytes, 0U, final_crc);
    for (size_t i = 0U; i < sizeof(crc_bytes); i++) {
        fnv ^= (uint64_t)crc_bytes[i];
        fnv *= 1099511628211ULL;
    }

    *out_crc32 = final_crc;
    *out_chain = fnv;
}

/*
 * Contract: kira_pe_verify_section_proof_record
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff rec != NULL, header magic/version/W^X/INT8
 *               score bounds hold, non-discardable sealed sections have
 *               matching pre/post CRC-32 values, and both record_crc32 and
 *               chain_digest match recomputed canonical values.
 *   terminates: bounded by rec->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none (pure).
 */
static bool kira_pe_verify_section_proof_record(
    const kira_pe_section_proof_record_t *rec) {
    if (rec == NULL) {
        return false;
    }
    if (rec->magic != KIRA_PE_PROOF_MAGIC ||
        rec->version != KIRA_PE_SEC_PROOF_VERSION ||
        rec->section_count > KIRA_PE_MAX_SECTIONS ||
        rec->sealed_region_count > rec->section_count) {
        return false;
    }
    if (rec->wx_frozen != 1U ||
        rec->reserved[0] != 0U || rec->reserved[1] != 0U ||
        rec->anomaly_score_i8 < 0 || rec->anomaly_score_i8 >= 64 ||
        rec->pressure_score_i8 < 0) {
        return false;
    }
    if (!kira_huge_truss_is_pow2((size_t)rec->page_size) ||
        rec->page_size < 4096U ||
        rec->aligned_image_bytes == 0U) {
        return false;
    }
    for (uint16_t i = 0U; i < rec->section_count; i++) {
        const kira_pe_section_crc_record_t *e = &rec->sections[i];
        if ((e->final_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) ||
            (e->final_prot & PROT_READ) == 0U) {
            return false;
        }
        if ((e->flags & KIRA_PE_REGION_DISCARDABLE) == 0U &&
            e->crc32_pre_seal != e->crc32_post_seal) {
            return false;
        }
    }
    uint32_t exp_crc = 0U;
    uint64_t exp_chain = 0ULL;
    kira_pe_section_proof_compute_digests(rec, &exp_crc, &exp_chain);
    return rec->record_crc32 == exp_crc && rec->chain_digest == exp_chain;
}

/*
 * Contract: kira_pe_section_proof_fold_lsm_digest
 *   requires:   io_crc32 != NULL && io_chain != NULL.
 *   ensures:    folds the 8-byte little-endian lsm_digest into *io_crc32
 *               (IEEE 802.3 CRC-32) and *io_chain (64-bit FNV-1a)
 *               deterministically without altering struct layout.
 *   terminates: constant time (8 bytes).
 *   effects:    updates *io_crc32 and *io_chain; 0 heap, 0 float.
 */
static void kira_pe_section_proof_fold_lsm_digest(uint64_t lsm_digest,
                                                  uint32_t *io_crc32,
                                                  uint64_t *io_chain) {
    uint8_t digest_bytes[8];
    wr_u64_le(digest_bytes, 0U, lsm_digest);
    uint32_t crc = kira_pe_crc32_update(*io_crc32 ^ 0xFFFFFFFFU,
                                        digest_bytes, sizeof(digest_bytes)) ^ 0xFFFFFFFFU;
    uint64_t fnv = *io_chain;
    for (size_t i = 0U; i < sizeof(digest_bytes); i++) {
        fnv ^= (uint64_t)digest_bytes[i];
        fnv *= 1099511628211ULL;
    }
    *io_crc32 = crc;
    *io_chain = fnv;
}

/*
 * Contract: kira_pe_verify_section_proof_record_with_lsm
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff rec satisfies all structural, W^X, INT8 score,
 *               and pre/post CRC-32 checks of kira_pe_verify_section_proof_record
 *               with lsm_digest folded into record_crc32 and chain_digest.
 *   terminates: bounded by rec->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    none (pure).
 */
static bool kira_pe_verify_section_proof_record_with_lsm(
    const kira_pe_section_proof_record_t *rec,
    uint64_t lsm_digest) {
    if (rec == NULL) {
        return false;
    }
    if (rec->magic != KIRA_PE_PROOF_MAGIC ||
        rec->version != KIRA_PE_SEC_PROOF_VERSION ||
        rec->section_count > KIRA_PE_MAX_SECTIONS ||
        rec->sealed_region_count > rec->section_count) {
        return false;
    }
    if (rec->wx_frozen != 1U ||
        rec->reserved[0] != 0U || rec->reserved[1] != 0U ||
        rec->anomaly_score_i8 < 0 || rec->anomaly_score_i8 >= 64 ||
        rec->pressure_score_i8 < 0) {
        return false;
    }
    if (!kira_huge_truss_is_pow2((size_t)rec->page_size) ||
        rec->page_size < 4096U ||
        rec->aligned_image_bytes == 0U) {
        return false;
    }
    for (uint16_t i = 0U; i < rec->section_count; i++) {
        const kira_pe_section_crc_record_t *e = &rec->sections[i];
        if ((e->final_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) ||
            (e->final_prot & PROT_READ) == 0U) {
            return false;
        }
        if ((e->flags & KIRA_PE_REGION_DISCARDABLE) == 0U &&
            e->crc32_pre_seal != e->crc32_post_seal) {
            return false;
        }
    }
    uint32_t exp_crc = 0U;
    uint64_t exp_chain = 0ULL;
    kira_pe_section_proof_compute_digests(rec, &exp_crc, &exp_chain);
    kira_pe_section_proof_fold_lsm_digest(lsm_digest, &exp_crc, &exp_chain);
    return rec->record_crc32 == exp_crc && rec->chain_digest == exp_chain;
}

/*
 * Contract: kira_pe_freeze_post_reloc_wx_mseal
 *   requires:   info != NULL && plan != NULL && image_base_ptr != NULL &&
 *               out_proof != NULL && image_bytes >= plan->image_size.
 *   ensures:    validates INT8 anomaly score (< 64), power-of-2 alignments,
 *               strict W^X and isolated read-only IAT coverage, computes
 *               per-section IEEE 802.3 CRC-32 prior to freeze, invokes
 *               kira_pe_apply_map_plan(plan, image_base_ptr, image_bytes,
 *               apply_mseal) to freeze W^X protections and apply mseal(2),
 *               re-verifies per-section CRC-32 after freeze, and emits a
 *               canonical signed proof record in *out_proof.
 *   terminates: bounded by image_bytes and plan->region_count <= 64.
 *   effects:    updates VMA protections and seals RO/RX/IAT VMAs; writes
 *               *plan and *out_proof; zero heap allocation.
 */
static int kira_pe_freeze_post_reloc_wx_mseal(
    const kira_pe_info_t *info,
    kira_pe_map_plan_t *plan,
    void *image_base_ptr,
    size_t image_bytes,
    uint32_t reloc_count,
    uint32_t iat_count,
    bool apply_mseal,
    kira_pe_section_proof_record_t *out_proof) {
    if (info == NULL || plan == NULL || image_base_ptr == NULL || out_proof == NULL) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out_proof, 0, sizeof(*out_proof));

    if (!pe_truss_plan_valid(plan) ||
        !kira_huge_truss_range_valid(image_base_ptr, image_bytes) ||
        image_bytes < (size_t)plan->image_size ||
        !kira_huge_truss_is_aligned(image_base_ptr, (size_t)plan->page_size)) {
        return KIRA_PE_ERR_ARGS;
    }
    if (info->file_alignment == 0U || info->section_alignment == 0U ||
        !kira_huge_truss_is_pow2((size_t)info->file_alignment) ||
        !kira_huge_truss_is_pow2((size_t)info->section_alignment) ||
        info->section_alignment < info->file_alignment) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    int8_t anomaly = kira_pe_truss_anomaly_score_i8(info);
    if (anomaly < 0 || anomaly >= 64) {
        return KIRA_PE_ERR_WX_VIOLATION;
    }
    int8_t pressure = kira_pe_section_pressure_i8(info);
    if (pressure < 0) {
        pressure = 127;
    }

    size_t aligned_bytes = kira_huge_align_up((size_t)info->size_of_image,
                                              KIRA_HUGEPAGE_SIZE);
    if (aligned_bytes == 0U) {
        return KIRA_PE_ERR_SECTIONS;
    }
    bool hp_aligned = kira_huge_truss_is_aligned(image_base_ptr, KIRA_HUGEPAGE_SIZE);

    size_t iat_rva  = (size_t)plan->iat_rva;
    size_t iat_size = (size_t)plan->iat_size;
    bool has_iat = (iat_rva != 0U && iat_size != 0U);
    if (has_iat && !range_ok(image_bytes, iat_rva, iat_size)) {
        return KIRA_PE_ERR_SECTIONS;
    }
    size_t iat_end = has_iat ? (iat_rva + iat_size) : 0U;
    bool iat_covered = false;

    const uint8_t *base = (const uint8_t *)image_base_ptr;
    for (uint32_t i = 0U; i < plan->region_count; i++) {
        const kira_pe_map_region_t *r = &plan->regions[i];
        if (!range_ok(image_bytes, (size_t)r->rva_start, (size_t)r->virt_size)) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (has_iat && r->virt_size > 0U) {
            size_t reg_start = (size_t)r->rva_start;
            size_t reg_end   = reg_start + (size_t)r->virt_size;
            if (iat_rva < reg_end && iat_end > reg_start) {
                iat_covered = true;
                if ((r->final_prot & (PROT_WRITE | PROT_EXEC)) != 0U) {
                    return KIRA_PE_ERR_WX_VIOLATION;
                }
            }
        }
        size_t crc_len = (r->raw_size > 0U && r->raw_size < r->virt_size)
                             ? (size_t)r->raw_size
                             : (size_t)r->virt_size;
        uint32_t pre_crc = kira_pe_crc32_update(0xFFFFFFFFU,
                                                base + (size_t)r->rva_start,
                                                crc_len) ^ 0xFFFFFFFFU;
        kira_pe_section_crc_record_t *ent = &out_proof->sections[i];
        memcpy(ent->name, r->name, sizeof(ent->name));
        ent->name[sizeof(ent->name) - 1U] = '\0';
        ent->rva_start      = r->rva_start;
        ent->virt_size      = r->virt_size;
        ent->raw_size       = r->raw_size;
        ent->final_prot     = r->final_prot;
        ent->flags          = r->flags;
        ent->crc32_pre_seal = pre_crc;
    }

    if (has_iat && !iat_covered) {
        memset(out_proof, 0, sizeof(*out_proof));
        return KIRA_PE_ERR_SECTIONS;
    }

    int8_t lsm_score = 0;
    uint64_t lsm_digest = 0ULL;
    int lsm_rc = kira_pe_lsm_guard_i8(info, base, image_bytes, &lsm_score, &lsm_digest);
    if (lsm_rc != KIRA_PE_OK) {
        memset(out_proof, 0, sizeof(*out_proof));
        return lsm_rc;
    }

    int rc = kira_pe_apply_map_plan(plan, image_base_ptr, image_bytes, apply_mseal);
    if (rc != KIRA_PE_OK) {
        memset(out_proof, 0, sizeof(*out_proof));
        return rc;
    }

    for (uint32_t i = 0U; i < plan->region_count; i++) {
        const kira_pe_map_region_t *r = &plan->regions[i];
        size_t crc_len = (r->raw_size > 0U && r->raw_size < r->virt_size)
                             ? (size_t)r->raw_size
                             : (size_t)r->virt_size;
        uint32_t post_crc = kira_pe_crc32_update(0xFFFFFFFFU,
                                                 base + (size_t)r->rva_start,
                                                 crc_len) ^ 0xFFFFFFFFU;
        kira_pe_section_crc_record_t *ent = &out_proof->sections[i];
        ent->crc32_post_seal = post_crc;
        if ((r->flags & KIRA_PE_REGION_DISCARDABLE) == 0U &&
            ent->crc32_pre_seal != ent->crc32_post_seal) {
            memset(out_proof, 0, sizeof(*out_proof));
            return KIRA_PE_ERR_IO;
        }
    }

    out_proof->magic               = KIRA_PE_PROOF_MAGIC;
    out_proof->version             = KIRA_PE_SEC_PROOF_VERSION;
    out_proof->section_count       = (uint16_t)plan->region_count;
    out_proof->image_base          = (uint64_t)(uintptr_t)image_base_ptr;
    out_proof->aligned_image_bytes = (uint32_t)((aligned_bytes <= (size_t)UINT32_MAX)
                                                    ? aligned_bytes
                                                    : (size_t)plan->image_size);
    out_proof->page_size           = plan->page_size;
    out_proof->reloc_count         = reloc_count;
    out_proof->iat_count           = iat_count;
    out_proof->pressure_score_i8   = pressure;
    out_proof->anomaly_score_i8    = anomaly;
    out_proof->hugepage_aligned    = hp_aligned ? 1U : 0U;
    out_proof->wx_frozen           = 1U;
    out_proof->iat_sealed_ro       = (!has_iat || iat_covered) ? 1U : 0U;
    out_proof->mseal_applied       = plan->mseal_applied ? 1U : 0U;
    out_proof->sealed_region_count = plan->sealed_region_count;
    kira_pe_section_proof_compute_digests(out_proof,
                                          &out_proof->record_crc32,
                                          &out_proof->chain_digest);
    kira_pe_section_proof_fold_lsm_digest(lsm_digest,
                                          &out_proof->record_crc32,
                                          &out_proof->chain_digest);
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_stream_map_file
 *   requires:   path != NULL && path[0] != '\0' && out_info != NULL &&
 *               out_plan != NULL && out_arena != NULL.
 *   ensures:    opens path safely (O_NOFOLLOW), maps the entire arbitrary-size
 *               PE file read-only with NO 4 MiB cap, validates via
 *               kira_pe_parse, builds a strict W^X plan, allocates a
 *               2 MiB-aligned kira_huge_buf_t arena for the image, streams
 *               headers and section raw bytes into the arena with overflow-safe
 *               bounds checks, and unmaps the source file before returning
 *               KIRA_PE_OK (or negative error with *out_arena freed/zeroed).
 *   terminates: bounded by file size <= SIZE_MAX and section_count <= 64.
 *   effects:    reads filesystem via fd, allocates mmap arena in *out_arena,
 *               writes *out_info and *out_plan.
 */
static int kira_pe_stream_map_file(const char *path,
                                   uint32_t page_size,
                                   kira_pe_info_t *out_info,
                                   kira_pe_map_plan_t *out_plan,
                                   kira_huge_buf_t *out_arena) {
    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (out_plan != NULL) {
        memset(out_plan, 0, sizeof(*out_plan));
    }
    if (out_arena != NULL) {
        memset(out_arena, 0, sizeof(*out_arena));
    }
    if (!pe_is_safe_path(path) || out_info == NULL ||
        out_plan == NULL || out_arena == NULL) {
        return KIRA_PE_ERR_ARGS;
    }

    int fd = kira_pe_open_pinned_ro(path);
    if (fd < 0) {
        return KIRA_PE_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return KIRA_PE_ERR_IO;
    }
    if ((uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        close(fd);
        return KIRA_PE_ERR_TOO_LARGE;
    }
    if (st.st_size == 0) {
        close(fd);
        return KIRA_PE_ERR_TRUNCATED;
    }

    size_t file_len = (size_t)st.st_size;
    void *mapped = mmap(NULL, file_len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        return KIRA_PE_ERR_IO;
    }

#if defined(__linux__) && defined(MADV_SEQUENTIAL)
    (void)madvise(mapped, file_len, MADV_SEQUENTIAL);
#endif
    (void)kira_huge_advise_region(mapped, file_len);

    int rc = kira_pe_parse((const uint8_t *)mapped, file_len, out_info);
    if (rc != KIRA_PE_OK) {
        (void)munmap(mapped, file_len);
        return rc;
    }

    rc = kira_pe_build_map_plan(out_info, page_size, out_plan);
    if (rc != KIRA_PE_OK) {
        (void)munmap(mapped, file_len);
        memset(out_info, 0, sizeof(*out_info));
        return rc;
    }

    size_t arena_req = kira_huge_align_up((size_t)out_info->size_of_image,
                                          KIRA_HUGEPAGE_SIZE);
    if (arena_req == 0U ||
        !kira_huge_alloc_tier(arena_req, KIRA_HUGE_TIER_2M, true, out_arena)) {
        (void)munmap(mapped, file_len);
        memset(out_info, 0, sizeof(*out_info));
        memset(out_plan, 0, sizeof(*out_plan));
        return KIRA_PE_ERR_IO;
    }
    if (!kira_huge_truss_buf_valid(out_arena, arena_req) ||
        !kira_huge_truss_is_aligned(out_arena->ptr, KIRA_HUGEPAGE_SIZE)) {
        (void)munmap(mapped, file_len);
        kira_huge_free(out_arena);
        memset(out_info, 0, sizeof(*out_info));
        memset(out_plan, 0, sizeof(*out_plan));
        return KIRA_PE_ERR_IO;
    }

    size_t arena_cap = (out_arena->mapped_len > 0U) ? out_arena->mapped_len : arena_req;
    if (arena_cap < (size_t)out_info->size_of_image) {
        (void)munmap(mapped, file_len);
        kira_huge_free(out_arena);
        memset(out_info, 0, sizeof(*out_info));
        memset(out_plan, 0, sizeof(*out_plan));
        return KIRA_PE_ERR_IO;
    }
    const uint8_t *src = (const uint8_t *)mapped;
    uint8_t *dst = (uint8_t *)out_arena->ptr;

    if (out_info->size_of_headers > 0U) {
        if (!range_ok(file_len, 0U, (size_t)out_info->size_of_headers) ||
            !range_ok((size_t)out_info->size_of_image, 0U, (size_t)out_info->size_of_headers) ||
            !range_ok(arena_cap, 0U, (size_t)out_info->size_of_headers)) {
            (void)munmap(mapped, file_len);
            kira_huge_free(out_arena);
            memset(out_info, 0, sizeof(*out_info));
            memset(out_plan, 0, sizeof(*out_plan));
            return KIRA_PE_ERR_OPT_HEADER;
        }
        memcpy(dst, src, (size_t)out_info->size_of_headers);
    }

    for (uint32_t i = 0U; i < out_plan->region_count; i++) {
        const kira_pe_map_region_t *r = &out_plan->regions[i];
        if (r->raw_size == 0U) {
            continue;
        }
        size_t copy_len = (r->raw_size < r->virt_size)
                              ? (size_t)r->raw_size
                              : (size_t)r->virt_size;
        if ((size_t)r->rva_start < (size_t)out_info->size_of_headers ||
            !range_ok(file_len, (size_t)r->file_off, copy_len) ||
            !range_ok((size_t)out_info->size_of_image, (size_t)r->rva_start, copy_len) ||
            !range_ok(arena_cap, (size_t)r->rva_start, copy_len)) {
            (void)munmap(mapped, file_len);
            kira_huge_free(out_arena);
            memset(out_info, 0, sizeof(*out_info));
            memset(out_plan, 0, sizeof(*out_plan));
            return KIRA_PE_ERR_SECTIONS;
        }
        memcpy(dst + (size_t)r->rva_start, src + (size_t)r->file_off, copy_len);
    }

    (void)munmap(mapped, file_len);
    return KIRA_PE_OK;
}

/* -------------------------------------------------------------------------- */
/* Staged W^X relocation, delay-load binder, TLS lifecycle & runtime proof    */
/* -------------------------------------------------------------------------- */

typedef enum {
    KIRA_PE_RT_PHASE_PARSED     = 0,
    KIRA_PE_RT_PHASE_RELOCATED  = 1,
    KIRA_PE_RT_PHASE_IAT_FROZEN = 2,
    KIRA_PE_RT_PHASE_TLS_READY  = 3,
    KIRA_PE_RT_PHASE_WX_SEALED  = 4
} kira_pe_rt_phase_t;

#define KIRA_PE_DL_ATTR_RVA          0x0001U
#define KIRA_PE_DL_FLAG_CFG_CHECKED  0x0002U
#define KIRA_PE_DL_FLAG_HAS_UNLOAD   0x0004U
#define KIRA_PE_DL_FLAG_BOUND        0x0008U

#define KIRA_PE_TLS_REASON_DETACH    0U
#define KIRA_PE_TLS_REASON_ATTACH    1U

#define KIRA_PE_RT_MAX_DELAY_SLOTS   64U
#define KIRA_PE_RT_MAX_TLS_MODULES   16U
#define KIRA_PE_RT_MAX_TLS_CALLBACKS 32U

typedef struct {
    char     dll_name[KIRA_PE_DLL_NAME_MAX];
    uint32_t attrs;
    uint32_t flags;
    uint32_t phmod_rva;
    uint32_t iat_rva;
    uint32_t int_rva;
    uint32_t bound_iat_rva;
    uint32_t unload_iat_rva;
    uint32_t thunk_count;
    uint64_t slot_digest;
} kira_pe_delay_slot_record_t;

typedef struct {
    uint32_t module_index;
    uint32_t tls_index;
    uint32_t raw_start_rva;
    uint32_t raw_end_rva;
    uint32_t index_rva;
    uint32_t callback_count;
    uint32_t callback_rvas[KIRA_PE_RT_MAX_TLS_CALLBACKS];
    uint32_t flags;
    uint64_t module_digest;
} kira_pe_tls_slot_record_t;

typedef struct {
    uint32_t module_index;
    uint32_t callback_rva;
    uint32_t reason;
} kira_pe_tls_schedule_entry_t;

typedef struct {
    kira_pe_rt_phase_t phase;
    uint32_t           relocs_applied;
    uint32_t           delay_slot_count;
    uint32_t           tls_module_count;
    int8_t             lsm_guard_score_i8;
    uint8_t            mseal_applied;
    uint8_t            relocs_stripped;
    uint8_t            reserved;
    uint32_t           crc32_digest;
    uint64_t           fnv1a_chain_digest;
} kira_pe_rt_proof_t;

/*
 * Contract: kira_pe_rt_fnv1a64_bytes
 *   requires:   data != NULL when len > 0.
 *   ensures:    updates FNV-1a 64-bit hash over data[0 .. len) with zero float.
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
static uint64_t kira_pe_rt_fnv1a64_bytes(uint64_t h, const uint8_t *data, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: kira_pe_rt_fnv1a64_u64
 *   requires:   true.
 *   ensures:    mixes v in little-endian byte order into FNV-1a 64-bit hash h.
 *   terminates: constant time (8 bytes).
 *   effects:    none (pure).
 */
static uint64_t kira_pe_rt_fnv1a64_u64(uint64_t h, uint64_t v) {
    uint8_t b[8];
    wr_u64_le(b, 0U, v);
    return kira_pe_rt_fnv1a64_bytes(h, b, sizeof(b));
}

/*
 * Contract: kira_pe_rt_fnv1a64_u32
 *   requires:   true.
 *   ensures:    mixes v in little-endian byte order into FNV-1a 64-bit hash h.
 *   terminates: constant time (4 bytes).
 *   effects:    none (pure).
 */
static uint64_t kira_pe_rt_fnv1a64_u32(uint64_t h, uint32_t v) {
    uint8_t b[4];
    wr_u32_le(b, 0U, v);
    return kira_pe_rt_fnv1a64_bytes(h, b, sizeof(b));
}

/*
 * Contract: kira_pe_rt_ranges_overlap
 *   requires:   size_a > 0 && size_b > 0 and neither range wraps uint32_t.
 *   ensures:    returns true iff [a, a + size_a) intersects [b, b + size_b).
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static bool kira_pe_rt_ranges_overlap(uint32_t a, uint32_t size_a,
                                      uint32_t b, uint32_t size_b) {
    if (size_a == 0U || size_b == 0U) {
        return false;
    }
    uint64_t a_end = (uint64_t)a + (uint64_t)size_a;
    uint64_t b_end = (uint64_t)b + (uint64_t)size_b;
    return ((uint64_t)a < b_end) && ((uint64_t)b < a_end);
}

/*
 * Contract: kira_pe_relocate_staged
 *   requires:   plan != NULL && image_buf != NULL && phase != NULL &&
 *               image_bytes >= plan->image_size && plan->image_size > 0 &&
 *               *phase == KIRA_PE_RT_PHASE_PARSED.
 *   ensures:    performs two-pass atomic base relocation during RW-only staging
 *               before mseal(2) freeze. Rejects IMAGE_FILE_RELOCS_STRIPPED
 *               images when actual_base != plan->image_base (succeeding with
 *               0 fixups when loaded at preferred base). Allows RO/RX
 *               final_prot target sections as long as init_prot is RW and
 *               non-executable. Rejects any fixup whose target byte span
 *               overlaps [dir_rva, dir_rva + dir_size). Advances *phase to
 *               KIRA_PE_RT_PHASE_RELOCATED only on KIRA_PE_OK.
 *   terminates: bounded by 2 * (dir_size / 2) entries and plan->region_count.
 *   effects:    on KIRA_PE_OK, updates relocated slots in image_buf, advances
 *               *phase, and writes *out_relocs_applied (if non-NULL).
 */
static int kira_pe_relocate_staged(const kira_pe_map_plan_t *plan,
                                   const kira_pe_info_t *info,
                                   uint8_t *image_buf,
                                   size_t image_bytes,
                                   kira_pe_rt_phase_t *phase,
                                   uint32_t *out_relocs_applied) {
    if (out_relocs_applied != NULL) {
        *out_relocs_applied = 0U;
    }
    if (plan == NULL || image_buf == NULL || phase == NULL ||
        plan->image_size == 0U || image_bytes < (size_t)plan->image_size ||
        plan->region_count > KIRA_PE_MAX_SECTIONS) {
        return KIRA_PE_ERR_ARGS;
    }
    if (*phase != KIRA_PE_RT_PHASE_PARSED) {
        return KIRA_PE_ERR_ARGS;
    }

    uint64_t actual_base = (uint64_t)(uintptr_t)image_buf;
    bool relocs_stripped = (info != NULL) &&
                           ((info->characteristics & KIRA_PE_CHAR_RELOCS_STRIPPED) != 0U);
    if (relocs_stripped) {
        if (actual_base != plan->image_base) {
            return KIRA_PE_ERR_WX_VIOLATION;
        }
        *phase = KIRA_PE_RT_PHASE_RELOCATED;
        return KIRA_PE_OK;
    }
    if (actual_base == plan->image_base) {
        *phase = KIRA_PE_RT_PHASE_RELOCATED;
        return KIRA_PE_OK;
    }

    size_t count = plan->region_count;
    uint32_t dir_rva  = 0U;
    uint32_t dir_size = 0U;

    if (image_bytes >= 64U && rd_u16_le(image_buf, 0U) == KIRA_PE_DOS_MAGIC) {
        uint32_t pe_off = rd_u32_le(image_buf, 0x3CU);
        if (pe_off < 64U ||
            (pe_off & 0x80000000U) != 0U ||
            pe_off > (uint32_t)INT32_MAX - 24U ||
            !range_ok(image_bytes, (size_t)pe_off, 24U) ||
            rd_u32_le(image_buf, (size_t)pe_off) != KIRA_PE_NT_SIGNATURE) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint16_t coff_chars = rd_u16_le(image_buf, (size_t)pe_off + 22U);
        if ((coff_chars & KIRA_PE_CHAR_RELOCS_STRIPPED) != 0U) {
            return KIRA_PE_ERR_WX_VIOLATION;
        }
        uint16_t opt_size = rd_u16_le(image_buf, (size_t)pe_off + 20U);
        size_t opt_off    = (size_t)pe_off + 24U;
        if (opt_size < 2U || !range_ok(image_bytes, opt_off, (size_t)opt_size)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint16_t opt_magic = rd_u16_le(image_buf, opt_off);
        uint32_t num_dirs  = 0U;
        size_t dirs_off    = 0U;
        if (opt_magic == KIRA_PE_MAGIC_PE32) {
            if (opt_size < 96U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            num_dirs = rd_u32_le(image_buf, opt_off + 92U);
            dirs_off = opt_off + 96U;
        } else if (opt_magic == KIRA_PE_MAGIC_PE32_PLUS) {
            if (opt_size < 112U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            num_dirs = rd_u32_le(image_buf, opt_off + 108U);
            dirs_off = opt_off + 112U;
        } else {
            return KIRA_PE_ERR_OPT_MAGIC;
        }
        if (num_dirs <= KIRA_PE_DIR_BASERELOC) {
            *phase = KIRA_PE_RT_PHASE_RELOCATED;
            return KIRA_PE_OK;
        }
        size_t needed_dir_bytes = (size_t)(KIRA_PE_DIR_BASERELOC + 1U) * 8U;
        if ((size_t)opt_size < (dirs_off - opt_off) + needed_dir_bytes) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        dir_rva  = rd_u32_le(image_buf, dirs_off + (size_t)KIRA_PE_DIR_BASERELOC * 8U);
        dir_size = rd_u32_le(image_buf, dirs_off + (size_t)KIRA_PE_DIR_BASERELOC * 8U + 4U);
        if (dir_rva == 0U && dir_size == 0U) {
            *phase = KIRA_PE_RT_PHASE_RELOCATED;
            return KIRA_PE_OK;
        }
        if (dir_rva == 0U || dir_size == 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    } else {
        bool found_reloc = false;
        for (size_t i = 0U; i < count; i++) {
            if (strcmp(plan->regions[i].name, ".reloc") == 0) {
                dir_rva = plan->regions[i].rva_start;
                dir_size = (plan->regions[i].raw_size > 0U &&
                            plan->regions[i].raw_size <= plan->regions[i].virt_size)
                               ? plan->regions[i].raw_size
                               : plan->regions[i].virt_size;
                found_reloc = true;
                break;
            }
        }
        if (!found_reloc || dir_size == 0U) {
            *phase = KIRA_PE_RT_PHASE_RELOCATED;
            return KIRA_PE_OK;
        }
    }

    if (dir_rva > plan->image_size || dir_size > plan->image_size - dir_rva ||
        !range_ok(image_bytes, (size_t)dir_rva, (size_t)dir_size)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t reloc_base = (size_t)dir_rva;
    size_t total      = (size_t)dir_size;
    uint32_t applied  = 0U;

    for (int pass = 0; pass < 2; pass++) {
        size_t pos = 0U;
        while (pos < total) {
            if (total - pos < 8U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            uint32_t page_rva   = rd_u32_le(image_buf, reloc_base + pos + 0U);
            uint32_t block_size = rd_u32_le(image_buf, reloc_base + pos + 4U);
            if (page_rva == 0U && block_size == 0U) {
                break;
            }
            if (block_size < 8U || (block_size & 3U) != 0U ||
                (size_t)block_size > total - pos) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (block_size > 8U) {
                if (page_rva >= plan->image_size || (page_rva & 0xFFFU) != 0U) {
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                size_t entry_count = ((size_t)block_size - 8U) / 2U;
                for (size_t e = 0U; e < entry_count; e++) {
                    uint16_t raw_entry = rd_u16_le(image_buf, reloc_base + pos + 8U + e * 2U);
                    uint16_t rel_type  = (uint16_t)(raw_entry >> 12U);
                    uint32_t rel_off   = (uint32_t)(raw_entry & 0x0FFFU);
                    if (rel_type == 0U) {
                        continue;
                    }
                    uint32_t width      = 0U;
                    uint32_t align_mask = 0U;
                    if (!basereloc_type_spec(rel_type, &width, &align_mask)) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                    if (page_rva > UINT32_MAX - rel_off) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                    uint32_t target_rva = page_rva + rel_off;
                    if ((target_rva & align_mask) != 0U) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                    if (plan->image_size < width ||
                        target_rva > plan->image_size - width ||
                        !range_ok(image_bytes, (size_t)target_rva, (size_t)width)) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }
                    /* Reject self-overlap with the active .reloc directory. */
                    if (kira_pe_rt_ranges_overlap(target_rva, width, dir_rva, dir_size)) {
                        return KIRA_PE_ERR_OPT_HEADER;
                    }

                    if (pass == 0) {
                        bool in_valid_section = false;
                        for (size_t r_idx = 0U; r_idx < count; r_idx++) {
                            const kira_pe_map_region_t *sec = &plan->regions[r_idx];
                            if (target_rva >= sec->rva_start &&
                                sec->virt_size >= width &&
                                (target_rva - sec->rva_start) <= (sec->virt_size - width)) {
                                /* Staging requires RW & non-exec init_prot; final_prot may be RO or RX. */
                                if ((sec->init_prot & (PROT_READ | PROT_WRITE)) !=
                                        (PROT_READ | PROT_WRITE) ||
                                    (sec->init_prot & PROT_EXEC) != 0U) {
                                    return KIRA_PE_ERR_WX_VIOLATION;
                                }
                                in_valid_section = true;
                                break;
                            }
                        }
                        if (!in_valid_section) {
                            return KIRA_PE_ERR_SECTIONS;
                        }
                    }

                    uint64_t new_val = 0ULL;
                    int rc = compute_reloc_fixup(image_buf, (size_t)target_rva,
                                                 rel_type, actual_base,
                                                 plan->image_base, &new_val);
                    if (rc != KIRA_PE_OK) {
                        return rc;
                    }

                    if (pass == 1) {
                        if (rel_type == 10U) {
                            wr_u64_le(image_buf, (size_t)target_rva, new_val);
                        } else if (rel_type == 3U) {
                            wr_u32_le(image_buf, (size_t)target_rva, (uint32_t)new_val);
                        } else {
                            wr_u16_le(image_buf, (size_t)target_rva, (uint16_t)new_val);
                        }
                        if (applied < UINT32_MAX) {
                            applied++;
                        }
                    }
                }
            }
            pos += (size_t)block_size;
        }
    }

    *phase = KIRA_PE_RT_PHASE_RELOCATED;
    if (out_relocs_applied != NULL) {
        *out_relocs_applied = applied;
    }
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_plan_delay_imports
 *   requires:   buf != NULL && info != NULL && out_count != NULL &&
 *               (slot_cap == 0 || out_slots != NULL).
 *   ensures:    parses KIRA_PE_DIR_DELAY_IMPORT descriptors into
 *               kira_pe_delay_slot_record_t records with dlattrRva, CFG posture
 *               flag, unload/bound flags, bounded thunk count, and FNV-1a64
 *               slot_digest.
 *   terminates: bounded by dir_size / 32 (capped by slot_cap) and 2048 thunks.
 *   effects:    writes out_slots[0 .. *out_count - 1] and *out_count.
 */
static int kira_pe_plan_delay_imports(const uint8_t *buf,
                                      size_t len,
                                      const kira_pe_info_t *info,
                                      kira_pe_delay_slot_record_t *out_slots,
                                      size_t slot_cap,
                                      size_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0U;
    }
    if (buf == NULL || info == NULL || out_count == NULL ||
        (slot_cap > 0U && out_slots == NULL)) {
        return KIRA_PE_ERR_ARGS;
    }
    if (info->num_data_dirs <= KIRA_PE_DIR_DELAY_IMPORT) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t desc_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &desc_off) ||
        !range_ok(len, desc_off, 32U)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U && (dir_size < 32U || !range_ok(len, desc_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t thunk_sz = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 8U : 4U;
    size_t max_descs = (dir_size != 0U)
                           ? ((size_t)dir_size / 32U)
                           : ((len - desc_off) / 32U);
    bool cfg_enabled = (info->dll_characteristics & KIRA_PE_DLLCHAR_GUARD_CF) != 0U ||
                       info->has_load_config;
    size_t emitted = 0U;

    for (size_t i = 0U; i < max_descs; i++) {
        size_t step = i * 32U;
        if (!range_ok(len, desc_off, step + 32U)) {
            return KIRA_PE_ERR_TRUNCATED;
        }
        size_t cur = desc_off + step;
        uint32_t attrs          = rd_u32_le(buf, cur + 0U);
        uint32_t name_val       = rd_u32_le(buf, cur + 4U);
        uint32_t phmod_val      = rd_u32_le(buf, cur + 8U);
        uint32_t piat_val       = rd_u32_le(buf, cur + 12U);
        uint32_t pint_val       = rd_u32_le(buf, cur + 16U);
        uint32_t pbound_val     = rd_u32_le(buf, cur + 20U);
        uint32_t punload_val    = rd_u32_le(buf, cur + 24U);
        uint32_t dw_timestamp   = rd_u32_le(buf, cur + 28U);
        if (attrs == 0U && name_val == 0U) {
            if (phmod_val != 0U || piat_val != 0U || pint_val != 0U ||
                pbound_val != 0U || punload_val != 0U || dw_timestamp != 0U) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            break;
        }
        if ((attrs & ~1U) != 0U || name_val == 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (info->format == KIRA_PE_FMT_PE32_PLUS && (attrs & 1U) == 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (emitted >= slot_cap || emitted >= KIRA_PE_RT_MAX_DELAY_SLOTS) {
            return KIRA_PE_ERR_TOO_LARGE;
        }

        uint32_t name_rva = 0U, phmod_rva = 0U, iat_rva = 0U;
        uint32_t int_rva = 0U, bound_rva = 0U, unload_rva = 0U;
        if (!delay_addr_to_rva(name_val, attrs, info->image_base, &name_rva)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t name_off = 0U;
        if (!kira_pe_rva_to_offset(info, name_rva, &name_off) || name_off >= len) {
            return KIRA_PE_ERR_OPT_HEADER;
        }

        kira_pe_delay_slot_record_t *rec = &out_slots[emitted];
        memset(rec, 0, sizeof(*rec));
        if (!read_cstr_safe(buf, len, name_off, rec->dll_name, sizeof(rec->dll_name))) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        rec->attrs = attrs;
        if ((attrs & 1U) != 0U) {
            rec->flags |= KIRA_PE_DL_ATTR_RVA;
        }
        if (phmod_val != 0U) {
            if (!delay_addr_to_rva(phmod_val, attrs, info->image_base, &phmod_rva) ||
                !validate_delay_slot_section(info, phmod_rva, (uint32_t)thunk_sz, true)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            rec->phmod_rva = phmod_rva;
        }
        if (piat_val != 0U) {
            if (!delay_addr_to_rva(piat_val, attrs, info->image_base, &iat_rva) ||
                !validate_delay_slot_section(info, iat_rva, (uint32_t)thunk_sz, false)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            rec->iat_rva = iat_rva;
            if (cfg_enabled) {
                rec->flags |= KIRA_PE_DL_FLAG_CFG_CHECKED;
            }
        }
        if (pint_val != 0U) {
            if (!delay_addr_to_rva(pint_val, attrs, info->image_base, &int_rva)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            int rc = validate_import_thunk_table(buf, len, info, int_rva, thunk_sz);
            if (rc != KIRA_PE_OK) {
                return rc;
            }
            rec->int_rva = int_rva;
            size_t int_off = 0U;
            if (kira_pe_rva_to_offset(info, int_rva, &int_off)) {
                for (size_t t = 0U; t < 2048U; t++) {
                    size_t rel = t * thunk_sz;
                    if (!range_ok(len - int_off, rel, thunk_sz)) {
                        break;
                    }
                    uint64_t val = (thunk_sz == 8U)
                                       ? rd_u64_le(buf, int_off + rel)
                                       : (uint64_t)rd_u32_le(buf, int_off + rel);
                    if (val == 0ULL) {
                        break;
                    }
                    rec->thunk_count++;
                }
            }
        }
        if (pbound_val != 0U) {
            if (!delay_addr_to_rva(pbound_val, attrs, info->image_base, &bound_rva)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            rec->bound_iat_rva = bound_rva;
            rec->flags |= KIRA_PE_DL_FLAG_BOUND;
        }
        if (punload_val != 0U) {
            if (!delay_addr_to_rva(punload_val, attrs, info->image_base, &unload_rva)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            rec->unload_iat_rva = unload_rva;
            rec->flags |= KIRA_PE_DL_FLAG_HAS_UNLOAD;
        }

        uint64_t h = 14695981039346656037ULL;
        h = kira_pe_rt_fnv1a64_bytes(h, (const uint8_t *)rec->dll_name, strlen(rec->dll_name));
        h = kira_pe_rt_fnv1a64_u32(h, rec->attrs);
        h = kira_pe_rt_fnv1a64_u32(h, rec->flags);
        h = kira_pe_rt_fnv1a64_u32(h, rec->phmod_rva);
        h = kira_pe_rt_fnv1a64_u32(h, rec->iat_rva);
        h = kira_pe_rt_fnv1a64_u32(h, rec->int_rva);
        h = kira_pe_rt_fnv1a64_u32(h, rec->bound_iat_rva);
        h = kira_pe_rt_fnv1a64_u32(h, rec->unload_iat_rva);
        h = kira_pe_rt_fnv1a64_u32(h, rec->thunk_count);
        rec->slot_digest = h;
        emitted++;
    }

    *out_count = emitted;
    return KIRA_PE_OK;
}

/* -------------------------------------------------------------------------- */
/* Non-recursive forwarder-chain resolution & delay-load bound verification   */
/* -------------------------------------------------------------------------- */

#define KIRA_PE_FWD_MAX_HOPS         16U
#define KIRA_PE_FWD_VISITED_MAX_BYTES 384U

#define KIRA_PE_DL_BOUND_OK          0x0001U
#define KIRA_PE_DL_BOUND_STALE       0x0002U
#define KIRA_PE_DL_BOUND_CFG_OK      0x0004U
#define KIRA_PE_DL_BOUND_CFG_FAIL    0x0008U

typedef struct kira_pe_fwd_module {
    const char           *name;
    const uint8_t        *buf;
    size_t                len;
    const kira_pe_info_t *pe_info;
} kira_pe_fwd_module_t;

typedef struct kira_pe_fwd_visited_entry {
    uint64_t dll_hash;
    uint64_t sym_hash;
    uint32_t ordinal;
    uint8_t  by_ordinal;
    uint8_t  pad[3];
} kira_pe_fwd_visited_entry_t;

_Static_assert(sizeof(kira_pe_fwd_visited_entry_t) * KIRA_PE_FWD_MAX_HOPS <= KIRA_PE_FWD_VISITED_MAX_BYTES,
               "forwarder visited tuple set must stay <= 384 bytes");

typedef struct kira_pe_fwd_chain_res {
    uint32_t             final_rva;
    uint32_t             final_ordinal;
    uint32_t             final_module_index;
    uint32_t             hops;
    uint8_t              resolved;
    uint8_t              cycle_detected;
    uint8_t              hop_limit_exceeded;
    uint8_t              reserved;
    uint64_t             chain_digest;
} kira_pe_fwd_chain_res_t;

typedef struct kira_pe_delay_bound_res {
    uint32_t status_flags;
    uint32_t stale_count;
    uint32_t checked_count;
    uint32_t cfg_verified_count;
    uint64_t proof_digest;
} kira_pe_delay_bound_res_t;

/*
 * Contract: kira_pe_fwd_hash_ascii_lower
 *   requires:   s != NULL (NUL-terminated).
 *   ensures:    returns case-insensitive FNV-1a64 hash of s.
 *   terminates: bounded by strlen(s).
 *   effects:    none (pure).
 */
static uint64_t kira_pe_fwd_hash_ascii_lower(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        h ^= (uint64_t)(unsigned char)ascii_lower(s[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: kira_pe_fwd_dll_match
 *   requires:   mod_name != NULL && target_dll != NULL.
 *   ensures:    returns true iff mod_name matches target_dll case-insensitively,
 *               allowing an optional ".dll" suffix on either side.
 *   terminates: bounded by strlen(mod_name) + strlen(target_dll).
 *   effects:    none (pure).
 */
static bool kira_pe_fwd_dll_match(const char *mod_name, const char *target_dll) {
    size_t ml = strlen(mod_name);
    size_t tl = strlen(target_dll);
    if (ml >= 4U && ascii_ieq(mod_name + (ml - 4U), ".dll")) {
        ml -= 4U;
    }
    if (tl >= 4U && ascii_ieq(target_dll + (tl - 4U), ".dll")) {
        tl -= 4U;
    }
    if (ml != tl || ml == 0U) {
        return false;
    }
    for (size_t i = 0U; i < ml; i++) {
        if (ascii_lower(mod_name[i]) != ascii_lower(target_dll[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_pe_fwd_find_module
 *   requires:   modules != NULL && target_dll != NULL.
 *   ensures:    returns index in [0, module_count) when a valid matching module
 *               is found, or module_count on miss.
 *   terminates: bounded by module_count.
 *   effects:    none (pure).
 */
static size_t kira_pe_fwd_find_module(const kira_pe_fwd_module_t *modules,
                                      size_t module_count,
                                      const char *target_dll) {
    for (size_t i = 0U; i < module_count; i++) {
        if (modules[i].name != NULL &&
            modules[i].buf != NULL &&
            modules[i].pe_info != NULL &&
            kira_pe_fwd_dll_match(modules[i].name, target_dll)) {
            return i;
        }
    }
    return module_count;
}

/*
 * Contract: kira_pe_resolve_forwarder_chain
 *   requires:   modules != NULL && module_count > 0 && out != NULL,
 *               start_idx < module_count, and if !by_ordinal then
 *               start_name != NULL && start_name[0] != '\0'.
 *   ensures:    iteratively resolves forwarded exports across loaded PE modules
 *               with zero recursion and zero heap allocation; caps depth at
 *               KIRA_PE_FWD_MAX_HOPS (16), detects cycles via a stack visited
 *               tuple set (<= 384 bytes) returning KIRA_PE_ERR_OPT_HEADER, and
 *               computes a chained FNV-1a64 proof hash in out->chain_digest.
 *   terminates: at most KIRA_PE_FWD_MAX_HOPS iterations.
 *   effects:    writes *out only; zero heap allocation, zero floating-point.
 */
static int kira_pe_resolve_forwarder_chain(const kira_pe_fwd_module_t *modules,
                                           size_t module_count,
                                           size_t start_idx,
                                           const char *start_name,
                                           bool by_ordinal,
                                           uint16_t start_ordinal,
                                           kira_pe_fwd_chain_res_t *out) {
    if (modules == NULL || module_count == 0U || start_idx >= module_count || out == NULL) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (!by_ordinal && (start_name == NULL || start_name[0] == '\0')) {
        return KIRA_PE_ERR_ARGS;
    }
    if (modules[start_idx].name == NULL ||
        modules[start_idx].buf == NULL ||
        modules[start_idx].pe_info == NULL) {
        return KIRA_PE_ERR_ARGS;
    }

    kira_pe_fwd_visited_entry_t visited[KIRA_PE_FWD_MAX_HOPS];
    size_t visited_count = 0U;
    size_t cur_idx = start_idx;
    bool cur_by_ord = by_ordinal;
    uint16_t cur_ord = start_ordinal;
    char cur_sym[KIRA_PE_FWD_SYM_MAX];
    cur_sym[0] = '\0';

    if (!by_ordinal) {
        size_t slen = strlen(start_name);
        if (slen >= sizeof(cur_sym)) {
            return KIRA_PE_ERR_ARGS;
        }
        memcpy(cur_sym, start_name, slen + 1U);
    }

    uint64_t chain_h = 14695981039346656037ULL;

    for (uint32_t hop = 0U; hop < KIRA_PE_FWD_MAX_HOPS; hop++) {
        const kira_pe_fwd_module_t *mod = &modules[cur_idx];
        uint64_t dll_h = kira_pe_fwd_hash_ascii_lower(mod->name);
        uint64_t sym_h = cur_by_ord ? 0ULL : kira_pe_fwd_hash_ascii_lower(cur_sym);
        uint32_t ord_key = cur_by_ord ? (uint32_t)cur_ord : 0U;

        for (size_t v = 0U; v < visited_count; v++) {
            if (visited[v].dll_hash == dll_h &&
                visited[v].by_ordinal == (uint8_t)(cur_by_ord ? 1U : 0U) &&
                visited[v].ordinal == ord_key &&
                visited[v].sym_hash == sym_h) {
                out->cycle_detected = 1U;
                out->hops = hop;
                out->chain_digest = chain_h;
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }

        visited[visited_count].dll_hash = dll_h;
        visited[visited_count].sym_hash = sym_h;
        visited[visited_count].ordinal = ord_key;
        visited[visited_count].by_ordinal = (uint8_t)(cur_by_ord ? 1U : 0U);
        visited[visited_count].pad[0] = 0U;
        visited[visited_count].pad[1] = 0U;
        visited[visited_count].pad[2] = 0U;
        visited_count++;

        chain_h = kira_pe_rt_fnv1a64_u64(chain_h, dll_h);
        chain_h = kira_pe_rt_fnv1a64_u64(chain_h, sym_h);
        chain_h = kira_pe_rt_fnv1a64_u32(chain_h, ord_key);
        chain_h = kira_pe_rt_fnv1a64_u32(chain_h, hop);

        kira_pe_export_res_t eres;
        int rc = kira_pe_resolve_export(mod->buf, mod->len, mod->pe_info,
                                        cur_by_ord ? NULL : cur_sym,
                                        cur_by_ord, cur_ord, &eres);
        if (rc != KIRA_PE_OK) {
            out->hops = hop;
            out->chain_digest = chain_h;
            return rc;
        }

        if (!eres.is_forwarded) {
            chain_h = kira_pe_rt_fnv1a64_u32(chain_h, eres.rva);
            chain_h = kira_pe_rt_fnv1a64_u32(chain_h, eres.ordinal);
            out->final_rva = eres.rva;
            out->final_ordinal = eres.ordinal;
            out->final_module_index = (uint32_t)cur_idx;
            out->hops = hop;
            out->resolved = 1U;
            out->chain_digest = chain_h;
            return KIRA_PE_OK;
        }

        size_t next_idx = kira_pe_fwd_find_module(modules, module_count, eres.forward_dll);
        if (next_idx >= module_count) {
            out->hops = hop + 1U;
            out->chain_digest = chain_h;
            return KIRA_PE_ERR_OPT_HEADER;
        }

        cur_idx = next_idx;
        if (eres.forward_is_ordinal) {
            if (eres.forward_ordinal == 0U || eres.forward_ordinal > 65535U) {
                out->hops = hop + 1U;
                out->chain_digest = chain_h;
                return KIRA_PE_ERR_OPT_HEADER;
            }
            cur_by_ord = true;
            cur_ord = (uint16_t)eres.forward_ordinal;
            cur_sym[0] = '\0';
        } else {
            size_t flen = strlen(eres.forward_sym);
            if (flen == 0U || flen >= sizeof(cur_sym)) {
                out->hops = hop + 1U;
                out->chain_digest = chain_h;
                return KIRA_PE_ERR_OPT_HEADER;
            }
            cur_by_ord = false;
            cur_ord = 0U;
            memcpy(cur_sym, eres.forward_sym, flen + 1U);
        }
    }

    out->hop_limit_exceeded = 1U;
    out->hops = KIRA_PE_FWD_MAX_HOPS;
    out->chain_digest = chain_h;
    return KIRA_PE_ERR_OPT_HEADER;
}

/*
 * Contract: kira_pe_verify_delay_bound_chain
 *   requires:   buf != NULL && info != NULL && out != NULL
 *               (and modules != NULL when module_count > 0).
 *   ensures:    walks KIRA_PE_DIR_DELAY_IMPORT descriptors, validates
 *               dwTimeStamp freshness against matching bound target modules,
 *               and when GUARD_CF is set verifies every non-zero bound target
 *               slot in each descriptor's delay-IAT via kira_pe_verify_cfg_target
 *               prior to W^X/mseal sealing, emitting a chained FNV-1a64
 *               proof_digest. Returns KIRA_PE_OK when no CFG or freshness
 *               violation occurs (including when no delay-import directory is
 *               present). Fails closed with KIRA_PE_DL_BOUND_CFG_FAIL on
 *               missing image backing when CFG is required, invalid/out-of-range
 *               slot values (<= image_base or delta > UINT32_MAX), invalid CFG
 *               targets, unterminated delay-IAT tables, or when a delay-import
 *               directory is present with cfg_required and cfg_verified_count == 0.
 *   terminates: bounded by max_descs * max_slots where
 *               max_descs <= KIRA_PE_RT_MAX_DELAY_SLOTS and
 *               max_slots <= (len - iat_off) / thunk_sz.
 *   effects:    writes *out only; zero heap allocation, zero floating-point.
 */
static int kira_pe_verify_delay_bound_chain(const uint8_t *buf,
                                            size_t len,
                                            const kira_pe_info_t *info,
                                            const kira_pe_fwd_module_t *modules,
                                            size_t module_count,
                                            const void *image_base_ptr,
                                            size_t image_bytes,
                                            bool require_fresh_timestamp,
                                            kira_pe_delay_bound_res_t *out) {
    if (buf == NULL || info == NULL || out == NULL ||
        (module_count > 0U && modules == NULL)) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    uint64_t h = 14695981039346656037ULL;

    if (info->num_data_dirs <= KIRA_PE_DIR_DELAY_IMPORT) {
        out->status_flags = KIRA_PE_DL_BOUND_OK;
        out->proof_digest = h;
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_DELAY_IMPORT].size;
    if (dir_rva == 0U && dir_size == 0U) {
        out->status_flags = KIRA_PE_DL_BOUND_OK;
        out->proof_digest = h;
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t desc_off = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &desc_off) ||
        !range_ok(len, desc_off, 32U)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U && (dir_size < 32U || !range_ok(len, desc_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t max_descs = (dir_size != 0U)
                           ? ((size_t)dir_size / 32U)
                           : ((len - desc_off) / 32U);
    if (max_descs > KIRA_PE_RT_MAX_DELAY_SLOTS) {
        max_descs = KIRA_PE_RT_MAX_DELAY_SLOTS;
    }

    bool any_stale = false;
    bool cfg_required = (info->dll_characteristics & KIRA_PE_DLLCHAR_GUARD_CF) != 0U;

    for (size_t i = 0U; i < max_descs; i++) {
        size_t step = i * 32U;
        if (!range_ok(len, desc_off, step + 32U)) {
            out->proof_digest = h;
            return KIRA_PE_ERR_TRUNCATED;
        }
        size_t cur = desc_off + step;
        uint32_t attrs        = rd_u32_le(buf, cur + 0U);
        uint32_t name_val     = rd_u32_le(buf, cur + 4U);
        uint32_t piat_val     = rd_u32_le(buf, cur + 12U);
        uint32_t pbound_val   = rd_u32_le(buf, cur + 20U);
        uint32_t dw_timestamp = rd_u32_le(buf, cur + 28U);

        if (attrs == 0U && name_val == 0U) {
            break;
        }
        if ((attrs & ~1U) != 0U || name_val == 0U) {
            out->proof_digest = h;
            return KIRA_PE_ERR_OPT_HEADER;
        }

        uint32_t name_rva = 0U;
        size_t name_off = 0U;
        char dll_name[KIRA_PE_DLL_NAME_MAX];
        if (!delay_addr_to_rva(name_val, attrs, info->image_base, &name_rva) ||
            !kira_pe_rva_to_offset(info, name_rva, &name_off) ||
            !read_cstr_safe(buf, len, name_off, dll_name, sizeof(dll_name))) {
            out->proof_digest = h;
            return KIRA_PE_ERR_OPT_HEADER;
        }

        out->checked_count++;
        h = kira_pe_rt_fnv1a64_bytes(h, (const uint8_t *)dll_name, strlen(dll_name));
        h = kira_pe_rt_fnv1a64_u32(h, dw_timestamp);

        if (pbound_val != 0U && module_count > 0U) {
            size_t midx = kira_pe_fwd_find_module(modules, module_count, dll_name);
            if (midx < module_count && modules[midx].pe_info != NULL) {
                if (dw_timestamp != 0U && modules[midx].pe_info->timestamp != dw_timestamp) {
                    any_stale = true;
                    out->stale_count++;
                }
            }
        }

        if (piat_val != 0U && cfg_required) {
            if (image_base_ptr == NULL || image_bytes == 0U) {
                out->status_flags |= KIRA_PE_DL_BOUND_CFG_FAIL;
                out->proof_digest = h;
                return KIRA_PE_ERR_OPT_HEADER;
            }
            uint32_t iat_rva = 0U;
            if (!delay_addr_to_rva(piat_val, attrs, info->image_base, &iat_rva)) {
                out->status_flags |= KIRA_PE_DL_BOUND_CFG_FAIL;
                out->proof_digest = h;
                return KIRA_PE_ERR_OPT_HEADER;
            }
            size_t thunk_sz = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 8U : 4U;
            size_t iat_off = 0U;
            if (!kira_pe_rva_to_offset(info, iat_rva, &iat_off) ||
                !range_ok(len, iat_off, thunk_sz)) {
                out->status_flags |= KIRA_PE_DL_BOUND_CFG_FAIL;
                out->proof_digest = h;
                return KIRA_PE_ERR_OPT_HEADER;
            }
            size_t max_slots = (len - iat_off) / thunk_sz;
            bool iat_terminated = false;
            for (size_t s = 0U; s < max_slots; s++) {
                size_t slot_step = s * thunk_sz;
                uint64_t slot_end_rva = (uint64_t)iat_rva + (uint64_t)slot_step + (uint64_t)thunk_sz;
                if (slot_end_rva > 0xFFFFFFFFULL ||
                    (info->size_of_image > 0U && slot_end_rva > (uint64_t)info->size_of_image)) {
                    out->status_flags |= KIRA_PE_DL_BOUND_CFG_FAIL;
                    out->proof_digest = h;
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                size_t slot_off = iat_off + slot_step;
                uint64_t slot_val = (thunk_sz == 8U)
                                        ? rd_u64_le(buf, slot_off)
                                        : (uint64_t)rd_u32_le(buf, slot_off);
                if (slot_val == 0ULL) {
                    iat_terminated = true;
                    break;
                }
                if (slot_val <= info->image_base) {
                    out->status_flags |= KIRA_PE_DL_BOUND_CFG_FAIL;
                    out->proof_digest = h;
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                uint64_t target_delta = slot_val - info->image_base;
                h = kira_pe_rt_fnv1a64_u64(h, target_delta);
                if (target_delta > 0xFFFFFFFFULL ||
                    !kira_pe_verify_cfg_target(info, image_base_ptr, image_bytes,
                                               (uint32_t)target_delta)) {
                    out->status_flags |= KIRA_PE_DL_BOUND_CFG_FAIL;
                    out->proof_digest = h;
                    return KIRA_PE_ERR_OPT_HEADER;
                }
                out->cfg_verified_count++;
            }
            if (!iat_terminated) {
                out->status_flags |= KIRA_PE_DL_BOUND_CFG_FAIL;
                out->proof_digest = h;
                return KIRA_PE_ERR_TRUNCATED;
            }
        }
    }

    if (cfg_required && out->cfg_verified_count == 0U) {
        out->status_flags |= KIRA_PE_DL_BOUND_CFG_FAIL;
        out->proof_digest = h;
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (any_stale) {
        out->status_flags |= KIRA_PE_DL_BOUND_STALE;
        if (require_fresh_timestamp) {
            out->proof_digest = h;
            return KIRA_PE_ERR_OPT_HEADER;
        }
    } else {
        out->status_flags |= KIRA_PE_DL_BOUND_OK;
    }
    out->status_flags |= KIRA_PE_DL_BOUND_CFG_OK;
    out->proof_digest = h;
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_plan_tls_lifecycle
 *   requires:   buf != NULL && info != NULL && out_rec != NULL.
 *   ensures:    parses KIRA_PE_DIR_TLS descriptor, records TLS index and raw
 *               bounds, verifies every non-null callback RVA post-relocation
 *               via kira_pe_verify_cfg_target, and computes module_digest.
 *   terminates: bounded by KIRA_PE_RT_MAX_TLS_CALLBACKS.
 *   effects:    writes *out_rec.
 */
static int kira_pe_plan_tls_lifecycle(const uint8_t *buf,
                                      size_t len,
                                      const kira_pe_info_t *info,
                                      uint64_t actual_base,
                                      uint32_t module_index,
                                      uint32_t tls_index,
                                      kira_pe_tls_slot_record_t *out_rec) {
    if (buf == NULL || info == NULL || out_rec == NULL) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out_rec, 0, sizeof(*out_rec));
    out_rec->module_index = module_index;
    out_rec->tls_index    = tls_index;

    if (info->num_data_dirs <= KIRA_PE_DIR_TLS) {
        return KIRA_PE_OK;
    }
    uint32_t dir_rva  = info->data_dirs[KIRA_PE_DIR_TLS].rva;
    uint32_t dir_size = info->data_dirs[KIRA_PE_DIR_TLS].size;
    if (dir_rva == 0U && dir_size == 0U) {
        return KIRA_PE_OK;
    }
    if (dir_rva == 0U || info->size_of_image == 0U) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t expected_sz = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 40U : 24U;
    size_t ptr_sz      = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 8U : 4U;
    size_t tls_off     = 0U;
    if (!kira_pe_rva_to_offset(info, dir_rva, &tls_off) ||
        !range_ok(len, tls_off, expected_sz)) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    uint64_t start_va = 0ULL, end_va = 0ULL, index_va = 0ULL, cb_va = 0ULL;
    if (info->format == KIRA_PE_FMT_PE32_PLUS) {
        start_va = rd_u64_le(buf, tls_off + 0U);
        end_va   = rd_u64_le(buf, tls_off + 8U);
        index_va = rd_u64_le(buf, tls_off + 16U);
        cb_va    = rd_u64_le(buf, tls_off + 24U);
    } else {
        start_va = (uint64_t)rd_u32_le(buf, tls_off + 0U);
        end_va   = (uint64_t)rd_u32_le(buf, tls_off + 4U);
        index_va = (uint64_t)rd_u32_le(buf, tls_off + 8U);
        cb_va    = (uint64_t)rd_u32_le(buf, tls_off + 12U);
    }

    uint64_t base_ref = (actual_base != 0ULL) ? actual_base : info->image_base;
    if (start_va != 0ULL && end_va >= start_va) {
        uint64_t b = (start_va >= base_ref) ? base_ref : info->image_base;
        if (start_va >= b && end_va - b <= (uint64_t)info->size_of_image) {
            out_rec->raw_start_rva = (uint32_t)(start_va - b);
            out_rec->raw_end_rva   = (uint32_t)(end_va - b);
        }
    }
    if (index_va != 0ULL) {
        uint64_t b = (index_va >= base_ref) ? base_ref : info->image_base;
        if (index_va >= b && index_va - b <= (uint64_t)info->size_of_image) {
            out_rec->index_rva = (uint32_t)(index_va - b);
        }
    }

    if (cb_va != 0ULL) {
        uint64_t b = (cb_va >= base_ref) ? base_ref : info->image_base;
        if (cb_va < b || cb_va - b >= (uint64_t)info->size_of_image) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint32_t cb_array_rva = (uint32_t)(cb_va - b);
        size_t cb_off = 0U;
        if (!kira_pe_rva_to_offset(info, cb_array_rva, &cb_off) ||
            !range_ok(len, cb_off, ptr_sz)) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        for (size_t i = 0U; i < KIRA_PE_RT_MAX_TLS_CALLBACKS; i++) {
            size_t rel = i * ptr_sz;
            if (!range_ok(len - cb_off, rel, ptr_sz)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            uint64_t fn_va = (ptr_sz == 8U)
                                 ? rd_u64_le(buf, cb_off + rel)
                                 : (uint64_t)rd_u32_le(buf, cb_off + rel);
            if (fn_va == 0ULL) {
                break;
            }
            uint64_t fb = (fn_va >= base_ref) ? base_ref : info->image_base;
            if (fn_va < fb || fn_va - fb >= (uint64_t)info->size_of_image) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            uint32_t fn_rva = (uint32_t)(fn_va - fb);
            if (!kira_pe_verify_cfg_target(info, buf, len, fn_rva)) {
                return KIRA_PE_ERR_WX_VIOLATION;
            }
            out_rec->callback_rvas[out_rec->callback_count++] = fn_rva;
        }
    }

    uint64_t h = 14695981039346656037ULL;
    h = kira_pe_rt_fnv1a64_u32(h, out_rec->module_index);
    h = kira_pe_rt_fnv1a64_u32(h, out_rec->tls_index);
    h = kira_pe_rt_fnv1a64_u32(h, out_rec->raw_start_rva);
    h = kira_pe_rt_fnv1a64_u32(h, out_rec->raw_end_rva);
    h = kira_pe_rt_fnv1a64_u32(h, out_rec->index_rva);
    h = kira_pe_rt_fnv1a64_u32(h, out_rec->callback_count);
    for (uint32_t i = 0U; i < out_rec->callback_count; i++) {
        h = kira_pe_rt_fnv1a64_u32(h, out_rec->callback_rvas[i]);
    }
    out_rec->module_digest = h;
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_tls_schedule_order
 *   requires:   out_count != NULL && (module_count == 0 || modules != NULL) &&
 *               (sched_cap == 0 || out_sched != NULL) &&
 *               reason in {KIRA_PE_TLS_REASON_ATTACH, KIRA_PE_TLS_REASON_DETACH}.
 *   ensures:    emits forward InLoadOrder callback schedule for ATTACH and
 *               strictly reverse callback schedule for DETACH.
 *   terminates: bounded by module_count * KIRA_PE_RT_MAX_TLS_CALLBACKS.
 *   effects:    writes out_sched[0 .. *out_count - 1] and *out_count.
 */
static int kira_pe_tls_schedule_order(const kira_pe_tls_slot_record_t *modules,
                                      size_t module_count,
                                      uint32_t reason,
                                      kira_pe_tls_schedule_entry_t *out_sched,
                                      size_t sched_cap,
                                      size_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0U;
    }
    if (out_count == NULL || (module_count > 0U && modules == NULL) ||
        (sched_cap > 0U && out_sched == NULL)) {
        return KIRA_PE_ERR_ARGS;
    }
    if (reason != KIRA_PE_TLS_REASON_ATTACH && reason != KIRA_PE_TLS_REASON_DETACH) {
        return KIRA_PE_ERR_ARGS;
    }

    size_t n = 0U;
    if (reason == KIRA_PE_TLS_REASON_ATTACH) {
        for (size_t m = 0U; m < module_count; m++) {
            uint32_t cnt = modules[m].callback_count;
            if (cnt > KIRA_PE_RT_MAX_TLS_CALLBACKS) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            for (uint32_t c = 0U; c < cnt; c++) {
                if (n >= sched_cap) {
                    return KIRA_PE_ERR_TOO_LARGE;
                }
                out_sched[n].module_index = modules[m].module_index;
                out_sched[n].callback_rva = modules[m].callback_rvas[c];
                out_sched[n].reason       = reason;
                n++;
            }
        }
    } else {
        for (size_t m = module_count; m > 0U; m--) {
            const kira_pe_tls_slot_record_t *mod = &modules[m - 1U];
            uint32_t cnt = mod->callback_count;
            if (cnt > KIRA_PE_RT_MAX_TLS_CALLBACKS) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            for (uint32_t c = cnt; c > 0U; c--) {
                if (n >= sched_cap) {
                    return KIRA_PE_ERR_TOO_LARGE;
                }
                out_sched[n].module_index = mod->module_index;
                out_sched[n].callback_rva = mod->callback_rvas[c - 1U];
                out_sched[n].reason       = reason;
                n++;
            }
        }
    }

    *out_count = n;
    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_commit_rt_proof
 *   requires:   info != NULL && phase != NULL && out_proof != NULL &&
 *               (delay_count == 0 || delay_slots != NULL) &&
 *               (tls_count == 0 || tls_mods != NULL).
 *   ensures:    runs 0-float INT8 kira_pe_lsm_guard_i8 (fail-closed if >= 64),
 *               chains IEEE CRC-32 and FNV-1a 64-bit digests across phase,
 *               counts, guard digest, delay slots, and TLS modules; advances
 *               *phase to KIRA_PE_RT_PHASE_WX_SEALED on KIRA_PE_OK.
 *   terminates: bounded by delay_count + tls_count + lsm_guard bound.
 *   effects:    writes *out_proof and advances *phase on success.
 */
static int kira_pe_commit_rt_proof(const kira_pe_info_t *info,
                                   const uint8_t *image_bytes,
                                   size_t image_len,
                                   kira_pe_rt_phase_t *phase,
                                   uint32_t relocs_applied,
                                   const kira_pe_delay_slot_record_t *delay_slots,
                                   size_t delay_count,
                                   const kira_pe_tls_slot_record_t *tls_mods,
                                   size_t tls_count,
                                   bool mseal_applied,
                                   kira_pe_rt_proof_t *out_proof) {
    if (info == NULL || phase == NULL || out_proof == NULL ||
        (delay_count > 0U && delay_slots == NULL) ||
        (tls_count > 0U && tls_mods == NULL)) {
        return KIRA_PE_ERR_ARGS;
    }
    memset(out_proof, 0, sizeof(*out_proof));
    if (*phase < KIRA_PE_RT_PHASE_TLS_READY || *phase > KIRA_PE_RT_PHASE_WX_SEALED) {
        return KIRA_PE_ERR_ARGS;
    }

    int8_t score_i8 = 127;
    uint64_t guard_digest = 0ULL;
    int guard_rc = kira_pe_lsm_guard_i8(info, image_bytes, image_len,
                                        &score_i8, &guard_digest);
    if (guard_rc != KIRA_PE_OK || score_i8 >= 64) {
        out_proof->lsm_guard_score_i8 = score_i8;
        return KIRA_PE_ERR_WX_VIOLATION;
    }

    uint64_t h = 14695981039346656037ULL;
    uint32_t crc = 0xFFFFFFFFU;
    uint8_t hdr[28];
    wr_u32_le(hdr, 0U, (uint32_t)KIRA_PE_RT_PHASE_WX_SEALED);
    wr_u32_le(hdr, 4U, relocs_applied);
    wr_u32_le(hdr, 8U, (uint32_t)delay_count);
    wr_u32_le(hdr, 12U, (uint32_t)tls_count);
    wr_u64_le(hdr, 16U, guard_digest);
    hdr[24] = (uint8_t)score_i8;
    hdr[25] = mseal_applied ? 1U : 0U;
    hdr[26] = ((info->characteristics & KIRA_PE_CHAR_RELOCS_STRIPPED) != 0U) ? 1U : 0U;
    hdr[27] = 0U;
    h   = kira_pe_rt_fnv1a64_bytes(h, hdr, sizeof(hdr));
    crc = kira_pe_crc32_update(crc, hdr, sizeof(hdr));

    for (size_t i = 0U; i < delay_count; i++) {
        uint8_t d[8];
        wr_u64_le(d, 0U, delay_slots[i].slot_digest);
        h   = kira_pe_rt_fnv1a64_u64(h, delay_slots[i].slot_digest);
        crc = kira_pe_crc32_update(crc, d, sizeof(d));
    }
    for (size_t i = 0U; i < tls_count; i++) {
        uint8_t t[8];
        wr_u64_le(t, 0U, tls_mods[i].module_digest);
        h   = kira_pe_rt_fnv1a64_u64(h, tls_mods[i].module_digest);
        crc = kira_pe_crc32_update(crc, t, sizeof(t));
    }

    *phase = KIRA_PE_RT_PHASE_WX_SEALED;
    out_proof->phase              = KIRA_PE_RT_PHASE_WX_SEALED;
    out_proof->relocs_applied     = relocs_applied;
    out_proof->delay_slot_count   = (uint32_t)delay_count;
    out_proof->tls_module_count   = (uint32_t)tls_count;
    out_proof->lsm_guard_score_i8 = score_i8;
    out_proof->mseal_applied      = mseal_applied ? 1U : 0U;
    out_proof->relocs_stripped    = hdr[26];
    out_proof->crc32_digest       = ~crc;
    out_proof->fnv1a_chain_digest = h;
    return KIRA_PE_OK;
}

/* -------------------------------------------------------------------------- */
/* Streaming PE relocation applier with SHA-256 proof                         */
/* -------------------------------------------------------------------------- */

#define KIRA_PE_RELOC_ENTRY_SZ    8U
#define KIRA_PE_RELOC_CHUNK_BYTES (16U * 1024U)

typedef struct {
    uint32_t state[8];
    uint64_t bit_len;
    uint8_t  buf[64];
    size_t   buf_len;
} kira_pe_sha256_ctx_t;

/*
 * Contract: kira_pe_rotr32
 *   requires:   1U <= n && n <= 31U.
 *   ensures:    returns 32-bit circular right rotation of x by n bits.
 *   terminates: constant time.
 *   effects:    none.
 */
static uint32_t kira_pe_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

/*
 * Contract: kira_pe_sha256_transform
 *   requires:   st != NULL (8 readable/writable uint32_t words) and
 *               blk != NULL (64 readable bytes).
 *   ensures:    applies one FIPS 180-4 SHA-256 compression round over blk
 *               and accumulates the resulting 8-word digest state into st.
 *   terminates: fixed bounds (16 + 48 schedule words, 64 compression rounds).
 *   effects:    mutates st[0 .. 7]; reads blk[0 .. 63].
 */
static void kira_pe_sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; i++) {
        w[i] = ((uint32_t)blk[i * 4U] << 24) |
               ((uint32_t)blk[i * 4U + 1U] << 16) |
               ((uint32_t)blk[i * 4U + 2U] << 8) |
               ((uint32_t)blk[i * 4U + 3U]);
    }
    for (size_t i = 16U; i < 64U; i++) {
        uint32_t s0 = kira_pe_rotr32(w[i - 15U], 7U) ^ kira_pe_rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        uint32_t s1 = kira_pe_rotr32(w[i - 2U], 17U) ^ kira_pe_rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (size_t i = 0U; i < 64U; i++) {
        uint32_t S1 = kira_pe_rotr32(e, 6U) ^ kira_pe_rotr32(e, 11U) ^ kira_pe_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = kira_pe_rotr32(a, 2U) ^ kira_pe_rotr32(a, 13U) ^ kira_pe_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

/*
 * Contract: kira_pe_sha256_init
 *   requires:   ctx != NULL.
 *   ensures:    initializes ctx->state to the FIPS 180-4 SHA-256 IV and zeroes
 *               ctx->bit_len and ctx->buf_len.
 *   terminates: constant time.
 *   effects:    mutates *ctx.
 */
static void kira_pe_sha256_init(kira_pe_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bit_len = 0ULL;
    ctx->buf_len = 0U;
}

/*
 * Contract: kira_pe_sha256_update
 *   requires:   ctx != NULL, ctx->buf_len < 64U, and (len == 0U || data != NULL).
 *   ensures:    absorbs len bytes from data into ctx, invoking
 *               kira_pe_sha256_transform for each completed 64-byte block and
 *               preserving ctx->buf_len < 64U on return.
 *   terminates: bounded by len loop iterations (O(len)).
 *   effects:    mutates *ctx; reads data[0 .. len - 1].
 */
static void kira_pe_sha256_update(kira_pe_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        ctx->buf[ctx->buf_len++] = data[i];
        if (ctx->buf_len == 64U) {
            kira_pe_sha256_transform(ctx->state, ctx->buf);
            ctx->bit_len += 512ULL;
            ctx->buf_len = 0U;
        }
    }
}

/*
 * Contract: kira_pe_sha256_final
 *   requires:   ctx != NULL, ctx->buf_len < 64U, and out != NULL (32 writable bytes).
 *   ensures:    appends FIPS 180-4 0x80 padding, zero fill, and 64-bit big-endian
 *               total bit length, executes the final transform(s), and writes
 *               the 32-byte big-endian SHA-256 digest to out.
 *   terminates: bounded (at most two 64-byte block transforms and 8-word encode).
 *   effects:    mutates *ctx and out[0 .. 31].
 */
static void kira_pe_sha256_final(kira_pe_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t total_bits = ctx->bit_len + (uint64_t)ctx->buf_len * 8ULL;
    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        while (ctx->buf_len < 64U) {
            ctx->buf[ctx->buf_len++] = 0U;
        }
        kira_pe_sha256_transform(ctx->state, ctx->buf);
        ctx->buf_len = 0U;
    }
    while (ctx->buf_len < 56U) {
        ctx->buf[ctx->buf_len++] = 0U;
    }
    for (size_t i = 0U; i < 8U; i++) {
        ctx->buf[56U + i] = (uint8_t)((total_bits >> (56U - i * 8U)) & 0xFFU);
    }
    kira_pe_sha256_transform(ctx->state, ctx->buf);
    for (size_t i = 0U; i < 8U; i++) {
        out[i * 4U + 0U] = (uint8_t)((ctx->state[i] >> 24) & 0xFFU);
        out[i * 4U + 1U] = (uint8_t)((ctx->state[i] >> 16) & 0xFFU);
        out[i * 4U + 2U] = (uint8_t)((ctx->state[i] >> 8) & 0xFFU);
        out[i * 4U + 3U] = (uint8_t)(ctx->state[i] & 0xFFU);
    }
}

/*
 * Contract: compute_highadj_fixup
 *   requires:   image_buf != NULL && out_val != NULL && range_ok(image_bytes, target_rva, 2U).
 *   ensures:    computes the relocated 16-bit high half for IMAGE_REL_BASED_HIGHADJ (4)
 *               with signed 16-bit companion adjustment and non-negative delta,
 *               matching PE rounding (+0x8000) and failing closed with -EOVERFLOW
 *               if delta > UINT32_MAX or result falls outside [0, 0xFFFF].
 *   terminates: constant time.
 *   effects:    reads image_buf[target_rva .. target_rva + 1] and writes *out_val on 0.
 */
static int compute_highadj_fixup(const uint8_t *image_buf,
                                 size_t target_rva,
                                 uint64_t delta,
                                 int16_t adj,
                                 uint16_t *out_val) {
    if (delta > (uint64_t)UINT32_MAX) {
        return -EOVERFLOW;
    }
    uint16_t hi16 = rd_u16_le(image_buf, target_rva);
    int64_t full = ((int64_t)hi16 << 16) + (int64_t)adj + (int64_t)delta + 0x8000LL;
    if (full < 0 || (full >> 16) > 0xFFFFLL) {
        return -EOVERFLOW;
    }
    *out_val = (uint16_t)(full >> 16);
    return 0;
}

/*
 * Contract: kira_pe_apply_reloc_stream
 *   requires:   fp != NULL, img != NULL, img_sz > 0, proof_out != NULL.
 *   ensures:    streams rloc_cnt 8-byte relocation records (target_rva, type_flags)
 *               from fp starting at rloc_off using a 16 KiB heap buffer with
 *               checked uint64_t arithmetic (no 4 MiB cap) and a 0-float INT8
 *               relocation-density guard ([0..126] allow, 127 fail-closed).
 *               Supports ABSOLUTE (0), HIGH (1), LOW (2), HIGHLOW (3), paired
 *               HIGHADJ (4, companion signed 16-bit adjustment in low 16 bits of
 *               next record's first word), and DIR64 (10), reusing
 *               compute_reloc_fixup and compute_highadj_fixup for overflow-safe
 *               validation. Rejects unpaired/EOF-wrapping HIGHADJ entries and
 *               overflow/underflow before mutating img (zero partial commit),
 *               emits a streaming FIPS 180-4 SHA-256 digest in proof_out, and
 *               returns 0 on success or negative errno on failure.
 *   terminates: two bounded passes of rloc_cnt entries in 16 KiB chunks.
 *   effects:    seeks/reads fp, updates img on full validation, writes proof_out.
 */
int kira_pe_apply_reloc_stream(FILE *fp, uint8_t *img, size_t img_sz,
                               uint64_t rloc_off, uint32_t rloc_cnt,
                               uint64_t delta, uint8_t proof_out[32]) {
    if (fp == NULL || img == NULL || img_sz == 0U || proof_out == NULL) {
        return -EINVAL;
    }

    _Static_assert((uint64_t)UINT32_MAX <= UINT64_MAX / (uint64_t)KIRA_PE_RELOC_ENTRY_SZ,
                   "reloc count * entry size must fit in uint64_t");
    uint64_t total_bytes = (uint64_t)rloc_cnt * (uint64_t)KIRA_PE_RELOC_ENTRY_SZ;
    if (rloc_off > UINT64_MAX - total_bytes) {
        return -EOVERFLOW;
    }
    if (rloc_off > (uint64_t)INT64_MAX || total_bytes > (uint64_t)INT64_MAX) {
        return -EOVERFLOW;
    }

    /* 0-float INT8 relocation-density guard: [0..126] pass, 127 fail-closed */
    int8_t density_i8 = 0;
    if (rloc_cnt > 0U) {
        uint64_t max_entries = (uint64_t)img_sz / (uint64_t)KIRA_PE_RELOC_ENTRY_SZ;
        if (max_entries == 0U || (uint64_t)rloc_cnt >= max_entries) {
            density_i8 = 127;
            return -E2BIG;
        }
        uint64_t scaled = ((uint64_t)rloc_cnt * 127ULL) / max_entries;
        if (scaled >= 127ULL) {
            density_i8 = 127;
            return -E2BIG;
        }
        density_i8 = (int8_t)scaled;
    }

    /* Check file bounds before reading */
    if (fseeko(fp, 0, SEEK_END) != 0) {
        return -EIO;
    }
    off_t fsz_off = ftello(fp);
    if (fsz_off < 0) {
        return -EIO;
    }
    uint64_t file_sz = (uint64_t)fsz_off;
    if (rloc_off + total_bytes > file_sz) {
        return -ERANGE;
    }

    uint8_t *chunk = (uint8_t *)malloc(KIRA_PE_RELOC_CHUNK_BYTES);
    if (chunk == NULL) {
        return -ENOMEM;
    }

    kira_pe_sha256_ctx_t sha;
    kira_pe_sha256_init(&sha);
    static const uint8_t k_tag[8] = { 'K', 'P', 'E', 'R', 'L', 'O', 'C', '1' };
    uint8_t meta[33];
    wr_u64_le(meta, 0U, rloc_off);
    wr_u32_le(meta, 8U, rloc_cnt);
    wr_u64_le(meta, 12U, delta);
    wr_u64_le(meta, 20U, (uint64_t)img_sz);
    wr_u32_le(meta, 28U, (uint32_t)KIRA_PE_RELOC_ENTRY_SZ);
    meta[32] = (uint8_t)density_i8;
    kira_pe_sha256_update(&sha, k_tag, sizeof(k_tag));
    kira_pe_sha256_update(&sha, meta, sizeof(meta));

    /* Pass 1: validate every relocation entry and accumulate SHA-256 (no mutation) */
    uint64_t remaining = (uint64_t)rloc_cnt;
    uint64_t img_u64 = (uint64_t)img_sz;
    bool pending_highadj = false;
    uint64_t pending_rva = 0ULL;
    if (remaining > 0U && fseeko(fp, (off_t)rloc_off, SEEK_SET) != 0) {
        free(chunk);
        return -EIO;
    }
    while (remaining > 0U) {
        uint64_t max_chunk_ents = (uint64_t)(KIRA_PE_RELOC_CHUNK_BYTES / KIRA_PE_RELOC_ENTRY_SZ);
        size_t batch = (size_t)((remaining < max_chunk_ents) ? remaining : max_chunk_ents);
        size_t need = batch * (size_t)KIRA_PE_RELOC_ENTRY_SZ;
        if (fread(chunk, 1U, need, fp) != need) {
            free(chunk);
            return -EIO;
        }
        kira_pe_sha256_update(&sha, chunk, need);

        for (size_t i = 0U; i < batch; i++) {
            size_t off = i * (size_t)KIRA_PE_RELOC_ENTRY_SZ;
            uint64_t target_rva = (uint64_t)rd_u32_le(chunk, off + 0U);
            uint32_t type_flags = rd_u32_le(chunk, off + 4U);
            if (pending_highadj) {
                int16_t adj = (int16_t)(uint16_t)(target_rva & 0xFFFFULL);
                uint16_t new_hi = 0U;
                int hrc = compute_highadj_fixup(img, (size_t)pending_rva, delta, adj, &new_hi);
                if (hrc != 0) {
                    free(chunk);
                    return hrc;
                }
                pending_highadj = false;
                continue;
            }
            if (type_flags == 0U) {
                continue;
            } else if (type_flags == 1U || type_flags == 2U) {
                if (target_rva > img_u64 || (img_u64 - target_rva) < 2ULL) {
                    free(chunk);
                    return -ERANGE;
                }
                uint64_t new_val = 0ULL;
                if (compute_reloc_fixup(img, (size_t)target_rva, (uint16_t)type_flags,
                                        delta, 0ULL, &new_val) != KIRA_PE_OK) {
                    free(chunk);
                    return -EOVERFLOW;
                }
            } else if (type_flags == 4U) {
                if (target_rva > img_u64 || (img_u64 - target_rva) < 2ULL) {
                    free(chunk);
                    return -ERANGE;
                }
                pending_highadj = true;
                pending_rva = target_rva;
            } else if (type_flags == 3U) {
                if (target_rva > img_u64 || (img_u64 - target_rva) < 4ULL) {
                    free(chunk);
                    return -ERANGE;
                }
                uint64_t new_val = 0ULL;
                if (compute_reloc_fixup(img, (size_t)target_rva, 3U,
                                        delta, 0ULL, &new_val) != KIRA_PE_OK) {
                    free(chunk);
                    return -EOVERFLOW;
                }
            } else if (type_flags == 10U) {
                if (target_rva > img_u64 || (img_u64 - target_rva) < 8ULL) {
                    free(chunk);
                    return -ERANGE;
                }
                uint64_t new_val = 0ULL;
                if (compute_reloc_fixup(img, (size_t)target_rva, 10U,
                                        delta, 0ULL, &new_val) != KIRA_PE_OK) {
                    free(chunk);
                    return -EOVERFLOW;
                }
            } else {
                free(chunk);
                return -EINVAL;
            }
        }
        remaining -= (uint64_t)batch;
    }
    if (pending_highadj) {
        free(chunk);
        return -EINVAL;
    }

    /* Pass 2: apply validated relocations (guaranteed zero partial commit) */
    remaining = (uint64_t)rloc_cnt;
    pending_highadj = false;
    pending_rva = 0ULL;
    if (remaining > 0U && fseeko(fp, (off_t)rloc_off, SEEK_SET) != 0) {
        free(chunk);
        return -EIO;
    }
    while (remaining > 0U) {
        uint64_t max_chunk_ents = (uint64_t)(KIRA_PE_RELOC_CHUNK_BYTES / KIRA_PE_RELOC_ENTRY_SZ);
        size_t batch = (size_t)((remaining < max_chunk_ents) ? remaining : max_chunk_ents);
        size_t need = batch * (size_t)KIRA_PE_RELOC_ENTRY_SZ;
        if (fread(chunk, 1U, need, fp) != need) {
            free(chunk);
            return -EIO;
        }
        for (size_t i = 0U; i < batch; i++) {
            size_t off = i * (size_t)KIRA_PE_RELOC_ENTRY_SZ;
            size_t target_rva = (size_t)rd_u32_le(chunk, off + 0U);
            uint32_t type_flags = rd_u32_le(chunk, off + 4U);
            if (pending_highadj) {
                int16_t adj = (int16_t)(uint16_t)(target_rva & 0xFFFFU);
                uint16_t new_hi = 0U;
                if (compute_highadj_fixup(img, (size_t)pending_rva, delta, adj, &new_hi) != 0) {
                    free(chunk);
                    return -EOVERFLOW;
                }
                wr_u16_le(img, (size_t)pending_rva, new_hi);
                pending_highadj = false;
                continue;
            }
            if (type_flags == 1U || type_flags == 2U) {
                uint64_t new_val = 0ULL;
                if (compute_reloc_fixup(img, target_rva, (uint16_t)type_flags,
                                        delta, 0ULL, &new_val) != KIRA_PE_OK) {
                    free(chunk);
                    return -EOVERFLOW;
                }
                wr_u16_le(img, target_rva, (uint16_t)new_val);
            } else if (type_flags == 4U) {
                pending_highadj = true;
                pending_rva = (uint64_t)target_rva;
            } else if (type_flags == 3U) {
                uint64_t new_val = 0ULL;
                if (compute_reloc_fixup(img, target_rva, 3U,
                                        delta, 0ULL, &new_val) != KIRA_PE_OK) {
                    free(chunk);
                    return -EOVERFLOW;
                }
                wr_u32_le(img, target_rva, (uint32_t)new_val);
            } else if (type_flags == 10U) {
                uint64_t new_val = 0ULL;
                if (compute_reloc_fixup(img, target_rva, 10U,
                                        delta, 0ULL, &new_val) != KIRA_PE_OK) {
                    free(chunk);
                    return -EOVERFLOW;
                }
                wr_u64_le(img, target_rva, new_val);
            }
        }
        remaining -= (uint64_t)batch;
    }

    free(chunk);
    kira_pe_sha256_final(&sha, proof_out);
    return 0;
}

/* -------------------------------------------------------------------------- */

/*
 * Contract: kira_pe_selftest_layer3
 *   requires:   true.
 *   ensures:    exercises PE32+ LoadConfig (CFG/XFG), BoundImport, IAT
 *               isolation, KnownDlls bitmask, kira_pe_map_plan_t W^X + mseal,
 *               stream-mapped >4 MiB PE loading (no 4 MiB cap), post-reloc/IAT
 *               W^X freeze + mseal hook, and per-section CRC-32 proof record
 *               verification; returns 0 on pass or < 0.
 *   terminates: constant time (bounded by synthetic ~5 MiB test file).
 *   effects:    creates/unlinks a temporary file under /tmp and maps anonymous
 *               VMAs to test mprotect/mseal/hugepage alignment.
 */
typedef struct {
    uint8_t                        pe[2048];
    uint8_t                        dpe[2048];
    uint8_t                        big_hdr[0x0400U];
    kira_pe_info_t                 info;
    kira_pe_info_t                 bad_align;
    kira_pe_info_t                 big_info;
    kira_pe_map_plan_t             plan;
    kira_pe_map_plan_t             tmp_plan;
    kira_pe_map_plan_t             big_plan;
    kira_pe_proof_t                proof;
    kira_pe_proof_t                tampered;
    kira_pe_section_proof_record_t sec_proof;
    kira_pe_section_proof_record_t bad_rec;
} kira_pe_selftest_ctx_t;

/*
 * Contract: kira_pe_selftest_layer3_impl
 *   requires:   ctx != NULL.
 *   ensures:    runs Layer-3 PE validation, W^X/mseal planning, stream-mapped
 *               >4 MiB load, proof record, and negative regression checks
 *               against heap-backed scratch context; returns 0 on pass or < 0.
 *   terminates: constant time (bounded by synthetic ~5 MiB test file).
 *   effects:    mutates *ctx; creates/unlinks a temp file under /tmp and maps
 *               anonymous VMAs for mprotect/mseal/hugepage verification.
 */
static int kira_pe_selftest_layer3_impl(kira_pe_selftest_ctx_t *ctx) {
    if (sizeof(kira_pe_map_plan_t) > 4096U) {
        return -1;
    }

    uint8_t *pe = ctx->pe;
    memset(pe, 0, sizeof(ctx->pe));

    /* DOS + PE headers at 0x80 */
    wr_u16_le(pe, 0x00U, KIRA_PE_DOS_MAGIC);
    wr_u32_le(pe, 0x3CU, 0x80U);
    wr_u32_le(pe, 0x80U, KIRA_PE_NT_SIGNATURE);

    /* COFF header (20B at 0x84): AMD64, 2 sections, 240B Optional Header */
    wr_u16_le(pe, 0x84U, KIRA_PE_MACHINE_AMD64);
    wr_u16_le(pe, 0x86U, 2U);
    wr_u16_le(pe, 0x94U, 240U);
    wr_u16_le(pe, 0x96U, KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_LARGE_ADDR_AWARE);

    /* Optional Header PE32+ (at 0x98, DataDirs at 0x98 + 112 = 0x108) */
    const uint64_t image_base = 0x140000000ULL;
    wr_u16_le(pe, 0x98U + 0U, KIRA_PE_MAGIC_PE32_PLUS);
    wr_u32_le(pe, 0x98U + 16U, 0x1000U); /* entry_rva */
    wr_u64_le(pe, 0x98U + 24U, image_base);
    wr_u32_le(pe, 0x98U + 32U, 0x1000U); /* section_alignment */
    wr_u32_le(pe, 0x98U + 36U, 0x0200U); /* file_alignment */
    wr_u32_le(pe, 0x98U + 56U, 0x3000U); /* size_of_image */
    wr_u32_le(pe, 0x98U + 60U, 0x0400U); /* size_of_headers */
    wr_u16_le(pe, 0x98U + 68U, KIRA_PE_SUBSYS_WINDOWS_GUI);
    wr_u16_le(pe, 0x98U + 70U,
              KIRA_PE_DLLCHAR_NX_COMPAT | KIRA_PE_DLLCHAR_DYNAMIC_BASE |
              KIRA_PE_DLLCHAR_HIGH_ENTROPY | KIRA_PE_DLLCHAR_GUARD_CF);
    wr_u32_le(pe, 0x98U + 108U, KIRA_PE_MAX_DATA_DIRS);

    /* DIR_LOAD_CONFIG (10) at RVA 0x2000 (file 0x600), size 0x120 */
    wr_u32_le(pe, 0x108U + 10U * 8U + 0U, 0x2000U);
    wr_u32_le(pe, 0x108U + 10U * 8U + 4U, 0x0120U);

    /* DIR_BOUND_IMPORT (11) inside headers at 0x0280, size 0x28 */
    wr_u32_le(pe, 0x108U + 11U * 8U + 0U, 0x0280U);
    wr_u32_le(pe, 0x108U + 11U * 8U + 4U, 0x0028U);

    /* DIR_IAT (12) inside .rdata at RVA 0x2180, size 0x10 */
    wr_u32_le(pe, 0x108U + 12U * 8U + 0U, 0x2180U);
    wr_u32_le(pe, 0x108U + 12U * 8U + 4U, 0x0010U);

    /* Section 0: .text (RVA 0x1000, raw 0x400, 0x200B, RX) */
    size_t s0 = 0x98U + 240U;
    memcpy(pe + s0, ".text\0\0\0", 8U);
    wr_u32_le(pe, s0 + 8U, 0x0200U);
    wr_u32_le(pe, s0 + 12U, 0x1000U);
    wr_u32_le(pe, s0 + 16U, 0x0200U);
    wr_u32_le(pe, s0 + 20U, 0x0400U);
    wr_u32_le(pe, s0 + 36U, KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_EXECUTE);

    /* Section 1: .rdata (RVA 0x2000, raw 0x600, 0x200B, RO) */
    size_t s1 = s0 + 40U;
    memcpy(pe + s1, ".rdata\0\0", 8U);
    wr_u32_le(pe, s1 + 8U, 0x0200U);
    wr_u32_le(pe, s1 + 12U, 0x2000U);
    wr_u32_le(pe, s1 + 16U, 0x0200U);
    wr_u32_le(pe, s1 + 20U, 0x0600U);
    wr_u32_le(pe, s1 + 36U, KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ);

    /* Bound import descriptor at 0x0280 -> "ntdll.dll" at 0x0290 */
    wr_u32_le(pe, 0x0280U + 0U, 0x65000000U);
    wr_u16_le(pe, 0x0280U + 4U, 0x0010U);
    wr_u16_le(pe, 0x0280U + 6U, 0U);
    memcpy(pe + 0x0290U, "ntdll.dll", 10U);

    /* Load Config at 0x0600: Size=0x120, 2-entry CFG table at 0x2140, XFG ptr at 0x2160 */
    wr_u32_le(pe, 0x0600U + 0x00U, 0x0120U);
    wr_u64_le(pe, 0x0600U + 0x80U, image_base + 0x2140U);
    wr_u64_le(pe, 0x0600U + 0x88U, 2ULL);
    wr_u32_le(pe, 0x0600U + 0x90U,
              KIRA_PE_GUARD_CF_INSTRUMENTED |
              KIRA_PE_GUARD_CF_FUNCTION_TABLE_PRESENT |
              KIRA_PE_GUARD_XFG_ENABLED);
    wr_u64_le(pe, 0x0600U + 0x118U, image_base + 0x2160U);

    kira_pe_info_t *info_p = &ctx->info;
#define info (*info_p)
    if (kira_pe_parse(pe, sizeof(ctx->pe), &info) != KIRA_PE_OK) {
        return -2;
    }
    if (!info.has_load_config || !info.guard_xfg_enabled ||
        info.guard_cf_function_count != 2U || info.guard_xfg_check_rva != 0x2160U ||
        !info.has_bound_import || info.bound_import_count != 1U ||
        !info.has_iat_dir || !info.iat_isolated ||
        (info.known_dlls_mask & KIRA_PE_KNOWNDLL_NTDLL) == 0U) {
        return -3;
    }

    kira_pe_security_t sec;
    kira_pe_get_security(&info, &sec);
    if (!sec.guard_cf || !sec.guard_xfg || !sec.iat_isolated || sec.has_wx_section) {
        return -4;
    }

    /* LSM guard self-test: normal pass, high-RWX fail-closed, digest determinism */
    {
        int8_t g_score_a = -1;
        int8_t g_score_b = -1;
        uint64_t g_dig_a = 0ULL;
        uint64_t g_dig_b = 0ULL;
        if (kira_pe_lsm_guard_i8(&info, pe, sizeof(ctx->pe), &g_score_a, &g_dig_a) != KIRA_PE_OK ||
            g_score_a < 0 || g_score_a >= 64 || g_dig_a == 0ULL) {
            return -57;
        }
        if (kira_pe_lsm_guard_i8(&info, pe, sizeof(ctx->pe), &g_score_b, &g_dig_b) != KIRA_PE_OK ||
            g_score_a != g_score_b || g_dig_a != g_dig_b) {
            return -58;
        }
        kira_pe_info_t rwx_info = info;
        if (rwx_info.section_count > 0U) {
            rwx_info.sections[0].characteristics |= KIRA_PE_SCN_MEM_WRITE | KIRA_PE_SCN_MEM_EXECUTE;
        }
        int8_t g_rwx_score = 0;
        uint64_t g_rwx_dig = 0ULL;
        if (kira_pe_lsm_guard_i8(&rwx_info, pe, sizeof(ctx->pe), &g_rwx_score, &g_rwx_dig) != KIRA_PE_ERR_WX_VIOLATION ||
            g_rwx_score < 64 || g_rwx_dig == g_dig_a) {
            return -59;
        }
    }

    kira_pe_map_plan_t *plan_p = &ctx->plan;
#define plan (*plan_p)
    if (kira_pe_build_map_plan(&info, 4096U, &plan) != KIRA_PE_OK ||
        !plan.wx_enforced || plan.region_count != 2U) {
        return -5;
    }

    /* Apply strict W^X + mseal(2) on an anonymous 12 KiB mapping */
    void *vma = mmap(NULL, 0x3000U, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (vma == MAP_FAILED) {
        return -6;
    }
    int apply_rc = kira_pe_apply_map_plan(&plan, vma, 0x3000U, true);
    if (!plan.mseal_applied) {
        (void)munmap(vma, 0x3000U);
    }
    if (apply_rc != KIRA_PE_OK) {
        return -7;
    }

    /* Emit & verify deterministic replayable proof/contract record */
    kira_pe_proof_t *proof_p = &ctx->proof;
#define proof (*proof_p)
    if (kira_pe_emit_proof(&info, &plan, pe, sizeof(ctx->pe), &proof) != KIRA_PE_OK ||
        !kira_pe_verify_proof(&proof)) {
        return -7;
    }
    ctx->tampered = proof;
    kira_pe_proof_t *tampered_p = &ctx->tampered;
#define tampered (*tampered_p)
    tampered.anomaly_score_i8 ^= 1;
    if (kira_pe_verify_proof(&tampered)) {
        return -7;
    }

    /* >4 KiB page-size overlap check: 4 KiB-spaced sections (0x1000, 0x2000) must
     * be rejected under 16 KiB and 2 MiB page sizes, while non-overlapping
     * 16 KiB- and 2 MiB-aligned sections must succeed. */
    if (kira_pe_build_map_plan(&info, 16384U, &plan) != KIRA_PE_ERR_SECTIONS ||
        kira_pe_build_map_plan_ex(&info, 4096U, true, &plan) != KIRA_PE_ERR_SECTIONS ||
        kira_pe_build_map_plan(&info, (uint32_t)KIRA_HUGEPAGE_SIZE, &plan) != KIRA_PE_ERR_SECTIONS) {
        return -8;
    }

    /* 0-float INT8 anomaly guard & fast hash checks (before mutating info) */
    if (kira_pe_truss_anomaly_score_i8(NULL) != 127) {
        return -9;
    }
    if (kira_pe_truss_anomaly_score_i8(&info) != 0) {
        return -10;
    }
    if (kira_pe_hash_bytes_fast(pe, sizeof(ctx->pe)) == 0ULL) {
        return -11;
    }

    /* Non-overlapping 16 KiB and 2 MiB alignment checks in kira_pe_build_map_plan */
    info.sections[0].virtual_address = 0x4000U;
    info.sections[1].virtual_address = 0x8000U;
    info.entry_rva                   = 0x4000U;
    info.size_of_image               = 0xC000U;
    info.iat_rva                     = 0x8180U;
    if (kira_pe_build_map_plan(&info, 16384U, &plan) != KIRA_PE_OK ||
        plan.page_size != 16384U || plan.region_count != 2U ||
        plan.regions[0].virt_size != 16384U || plan.regions[1].virt_size != 16384U) {
        return -8;
    }
    if (kira_pe_build_map_plan_ex(&info, 4096U, true, &plan) != KIRA_PE_OK ||
        plan.page_size != 16384U || plan.region_count != 2U ||
        plan.regions[0].virt_size != 16384U || plan.regions[1].virt_size != 16384U) {
        return -8;
    }

    info.sections[0].virtual_address = (uint32_t)KIRA_HUGEPAGE_SIZE;
    info.sections[1].virtual_address = (uint32_t)(2U * KIRA_HUGEPAGE_SIZE);
    info.entry_rva                   = (uint32_t)KIRA_HUGEPAGE_SIZE;
    info.size_of_image               = (uint32_t)(3U * KIRA_HUGEPAGE_SIZE);
    info.iat_rva                     = (uint32_t)(2U * KIRA_HUGEPAGE_SIZE + 0x180U);
    if (kira_pe_build_map_plan(&info, (uint32_t)KIRA_HUGEPAGE_SIZE, &plan) != KIRA_PE_OK ||
        plan.page_size != (uint32_t)KIRA_HUGEPAGE_SIZE ||
        plan.region_count != 2U ||
        plan.regions[0].virt_size != (uint32_t)KIRA_HUGEPAGE_SIZE ||
        plan.regions[1].virt_size != (uint32_t)KIRA_HUGEPAGE_SIZE) {
        return -8;
    }

    /* Negative W^X test: RWE section must be rejected by build_map_plan and scored >= 64 */
    info.sections[0].characteristics |= KIRA_PE_SCN_MEM_WRITE;
    if (kira_pe_truss_anomaly_score_i8(&info) < 64) {
        return -12;
    }
    if (kira_pe_build_map_plan(&info, 4096U, &plan) != KIRA_PE_ERR_WX_VIOLATION) {
        return -13;
    }

    /* Fail-closed regression: unmapped DIR_IMPORT RVA must NOT return KIRA_PE_OK
     * and must leave *info zeroed. */
    wr_u32_le(pe, 0x108U + KIRA_PE_DIR_IMPORT * 8U + 0U, 0x2800U); /* unmapped in .rdata */
    wr_u32_le(pe, 0x108U + KIRA_PE_DIR_IMPORT * 8U + 4U, 20U);
    if (kira_pe_parse(pe, sizeof(ctx->pe), &info) == KIRA_PE_OK ||
        info.section_count != 0U || info.size_of_image != 0U) {
        return -14;
    }
    wr_u32_le(pe, 0x108U + KIRA_PE_DIR_IMPORT * 8U + 0U, 0U);
    wr_u32_le(pe, 0x108U + KIRA_PE_DIR_IMPORT * 8U + 4U, 0U);

    /* Fail-closed regression: reject traversal segments and control chars in path */
    if (kira_pe_parse_file("../etc/passwd", &info) != KIRA_PE_ERR_ARGS ||
        kira_pe_parse_file("foo\\..\\bar.exe", &info) != KIRA_PE_ERR_ARGS ||
        kira_pe_parse_file("bad\npath.exe", &info) != KIRA_PE_ERR_ARGS) {
        return -14;
    }

    /* Fail-closed regression: size_of_image == 0 must be rejected */
    wr_u32_le(pe, 0x98U + 56U, 0U);
    if (kira_pe_parse(pe, sizeof(ctx->pe), &info) == KIRA_PE_OK) {
        return -15;
    }
    wr_u32_le(pe, 0x98U + 56U, 0x3000U);

    /* Fail-closed regression: ARM64 .pdata with out-of-image BeginAddress */
    wr_u16_le(pe, 0x84U, KIRA_PE_MACHINE_ARM64);
    wr_u32_le(pe, 0x108U + KIRA_PE_DIR_EXCEPTION * 8U + 0U, 0x2190U);
    wr_u32_le(pe, 0x108U + KIRA_PE_DIR_EXCEPTION * 8U + 4U, 8U);
    wr_u32_le(pe, 0x0790U + 0U, 0x9000U); /* BeginAddress >= size_of_image */
    wr_u32_le(pe, 0x0790U + 4U, 0U);
    if (kira_pe_parse(pe, sizeof(ctx->pe), &info) == KIRA_PE_OK) {
        return -16;
    }
    wr_u16_le(pe, 0x84U, KIRA_PE_MACHINE_AMD64);
    wr_u32_le(pe, 0x108U + KIRA_PE_DIR_EXCEPTION * 8U + 0U, 0U);
    wr_u32_le(pe, 0x108U + KIRA_PE_DIR_EXCEPTION * 8U + 4U, 0U);

    /* 2 MiB MADV_HUGEPAGE arena allocation + W^X plan application */
    if (kira_pe_parse(pe, sizeof(ctx->pe), &info) != KIRA_PE_OK ||
        kira_pe_build_map_plan(&info, 4096U, &plan) != KIRA_PE_OK) {
        return -17;
    }
    kira_huge_buf_t huge_arena;
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &huge_arena)) {
        return -18;
    }
    if (!kira_huge_truss_buf_valid(&huge_arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&huge_arena);
        return -19;
    }
    if (kira_pe_apply_map_plan(&plan, huge_arena.ptr, KIRA_HUGEPAGE_SIZE, false) != KIRA_PE_OK) {
        kira_huge_free(&huge_arena);
        return -20;
    }

    /* Contract-checked 2 MiB arena validation, power-of-2 alignment, two-phase IAT seal & FNV-1a replay digest */
    kira_pe_arena_map_result_t arena_res;
    if (kira_pe_validate_and_map_arena(&info, &plan, huge_arena.ptr, KIRA_HUGEPAGE_SIZE,
                                       2U, 1U, true, &arena_res) != KIRA_PE_OK ||
        !arena_res.hugepage_aligned || !arena_res.iat_sealed_ro ||
        arena_res.aligned_image_bytes != KIRA_HUGEPAGE_SIZE ||
        arena_res.replay_digest == 0ULL ||
        arena_res.replay_digest != kira_pe_fnv1a64_replay_digest(arena_res.base_bias, 2U, 1U)) {
        kira_huge_free(&huge_arena);
        return -33;
    }
    ctx->bad_align = info;
    kira_pe_info_t *bad_align_p = &ctx->bad_align;
#define bad_align (*bad_align_p)
    bad_align.file_alignment = 300U;
    if (kira_pe_validate_and_map_arena(&bad_align, &plan, huge_arena.ptr, KIRA_HUGEPAGE_SIZE,
                                       0U, 0U, true, &arena_res) != KIRA_PE_ERR_OPT_HEADER) {
        kira_huge_free(&huge_arena);
        return -34;
    }
    ctx->tmp_plan = plan;
    kira_pe_map_plan_t *unsealed_iat_p = &ctx->tmp_plan;
#define unsealed_iat (*unsealed_iat_p)
    unsealed_iat.iat_rva  = unsealed_iat.regions[0].rva_start;
    unsealed_iat.iat_size = 8U;
    unsealed_iat.regions[0].final_prot = PROT_READ | PROT_WRITE;
    if (kira_pe_validate_and_map_arena(&info, &unsealed_iat, huge_arena.ptr, KIRA_HUGEPAGE_SIZE,
                                       0U, 1U, true, &arena_res) != KIRA_PE_ERR_WX_VIOLATION) {
        kira_huge_free(&huge_arena);
        return -35;
    }
    kira_huge_free(&huge_arena);

    /* Zero-float INT8 section-pressure & 2 MiB HugePage tail-waste guard check */
    if (kira_pe_section_pressure_i8(NULL) != 127) {
        return -36;
    }
    int8_t clean_pressure = kira_pe_section_pressure_i8(&info);
    if (clean_pressure < 0 || clean_pressure >= 32) {
        return -36;
    }
    bad_align = info;
    bad_align.size_of_image = (uint32_t)KIRA_HUGEPAGE_SIZE + 4096U;
    bad_align.sections[0].raw_size = 0U;
    bad_align.sections[0].virtual_size = 0x10000U;
    if (kira_pe_section_pressure_i8(&bad_align) <= clean_pressure) {
        return -36;
    }

    /* Zero-float INT8 section-density & anomaly guard checks */
    if (kira_pe_section_density_guard_i8(NULL) != 127) {
        return -53;
    }
    int8_t clean_density = kira_pe_section_density_guard_i8(&info);
    if (clean_density < 0 || clean_density >= 32) {
        return -54;
    }
    if (kira_pe_section_density_guard_i8(&bad_align) <= clean_density) {
        return -55;
    }

    /* Zero-float INT8 RSS budget guard & 2 MiB HugePage section staging check */
    if (kira_pe_section_rss_guard_i8(NULL, 0U) != 127) {
        return -56;
    }
    int8_t rss_ok = kira_pe_section_rss_guard_i8(&info, (size_t)KIRA_HUGEPAGE_SIZE * 4U);
    if (rss_ok < 0 || rss_ok >= 127) {
        return -57;
    }
    if (kira_pe_section_rss_guard_i8(&bad_align, (size_t)KIRA_HUGEPAGE_SIZE) != 127) {
        return -58;
    }
    kira_huge_buf_t sec_stage;
    if (kira_pe_stage_section_hugepage(&info, 0U, pe, sizeof(ctx->pe), 0U,
                                       &sec_stage) != KIRA_PE_OK ||
        !kira_huge_truss_buf_valid(&sec_stage, KIRA_HUGEPAGE_SIZE) ||
        !kira_huge_truss_is_aligned(sec_stage.ptr, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&sec_stage);
        return -59;
    }
    kira_huge_free(&sec_stage);
    if (kira_pe_stage_section_hugepage(&bad_align, 0U, NULL, 0U,
                                       (size_t)KIRA_HUGEPAGE_SIZE,
                                       &sec_stage) != KIRA_PE_ERR_TOO_LARGE) {
        kira_huge_free(&sec_stage);
        return -60;
    }

    /* Fail-closed regression: overlapping virtual section ranges must be rejected */
    wr_u32_le(pe, s1 + 12U, 0x1000U); /* .rdata overlaps .text at 0x1000 */
    if (kira_pe_parse(pe, sizeof(ctx->pe), &info) != KIRA_PE_ERR_SECTIONS) {
        return -21;
    }

    /* Relocation (DIR64 + HIGHLOW, alignment, overflow), discardable release, and CFG verification */
    uint8_t *reloc_vma = (uint8_t *)mmap(NULL, 0x4000U, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reloc_vma == MAP_FAILED) {
        return -22;
    }
    memset(&info, 0, sizeof(info));
    info.format            = KIRA_PE_FMT_PE32_PLUS;
    info.image_base        = (uint64_t)(uintptr_t)reloc_vma - 0x10000ULL;
    info.section_alignment = 0x1000U;
    info.file_alignment    = 0x0200U;
    info.size_of_image     = 0x4000U;
    info.size_of_headers   = 0x0400U;
    info.entry_rva         = 0x1000U;
    info.section_count     = 3U;
    memcpy(info.sections[0].name, ".text", 6U);
    info.sections[0].virtual_address = 0x1000U;
    info.sections[0].virtual_size    = 0x0800U;
    info.sections[0].raw_size        = 0x0800U;
    info.sections[0].characteristics = KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_EXECUTE;
    memcpy(info.sections[1].name, ".data", 6U);
    info.sections[1].virtual_address = 0x2000U;
    info.sections[1].virtual_size    = 0x0800U;
    info.sections[1].raw_size        = 0x0800U;
    info.sections[1].characteristics = KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_WRITE;
    memcpy(info.sections[2].name, ".reloc", 7U);
    info.sections[2].virtual_address = 0x3000U;
    info.sections[2].virtual_size    = 0x0200U;
    info.sections[2].raw_size        = 0x0200U;
    info.sections[2].characteristics = KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_DISCARDABLE;

    if (kira_pe_build_map_plan(&info, 4096U, &plan) != KIRA_PE_OK) {
        (void)munmap(reloc_vma, 0x4000U);
        return -23;
    }

    /* .reloc block: page_rva = 0x2000, block_size = 12 (2 entries: DIR64 @ +0x00, HIGHLOW @ +0x08) */
    wr_u64_le(reloc_vma, 0x2000U, info.image_base + 0x1000ULL);
    wr_u32_le(reloc_vma, 0x2008U, 0x00001000U);
    wr_u32_le(reloc_vma, 0x3000U, 0x2000U);
    wr_u32_le(reloc_vma, 0x3004U, 12U);
    wr_u16_le(reloc_vma, 0x3008U, (uint16_t)((10U << 12) | 0x000U)); /* DIR64 */
    wr_u16_le(reloc_vma, 0x300AU, (uint16_t)((3U << 12) | 0x008U));  /* HIGHLOW */
    uint32_t relocs_applied = 0U;
    if (kira_pe_apply_relocations(&plan, reloc_vma, 0x4000U, &relocs_applied) != KIRA_PE_OK ||
        relocs_applied != 2U ||
        rd_u64_le(reloc_vma, 0x2000U) != (uint64_t)(uintptr_t)reloc_vma + 0x1000ULL ||
        rd_u32_le(reloc_vma, 0x2008U) != 0x00011000U) {
        (void)munmap(reloc_vma, 0x4000U);
        return -24;
    }

    /* Alignment rejection: unaligned DIR64 (+0x04) and unaligned HIGHLOW (+0x02) */
    wr_u16_le(reloc_vma, 0x3008U, (uint16_t)((10U << 12) | 0x004U));
    wr_u16_le(reloc_vma, 0x300AU, 0U);
    if (kira_pe_apply_relocations(&plan, reloc_vma, 0x4000U, &relocs_applied) == KIRA_PE_OK) {
        (void)munmap(reloc_vma, 0x4000U);
        return -25;
    }
    wr_u16_le(reloc_vma, 0x3008U, (uint16_t)((3U << 12) | 0x002U));
    if (kira_pe_apply_relocations(&plan, reloc_vma, 0x4000U, &relocs_applied) == KIRA_PE_OK) {
        (void)munmap(reloc_vma, 0x4000U);
        return -26;
    }

    /* Overflow rejection: DIR64 UINT64_MAX and HIGHLOW UINT32_MAX with positive delta */
    wr_u64_le(reloc_vma, 0x2000U, UINT64_MAX);
    wr_u16_le(reloc_vma, 0x3008U, (uint16_t)((10U << 12) | 0x000U));
    if (kira_pe_apply_relocations(&plan, reloc_vma, 0x4000U, &relocs_applied) == KIRA_PE_OK) {
        (void)munmap(reloc_vma, 0x4000U);
        return -27;
    }
    wr_u32_le(reloc_vma, 0x2008U, UINT32_MAX);
    wr_u16_le(reloc_vma, 0x3008U, (uint16_t)((3U << 12) | 0x008U));
    if (kira_pe_apply_relocations(&plan, reloc_vma, 0x4000U, &relocs_applied) == KIRA_PE_OK) {
        (void)munmap(reloc_vma, 0x4000U);
        return -28;
    }

    /* Atomic no-mutation: valid DIR64 entry followed by overflowing HIGHLOW must leave image unchanged */
    wr_u64_le(reloc_vma, 0x2000U, info.image_base + 0x1000ULL);
    wr_u32_le(reloc_vma, 0x2008U, UINT32_MAX);
    wr_u32_le(reloc_vma, 0x3000U, 0x2000U);
    wr_u32_le(reloc_vma, 0x3004U, 12U);
    wr_u16_le(reloc_vma, 0x3008U, (uint16_t)((10U << 12) | 0x000U));
    wr_u16_le(reloc_vma, 0x300AU, (uint16_t)((3U << 12) | 0x008U));
    if (kira_pe_apply_relocations(&plan, reloc_vma, 0x4000U, &relocs_applied) == KIRA_PE_OK ||
        relocs_applied != 0U ||
        rd_u64_le(reloc_vma, 0x2000U) != info.image_base + 0x1000ULL ||
        rd_u32_le(reloc_vma, 0x2008U) != UINT32_MAX) {
        (void)munmap(reloc_vma, 0x4000U);
        return -42;
    }

    /* HIGH (1) and LOW (2) fixups with delta 0x00010004 (hi=0x0001, lo=0x0004) */
    uint64_t saved_plan_base = plan.image_base;
    plan.image_base = (uint64_t)(uintptr_t)reloc_vma - 0x00010004ULL;
    wr_u16_le(reloc_vma, 0x2010U, 0x0002U);
    wr_u16_le(reloc_vma, 0x2012U, 0x0010U);
    wr_u16_le(reloc_vma, 0x3008U, (uint16_t)((1U << 12) | 0x010U)); /* HIGH */
    wr_u16_le(reloc_vma, 0x300AU, (uint16_t)((2U << 12) | 0x012U)); /* LOW */
    if (kira_pe_apply_relocations(&plan, reloc_vma, 0x4000U, &relocs_applied) != KIRA_PE_OK ||
        relocs_applied != 2U ||
        rd_u16_le(reloc_vma, 0x2010U) != 0x0003U ||
        rd_u16_le(reloc_vma, 0x2012U) != 0x0014U) {
        (void)munmap(reloc_vma, 0x4000U);
        return -43;
    }
    plan.image_base = saved_plan_base;

    /* CFG target verification: small table, >16-entry sorted binary search, and unsorted fallback */
    info.has_load_config             = true;
    info.guard_flags                 = KIRA_PE_GUARD_CF_INSTRUMENTED |
                                       KIRA_PE_GUARD_CF_FUNCTION_TABLE_PRESENT;
    info.guard_cf_function_table_rva = 0x2200U;
    info.guard_cf_function_count     = 3U;
    wr_u32_le(reloc_vma, 0x2200U, 0x1000U);
    wr_u32_le(reloc_vma, 0x2204U, 0x1040U);
    wr_u32_le(reloc_vma, 0x2208U, 0x1100U);
    if (!kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1000U) ||
        !kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1100U) ||
        kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1050U) ||
        kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x2000U) ||
        kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0U)) {
        (void)munmap(reloc_vma, 0x4000U);
        return -29;
    }

    info.guard_cf_function_count = 20U;
    for (uint32_t i = 0U; i < 20U; i++) {
        wr_u32_le(reloc_vma, 0x2200U + (size_t)i * 4U, 0x1000U + i * 0x10U);
    }
    if (!kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1000U) ||
        !kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x10A0U) ||
        !kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1130U) ||
        kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1004U)) {
        (void)munmap(reloc_vma, 0x4000U);
        return -30;
    }

    /* Unsorted fallback: swap first and last entries */
    wr_u32_le(reloc_vma, 0x2200U, 0x1130U);
    wr_u32_le(reloc_vma, 0x2200U + 19U * 4U, 0x1000U);
    if (!kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1000U) ||
        !kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1130U) ||
        kira_pe_verify_cfg_target(&info, reloc_vma, 0x4000U, 0x1004U)) {
        (void)munmap(reloc_vma, 0x4000U);
        return -31;
    }

    /* Discardable section release (PROT_NONE + MADV_DONTNEED) */
    uint32_t discarded_bytes = 0U;
    if (kira_pe_apply_map_plan(&plan, reloc_vma, 0x4000U, false) != KIRA_PE_OK ||
        kira_pe_release_discardable(&plan, reloc_vma, 0x4000U, &discarded_bytes) != KIRA_PE_OK ||
        discarded_bytes != 4096U) {
        (void)munmap(reloc_vma, 0x4000U);
        return -32;
    }
    (void)munmap(reloc_vma, 0x4000U);

    /* Delay-import checks: valid PE32+ descriptor, VA-mode reject, executable phmod reject */
    uint8_t *dpe = ctx->dpe;
    memset(dpe, 0, sizeof(ctx->dpe));
    wr_u16_le(dpe, 0x00U, KIRA_PE_DOS_MAGIC);
    wr_u32_le(dpe, 0x3CU, 0x80U);
    wr_u32_le(dpe, 0x80U, KIRA_PE_NT_SIGNATURE);
    wr_u16_le(dpe, 0x84U, KIRA_PE_MACHINE_AMD64);
    wr_u16_le(dpe, 0x86U, 2U);
    wr_u16_le(dpe, 0x94U, 240U);
    wr_u16_le(dpe, 0x96U, KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_LARGE_ADDR_AWARE);
    wr_u16_le(dpe, 0x98U + 0U, KIRA_PE_MAGIC_PE32_PLUS);
    wr_u32_le(dpe, 0x98U + 16U, 0x1000U);
    wr_u64_le(dpe, 0x98U + 24U, image_base);
    wr_u32_le(dpe, 0x98U + 32U, 0x1000U);
    wr_u32_le(dpe, 0x98U + 36U, 0x0200U);
    wr_u32_le(dpe, 0x98U + 56U, 0x3000U);
    wr_u32_le(dpe, 0x98U + 60U, 0x0400U);
    wr_u16_le(dpe, 0x98U + 68U, KIRA_PE_SUBSYS_WINDOWS_GUI);
    wr_u32_le(dpe, 0x98U + 108U, KIRA_PE_MAX_DATA_DIRS);
    wr_u32_le(dpe, 0x108U + KIRA_PE_DIR_DELAY_IMPORT * 8U + 0U, 0x2000U);
    wr_u32_le(dpe, 0x108U + KIRA_PE_DIR_DELAY_IMPORT * 8U + 4U, 64U);

    size_t ds0 = 0x98U + 240U;
    memcpy(dpe + ds0, ".text\0\0\0", 8U);
    wr_u32_le(dpe, ds0 + 8U, 0x0200U);
    wr_u32_le(dpe, ds0 + 12U, 0x1000U);
    wr_u32_le(dpe, ds0 + 16U, 0x0200U);
    wr_u32_le(dpe, ds0 + 20U, 0x0400U);
    wr_u32_le(dpe, ds0 + 36U, KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_EXECUTE);

    size_t ds1 = ds0 + 40U;
    memcpy(dpe + ds1, ".data\0\0\0", 8U);
    wr_u32_le(dpe, ds1 + 8U, 0x0200U);
    wr_u32_le(dpe, ds1 + 12U, 0x2000U);
    wr_u32_le(dpe, ds1 + 16U, 0x0200U);
    wr_u32_le(dpe, ds1 + 20U, 0x0600U);
    wr_u32_le(dpe, ds1 + 36U, KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_WRITE);

    /* Descriptor at file 0x600 (RVA 0x2000) */
    wr_u32_le(dpe, 0x600U + 0U, 1U);      /* grAttrs: RVA mode */
    wr_u32_le(dpe, 0x600U + 4U, 0x2080U); /* szName */
    wr_u32_le(dpe, 0x600U + 8U, 0x2090U); /* phmod (RW non-exec, 8B-aligned) */
    wr_u32_le(dpe, 0x600U + 12U, 0x20A0U); /* pIAT (non-exec, 8B-aligned) */
    wr_u32_le(dpe, 0x600U + 16U, 0x20B0U); /* pINT */
    wr_u32_le(dpe, 0x600U + 20U, 0x20C0U); /* pBoundIAT */
    wr_u32_le(dpe, 0x600U + 24U, 0x20D0U); /* pUnloadIAT */
    memcpy(dpe + 0x680U, "user32.dll", 11U);
    wr_u64_le(dpe, 0x6B0U, 0x8000000000000001ULL); /* pINT[0] ordinal 1, pINT[1] = 0 */

    if (kira_pe_parse(dpe, sizeof(ctx->dpe), &info) != KIRA_PE_OK) {
        return -37;
    }

    /* Negative: PE32+ descriptor with (attrs & 1U) == 0U (32-bit VA mode) */
    wr_u32_le(dpe, 0x600U + 0U, 0U);
    if (kira_pe_parse(dpe, sizeof(ctx->dpe), &info) != KIRA_PE_ERR_OPT_HEADER) {
        return -38;
    }

    /* Negative: executable phmod pointing into .text (RX) */
    wr_u32_le(dpe, 0x600U + 0U, 1U);
    wr_u32_le(dpe, 0x600U + 8U, 0x1000U);
    if (kira_pe_parse(dpe, sizeof(ctx->dpe), &info) != KIRA_PE_ERR_OPT_HEADER) {
        return -39;
    }

    /* Negative: reserved bits set in grAttrs */
    wr_u32_le(dpe, 0x600U + 8U, 0x2090U);
    wr_u32_le(dpe, 0x600U + 0U, 3U);
    if (kira_pe_parse(dpe, sizeof(ctx->dpe), &info) != KIRA_PE_ERR_OPT_HEADER) {
        return -40;
    }

    /* Negative: partial-null sentinel (zero attrs/name with non-zero phmod) */
    wr_u32_le(dpe, 0x600U + 0U, 0U);
    wr_u32_le(dpe, 0x600U + 4U, 0U);
    if (kira_pe_parse(dpe, sizeof(ctx->dpe), &info) != KIRA_PE_ERR_OPT_HEADER) {
        return -41;
    }

    /* IEEE 802.3 CRC-32 known-answer test ("123456789" -> 0xCBF43926) */
    {
        const uint8_t kat[9] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
        uint32_t crc = kira_pe_crc32_update(0xFFFFFFFFU, kat, sizeof(kat)) ^ 0xFFFFFFFFU;
        if (crc != 0xCBF43926U) {
            return -44;
        }
    }

    /* Stream-mapped >4 MiB PE loading (no 4 MiB cap) + 2 MiB arena + post-reloc/IAT
     * W^X freeze + mseal hook + per-section CRC proof record verification. */
    {
        char tmpl[] = "/tmp/kira_pe_stream_XXXXXX";
        int tfd = mkstemp(tmpl);
        if (tfd < 0) {
            return -45;
        }

        const uint32_t big_raw_off  = 0x0400U;
        const uint32_t big_sec_size = 0x00500000U; /* 5 MiB (> 4 MiB) */
        const uint32_t big_img_size = 0x00600000U; /* 6 MiB */
        uint8_t *big_hdr = ctx->big_hdr;
        memset(big_hdr, 0, sizeof(ctx->big_hdr));
        wr_u16_le(big_hdr, 0x00U, KIRA_PE_DOS_MAGIC);
        wr_u32_le(big_hdr, 0x3CU, 0x80U);
        wr_u32_le(big_hdr, 0x80U, KIRA_PE_NT_SIGNATURE);
        wr_u16_le(big_hdr, 0x84U, KIRA_PE_MACHINE_AMD64);
        wr_u16_le(big_hdr, 0x86U, 2U);
        wr_u16_le(big_hdr, 0x94U, 240U);
        wr_u16_le(big_hdr, 0x96U, KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_LARGE_ADDR_AWARE);
        wr_u16_le(big_hdr, 0x98U + 0U, KIRA_PE_MAGIC_PE32_PLUS);
        wr_u32_le(big_hdr, 0x98U + 16U, 0x00001000U); /* entry_rva in .text */
        wr_u64_le(big_hdr, 0x98U + 24U, image_base);
        wr_u32_le(big_hdr, 0x98U + 32U, 0x1000U);     /* section_alignment */
        wr_u32_le(big_hdr, 0x98U + 36U, 0x0200U);     /* file_alignment */
        wr_u32_le(big_hdr, 0x98U + 56U, big_img_size);
        wr_u32_le(big_hdr, 0x98U + 60U, 0x0400U);
        wr_u16_le(big_hdr, 0x98U + 68U, KIRA_PE_SUBSYS_WINDOWS_GUI);
        wr_u16_le(big_hdr, 0x98U + 70U,
                  KIRA_PE_DLLCHAR_NX_COMPAT | KIRA_PE_DLLCHAR_DYNAMIC_BASE |
                  KIRA_PE_DLLCHAR_HIGH_ENTROPY);
        wr_u32_le(big_hdr, 0x98U + 108U, KIRA_PE_MAX_DATA_DIRS);
        /* DIR_IAT (12) isolated inside .rdata at RVA 0x00501000, size 0x10 */
        wr_u32_le(big_hdr, 0x108U + KIRA_PE_DIR_IAT * 8U + 0U, 0x00501000U);
        wr_u32_le(big_hdr, 0x108U + KIRA_PE_DIR_IAT * 8U + 4U, 0x0010U);

        size_t bs0 = 0x98U + 240U;
        memcpy(big_hdr + bs0, ".text\0\0\0", 8U);
        wr_u32_le(big_hdr, bs0 + 8U, big_sec_size);
        wr_u32_le(big_hdr, bs0 + 12U, 0x00001000U);
        wr_u32_le(big_hdr, bs0 + 16U, big_sec_size);
        wr_u32_le(big_hdr, bs0 + 20U, big_raw_off);
        wr_u32_le(big_hdr, bs0 + 36U,
                  KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_EXECUTE);

        size_t bs1 = bs0 + 40U;
        memcpy(big_hdr + bs1, ".rdata\0\0", 8U);
        wr_u32_le(big_hdr, bs1 + 8U, 0x0200U);
        wr_u32_le(big_hdr, bs1 + 12U, 0x00501000U);
        wr_u32_le(big_hdr, bs1 + 16U, 0x0200U);
        wr_u32_le(big_hdr, bs1 + 20U, big_raw_off + big_sec_size);
        wr_u32_le(big_hdr, bs1 + 36U, KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ);

        off_t target_len = (off_t)(big_raw_off + big_sec_size + 0x0200U);
        bool wrote_ok = (write(tfd, big_hdr, sizeof(ctx->big_hdr)) == (ssize_t)sizeof(ctx->big_hdr)) &&
                        (ftruncate(tfd, target_len) == 0);
        close(tfd);
        if (!wrote_ok) {
            (void)unlink(tmpl);
            return -46;
        }

        kira_pe_info_t *big_info_p = &ctx->big_info;
#define big_info (*big_info_p)
        kira_pe_map_plan_t *big_plan_p = &ctx->big_plan;
#define big_plan (*big_plan_p)
        kira_huge_buf_t big_arena;
        int sm_rc = kira_pe_stream_map_file(tmpl, 4096U, &big_info, &big_plan, &big_arena);
        (void)unlink(tmpl);
        if (sm_rc != KIRA_PE_OK ||
            big_arena.ptr == NULL ||
            !kira_huge_truss_is_aligned(big_arena.ptr, KIRA_HUGEPAGE_SIZE) ||
            big_info.size_of_image != big_img_size ||
            !big_info.iat_isolated) {
            kira_huge_free(&big_arena);
            return -47;
        }

        size_t big_arena_bytes = (big_arena.mapped_len > 0U)
                                     ? big_arena.mapped_len
                                     : kira_huge_align_up((size_t)big_img_size, KIRA_HUGEPAGE_SIZE);

        /* Negative: unsealed writable IAT region must fail closed before freeze */
        ctx->tmp_plan = big_plan;
        kira_pe_map_plan_t *bad_iat_plan_p = &ctx->tmp_plan;
#define bad_iat_plan (*bad_iat_plan_p)
        bad_iat_plan.regions[1].final_prot = PROT_READ | PROT_WRITE;
        kira_pe_section_proof_record_t *sec_proof_p = &ctx->sec_proof;
#define sec_proof (*sec_proof_p)
        if (kira_pe_freeze_post_reloc_wx_mseal(&big_info, &bad_iat_plan,
                                               big_arena.ptr, big_arena_bytes,
                                               0U, 1U, false, &sec_proof) != KIRA_PE_ERR_WX_VIOLATION) {
            kira_huge_free(&big_arena);
            return -48;
        }

        /* Positive: freeze W^X + mseal hook (apply_mseal=false keeps test VMA freeable) */
        int8_t exp_lsm_score = 0;
        uint64_t exp_lsm_digest = 0ULL;
        if (kira_pe_lsm_guard_i8(&big_info, (const uint8_t *)big_arena.ptr,
                                 big_arena_bytes, &exp_lsm_score, &exp_lsm_digest) != KIRA_PE_OK ||
            kira_pe_freeze_post_reloc_wx_mseal(&big_info, &big_plan,
                                               big_arena.ptr, big_arena_bytes,
                                               0U, 1U, false, &sec_proof) != KIRA_PE_OK ||
            !kira_pe_verify_section_proof_record_with_lsm(&sec_proof, exp_lsm_digest) ||
            kira_pe_verify_section_proof_record_with_lsm(&sec_proof, exp_lsm_digest ^ 1ULL) ||
            (exp_lsm_digest != 0ULL && kira_pe_verify_section_proof_record(&sec_proof)) ||
            sec_proof.hugepage_aligned != 1U ||
            sec_proof.iat_sealed_ro != 1U ||
            sec_proof.wx_frozen != 1U ||
            sec_proof.section_count != 2U) {
            kira_huge_free(&big_arena);
            return -49;
        }

        /* Tamper rejection: flipping CRC32 or wx_frozen must fail verification */
        ctx->bad_rec = sec_proof;
        kira_pe_section_proof_record_t *bad_rec_p = &ctx->bad_rec;
#define bad_rec (*bad_rec_p)
        bad_rec.sections[0].crc32_post_seal ^= 0x01U;
        if (kira_pe_verify_section_proof_record_with_lsm(&bad_rec, exp_lsm_digest)) {
            kira_huge_free(&big_arena);
            return -50;
        }
        bad_rec = sec_proof;
        bad_rec.wx_frozen = 0U;
        if (kira_pe_verify_section_proof_record_with_lsm(&bad_rec, exp_lsm_digest)) {
            kira_huge_free(&big_arena);
            return -51;
        }
        bad_rec = sec_proof;
        bad_rec.record_crc32 ^= 0x80U;
        if (kira_pe_verify_section_proof_record_with_lsm(&bad_rec, exp_lsm_digest)) {
            kira_huge_free(&big_arena);
            return -52;
        }

        kira_huge_free(&big_arena);
    }

    /* Negative regression checks: path traversal, truncation, bad magic, negative e_lfanew */
    if (kira_pe_parse_file("../evil.exe", &bad_align) != KIRA_PE_ERR_ARGS ||
        kira_pe_parse_file("/tmp/../evil.exe", &bad_align) != KIRA_PE_ERR_ARGS ||
        kira_pe_parse_file("", &bad_align) != KIRA_PE_ERR_ARGS) {
        return -53;
    }
    if (kira_pe_parse(pe, 32U, &bad_align) != KIRA_PE_ERR_TRUNCATED) {
        return -54;
    }
    uint8_t bad_hdr[64];
    memset(bad_hdr, 0, sizeof(bad_hdr));
    if (kira_pe_parse(bad_hdr, sizeof(bad_hdr), &bad_align) != KIRA_PE_ERR_DOS_MAGIC) {
        return -55;
    }
    wr_u16_le(bad_hdr, 0x00U, KIRA_PE_DOS_MAGIC);
    wr_u32_le(bad_hdr, 0x3CU, 0x80000040U);
    if (kira_pe_parse(bad_hdr, sizeof(bad_hdr), &bad_align) != KIRA_PE_ERR_PE_OFFSET) {
        return -56;
    }

    /* Export resolver checks: sorted ENT, unsorted fallback, ordinal, forwarders */
    {
        uint8_t ed[512];
        memset(ed, 0, sizeof(ed));
        const uint32_t base_rva   = 0x2000U;
        const uint32_t eat_off    = 0x28U;  /* 6 * 4 = 24 bytes -> 0x40 */
        const uint32_t ent_off    = 0x40U;  /* 5 * 4 = 20 bytes -> 0x54 */
        const uint32_t eot_off    = 0x54U;  /* 5 * 2 = 10 bytes -> 0x5E */
        const uint32_t str_off    = 0x60U;

        const char *exp_names[5] = { "Alpha", "Beta", "Gamma", "Omega", "Zeta" };
        uint32_t name_rvas[5];
        size_t cur = str_off;
        for (size_t i = 0U; i < 5U; i++) {
            size_t slen = strlen(exp_names[i]) + 1U;
            memcpy(ed + cur, exp_names[i], slen);
            name_rvas[i] = base_rva + (uint32_t)cur;
            cur += slen;
        }

        const char *fwd_named = "KERNELBASE.CreateFileW";
        const uint32_t fwd_named_rva = base_rva + (uint32_t)cur;
        memcpy(ed + cur, fwd_named, strlen(fwd_named) + 1U);
        cur += strlen(fwd_named) + 1U;

        const char *fwd_ord = "NTDLL.#42";
        const uint32_t fwd_ord_rva = base_rva + (uint32_t)cur;
        memcpy(ed + cur, fwd_ord, strlen(fwd_ord) + 1U);
        cur += strlen(fwd_ord) + 1U;

        const char *fwd_bad = "BADFWD";
        const uint32_t fwd_bad_rva = base_rva + (uint32_t)cur;
        memcpy(ed + cur, fwd_bad, strlen(fwd_bad) + 1U);

        /* Export Directory header (40 bytes) */
        wr_u32_le(ed, 16U, 10U);                   /* Base */
        wr_u32_le(ed, 20U, 6U);                    /* NumberOfFunctions */
        wr_u32_le(ed, 24U, 5U);                    /* NumberOfNames */
        wr_u32_le(ed, 28U, base_rva + eat_off);    /* AddressOfFunctions */
        wr_u32_le(ed, 32U, base_rva + ent_off);    /* AddressOfNames */
        wr_u32_le(ed, 36U, base_rva + eot_off);    /* AddressOfNameOrdinals */

        /* EAT */
        wr_u32_le(ed, eat_off + 0U,  0x1100U);
        wr_u32_le(ed, eat_off + 4U,  0x1200U);
        wr_u32_le(ed, eat_off + 8U,  fwd_named_rva);
        wr_u32_le(ed, eat_off + 12U, fwd_ord_rva);
        wr_u32_le(ed, eat_off + 16U, fwd_bad_rva);
        wr_u32_le(ed, eat_off + 20U, 0x1500U);     /* ordinal-only (15) */

        /* Sorted ENT + EOT */
        for (size_t i = 0U; i < 5U; i++) {
            wr_u32_le(ed, ent_off + i * 4U, name_rvas[i]);
            wr_u16_le(ed, eot_off + i * 2U, (uint16_t)i);
        }

        memset(&bad_align, 0, sizeof(bad_align));
        bad_align.size_of_image = 0x4000U;
        bad_align.num_data_dirs = 1U;
        bad_align.data_dirs[KIRA_PE_DIR_EXPORT].rva  = base_rva;
        bad_align.data_dirs[KIRA_PE_DIR_EXPORT].size = (uint32_t)sizeof(ed);
        bad_align.section_count = 1U;
        bad_align.sections[0].virtual_address = base_rva;
        bad_align.sections[0].virtual_size    = (uint32_t)sizeof(ed);
        bad_align.sections[0].raw_offset      = 0U;
        bad_align.sections[0].raw_size        = (uint32_t)sizeof(ed);

        kira_pe_export_res_t eres;
        /* Sorted ENT binary search */
        if (kira_pe_resolve_export(ed, sizeof(ed), &bad_align, "Beta", false, 0U, &eres) != KIRA_PE_OK ||
            eres.rva != 0x1200U || eres.ordinal != 11U ||
            eres.is_forwarded != 0U || eres.used_linear_fallback != 0U) {
            return -57;
        }
        /* Valid named forwarder */
        if (kira_pe_resolve_export(ed, sizeof(ed), &bad_align, "Gamma", false, 0U, &eres) != KIRA_PE_OK ||
            eres.is_forwarded != 1U || eres.forward_is_ordinal != 0U ||
            strcmp(eres.forward_dll, "KERNELBASE") != 0 ||
            strcmp(eres.forward_sym, "CreateFileW") != 0) {
            return -58;
        }
        /* Valid ordinal forwarder */
        if (kira_pe_resolve_export(ed, sizeof(ed), &bad_align, "Omega", false, 0U, &eres) != KIRA_PE_OK ||
            eres.is_forwarded != 1U || eres.forward_is_ordinal != 1U ||
            strcmp(eres.forward_dll, "NTDLL") != 0 ||
            eres.forward_ordinal != 42U) {
            return -59;
        }
        /* Invalid forwarder in EAT + negative parser checks */
        if (kira_pe_resolve_export(ed, sizeof(ed), &bad_align, "Zeta", false, 0U, &eres) != KIRA_PE_ERR_OPT_HEADER ||
            kira_pe_parse_forwarder("", 0U, &eres) ||
            kira_pe_parse_forwarder(".Sym", 4U, &eres) ||
            kira_pe_parse_forwarder("DLL.", 4U, &eres) ||
            kira_pe_parse_forwarder("DLL.#0", 6U, &eres) ||
            kira_pe_parse_forwarder("DLL.#65536", 10U, &eres) ||
            kira_pe_parse_forwarder("DLL.#12a", 8U, &eres) ||
            kira_pe_parse_forwarder("DLL/A.Sym", 9U, &eres) ||
            kira_pe_parse_forwarder("DLL.A.B", 7U, &eres)) {
            return -60;
        }
        /* Ordinal lookup (valid + out-of-bounds) */
        if (kira_pe_resolve_export(ed, sizeof(ed), &bad_align, NULL, true, 15U, &eres) != KIRA_PE_OK ||
            eres.rva != 0x1500U || eres.ordinal != 15U || eres.is_forwarded != 0U ||
            kira_pe_resolve_export(ed, sizeof(ed), &bad_align, NULL, true, 9U, &eres) != KIRA_PE_ERR_OPT_HEADER ||
            kira_pe_resolve_export(ed, sizeof(ed), &bad_align, NULL, true, 16U, &eres) != KIRA_PE_ERR_OPT_HEADER) {
            return -61;
        }
        /* Unsorted ENT linear fallback */
        wr_u32_le(ed, ent_off + 0U, name_rvas[1]);
        wr_u16_le(ed, eot_off + 0U, 1U);
        wr_u32_le(ed, ent_off + 4U, name_rvas[0]);
        wr_u16_le(ed, eot_off + 4U, 0U);
        if (kira_pe_resolve_export(ed, sizeof(ed), &bad_align, "Beta", false, 0U, &eres) != KIRA_PE_OK ||
            eres.rva != 0x1200U || eres.ordinal != 11U || eres.used_linear_fallback != 1U ||
            kira_pe_resolve_export(ed, sizeof(ed), &bad_align, "NoSuchExport", false, 0U, &eres) != KIRA_PE_ERR_OPT_HEADER) {
            return -62;
        }
    }

    /* Staged W^X relocation, delay-load plan, TLS lifecycle & RT proof checks */
    {
        const size_t img_sz = 0x5000U;
        uint8_t *img = (uint8_t *)calloc(1U, img_sz);
        if (img == NULL) {
            return -63;
        }
        kira_pe_info_t st_info;
        memset(&st_info, 0, sizeof(st_info));
        st_info.format              = KIRA_PE_FMT_PE32_PLUS;
        st_info.image_base          = 0x10000000ULL;
        st_info.size_of_image       = (uint32_t)img_sz;
        st_info.num_data_dirs       = 16U;
        st_info.dll_characteristics = KIRA_PE_DLLCHAR_NX_COMPAT |
                                      KIRA_PE_DLLCHAR_DYNAMIC_BASE |
                                      KIRA_PE_DLLCHAR_GUARD_CF;
        st_info.section_count       = 4U;
        /* .text: mapped RX final, RW staging */
        memcpy(st_info.sections[0].name, ".text", 5U);
        st_info.sections[0].virtual_address = 0x1000U;
        st_info.sections[0].virtual_size    = 0x1000U;
        st_info.sections[0].raw_offset      = 0x1000U;
        st_info.sections[0].raw_size        = 0x1000U;
        st_info.sections[0].characteristics = KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_EXECUTE;
        /* .rdata: mapped RO final, RW staging */
        memcpy(st_info.sections[1].name, ".rdata", 6U);
        st_info.sections[1].virtual_address = 0x2000U;
        st_info.sections[1].virtual_size    = 0x1000U;
        st_info.sections[1].raw_offset      = 0x2000U;
        st_info.sections[1].raw_size        = 0x1000U;
        st_info.sections[1].characteristics = KIRA_PE_SCN_MEM_READ;
        /* .data: RW */
        memcpy(st_info.sections[2].name, ".data", 5U);
        st_info.sections[2].virtual_address = 0x3000U;
        st_info.sections[2].virtual_size    = 0x1000U;
        st_info.sections[2].raw_offset      = 0x3000U;
        st_info.sections[2].raw_size        = 0x1000U;
        st_info.sections[2].characteristics = KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_WRITE;
        /* .reloc: RO */
        memcpy(st_info.sections[3].name, ".reloc", 6U);
        st_info.sections[3].virtual_address = 0x4000U;
        st_info.sections[3].virtual_size    = 0x1000U;
        st_info.sections[3].raw_offset      = 0x4000U;
        st_info.sections[3].raw_size        = 0x1000U;
        st_info.sections[3].characteristics = KIRA_PE_SCN_MEM_READ;

        st_info.data_dirs[KIRA_PE_DIR_BASERELOC].rva  = 0x4000U;
        st_info.data_dirs[KIRA_PE_DIR_BASERELOC].size = 12U;

        /* 1. Misaligned DIR64 relocation must be rejected by validate_basereloc_directory */
        wr_u32_le(img, 0x4000U, 0x2000U);
        wr_u32_le(img, 0x4004U, 12U);
        wr_u16_le(img, 0x4008U, (uint16_t)((10U << 12U) | 0x0004U)); /* 4B-aligned, fails 8B DIR64 */
        wr_u16_le(img, 0x400AU, 0U);
        if (validate_basereloc_directory(img, img_sz, &st_info) != KIRA_PE_ERR_OPT_HEADER) {
            free(img);
            return -64;
        }

        /* 2. Staged relocation allows RX/RO final_prot targets during RW init_prot */
        kira_pe_map_plan_t st_plan;
        memset(&st_plan, 0, sizeof(st_plan));
        st_plan.image_base   = st_info.image_base;
        st_plan.image_size   = (uint32_t)img_sz;
        st_plan.region_count = 4U;
        for (uint32_t i = 0U; i < 4U; i++) {
            memcpy(st_plan.regions[i].name, st_info.sections[i].name, sizeof(st_plan.regions[i].name));
            st_plan.regions[i].rva_start = st_info.sections[i].virtual_address;
            st_plan.regions[i].virt_size = st_info.sections[i].virtual_size;
            st_plan.regions[i].raw_size  = st_info.sections[i].raw_size;
            st_plan.regions[i].init_prot = PROT_READ | PROT_WRITE;
        }
        st_plan.regions[0].final_prot = PROT_READ | PROT_EXEC;
        st_plan.regions[1].final_prot = PROT_READ;
        st_plan.regions[2].final_prot = PROT_READ | PROT_WRITE;
        st_plan.regions[3].final_prot = PROT_READ;

        /* Valid 8B-aligned DIR64 in .text (0x1010) */
        wr_u32_le(img, 0x4000U, 0x1000U);
        wr_u32_le(img, 0x4004U, 12U);
        wr_u16_le(img, 0x4008U, (uint16_t)((10U << 12U) | 0x0010U));
        wr_u16_le(img, 0x400AU, 0U);
        wr_u64_le(img, 0x1010U, st_info.image_base + 0x1000ULL);
        if (validate_basereloc_directory(img, img_sz, &st_info) != KIRA_PE_OK) {
            free(img);
            return -65;
        }
        kira_pe_rt_phase_t rt_phase = KIRA_PE_RT_PHASE_PARSED;
        uint32_t st_applied = 0U;
        if (kira_pe_relocate_staged(&st_plan, &st_info, img, img_sz, &rt_phase, &st_applied) != KIRA_PE_OK ||
            rt_phase != KIRA_PE_RT_PHASE_RELOCATED || st_applied != 1U ||
            rd_u64_le(img, 0x1010U) != (uint64_t)(uintptr_t)img + 0x1000ULL) {
            free(img);
            return -66;
        }
        /* Out-of-order phase rejected */
        if (kira_pe_relocate_staged(&st_plan, &st_info, img, img_sz, &rt_phase, &st_applied) != KIRA_PE_ERR_ARGS) {
            free(img);
            return -67;
        }

        /* 3. Self-overlap with .reloc directory rejected */
        wr_u32_le(img, 0x4000U, 0x4000U);
        wr_u32_le(img, 0x4004U, 12U);
        wr_u16_le(img, 0x4008U, (uint16_t)((10U << 12U) | 0x0000U));
        wr_u16_le(img, 0x400AU, 0U);
        rt_phase = KIRA_PE_RT_PHASE_PARSED;
        if (kira_pe_relocate_staged(&st_plan, &st_info, img, img_sz, &rt_phase, &st_applied) != KIRA_PE_ERR_OPT_HEADER ||
            rt_phase != KIRA_PE_RT_PHASE_PARSED) {
            free(img);
            return -68;
        }

        /* 4. IMAGE_FILE_RELOCS_STRIPPED conflict check */
        st_info.characteristics |= KIRA_PE_CHAR_RELOCS_STRIPPED;
        if (kira_pe_relocate_staged(&st_plan, &st_info, img, img_sz, &rt_phase, &st_applied) != KIRA_PE_ERR_WX_VIOLATION) {
            free(img);
            return -69;
        }
        st_plan.image_base = (uint64_t)(uintptr_t)img;
        if (kira_pe_relocate_staged(&st_plan, &st_info, img, img_sz, &rt_phase, &st_applied) != KIRA_PE_OK ||
            st_applied != 0U || rt_phase != KIRA_PE_RT_PHASE_RELOCATED) {
            free(img);
            return -70;
        }
        st_info.characteristics &= (uint16_t)~KIRA_PE_CHAR_RELOCS_STRIPPED;
        st_plan.image_base = st_info.image_base;

        /* 5. Delay-load binding plan with dlattrRva, phmod, pIAT, pINT, pUnloadIAT */
        st_info.data_dirs[KIRA_PE_DIR_DELAY_IMPORT].rva  = 0x2100U;
        st_info.data_dirs[KIRA_PE_DIR_DELAY_IMPORT].size = 64U;
        wr_u32_le(img, 0x2100U + 0U, 1U);       /* grAttrs = dlattrRva */
        wr_u32_le(img, 0x2100U + 4U, 0x2200U);  /* szName */
        wr_u32_le(img, 0x2100U + 8U, 0x3100U);  /* phmod (.data, RW) */
        wr_u32_le(img, 0x2100U + 12U, 0x2300U); /* pIAT (.rdata, non-exec) */
        wr_u32_le(img, 0x2100U + 16U, 0x2320U); /* pINT */
        wr_u32_le(img, 0x2100U + 24U, 0x2340U); /* pUnloadIAT */
        memcpy(img + 0x2200U, "dxgi.dll\0", 9U);
        wr_u64_le(img, 0x2320U, 0x8000000000000001ULL); /* ordinal 1 */
        wr_u64_le(img, 0x2328U, 0ULL);

        kira_pe_delay_slot_record_t dl_slots[4];
        size_t dl_count = 0U;
        if (kira_pe_plan_delay_imports(img, img_sz, &st_info, dl_slots, 4U, &dl_count) != KIRA_PE_OK ||
            dl_count != 1U ||
            strcmp(dl_slots[0].dll_name, "dxgi.dll") != 0 ||
            (dl_slots[0].flags & (KIRA_PE_DL_ATTR_RVA | KIRA_PE_DL_FLAG_CFG_CHECKED | KIRA_PE_DL_FLAG_HAS_UNLOAD)) !=
                (KIRA_PE_DL_ATTR_RVA | KIRA_PE_DL_FLAG_CFG_CHECKED | KIRA_PE_DL_FLAG_HAS_UNLOAD) ||
            dl_slots[0].thunk_count != 1U ||
            dl_slots[0].slot_digest == 0ULL) {
            free(img);
            return -71;
        }

        /* 6. TLS lifecycle plan & InLoadOrder forward ATTACH / reverse DETACH */
        st_info.data_dirs[KIRA_PE_DIR_TLS].rva  = 0x2400U;
        st_info.data_dirs[KIRA_PE_DIR_TLS].size = 40U;
        wr_u64_le(img, 0x2400U + 0U, st_info.image_base + 0x3200ULL);
        wr_u64_le(img, 0x2400U + 8U, st_info.image_base + 0x3220ULL);
        wr_u64_le(img, 0x2400U + 16U, st_info.image_base + 0x3240ULL);
        wr_u64_le(img, 0x2400U + 24U, st_info.image_base + 0x2480ULL);
        wr_u64_le(img, 0x2480U + 0U, st_info.image_base + 0x1020ULL);
        wr_u64_le(img, 0x2480U + 8U, 0ULL);

        kira_pe_tls_slot_record_t tls_mods[2];
        if (kira_pe_plan_tls_lifecycle(img, img_sz, &st_info, st_info.image_base,
                                       0U, 1U, &tls_mods[0]) != KIRA_PE_OK ||
            tls_mods[0].callback_count != 1U ||
            tls_mods[0].callback_rvas[0] != 0x1020U ||
            tls_mods[0].module_digest == 0ULL) {
            free(img);
            return -72;
        }
        tls_mods[0].callback_rvas[1] = 0x1040U;
        tls_mods[0].callback_count   = 2U;
        memset(&tls_mods[1], 0, sizeof(tls_mods[1]));
        tls_mods[1].module_index     = 1U;
        tls_mods[1].callback_count   = 1U;
        tls_mods[1].callback_rvas[0] = 0x1100U;
        tls_mods[1].module_digest    = 0xCAFEBABE12345678ULL;

        kira_pe_tls_schedule_entry_t sched[4];
        size_t sched_cnt = 0U;
        if (kira_pe_tls_schedule_order(tls_mods, 2U, KIRA_PE_TLS_REASON_ATTACH,
                                       sched, 4U, &sched_cnt) != KIRA_PE_OK ||
            sched_cnt != 3U ||
            sched[0].module_index != 0U || sched[0].callback_rva != 0x1020U ||
            sched[1].module_index != 0U || sched[1].callback_rva != 0x1040U ||
            sched[2].module_index != 1U || sched[2].callback_rva != 0x1100U) {
            free(img);
            return -73;
        }
        if (kira_pe_tls_schedule_order(tls_mods, 2U, KIRA_PE_TLS_REASON_DETACH,
                                       sched, 4U, &sched_cnt) != KIRA_PE_OK ||
            sched_cnt != 3U ||
            sched[0].module_index != 1U || sched[0].callback_rva != 0x1100U ||
            sched[1].module_index != 0U || sched[1].callback_rva != 0x1040U ||
            sched[2].module_index != 0U || sched[2].callback_rva != 0x1020U) {
            free(img);
            return -74;
        }

        /* 7. Runtime proof commit with 0-float INT8 guard & FNV-1a/CRC32 chain */
        kira_pe_rt_proof_t rt_proof;
        rt_phase = KIRA_PE_RT_PHASE_PARSED;
        if (kira_pe_commit_rt_proof(&st_info, img, img_sz, &rt_phase, st_applied,
                                    dl_slots, dl_count, tls_mods, 2U, true,
                                    &rt_proof) != KIRA_PE_ERR_ARGS) {
            free(img);
            return -75;
        }
        rt_phase = KIRA_PE_RT_PHASE_TLS_READY;
        if (kira_pe_commit_rt_proof(&st_info, img, img_sz, &rt_phase, st_applied,
                                    dl_slots, dl_count, tls_mods, 2U, true,
                                    &rt_proof) != KIRA_PE_OK ||
            rt_phase != KIRA_PE_RT_PHASE_WX_SEALED ||
            rt_proof.phase != KIRA_PE_RT_PHASE_WX_SEALED ||
            rt_proof.lsm_guard_score_i8 >= 64 ||
            rt_proof.crc32_digest == 0U ||
            rt_proof.fnv1a_chain_digest == 0ULL) {
            free(img);
            return -76;
        }

        free(img);
    }

    /* Export ordinal bounds regression check: valid ordinal passes, >= num_funcs fails closed */
    {
        uint8_t *exp_pe = ctx->pe;
        memset(exp_pe, 0, sizeof(ctx->pe));
        wr_u16_le(exp_pe, 0x00U, KIRA_PE_DOS_MAGIC);
        wr_u32_le(exp_pe, 0x3CU, 0x80U);
        wr_u32_le(exp_pe, 0x80U, KIRA_PE_NT_SIGNATURE);
        wr_u16_le(exp_pe, 0x84U, KIRA_PE_MACHINE_AMD64);
        wr_u16_le(exp_pe, 0x86U, 1U);
        wr_u16_le(exp_pe, 0x94U, 240U);
        wr_u16_le(exp_pe, 0x96U, KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_DLL);
        wr_u16_le(exp_pe, 0x98U + 0U, KIRA_PE_MAGIC_PE32_PLUS);
        wr_u32_le(exp_pe, 0x98U + 16U, 0x1000U);
        wr_u64_le(exp_pe, 0x98U + 24U, 0x140000000ULL);
        wr_u32_le(exp_pe, 0x98U + 32U, 0x1000U);
        wr_u32_le(exp_pe, 0x98U + 36U, 0x0200U);
        wr_u32_le(exp_pe, 0x98U + 56U, 0x2000U);
        wr_u32_le(exp_pe, 0x98U + 60U, 0x0400U);
        wr_u16_le(exp_pe, 0x98U + 68U, KIRA_PE_SUBSYS_WINDOWS_GUI);
        wr_u32_le(exp_pe, 0x98U + 108U, KIRA_PE_MAX_DATA_DIRS);
        wr_u32_le(exp_pe, 0x108U + KIRA_PE_DIR_EXPORT * 8U + 0U, 0x1000U);
        wr_u32_le(exp_pe, 0x108U + KIRA_PE_DIR_EXPORT * 8U + 4U, 0x00C0U);

        size_t es0 = 0x98U + 240U;
        memcpy(exp_pe + es0, ".edata\0\0", 8U);
        wr_u32_le(exp_pe, es0 + 8U, 0x0200U);
        wr_u32_le(exp_pe, es0 + 12U, 0x1000U);
        wr_u32_le(exp_pe, es0 + 16U, 0x0200U);
        wr_u32_le(exp_pe, es0 + 20U, 0x0400U);
        wr_u32_le(exp_pe, es0 + 36U, KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ);

        /* Export dir at file 0x400 (RVA 0x1000): 1 func, 1 name */
        wr_u32_le(exp_pe, 0x400U + 12U, 0x1060U); /* module name RVA */
        wr_u32_le(exp_pe, 0x400U + 16U, 1U);      /* ordinal base */
        wr_u32_le(exp_pe, 0x400U + 20U, 1U);      /* num_funcs */
        wr_u32_le(exp_pe, 0x400U + 24U, 1U);      /* num_names */
        wr_u32_le(exp_pe, 0x400U + 28U, 0x1040U); /* EAT RVA */
        wr_u32_le(exp_pe, 0x400U + 32U, 0x1048U); /* ENT RVA */
        wr_u32_le(exp_pe, 0x400U + 36U, 0x1050U); /* EOT RVA */
        wr_u32_le(exp_pe, 0x440U, 0x1000U);       /* EAT[0] */
        wr_u32_le(exp_pe, 0x448U, 0x1068U);       /* ENT[0] */
        wr_u16_le(exp_pe, 0x450U, 0U);            /* EOT[0] = 0 (valid) */
        memcpy(exp_pe + 0x460U, "t.dll", 6U);
        memcpy(exp_pe + 0x468U, "fn", 3U);

        kira_pe_info_t exp_info;
        if (kira_pe_parse(exp_pe, 0x600U, &exp_info) != KIRA_PE_OK) {
            return -77;
        }
        /* Corrupt EOT[0] to 1 (>= num_funcs) -> must fail closed */
        wr_u16_le(exp_pe, 0x450U, 1U);
        if (kira_pe_parse(exp_pe, 0x600U, &exp_info) != KIRA_PE_ERR_OPT_HEADER) {
            return -78;
        }

        /* Forwarder-chain resolution: direct export + cycle detection */
        wr_u16_le(exp_pe, 0x450U, 0U);
        wr_u32_le(exp_pe, 0x440U, 0x1100U); /* EAT[0] outside export dir [0x1000, 0x10C0) */
        if (kira_pe_parse(exp_pe, 0x600U, &exp_info) != KIRA_PE_OK) {
            return -79;
        }
        kira_pe_fwd_module_t fwd_mods[1];
        fwd_mods[0].name = "t.dll";
        fwd_mods[0].buf  = exp_pe;
        fwd_mods[0].len  = 0x600U;
        fwd_mods[0].pe_info = &exp_info;

        kira_pe_fwd_chain_res_t cres;
        if (kira_pe_resolve_forwarder_chain(fwd_mods, 1U, 0U, "fn", false, 0U, &cres) != KIRA_PE_OK ||
            cres.resolved != 1U || cres.hops != 0U || cres.final_rva != 0x1100U ||
            cres.chain_digest == 0ULL) {
            return -80;
        }

        /* Turn EAT[0] into self-forwarder "t.fn" inside export dir -> must detect cycle */
        memcpy(exp_pe + 0x480U, "t.fn", 5U);
        wr_u32_le(exp_pe, 0x440U, 0x1080U);
        if (kira_pe_resolve_forwarder_chain(fwd_mods, 1U, 0U, "fn", false, 0U, &cres) !=
                KIRA_PE_ERR_OPT_HEADER ||
            cres.cycle_detected != 1U) {
            return -81;
        }

        /* Delay-bound verification with absent delay-import directory -> OK */
        kira_pe_delay_bound_res_t dres;
        if (kira_pe_verify_delay_bound_chain(exp_pe, 0x600U, &exp_info,
                                             fwd_mods, 1U, NULL, 0U, true, &dres) != KIRA_PE_OK ||
            (dres.status_flags & KIRA_PE_DL_BOUND_OK) == 0U ||
            dres.proof_digest == 0ULL) {
            return -82;
        }

        /* Delay-bound CFG fail-closed verification (PE32+ with GUARD_CF) */
        {
            uint8_t dl_pe[0x800U];
            memset(dl_pe, 0, sizeof(dl_pe));
            dl_pe[0] = 'M';
            dl_pe[1] = 'Z';
            wr_u32_le(dl_pe, 0x3CU, 0x80U);
            memcpy(dl_pe + 0x80U, "PE\0\0", 4U);
            wr_u16_le(dl_pe, 0x84U, KIRA_PE_MACHINE_AMD64);
            wr_u16_le(dl_pe, 0x86U, 2U);     /* NumberOfSections */
            wr_u16_le(dl_pe, 0x94U, 240U);   /* SizeOfOptionalHeader */
            wr_u16_le(dl_pe, 0x96U, 0x0022U);
            wr_u16_le(dl_pe, 0x98U, KIRA_PE_MAGIC_PE32_PLUS);
            wr_u32_le(dl_pe, 0x98U + 16U, 0x1000U);
            wr_u64_le(dl_pe, 0x98U + 24U, 0x140000000ULL);
            wr_u32_le(dl_pe, 0x98U + 32U, 0x1000U);
            wr_u32_le(dl_pe, 0x98U + 36U, 0x0200U);
            wr_u32_le(dl_pe, 0x98U + 56U, 0x3000U); /* SizeOfImage */
            wr_u32_le(dl_pe, 0x98U + 60U, 0x0400U); /* SizeOfHeaders */
            wr_u16_le(dl_pe, 0x98U + 68U, KIRA_PE_SUBSYS_WINDOWS_GUI);
            wr_u16_le(dl_pe, 0x98U + 70U, KIRA_PE_DLLCHAR_GUARD_CF);
            wr_u32_le(dl_pe, 0x98U + 108U, KIRA_PE_MAX_DATA_DIRS);
            wr_u32_le(dl_pe, 0x108U + KIRA_PE_DIR_DELAY_IMPORT * 8U + 0U, 0x2000U);
            wr_u32_le(dl_pe, 0x108U + KIRA_PE_DIR_DELAY_IMPORT * 8U + 4U, 64U);

            size_t ds0 = 0x98U + 240U;
            memcpy(dl_pe + ds0, ".text\0\0\0", 8U);
            wr_u32_le(dl_pe, ds0 + 8U, 0x0200U);
            wr_u32_le(dl_pe, ds0 + 12U, 0x1000U);
            wr_u32_le(dl_pe, ds0 + 16U, 0x0200U);
            wr_u32_le(dl_pe, ds0 + 20U, 0x0400U);
            wr_u32_le(dl_pe, ds0 + 36U,
                      KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_EXECUTE | KIRA_PE_SCN_MEM_READ);

            size_t ds1 = ds0 + 40U;
            memcpy(dl_pe + ds1, ".rdata\0\0", 8U);
            wr_u32_le(dl_pe, ds1 + 8U, 0x0200U);
            wr_u32_le(dl_pe, ds1 + 12U, 0x2000U);
            wr_u32_le(dl_pe, ds1 + 16U, 0x0200U);
            wr_u32_le(dl_pe, ds1 + 20U, 0x0600U);
            wr_u32_le(dl_pe, ds1 + 36U,
                      KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ);

            /* Delay descriptor at file 0x600 (RVA 0x2000): RVA-mode (attrs=1) */
            wr_u32_le(dl_pe, 0x600U + 0U, 1U);      /* attrs: RVA mode */
            wr_u32_le(dl_pe, 0x600U + 4U, 0x2060U); /* name RVA */
            wr_u32_le(dl_pe, 0x600U + 12U, 0x2080U);/* pIAT RVA */
            wr_u32_le(dl_pe, 0x600U + 28U, 0x1234U);/* dwTimeStamp */
            memcpy(dl_pe + 0x660U, "dl.dll", 7U);

            /* Delay-IAT at file 0x680 (RVA 0x2080): 2 valid .text slots + null terminator */
            wr_u64_le(dl_pe, 0x680U, 0x140001100ULL);
            wr_u64_le(dl_pe, 0x688U, 0x140001140ULL);
            wr_u64_le(dl_pe, 0x690U, 0ULL);

            if (kira_pe_parse(dl_pe, sizeof(dl_pe), &exp_info) != KIRA_PE_OK) {
                return -83;
            }
            /* Both slots valid -> OK with cfg_verified_count == 2 */
            if (kira_pe_verify_delay_bound_chain(dl_pe, sizeof(dl_pe), &exp_info,
                                                 NULL, 0U, dl_pe, sizeof(dl_pe),
                                                 true, &dres) != KIRA_PE_OK ||
                dres.cfg_verified_count != 2U ||
                (dres.status_flags & KIRA_PE_DL_BOUND_CFG_OK) == 0U) {
                return -84;
            }
            /* Missing image backing when GUARD_CF required -> fail closed */
            if (kira_pe_verify_delay_bound_chain(dl_pe, sizeof(dl_pe), &exp_info,
                                                 NULL, 0U, NULL, 0U,
                                                 true, &dres) != KIRA_PE_ERR_OPT_HEADER ||
                (dres.status_flags & KIRA_PE_DL_BOUND_CFG_FAIL) == 0U) {
                return -85;
            }
            /* Corrupt 2nd slot to <= image_base -> must fail closed */
            wr_u64_le(dl_pe, 0x688U, 0x140000000ULL);
            if (kira_pe_verify_delay_bound_chain(dl_pe, sizeof(dl_pe), &exp_info,
                                                 NULL, 0U, dl_pe, sizeof(dl_pe),
                                                 true, &dres) != KIRA_PE_ERR_OPT_HEADER ||
                (dres.status_flags & KIRA_PE_DL_BOUND_CFG_FAIL) == 0U) {
                return -86;
            }
            /* Corrupt 2nd slot to out-of-image RVA -> must fail closed */
            wr_u64_le(dl_pe, 0x688U, 0x140009000ULL);
            if (kira_pe_verify_delay_bound_chain(dl_pe, sizeof(dl_pe), &exp_info,
                                                 NULL, 0U, dl_pe, sizeof(dl_pe),
                                                 true, &dres) != KIRA_PE_ERR_OPT_HEADER ||
                (dres.status_flags & KIRA_PE_DL_BOUND_CFG_FAIL) == 0U) {
                return -87;
            }
            /* Empty delay-IAT (first slot == 0) with GUARD_CF -> must fail closed */
            wr_u64_le(dl_pe, 0x680U, 0ULL);
            if (kira_pe_verify_delay_bound_chain(dl_pe, sizeof(dl_pe), &exp_info,
                                                 NULL, 0U, dl_pe, sizeof(dl_pe),
                                                 true, &dres) != KIRA_PE_ERR_OPT_HEADER ||
                (dres.status_flags & KIRA_PE_DL_BOUND_CFG_FAIL) == 0U ||
                dres.cfg_verified_count != 0U) {
                return -88;
            }
        }
    }

    /* 16 KiB portable alignment floor helper checks */
    if (kira_pe_effective_page_floor(0U, false) != 4096U ||
        kira_pe_effective_page_floor(0U, true) != 16384U ||
        kira_pe_effective_page_floor(4096U, true) != 16384U ||
        kira_pe_effective_page_floor(65536U, true) != 65536U ||
        kira_pe_effective_page_floor(3000U, true) != 0U) {
        return -89;
    }

    /* Unmapped non-zero GuardXFGCheckFunctionPointer must fail closed */
    {
        uint8_t lc_buf[0x120U];
        memset(lc_buf, 0, sizeof(lc_buf));
        wr_u32_le(lc_buf, 0x00U, 0x120U); /* Size */
        wr_u64_le(lc_buf, 0x118U, 0x140002500ULL); /* unmapped gap RVA 0x2500 */

        kira_pe_info_t xfg_info;
        memset(&xfg_info, 0, sizeof(xfg_info));
        xfg_info.format = KIRA_PE_FMT_PE32_PLUS;
        xfg_info.image_base = 0x140000000ULL;
        xfg_info.size_of_image = 0x4000U;
        xfg_info.num_data_dirs = KIRA_PE_DIR_LOAD_CONFIG + 1U;
        xfg_info.data_dirs[KIRA_PE_DIR_LOAD_CONFIG].rva = 0x1000U;
        xfg_info.data_dirs[KIRA_PE_DIR_LOAD_CONFIG].size = 0x120U;
        xfg_info.section_count = 1U;
        xfg_info.sections[0].virtual_address = 0x1000U;
        xfg_info.sections[0].virtual_size = 0x120U;
        xfg_info.sections[0].raw_offset = 0x0U;
        xfg_info.sections[0].raw_size = 0x120U;

        if (parse_load_config_directory(lc_buf, sizeof(lc_buf), &xfg_info) != KIRA_PE_ERR_OPT_HEADER) {
            return -90;
        }
        /* Mapped RVA within section must succeed */
        wr_u64_le(lc_buf, 0x118U, 0x140001010ULL);
        if (parse_load_config_directory(lc_buf, sizeof(lc_buf), &xfg_info) != KIRA_PE_OK ||
            xfg_info.guard_xfg_check_rva != 0x1010U) {
            return -91;
        }
    }

    /* Streaming relocation applier checks: overflow, density guard, atomic rollback, SHA-256 proof */
    {
        FILE *rfp = tmpfile();
        if (rfp == NULL) {
            return -92;
        }
        uint8_t img_s[4096];
        memset(img_s, 0, sizeof(img_s));
        wr_u64_le(img_s, 0x100U, 0x140001000ULL);
        wr_u32_le(img_s, 0x200U, 0x00402000U);

        uint8_t recs[24];
        /* Entry 0: DIR64 at 0x100 */
        wr_u32_le(recs, 0U, 0x100U);
        wr_u32_le(recs, 4U, 10U);
        /* Entry 1: HIGHLOW at 0x200 */
        wr_u32_le(recs, 8U, 0x200U);
        wr_u32_le(recs, 12U, 3U);
        /* Entry 2: ABSOLUTE padding */
        wr_u32_le(recs, 16U, 0U);
        wr_u32_le(recs, 20U, 0U);

        if (fwrite(recs, 1U, sizeof(recs), rfp) != sizeof(recs) || fflush(rfp) != 0) {
            fclose(rfp);
            return -93;
        }

        uint8_t p1[32], p2[32];
        memset(p1, 0, sizeof(p1));
        memset(p2, 0, sizeof(p2));

        /* Invalid args and offset overflow */
        if (kira_pe_apply_reloc_stream(NULL, img_s, sizeof(img_s), 0U, 3U, 0x1000ULL, p1) >= 0 ||
            kira_pe_apply_reloc_stream(rfp, img_s, sizeof(img_s), UINT64_MAX - 8ULL, 3U, 0x1000ULL, p1) >= 0) {
            fclose(rfp);
            return -94;
        }

        /* Density guard fail-closed (rloc_cnt > img_sz / 8 -> score 127) */
        if (kira_pe_apply_reloc_stream(rfp, img_s, 16U, 0U, 3U, 0x1000ULL, p1) >= 0) {
            fclose(rfp);
            return -95;
        }

        /* Out-of-bounds entry must leave img_s completely untouched (no partial commit) */
        uint8_t bad_recs[16];
        wr_u32_le(bad_recs, 0U, 0x100U);
        wr_u32_le(bad_recs, 4U, 10U);
        wr_u32_le(bad_recs, 8U, 0xFFFU); /* DIR64 overflows 4096-byte image */
        wr_u32_le(bad_recs, 12U, 10U);
        FILE *bfp = tmpfile();
        if (bfp == NULL || fwrite(bad_recs, 1U, sizeof(bad_recs), bfp) != sizeof(bad_recs) || fflush(bfp) != 0) {
            if (bfp != NULL) {
                fclose(bfp);
            }
            fclose(rfp);
            return -96;
        }
        if (kira_pe_apply_reloc_stream(bfp, img_s, sizeof(img_s), 0U, 2U, 0x1000ULL, p1) >= 0 ||
            rd_u64_le(img_s, 0x100U) != 0x140001000ULL) {
            fclose(bfp);
            fclose(rfp);
            return -97;
        }
        fclose(bfp);

        /* Valid apply + repeatable SHA-256 proof */
        if (kira_pe_apply_reloc_stream(rfp, img_s, sizeof(img_s), 0U, 3U, 0x2000ULL, p1) != 0 ||
            rd_u64_le(img_s, 0x100U) != 0x140003000ULL ||
            rd_u32_le(img_s, 0x200U) != 0x00404000U) {
            fclose(rfp);
            return -98;
        }
        uint8_t img_s2[4096];
        memset(img_s2, 0, sizeof(img_s2));
        wr_u64_le(img_s2, 0x100U, 0x140001000ULL);
        wr_u32_le(img_s2, 0x200U, 0x00402000U);
        if (kira_pe_apply_reloc_stream(rfp, img_s2, sizeof(img_s2), 0U, 3U, 0x2000ULL, p2) != 0 ||
            memcmp(p1, p2, sizeof(p1)) != 0) {
            fclose(rfp);
            return -99;
        }
        uint8_t nonzero = 0U;
        for (size_t i = 0U; i < sizeof(p1); i++) {
            nonzero |= p1[i];
        }
        fclose(rfp);
        if (nonzero == 0U) {
            return -100;
        }
    }

    /* Streaming reloc checks: HIGH(1), LOW(2), paired HIGHADJ(4), unpaired EOF, overflow */
    {
        uint8_t img_h[4096];
        memset(img_h, 0, sizeof(img_h));
        wr_u16_le(img_h, 0x100U, 0x1000U); /* HIGH */
        wr_u16_le(img_h, 0x110U, 0x2000U); /* LOW */
        wr_u16_le(img_h, 0x120U, 0x3000U); /* HIGHADJ */
        uint8_t proof_h[32];
        memset(proof_h, 0, sizeof(proof_h));

        /* Positive: HIGH + LOW + paired HIGHADJ (delta = 0x00023456, adj = 0x5000 -> rounds up) */
        uint8_t recs_h[32];
        wr_u32_le(recs_h, 0U, 0x100U);
        wr_u32_le(recs_h, 4U, 1U);     /* HIGH */
        wr_u32_le(recs_h, 8U, 0x110U);
        wr_u32_le(recs_h, 12U, 2U);    /* LOW */
        wr_u32_le(recs_h, 16U, 0x120U);
        wr_u32_le(recs_h, 20U, 4U);    /* HIGHADJ */
        wr_u32_le(recs_h, 24U, 0x5000U);
        wr_u32_le(recs_h, 28U, 0U);    /* companion adjustment */
        FILE *hfp = tmpfile();
        if (hfp == NULL || fwrite(recs_h, 1U, sizeof(recs_h), hfp) != sizeof(recs_h) || fflush(hfp) != 0) {
            if (hfp != NULL) {
                fclose(hfp);
            }
            return -101;
        }
        /* expected:
         *   HIGH: 0x1000 + (0x00023456 >> 16) = 0x1002
         *   LOW:  0x2000 + (0x00023456 & 0xFFFF) = 0x5456
         *   HIGHADJ: ((0x3000 << 16) + 0x5000 + 0x00023456 + 0x8000) >> 16 = 0x3003
         */
        if (kira_pe_apply_reloc_stream(hfp, img_h, sizeof(img_h), 0U, 4U, 0x00023456ULL, proof_h) != 0 ||
            rd_u16_le(img_h, 0x100U) != 0x1002U ||
            rd_u16_le(img_h, 0x110U) != 0x5456U ||
            rd_u16_le(img_h, 0x120U) != 0x3003U) {
            fclose(hfp);
            return -102;
        }
        fclose(hfp);

        /* Negative: unpaired HIGHADJ at EOF must fail with zero partial mutation */
        uint8_t recs_unpaired[16];
        wr_u32_le(recs_unpaired, 0U, 0x100U);
        wr_u32_le(recs_unpaired, 4U, 1U);   /* valid HIGH */
        wr_u32_le(recs_unpaired, 8U, 0x120U);
        wr_u32_le(recs_unpaired, 12U, 4U);  /* unpaired HIGHADJ at EOF */
        FILE *ufp = tmpfile();
        if (ufp == NULL || fwrite(recs_unpaired, 1U, sizeof(recs_unpaired), ufp) != sizeof(recs_unpaired) || fflush(ufp) != 0) {
            if (ufp != NULL) {
                fclose(ufp);
            }
            return -103;
        }
        uint16_t orig_hi = rd_u16_le(img_h, 0x100U);
        if (kira_pe_apply_reloc_stream(ufp, img_h, sizeof(img_h), 0U, 2U, 0x00010000ULL, proof_h) >= 0 ||
            rd_u16_le(img_h, 0x100U) != orig_hi) {
            fclose(ufp);
            return -104;
        }
        fclose(ufp);

        /* Negative: arithmetic overflow on HIGHLOW must fail with zero partial mutation */
        wr_u32_le(img_h, 0x200U, 0xFFFFFFF0U);
        uint8_t recs_ovf[16];
        wr_u32_le(recs_ovf, 0U, 0x100U);
        wr_u32_le(recs_ovf, 4U, 1U);    /* valid HIGH */
        wr_u32_le(recs_ovf, 8U, 0x200U);
        wr_u32_le(recs_ovf, 12U, 3U);   /* overflowing HIGHLOW */
        FILE *ofp = tmpfile();
        if (ofp == NULL || fwrite(recs_ovf, 1U, sizeof(recs_ovf), ofp) != sizeof(recs_ovf) || fflush(ofp) != 0) {
            if (ofp != NULL) {
                fclose(ofp);
            }
            return -105;
        }
        if (kira_pe_apply_reloc_stream(ofp, img_h, sizeof(img_h), 0U, 2U, 0x00010000ULL, proof_h) >= 0 ||
            rd_u16_le(img_h, 0x100U) != orig_hi) {
            fclose(ofp);
            return -106;
        }
        fclose(ofp);
    }

    return 0;
#undef bad_rec
#undef sec_proof
#undef bad_iat_plan
#undef big_plan
#undef big_info
#undef unsealed_iat
#undef bad_align
#undef tampered
#undef proof
#undef plan
#undef info

}

/*
 * Contract: kira_pe_selftest_layer3
 *   requires:   true.
 *   ensures:    allocates kira_pe_selftest_ctx_t on heap (keeping stack < 1 KiB),
 *               invokes kira_pe_selftest_layer3_impl, frees ctx, returns status.
 *   terminates: constant time (bounded by synthetic ~5 MiB test file).
 *   effects:    allocates/frees heap context and executes Layer-3 selftest.
 */
int kira_pe_selftest_layer3(void) {
    kira_pe_selftest_ctx_t *ctx = (kira_pe_selftest_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return -1;
    }
    int rc = kira_pe_selftest_layer3_impl(ctx);
    free(ctx);
    return rc;
}
