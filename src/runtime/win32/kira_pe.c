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
#include <sys/stat.h>
#include <unistd.h>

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

/* -------------------------------------------------------------------------- */
/* Import recording & Graphics API tagging                                    */
/* -------------------------------------------------------------------------- */

/*
 * Contract: tag_imported_dll
 *   requires:   info != NULL && dll != NULL.
 *   ensures:    updates info->gfx_api_mask and subsystem feature flags for
 *               recognized graphics/input/audio/GUI/CLR DLL names.
 *   terminates: constant number of string comparisons.
 *   effects:    mutates info->gfx_api_mask and feature booleans.
 */
static void tag_imported_dll(kira_pe_info_t *info, const char *dll) {
    if (ascii_ieq(dll, "d3d12.dll") || ascii_ieq(dll, "d3d12core.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D12;
    } else if (ascii_ieq(dll, "d3d11.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D11;
    } else if (ascii_ieq(dll, "d3d10.dll") ||
               ascii_ieq(dll, "d3d10_1.dll") ||
               ascii_ieq(dll, "d3d10core.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D10;
    } else if (ascii_ieq(dll, "d3d9.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D9;
    } else if (ascii_ieq(dll, "d3d8.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_D3D8;
    } else if (ascii_ieq(dll, "dxgi.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_DXGI;
    } else if (ascii_ieq(dll, "vulkan-1.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_VULKAN;
    } else if (ascii_ieq(dll, "opengl32.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_OPENGL;
    } else if (ascii_ieq(dll, "ddraw.dll")) {
        info->gfx_api_mask |= KIRA_PE_GFX_DDRAW;
    } else if (ascii_istarts_with(dll, "xinput") ||
               ascii_ieq(dll, "dinput8.dll") ||
               ascii_ieq(dll, "dinput.dll")) {
        info->has_game_input = true;
    } else if (ascii_istarts_with(dll, "xaudio2") ||
               ascii_ieq(dll, "dsound.dll")) {
        info->has_game_audio = true;
    } else if (ascii_ieq(dll, "user32.dll") ||
               ascii_ieq(dll, "gdi32.dll") ||
               ascii_ieq(dll, "comdlg32.dll")) {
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
    tag_imported_dll(info, dll);

    for (size_t i = 0U; i < info->import_count; i++) {
        if (ascii_ieq(info->imports[i], dll)) {
            return;
        }
    }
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
 * Contract: parse_import_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK if import directory is absent or all walked
 *               descriptors, names, and thunk RVAs lie strictly within bounds;
 *               returns < 0 on any truncated or out-of-bounds descriptor.
 *   terminates: bounded by at most 128 descriptors.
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
    if (!kira_pe_rva_to_offset(info, dir_rva, &desc_off) || desc_off >= len) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U && (dir_size < 20U || !range_ok(len, desc_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    size_t thunk_sz = (info->format == KIRA_PE_FMT_PE32_PLUS) ? 8U : 4U;

    /* Each IMAGE_IMPORT_DESCRIPTOR is 20 bytes; cap walk to avoid malformed loops */
    for (size_t i = 0U; i < 128U; i++) {
        size_t step = i * 20U;
        if (dir_size != 0U && step >= (size_t)dir_size) {
            return KIRA_PE_OK;
        }
        if (dir_size != 0U && (size_t)dir_size - step < 20U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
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
        if (orig_first_thunk != 0U) {
            size_t ilt_off = 0U;
            if (!kira_pe_rva_to_offset(info, orig_first_thunk, &ilt_off) ||
                !range_ok(len, ilt_off, thunk_sz)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
        if (first_thunk != 0U) {
            size_t iat_off = 0U;
            if (!kira_pe_rva_to_offset(info, first_thunk, &iat_off) ||
                !range_ok(len, iat_off, thunk_sz)) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
        if (name_rva == 0U) {
            continue;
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
    return KIRA_PE_OK;
}

/*
 * Contract: parse_delay_import_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK if delay-import directory is absent or all
 *               walked descriptors and DLL names lie within bounds; returns < 0
 *               on out-of-bounds or truncated descriptors.
 *   terminates: bounded by at most 64 descriptors.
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
    if (!kira_pe_rva_to_offset(info, dir_rva, &desc_off) || desc_off >= len) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (dir_size != 0U && (dir_size < 32U || !range_ok(len, desc_off, (size_t)dir_size))) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    /* Each ImgDelayDescr is 32 bytes; offset 0 = grAttrs, offset 4 = szName */
    for (size_t i = 0U; i < 64U; i++) {
        size_t step = i * 32U;
        if (dir_size != 0U && step >= (size_t)dir_size) {
            return KIRA_PE_OK;
        }
        if (dir_size != 0U && (size_t)dir_size - step < 32U) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (!range_ok(len, desc_off, step + 32U)) {
            return KIRA_PE_ERR_TRUNCATED;
        }
        size_t cur = desc_off + step;

        uint32_t attrs    = rd_u32_le(buf, cur + 0U);
        uint32_t name_val = rd_u32_le(buf, cur + 4U);
        if (attrs == 0U && name_val == 0U) {
            return KIRA_PE_OK;
        }
        if (name_val == 0U) {
            continue;
        }
        /* Bit 0 of grAttrs indicates RVA-based delay load descriptor (v2) */
        uint32_t name_rva = name_val;
        if ((attrs & 1U) == 0U) {
            if ((uint64_t)name_val < info->image_base) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            uint64_t delta = (uint64_t)name_val - info->image_base;
            if (delta > 0xFFFFFFFFULL) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            name_rva = (uint32_t)delta;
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
    return KIRA_PE_OK;
}

/*
 * Contract: validate_export_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff export directory is absent or its
 *               40-byte header, module name, EAT, ENT, and ordinal tables lie
 *               strictly within file bounds without integer overflow.
 *   terminates: bounded by module name scan (<= 256 bytes).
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

    if (num_funcs > 0U) {
        uint64_t funcs_bytes = (uint64_t)num_funcs * 4ULL;
        size_t funcs_off = 0U;
        if (addr_funcs_rva == 0U || funcs_bytes > (uint64_t)len ||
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
            names_bytes > (uint64_t)len || ords_bytes > (uint64_t)len) {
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
    }

    return KIRA_PE_OK;
}

/*
 * Contract: validate_basereloc_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff base relocation directory is absent or
 *               every IMAGE_BASE_RELOCATION block has SizeOfBlock >= 8,
 *               2-byte alignment, and fits strictly within dir_size and len.
 *   terminates: bounded by dir_size / 8 blocks (pos strictly increases by >= 8).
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
    if (dir_rva == 0U || dir_size == 0U) {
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
        uint32_t block_size = rd_u32_le(buf, reloc_off + pos + 4U);
        if (block_size < 8U || (block_size & 1U) != 0U ||
            (size_t)block_size > total - pos) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        pos += (size_t)block_size;
    }
    return KIRA_PE_OK;
}

/*
 * Contract: validate_tls_directory
 *   requires:   buf != NULL && info != NULL.
 *   ensures:    returns KIRA_PE_OK iff TLS directory is absent or its
 *               PE32 (24B) / PE32+ (40B) descriptor, raw data VA range, and
 *               callback array VA resolve within bounds.
 *   terminates: constant time.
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
    if (dir_rva == 0U) {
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
    uint64_t cb_va    = 0ULL;
    if (info->format == KIRA_PE_FMT_PE32_PLUS) {
        start_va = rd_u64_le(buf, tls_off + 0U);
        end_va   = rd_u64_le(buf, tls_off + 8U);
        cb_va    = rd_u64_le(buf, tls_off + 24U);
    } else {
        start_va = (uint64_t)rd_u32_le(buf, tls_off + 0U);
        end_va   = (uint64_t)rd_u32_le(buf, tls_off + 4U);
        cb_va    = (uint64_t)rd_u32_le(buf, tls_off + 12U);
    }

    if (start_va != 0ULL && end_va != 0ULL && end_va < start_va) {
        return KIRA_PE_ERR_OPT_HEADER;
    }

    if (cb_va != 0ULL) {
        if (cb_va < info->image_base) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        uint64_t cb_delta = cb_va - info->image_base;
        if (cb_delta > 0xFFFFFFFFULL) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        size_t cb_off = 0U;
        if (!kira_pe_rva_to_offset(info, (uint32_t)cb_delta, &cb_off) ||
            !range_ok(len, cb_off, ptr_sz)) {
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
 *               valid BeginAddress <= EndAddress ranges within image bounds.
 *   terminates: bounded by dir_size / 12 entries on AMD64, constant on ARM.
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
    if (dir_rva == 0U || dir_size == 0U) {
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
            uint32_t begin_rva = rd_u32_le(buf, cur + 0U);
            uint32_t end_rva   = rd_u32_le(buf, cur + 4U);
            if (end_rva < begin_rva) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
            if (info->size_of_image > 0U && end_rva > info->size_of_image) {
                return KIRA_PE_ERR_OPT_HEADER;
            }
        }
    } else if (info->machine == KIRA_PE_MACHINE_ARM64 ||
               info->machine == KIRA_PE_MACHINE_ARM64EC ||
               info->machine == KIRA_PE_MACHINE_ARMNT) {
        if ((dir_size % 8U) != 0U) {
            return KIRA_PE_ERR_OPT_HEADER;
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
        size_t padded = ((size_t)dw_len + 7U) & ~(size_t)7U;
        if (padded >= cert_size - pos) {
            break;
        }
        pos += padded;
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
 *   ensures:    if rva maps to a backed section byte or PE header, writes raw
 *               file offset to *out_offset without overflow and returns true;
 *               otherwise leaves *out_offset unmodified and returns false.
 *   terminates: bounded by info->section_count <= KIRA_PE_MAX_SECTIONS.
 *   effects:    writes *out_offset on success.
 */
bool kira_pe_rva_to_offset(const kira_pe_info_t *info, uint32_t rva, size_t *out_offset) {
    if (info == NULL || out_offset == NULL) {
        return false;
    }
    size_t count = info->section_count;
    if (count > KIRA_PE_MAX_SECTIONS) {
        count = KIRA_PE_MAX_SECTIONS;
    }
    for (size_t i = 0U; i < count; i++) {
        const kira_pe_section_t *s = &info->sections[i];
        uint32_t span = s->virtual_size;
        if (s->raw_size > span) {
            span = s->raw_size;
        }
        if (span == 0U) {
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
 *               flags plus W+X section detection from *info.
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

    out->nx_compat    = (info->dll_characteristics & KIRA_PE_DLLCHAR_NX_COMPAT) != 0U;
    out->dynamic_base = (info->dll_characteristics & KIRA_PE_DLLCHAR_DYNAMIC_BASE) != 0U;
    out->high_entropy = (info->dll_characteristics & KIRA_PE_DLLCHAR_HIGH_ENTROPY) != 0U;
    out->guard_cf     = (info->dll_characteristics & KIRA_PE_DLLCHAR_GUARD_CF) != 0U;
    out->no_seh       = (info->dll_characteristics & KIRA_PE_DLLCHAR_NO_SEH) != 0U;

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

/* -------------------------------------------------------------------------- */
/* Core PE parser                                                             */
/* -------------------------------------------------------------------------- */

/*
 * Contract: kira_pe_parse
 *   requires:   buf != NULL && out != NULL.
 *   ensures:    validates DOS/NT/COFF/Optional PE32/PE32+ headers, section
 *               table, and export/import/delay-import/reloc/TLS/.pdata/
 *               Authenticode directories fail-closed without integer overflow;
 *               returns KIRA_PE_OK on valid PE or < 0 on reject.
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

    if (out->size_of_headers > 0U && (uint64_t)out->size_of_headers > (uint64_t)len) {
        return KIRA_PE_ERR_OPT_HEADER;
    }
    if (out->size_of_image > 0U) {
        if (out->size_of_headers > out->size_of_image) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
        if (out->entry_rva >= out->size_of_image) {
            return KIRA_PE_ERR_OPT_HEADER;
        }
    }
    if (out->section_alignment != 0U && out->file_alignment != 0U &&
        out->section_alignment < out->file_alignment) {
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
            if (out->size_of_image > 0U && dir_rva != 0U &&
                dir_rva + dir_size > out->size_of_image) {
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
    if (out->size_of_headers > 0U && (size_t)out->size_of_headers < headers_end) {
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

        /* Reject virtual or raw section ranges that wrap 32-bit space or exceed file */
        uint32_t vspan = (raw_size > virtual_size) ? raw_size : virtual_size;
        if (vspan > 0U && virtual_address == 0U) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (virtual_address > UINT32_MAX - vspan) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (out->size_of_image > 0U &&
            (virtual_address >= out->size_of_image ||
             virtual_address + virtual_size > out->size_of_image)) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (raw_offset > UINT32_MAX - raw_size ||
            (uint64_t)raw_offset + (uint64_t)raw_size > (uint64_t)len ||
            !range_ok(len, (size_t)raw_offset, (size_t)raw_size)) {
            return KIRA_PE_ERR_SECTIONS;
        }
        if (raw_size > 0U && (size_t)raw_offset < headers_end) {
            return KIRA_PE_ERR_SECTIONS;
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

    /* 6. Fail-closed Data Directory validation & Import/Delay-Import parsing */
    int dir_rc = validate_export_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        return dir_rc;
    }
    dir_rc = parse_import_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        return dir_rc;
    }
    dir_rc = parse_delay_import_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        return dir_rc;
    }
    dir_rc = validate_basereloc_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        return dir_rc;
    }
    dir_rc = validate_tls_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        return dir_rc;
    }
    dir_rc = validate_exception_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        return dir_rc;
    }
    dir_rc = validate_security_directory(buf, len, out);
    if (dir_rc != KIRA_PE_OK) {
        return dir_rc;
    }

    /* 7. Classify application & compute Proton/DXVK/VKD3D routing */
    kira_pe_classify(out);

    return KIRA_PE_OK;
}

/*
 * Contract: kira_pe_parse_file
 *   requires:   path != NULL && path[0] != '\0' && out != NULL.
 *   ensures:    opens regular file without following symlinks, stages up to
 *               KIRA_PE_MAX_FILE_SIZE in a 2 MiB MADV_HUGEPAGE arena (with
 *               clean munmap/release), and delegates to kira_pe_parse.
 *   terminates: bounded by file size <= KIRA_PE_MAX_FILE_SIZE.
 *   effects:    reads filesystem via fd, allocates/maps & frees staging arena,
 *               writes *out.
 */
int kira_pe_parse_file(const char *path, kira_pe_info_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (path == NULL || path[0] == '\0' || out == NULL) {
        return KIRA_PE_ERR_ARGS;
    }

    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return KIRA_PE_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_PE_ERR_IO;
    }
    if (st.st_size < 0) {
        close(fd);
        return KIRA_PE_ERR_IO;
    }
    if ((uint64_t)st.st_size > (uint64_t)KIRA_PE_MAX_FILE_SIZE ||
        (uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        close(fd);
        return KIRA_PE_ERR_TOO_LARGE;
    }

    size_t len = (size_t)st.st_size;
    size_t alloc_len = (len > 0U) ? len : 1U;
    kira_huge_buf_t staging;
    if (!kira_huge_alloc(alloc_len, false, &staging)) {
        close(fd);
        return KIRA_PE_ERR_IO;
    }
    uint8_t *buf = (uint8_t *)staging.ptr;

    size_t total = 0U;
    while (total < len) {
        ssize_t n = read(fd, buf + total, len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            kira_huge_free(&staging);
            close(fd);
            return KIRA_PE_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);

    if (total != len) {
        kira_huge_free(&staging);
        return KIRA_PE_ERR_IO;
    }

    int rc = kira_pe_parse(buf, len, out);
    kira_huge_free(&staging);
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
        case KIRA_PE_OK:            return "OK";
        case KIRA_PE_ERR_ARGS:      return "Invalid arguments";
        case KIRA_PE_ERR_TRUNCATED: return "Buffer truncated";
        case KIRA_PE_ERR_DOS_MAGIC: return "Invalid DOS MZ header";
        case KIRA_PE_ERR_PE_OFFSET: return "Invalid or out-of-bounds PE offset";
        case KIRA_PE_ERR_PE_MAGIC:  return "Invalid PE signature";
        case KIRA_PE_ERR_OPT_HEADER:return "Invalid or truncated Optional Header";
        case KIRA_PE_ERR_OPT_MAGIC: return "Unsupported Optional Header magic";
        case KIRA_PE_ERR_SECTIONS:  return "Section table out of bounds";
        case KIRA_PE_ERR_IO:        return "File I/O error";
        case KIRA_PE_ERR_TOO_LARGE: return "File exceeds maximum size";
        default:                    return "Unknown PE error";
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
        uint32_t    bit;
        const char *label;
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
