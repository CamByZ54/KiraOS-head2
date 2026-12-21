#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_darwin_abi.h"

/*
 * Contract: kira_darwin_abi_module
 *   requires:   non-NULL load-command/image/SUD pointers and explicit buffer lengths.
 *   ensures:    enforces bounded LC_RPATH (no NUL/dotdot/backslash), overflow-safe LC_DYLD_CHAINED_FIXUPS, and valid SUD/syscall mappings.
 *   terminates: bounded by KIRA_DARWIN_SYSCALL_LUT_COUNT, cmdsize, and KIRA_DARWIN_FIXUPS_MAX_SEGMENTS.
 *   effects:    writes caller-provided output/SUD structs only; zero heap or global mutable state.
 */

#include <string.h>

/* Architectural upper bounds for XNU BSD syscalls and Mach traps */
#define KIRA_DARWIN_BSD_MAX_NR   556U
#define KIRA_DARWIN_MACH_MAX_NR  127U

/*
 * Static const 36-entry Darwin BSD/Mach -> Linux x86_64 syscall LUT.
 * Placed strictly in .rodata (0 B BSS).
 */
static const kira_darwin_syscall_map_t k_darwin_syscall_lut[KIRA_DARWIN_SYSCALL_LUT_COUNT] = {
    /* Core BSD syscalls (class 0x02000000) */
    { KIRA_DARWIN_CLASS_BSD | 1U,   60,  KIRA_DARWIN_SC_DIRECT,      1U, "exit" },
    { KIRA_DARWIN_CLASS_BSD | 2U,   57,  KIRA_DARWIN_SC_DIRECT,      0U, "fork" },
    { KIRA_DARWIN_CLASS_BSD | 3U,   0,   KIRA_DARWIN_SC_DIRECT,      3U, "read" },
    { KIRA_DARWIN_CLASS_BSD | 4U,   1,   KIRA_DARWIN_SC_DIRECT,      3U, "write" },
    { KIRA_DARWIN_CLASS_BSD | 5U,   2,   KIRA_DARWIN_SC_FLAGS_SHIM,  3U, "open" },
    { KIRA_DARWIN_CLASS_BSD | 6U,   3,   KIRA_DARWIN_SC_DIRECT,      1U, "close" },
    { KIRA_DARWIN_CLASS_BSD | 7U,   61,  KIRA_DARWIN_SC_STRUCT_SHIM, 4U, "wait4" },
    { KIRA_DARWIN_CLASS_BSD | 10U,  87,  KIRA_DARWIN_SC_DIRECT,      1U, "unlink" },
    { KIRA_DARWIN_CLASS_BSD | 20U,  39,  KIRA_DARWIN_SC_DIRECT,      0U, "getpid" },
    { KIRA_DARWIN_CLASS_BSD | 24U,  102, KIRA_DARWIN_SC_DIRECT,      0U, "getuid" },
    { KIRA_DARWIN_CLASS_BSD | 25U,  107, KIRA_DARWIN_SC_DIRECT,      0U, "geteuid" },
    { KIRA_DARWIN_CLASS_BSD | 33U,  21,  KIRA_DARWIN_SC_DIRECT,      2U, "access" },
    { KIRA_DARWIN_CLASS_BSD | 41U,  32,  KIRA_DARWIN_SC_DIRECT,      1U, "dup" },
    { KIRA_DARWIN_CLASS_BSD | 42U,  22,  KIRA_DARWIN_SC_RET_PAIR,    0U, "pipe" },
    { KIRA_DARWIN_CLASS_BSD | 43U,  108, KIRA_DARWIN_SC_DIRECT,      0U, "getegid" },
    { KIRA_DARWIN_CLASS_BSD | 47U,  104, KIRA_DARWIN_SC_DIRECT,      0U, "getgid" },
    { KIRA_DARWIN_CLASS_BSD | 54U,  16,  KIRA_DARWIN_SC_FLAGS_SHIM,  3U, "ioctl" },
    { KIRA_DARWIN_CLASS_BSD | 73U,  11,  KIRA_DARWIN_SC_DIRECT,      2U, "munmap" },
    { KIRA_DARWIN_CLASS_BSD | 74U,  10,  KIRA_DARWIN_SC_DIRECT,      3U, "mprotect" },
    { KIRA_DARWIN_CLASS_BSD | 90U,  33,  KIRA_DARWIN_SC_DIRECT,      2U, "dup2" },
    { KIRA_DARWIN_CLASS_BSD | 92U,  72,  KIRA_DARWIN_SC_FLAGS_SHIM,  3U, "fcntl" },
    { KIRA_DARWIN_CLASS_BSD | 97U,  41,  KIRA_DARWIN_SC_FLAGS_SHIM,  3U, "socket" },
    { KIRA_DARWIN_CLASS_BSD | 98U,  42,  KIRA_DARWIN_SC_STRUCT_SHIM, 3U, "connect" },
    { KIRA_DARWIN_CLASS_BSD | 116U, 96,  KIRA_DARWIN_SC_STRUCT_SHIM, 2U, "gettimeofday" },
    { KIRA_DARWIN_CLASS_BSD | 189U, 5,   KIRA_DARWIN_SC_STRUCT_SHIM, 2U, "fstat" },
    { KIRA_DARWIN_CLASS_BSD | 197U, 9,   KIRA_DARWIN_SC_FLAGS_SHIM,  6U, "mmap" },
    { KIRA_DARWIN_CLASS_BSD | 199U, 8,   KIRA_DARWIN_SC_DIRECT,      3U, "lseek" },
    { KIRA_DARWIN_CLASS_BSD | 202U, 156, KIRA_DARWIN_SC_EMULATED,    6U, "sysctl" },
    { KIRA_DARWIN_CLASS_BSD | 338U, 4,   KIRA_DARWIN_SC_STRUCT_SHIM, 2U, "stat64" },
    { KIRA_DARWIN_CLASS_BSD | 362U, 291, KIRA_DARWIN_SC_EMULATED,    0U, "kqueue" },
    { KIRA_DARWIN_CLASS_BSD | 363U, 232, KIRA_DARWIN_SC_EMULATED,    6U, "kevent" },
    { KIRA_DARWIN_CLASS_BSD | 500U, 318, KIRA_DARWIN_SC_DIRECT,      2U, "getentropy" },

    /* Core Mach traps (class 0x01000000) */
    { KIRA_DARWIN_CLASS_MACH | 26U, 290, KIRA_DARWIN_SC_MACH | KIRA_DARWIN_SC_EMULATED, 0U, "mach_reply_port" },
    { KIRA_DARWIN_CLASS_MACH | 27U, 186, KIRA_DARWIN_SC_MACH,                           0U, "mach_thread_self" },
    { KIRA_DARWIN_CLASS_MACH | 28U, 39,  KIRA_DARWIN_SC_MACH,                           0U, "mach_task_self" },
    { KIRA_DARWIN_CLASS_MACH | 31U, 46,  KIRA_DARWIN_SC_MACH | KIRA_DARWIN_SC_EMULATED, 6U, "mach_msg_trap" }
};

_Static_assert(sizeof(k_darwin_syscall_lut) / sizeof(k_darwin_syscall_lut[0]) ==
               KIRA_DARWIN_SYSCALL_LUT_COUNT,
               "Darwin syscall LUT count must match KIRA_DARWIN_SYSCALL_LUT_COUNT");

/*
 * Contract: read_u32_le
 *   requires:   p != NULL with >= 4 readable bytes.
 *   ensures:    returns little-endian uint32_t decoded from p[0..3].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: has_darwin_token_prefix
 *   requires:   s != NULL, token != NULL.
 *   ensures:    returns true iff s[0..len-1] equals token or starts with "<token>/".
 *   terminates: O(strlen(token))
 *   effects:    none (pure)
 */
static bool has_darwin_token_prefix(const char *s, size_t len, const char *token) {
    size_t tlen;
    if (s == NULL || token == NULL) {
        return false;
    }
    tlen = strlen(token);
    if (len < tlen || memcmp(s, token, tlen) != 0) {
        return false;
    }
    return len == tlen || s[tlen] == '/';
}

/*
 * Contract: has_dotdot_segment
 *   requires:   none.
 *   ensures:    returns true iff s == NULL or any '/' / '\\' delimited segment is "..".
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static bool has_dotdot_segment(const char *s, size_t len) {
    size_t i = 0U;
    if (s == NULL) {
        return true;
    }
    while (i < len) {
        size_t start = i;
        while (i < len && s[i] != '/' && s[i] != '\\') {
            i++;
        }
        if ((i - start) == 2U && s[start] == '.' && s[start + 1U] == '.') {
            return true;
        }
        if (i < len && (s[i] == '/' || s[i] == '\\')) {
            i++;
        }
    }
    return false;
}

/*
 * Contract: has_embedded_nul
 *   requires:   none.
 *   ensures:    returns true iff buf == NULL, path_len >= max_scan, buf[0..path_len-1] has NUL,
 *               or trailing padding bytes buf[path_len+1..max_scan-1] are non-zero.
 *   terminates: O(max_scan)
 *   effects:    none (pure)
 */
static bool has_embedded_nul(const uint8_t *buf, size_t path_len, size_t max_scan) {
    if (buf == NULL || path_len >= max_scan) {
        return true;
    }
    if (memchr(buf, 0, path_len) != NULL) {
        return true;
    }
    for (size_t i = path_len + 1U; i < max_scan; i++) {
        if (buf[i] != 0U) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_darwin_syscall_lut_count
 *   requires:   none.
 *   ensures:    returns KIRA_DARWIN_SYSCALL_LUT_COUNT.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
size_t kira_darwin_syscall_lut_count(void) {
    return KIRA_DARWIN_SYSCALL_LUT_COUNT;
}

/*
 * Contract: kira_darwin_syscall_lut_at
 *   requires:   index < KIRA_DARWIN_SYSCALL_LUT_COUNT for non-NULL return.
 *   ensures:    returns pointer to .rodata LUT entry or NULL if out of bounds.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
const kira_darwin_syscall_map_t *kira_darwin_syscall_lut_at(size_t index) {
    if (index >= KIRA_DARWIN_SYSCALL_LUT_COUNT) {
        return NULL;
    }
    return &k_darwin_syscall_lut[index];
}

/*
 * Contract: kira_darwin_syscall_lookup
 *   requires:   none.
 *   ensures:    validates Darwin syscall class/number bounds and returns matching .rodata LUT entry or NULL.
 *   terminates: O(KIRA_DARWIN_SYSCALL_LUT_COUNT)
 *   effects:    none (pure)
 */
const kira_darwin_syscall_map_t *kira_darwin_syscall_lookup(uint32_t darwin_nr) {
    uint32_t sc_class = darwin_nr & KIRA_DARWIN_CLASS_MASK;
    uint32_t sc_num   = darwin_nr & KIRA_DARWIN_NR_MASK;
    uint32_t key;

    if (sc_num == 0U) {
        return NULL;
    }
    if (sc_class == 0U || sc_class == KIRA_DARWIN_CLASS_BSD) {
        size_t lo = 0U;
        size_t hi = 32U;
        if (sc_num > KIRA_DARWIN_BSD_MAX_NR) {
            return NULL;
        }
        key = KIRA_DARWIN_CLASS_BSD | sc_num;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2U;
            uint32_t mid_key = k_darwin_syscall_lut[mid].darwin_nr;
            if (mid_key == key) {
                return &k_darwin_syscall_lut[mid];
            }
            if (mid_key < key) {
                lo = mid + 1U;
            } else {
                hi = mid;
            }
        }
        return NULL;
    }
    if (sc_class == KIRA_DARWIN_CLASS_MACH) {
        if (sc_num > KIRA_DARWIN_MACH_MAX_NR) {
            return NULL;
        }
        key = darwin_nr;
        for (size_t i = 32U; i < KIRA_DARWIN_SYSCALL_LUT_COUNT; i++) {
            if (k_darwin_syscall_lut[i].darwin_nr == key) {
                return &k_darwin_syscall_lut[i];
            }
        }
        return NULL;
    }
    return NULL;
}

/*
 * Contract: kira_darwin_syscall_translate
 *   requires:   out_linux_nr != NULL.
 *   ensures:    translates Darwin syscall number to Linux nr and flags, or fails closed with negative error.
 *   terminates: O(KIRA_DARWIN_SYSCALL_LUT_COUNT)
 *   effects:    writes *out_linux_nr and *out_flags (if non-NULL).
 */
int kira_darwin_syscall_translate(uint32_t darwin_nr,
                                  int32_t *out_linux_nr,
                                  uint16_t *out_flags) {
    const kira_darwin_syscall_map_t *entry;
    if (out_linux_nr == NULL) {
        return KIRA_DARWIN_ERR_ARGS;
    }
    *out_linux_nr = -1;
    if (out_flags != NULL) {
        *out_flags = 0U;
    }
    entry = kira_darwin_syscall_lookup(darwin_nr);
    if (entry == NULL || entry->linux_nr < 0 || entry->arg_count > 6U) {
        return KIRA_DARWIN_ERR_UNKNOWN_SYSCALL;
    }
    *out_linux_nr = entry->linux_nr;
    if (out_flags != NULL) {
        *out_flags = entry->flags;
    }
    return KIRA_DARWIN_OK;
}

/*
 * Contract: kira_sud_region_init
 *   requires:   reg != NULL, selector != NULL, excl_start != 0, excl_len != 0.
 *   ensures:    initializes *reg with overflow-safe exclusion range and sets *selector = KIRA_SUD_FILTER_ALLOW.
 *   terminates: O(1)
 *   effects:    writes *reg and *selector.
 */
int kira_sud_region_init(kira_sud_region_t *reg,
                         uintptr_t excl_start,
                         size_t excl_len,
                         volatile uint8_t *selector) {
    if (reg == NULL || selector == NULL || excl_start == 0U || excl_len == 0U) {
        return KIRA_DARWIN_ERR_INVALID_SUD;
    }
    if (excl_len > (size_t)UINTPTR_MAX || excl_start > UINTPTR_MAX - (uintptr_t)excl_len) {
        return KIRA_DARWIN_ERR_OVERFLOW;
    }
    memset(reg, 0, sizeof(*reg));
    reg->excl_start = excl_start;
    reg->excl_len   = excl_len;
    reg->selector   = selector;
    reg->mode       = KIRA_SUD_MODE_ON;
    *selector       = KIRA_SUD_FILTER_ALLOW;
    return KIRA_DARWIN_OK;
}

/*
 * Contract: kira_sud_region_validate
 *   requires:   reg != NULL.
 *   ensures:    validates SUD mode, exclusion range non-overflow, and selector value.
 *   terminates: O(1)
 *   effects:    reads *reg and *(reg->selector).
 */
int kira_sud_region_validate(const kira_sud_region_t *reg) {
    uint8_t sel;
    if (reg == NULL || reg->selector == NULL) {
        return KIRA_DARWIN_ERR_INVALID_SUD;
    }
    if (reg->mode != KIRA_SUD_MODE_OFF && reg->mode != KIRA_SUD_MODE_ON) {
        return KIRA_DARWIN_ERR_INVALID_SUD;
    }
    if (reg->mode == KIRA_SUD_MODE_ON) {
        if (reg->excl_start == 0U || reg->excl_len == 0U) {
            return KIRA_DARWIN_ERR_INVALID_SUD;
        }
        if (reg->excl_len > (size_t)UINTPTR_MAX ||
            reg->excl_start > UINTPTR_MAX - (uintptr_t)reg->excl_len) {
            return KIRA_DARWIN_ERR_OVERFLOW;
        }
    }
    sel = *(reg->selector);
    if (sel != KIRA_SUD_FILTER_ALLOW && sel != KIRA_SUD_FILTER_BLOCK) {
        return KIRA_DARWIN_ERR_INVALID_SUD;
    }
    return KIRA_DARWIN_OK;
}

/*
 * Contract: kira_sud_set_selector
 *   requires:   reg != NULL, reg->selector != NULL, filter_state in {ALLOW, BLOCK}.
 *   ensures:    updates *(reg->selector) to filter_state.
 *   terminates: O(1)
 *   effects:    writes *(reg->selector).
 */
int kira_sud_set_selector(kira_sud_region_t *reg, uint8_t filter_state) {
    if (reg == NULL || reg->selector == NULL) {
        return KIRA_DARWIN_ERR_INVALID_SUD;
    }
    if (filter_state != KIRA_SUD_FILTER_ALLOW && filter_state != KIRA_SUD_FILTER_BLOCK) {
        return KIRA_DARWIN_ERR_INVALID_SUD;
    }
    *(reg->selector) = filter_state;
    return KIRA_DARWIN_OK;
}

/*
 * Contract: kira_sud_should_trap
 *   requires:   none.
 *   ensures:    returns true iff SUD is ON, selector is BLOCK, and rip is outside [excl_start, excl_start + excl_len).
 *   terminates: O(1)
 *   effects:    reads *reg and *(reg->selector).
 */
bool kira_sud_should_trap(const kira_sud_region_t *reg, uintptr_t rip) {
    uint8_t sel;
    if (reg == NULL || reg->selector == NULL || reg->mode != KIRA_SUD_MODE_ON) {
        return false;
    }
    if (reg->excl_start == 0U || reg->excl_len == 0U ||
        reg->excl_len > (size_t)UINTPTR_MAX ||
        reg->excl_start > UINTPTR_MAX - (uintptr_t)reg->excl_len) {
        return false;
    }
    sel = *(reg->selector);
    if (sel == KIRA_SUD_FILTER_ALLOW) {
        return false;
    }
    if (rip >= reg->excl_start && rip < (reg->excl_start + (uintptr_t)reg->excl_len)) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_darwin_validate_lc_rpath
 *   requires:   cmd_buf != NULL, out_info != NULL.
 *   ensures:    validates LC_RPATH bounds, rejects control chars/'\\'/embedded NUL/'..', and requires @loader_path/@executable_path/@rpath or '/'.
 *   terminates: O(cmdsize)
 *   effects:    writes *out_info.
 */
int kira_darwin_validate_lc_rpath(const uint8_t *cmd_buf,
                                  size_t cmd_buf_len,
                                  kira_darwin_rpath_info_t *out_info) {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t path_offset;
    size_t max_scan;
    size_t path_len = 0U;
    bool found_nul = false;
    const uint8_t *raw;
    const char *p;
    bool is_rel;

    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (cmd_buf == NULL || out_info == NULL) {
        return KIRA_DARWIN_ERR_ARGS;
    }
    if (cmd_buf_len < KIRA_DARWIN_RPATH_MIN_CMDSIZE) {
        return KIRA_DARWIN_ERR_BOUNDS;
    }

    cmd         = read_u32_le(cmd_buf);
    cmdsize     = read_u32_le(cmd_buf + 4U);
    path_offset = read_u32_le(cmd_buf + 8U);

    if (cmd != KIRA_DARWIN_LC_RPATH) {
        return KIRA_DARWIN_ERR_INVALID_CMD;
    }
    if (cmdsize < KIRA_DARWIN_RPATH_MIN_CMDSIZE ||
        cmdsize > KIRA_DARWIN_RPATH_MAX_CMDSIZE ||
        (cmdsize & 3U) != 0U ||
        (size_t)cmdsize > cmd_buf_len) {
        return KIRA_DARWIN_ERR_BOUNDS;
    }
    if (path_offset < KIRA_DARWIN_RPATH_MIN_CMDSIZE || path_offset >= cmdsize) {
        return KIRA_DARWIN_ERR_BAD_RPATH;
    }

    max_scan = (size_t)cmdsize - (size_t)path_offset;
    raw = cmd_buf + path_offset;
    p = (const char *)raw;

    for (size_t i = 0U; i < max_scan; i++) {
        uint8_t ch = raw[i];
        if (ch == 0U) {
            path_len = i;
            found_nul = true;
            break;
        }
        if (ch < 0x20U || ch == 0x7FU || ch == (uint8_t)'\\') {
            return KIRA_DARWIN_ERR_BAD_RPATH;
        }
    }

    if (!found_nul || path_len == 0U || path_len >= KIRA_DARWIN_RPATH_MAX_LEN) {
        return KIRA_DARWIN_ERR_BAD_RPATH;
    }
    if (has_embedded_nul(raw, path_len, max_scan)) {
        return KIRA_DARWIN_ERR_BAD_RPATH;
    }
    if (has_dotdot_segment(p, path_len)) {
        return KIRA_DARWIN_ERR_BAD_RPATH;
    }

    is_rel = has_darwin_token_prefix(p, path_len, "@loader_path") ||
             has_darwin_token_prefix(p, path_len, "@executable_path") ||
             has_darwin_token_prefix(p, path_len, "@rpath");
    if (!is_rel && p[0] != '/') {
        return KIRA_DARWIN_ERR_BAD_RPATH;
    }

    memset(out_info, 0, sizeof(*out_info));
    out_info->cmdsize           = cmdsize;
    out_info->path_offset       = path_offset;
    out_info->path_len          = (uint32_t)path_len;
    out_info->is_relative_token = is_rel;
    memcpy(out_info->path, p, path_len);
    out_info->path[path_len] = '\0';
    return KIRA_DARWIN_OK;
}

/*
 * Contract: kira_darwin_validate_chained_fixups
 *   requires:   cmd_buf != NULL, image_buf != NULL, out_info != NULL.
 *   ensures:    validates LC_DYLD_CHAINED_FIXUPS command, bounds, import/segment tables, and non-overlapping offsets.
 *   terminates: bounded by seg_count <= KIRA_DARWIN_FIXUPS_MAX_SEGMENTS.
 *   effects:    writes *out_info.
 */
int kira_darwin_validate_chained_fixups(const uint8_t *cmd_buf,
                                        size_t cmd_buf_len,
                                        const uint8_t *image_buf,
                                        size_t image_len,
                                        kira_darwin_fixups_info_t *out_info) {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t dataoff;
    uint32_t datasize;
    const uint8_t *hdr;
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
    uint32_t entry_size;
    uint32_t seg_count;
    uint32_t starts_avail;
    uint32_t seg_table_end;

    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (cmd_buf == NULL || image_buf == NULL || out_info == NULL) {
        return KIRA_DARWIN_ERR_ARGS;
    }
    if (cmd_buf_len < KIRA_DARWIN_LINKEDIT_CMDSIZE) {
        return KIRA_DARWIN_ERR_BOUNDS;
    }

    cmd      = read_u32_le(cmd_buf);
    cmdsize  = read_u32_le(cmd_buf + 4U);
    dataoff  = read_u32_le(cmd_buf + 8U);
    datasize = read_u32_le(cmd_buf + 12U);

    if (cmd != KIRA_DARWIN_LC_DYLD_CHAINED_FIXUPS || cmdsize != KIRA_DARWIN_LINKEDIT_CMDSIZE) {
        return KIRA_DARWIN_ERR_INVALID_CMD;
    }
    if (datasize < KIRA_DARWIN_FIXUPS_HDR_SIZE) {
        return KIRA_DARWIN_ERR_BAD_FIXUPS;
    }
    if ((size_t)dataoff > image_len || (size_t)datasize > image_len - (size_t)dataoff) {
        return KIRA_DARWIN_ERR_OVERFLOW;
    }

    hdr = image_buf + dataoff;
    fixups_version = read_u32_le(hdr + 0U);
    starts_offset  = read_u32_le(hdr + 4U);
    imports_offset = read_u32_le(hdr + 8U);
    symbols_offset = read_u32_le(hdr + 12U);
    imports_count  = read_u32_le(hdr + 16U);
    imports_format = read_u32_le(hdr + 20U);
    symbols_format = read_u32_le(hdr + 24U);

    if (fixups_version != 0U || symbols_format > 1U) {
        return KIRA_DARWIN_ERR_BAD_FIXUPS;
    }
    if (imports_format == 1U) {
        entry_size = 4U;
    } else if (imports_format == 2U) {
        entry_size = 8U;
    } else if (imports_format == 3U) {
        entry_size = 16U;
    } else {
        return KIRA_DARWIN_ERR_BAD_FIXUPS;
    }

    if (starts_offset < KIRA_DARWIN_FIXUPS_HDR_SIZE || starts_offset >= datasize ||
        imports_offset < KIRA_DARWIN_FIXUPS_HDR_SIZE || imports_offset > datasize ||
        symbols_offset < KIRA_DARWIN_FIXUPS_HDR_SIZE || symbols_offset > datasize) {
        return KIRA_DARWIN_ERR_BAD_FIXUPS;
    }

    /* Overflow-safe import table bounds check */
    if (imports_count > (datasize - imports_offset) / entry_size) {
        return KIRA_DARWIN_ERR_OVERFLOW;
    }

    /* Validate dyld_chained_starts_in_image header and per-segment info offsets */
    starts_avail = datasize - starts_offset;
    if (starts_avail < 4U) {
        return KIRA_DARWIN_ERR_BAD_FIXUPS;
    }
    seg_count = read_u32_le(hdr + starts_offset);
    if (seg_count > KIRA_DARWIN_FIXUPS_MAX_SEGMENTS ||
        seg_count > (starts_avail - 4U) / 4U) {
        return KIRA_DARWIN_ERR_OVERFLOW;
    }
    seg_table_end = 4U + seg_count * 4U;
    if (symbols_offset >= starts_offset && symbols_offset < starts_offset + seg_table_end) {
        return KIRA_DARWIN_ERR_BOUNDS;
    }
    if (imports_count > 0U) {
        uint32_t imports_bytes = imports_count * entry_size;
        if (starts_offset < imports_offset + imports_bytes &&
            imports_offset < starts_offset + seg_table_end) {
            return KIRA_DARWIN_ERR_BOUNDS;
        }
        if (symbols_offset >= imports_offset && symbols_offset < imports_offset + imports_bytes) {
            return KIRA_DARWIN_ERR_BOUNDS;
        }
    }
    for (uint32_t i = 0U; i < seg_count; i++) {
        uint32_t seg_off = read_u32_le(hdr + starts_offset + 4U + i * 4U);
        if (seg_off != 0U) {
            if (seg_off < seg_table_end || (seg_off & 3U) != 0U ||
                starts_avail < 22U || seg_off > starts_avail - 22U) {
                return KIRA_DARWIN_ERR_BOUNDS;
            }
            uint32_t abs_seg_start = starts_offset + seg_off;
            uint32_t abs_seg_end = abs_seg_start + 22U;
            if (symbols_offset >= abs_seg_start && symbols_offset < abs_seg_end) {
                return KIRA_DARWIN_ERR_BOUNDS;
            }
            if (imports_count > 0U) {
                uint32_t imports_bytes = imports_count * entry_size;
                if (abs_seg_start < imports_offset + imports_bytes &&
                    imports_offset < abs_seg_end) {
                    return KIRA_DARWIN_ERR_BOUNDS;
                }
            }
        }
    }

    memset(out_info, 0, sizeof(*out_info));
    out_info->dataoff        = dataoff;
    out_info->datasize       = datasize;
    out_info->fixups_version = fixups_version;
    out_info->starts_offset  = starts_offset;
    out_info->imports_offset = imports_offset;
    out_info->symbols_offset = symbols_offset;
    out_info->imports_count  = imports_count;
    out_info->imports_format = imports_format;
    out_info->symbols_format = symbols_format;
    out_info->seg_count      = seg_count;
    return KIRA_DARWIN_OK;
}

/*
 * Contract: write_u32_le
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    encodes v as 4 little-endian bytes at p[0..3].
 *   terminates: O(1)
 *   effects:    writes p[0..3].
 */
static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: darwin_fnv1a64
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns deterministic 64-bit FNV-1a digest over [data, data + len)
 *               seeded from seed (or FNV offset basis when seed == 0).
 *   terminates: O(len)
 *   effects:    none (pure read-only)
 */
static uint64_t darwin_fnv1a64(uint64_t seed, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = (seed == 0ULL) ? 0xcbf29ce484222325ULL : seed;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/*
 * Contract: kira_darwin_l3_arena_init
 *   requires:   ctx != NULL, bytes >= KIRA_HUGEPAGE_SIZE (no 4 MiB cap).
 *   ensures:    allocates a 2 MiB-aligned MADV_HUGEPAGE arena into *ctx and resets chain state.
 *   terminates: O(1)
 *   effects:    maps anonymous memory into ctx->buf and initializes *ctx.
 */
int kira_darwin_l3_arena_init(kira_darwin_l3_arena_t *ctx, size_t bytes) {
    size_t aligned;
    kira_huge_buf_t buf;

    if (ctx == NULL) {
        return KIRA_DARWIN_ERR_ARGS;
    }
    memset(ctx, 0, sizeof(*ctx));
    if (bytes < KIRA_HUGEPAGE_SIZE) {
        return KIRA_DARWIN_ERR_BOUNDS;
    }

    aligned = kira_huge_align_up(bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned == 0U) {
        return KIRA_DARWIN_ERR_OVERFLOW;
    }

    if (!kira_huge_alloc_tier(aligned, KIRA_HUGE_TIER_2M, true, &buf)) {
        return KIRA_DARWIN_ERR_BOUNDS;
    }
    if (!kira_huge_truss_buf_valid(&buf, aligned)) {
        kira_huge_free(&buf);
        return KIRA_DARWIN_ERR_BOUNDS;
    }
    if (buf.mapped_len > 0U &&
        (buf.mapped_len < aligned ||
         !kira_huge_truss_is_aligned(buf.ptr, KIRA_HUGEPAGE_SIZE))) {
        kira_huge_free(&buf);
        return KIRA_DARWIN_ERR_BOUNDS;
    }

    ctx->buf             = buf;
    ctx->requested_bytes = bytes;
    ctx->capacity_bytes  = (buf.mapped_len > 0U) ? buf.mapped_len : aligned;
    ctx->record_capacity = ctx->capacity_bytes / sizeof(kira_darwin_proof_rec_t);
    ctx->op_count        = 0U;
    ctx->chain_head      = 0ULL;
    ctx->initialized     = true;
    return KIRA_DARWIN_OK;
}

/*
 * Contract: kira_darwin_l3_arena_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases arena backing memory and zeroes *ctx.
 *   terminates: O(1)
 *   effects:    unmaps/frees ctx->buf and zeroes *ctx.
 */
void kira_darwin_l3_arena_free(kira_darwin_l3_arena_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    kira_huge_free(&ctx->buf);
    memset(ctx, 0, sizeof(*ctx));
}

/*
 * Contract: kira_darwin_trap_anomaly_i8
 *   requires:   out != NULL.
 *   ensures:    computes 0-float INT8 score in [0..100] and verdict (<40 ALLOW, 40..69 AUDIT, >=70 DENY);
 *               fails closed to score 100 (DENY) when reg is NULL or invalid.
 *   terminates: O(KIRA_DARWIN_SYSCALL_LUT_COUNT)
 *   effects:    writes *out.
 */
int kira_darwin_trap_anomaly_i8(const kira_sud_region_t *reg,
                                uint32_t darwin_nr,
                                uint32_t unknown_streak,
                                bool rpath_bad,
                                bool fixup_bad,
                                uint32_t mach_burst,
                                kira_darwin_anomaly_verdict_t *out) {
    uint32_t score = 0U;
    uint8_t flags = 0U;
    const kira_darwin_syscall_map_t *entry;

    if (out == NULL) {
        return KIRA_DARWIN_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (reg == NULL || kira_sud_region_validate(reg) != KIRA_DARWIN_OK) {
        out->score_i8 = 100;
        out->action   = (uint8_t)KIRA_DARWIN_VERDICT_DENY;
        out->flags    = KIRA_DARWIN_ANOMALY_FLAG_BAD_SUD;
        return KIRA_DARWIN_OK;
    }

    if (reg->mode != KIRA_SUD_MODE_ON) {
        score += 40U;
        flags |= KIRA_DARWIN_ANOMALY_FLAG_BAD_SUD;
    }

    entry = kira_darwin_syscall_lookup(darwin_nr);
    if (entry == NULL) {
        score += 30U;
        flags |= KIRA_DARWIN_ANOMALY_FLAG_UNKNOWN_SC;
    }

    if (unknown_streak > 0U) {
        uint32_t streak_pen = (unknown_streak > 4U) ? 40U : (unknown_streak * 10U);
        score += streak_pen;
        flags |= KIRA_DARWIN_ANOMALY_FLAG_UNKNOWN_SC;
    }

    if (rpath_bad) {
        score += 45U;
        flags |= KIRA_DARWIN_ANOMALY_FLAG_BAD_RPATH;
    }

    if (fixup_bad) {
        score += 50U;
        flags |= KIRA_DARWIN_ANOMALY_FLAG_BAD_FIXUPS;
    }

    if (mach_burst > 4U) {
        uint32_t excess = mach_burst - 4U;
        uint32_t burst_pen = (excess > 6U) ? 30U : (excess * 5U);
        score += burst_pen;
        flags |= KIRA_DARWIN_ANOMALY_FLAG_MACH_BURST;
    }

    if (score > 100U) {
        score = 100U;
    }

    out->score_i8 = (int8_t)score;
    out->flags    = flags;
    if (out->score_i8 < KIRA_DARWIN_ANOMALY_AUDIT_THRESHOLD) {
        out->action = (uint8_t)KIRA_DARWIN_VERDICT_ALLOW;
    } else if (out->score_i8 < KIRA_DARWIN_ANOMALY_DENY_THRESHOLD) {
        out->action = (uint8_t)KIRA_DARWIN_VERDICT_AUDIT;
    } else {
        out->action = (uint8_t)KIRA_DARWIN_VERDICT_DENY;
    }

    return KIRA_DARWIN_OK;
}

/*
 * Contract: kira_darwin_l3_proof_emit
 *   requires:   ctx != NULL, ctx->initialized, verdict != NULL, out_rec != NULL.
 *   ensures:    emits a 48-byte FNV-1a chained KDP1 proof record into *out_rec and arena ring.
 *   terminates: O(1)
 *   effects:    mutates *out_rec, ctx->op_count, ctx->chain_head, and arena ring slot.
 */
int kira_darwin_l3_proof_emit(kira_darwin_l3_arena_t *ctx,
                              uint32_t darwin_nr,
                              int32_t linux_nr,
                              bool sud_active,
                              uint64_t state_digest,
                              const kira_darwin_anomaly_verdict_t *verdict,
                              kira_darwin_proof_rec_t *out_rec) {
    kira_darwin_proof_rec_t *ring;
    size_t slot;

    if (out_rec != NULL) {
        memset(out_rec, 0, sizeof(*out_rec));
    }
    if (ctx == NULL || !ctx->initialized || verdict == NULL || out_rec == NULL) {
        return KIRA_DARWIN_ERR_ARGS;
    }
    if (verdict->score_i8 < 0 || verdict->score_i8 > 100 ||
        verdict->action > (uint8_t)KIRA_DARWIN_VERDICT_DENY) {
        return KIRA_DARWIN_ERR_ARGS;
    }

    if (ctx->op_count < UINT32_MAX) {
        ctx->op_count++;
    }

    memset(out_rec, 0, sizeof(*out_rec));
    out_rec->magic             = KIRA_DARWIN_PROOF_MAGIC;
    out_rec->version           = KIRA_DARWIN_PROOF_VERSION;
    out_rec->sud_active        = (uint8_t)(sud_active ? 1U : 0U);
    out_rec->verdict_action    = verdict->action;
    out_rec->anomaly_score_i8  = verdict->score_i8;
    out_rec->hugepage_active   = (uint8_t)(ctx->buf.hugepage_hint ? 1U : 0U);
    out_rec->reserved          = 0U;
    out_rec->seq               = ctx->op_count;
    out_rec->darwin_nr         = darwin_nr;
    out_rec->linux_nr          = linux_nr;
    out_rec->state_digest      = state_digest;
    out_rec->prev_chain_digest = ctx->chain_head;
    out_rec->proof_chain_digest = darwin_fnv1a64(
        0ULL, out_rec, offsetof(kira_darwin_proof_rec_t, proof_chain_digest));

    ctx->chain_head = out_rec->proof_chain_digest;

    if (ctx->buf.ptr != NULL && ctx->record_capacity > 0U) {
        ring = (kira_darwin_proof_rec_t *)ctx->buf.ptr;
        slot = (size_t)((out_rec->seq - 1U) % ctx->record_capacity);
        ring[slot] = *out_rec;
    }

    return KIRA_DARWIN_OK;
}

/*
 * Contract: kira_darwin_l3_proof_verify
 *   requires:   none (NULL-safe).
 *   ensures:    returns true iff rec != NULL, magic == 0x4B445031U, version/fields/thresholds
 *               are consistent, and recomputed FNV-1a digest matches rec->proof_chain_digest.
 *   terminates: O(1)
 *   effects:    none (pure read-only)
 */
bool kira_darwin_l3_proof_verify(const kira_darwin_proof_rec_t *rec) {
    uint64_t expected;
    uint8_t expected_action;

    if (rec == NULL ||
        rec->magic != KIRA_DARWIN_PROOF_MAGIC ||
        rec->version != KIRA_DARWIN_PROOF_VERSION ||
        rec->sud_active > 1U ||
        rec->hugepage_active > 1U ||
        rec->reserved != 0U ||
        rec->anomaly_score_i8 < 0 ||
        rec->anomaly_score_i8 > 100 ||
        rec->verdict_action > (uint8_t)KIRA_DARWIN_VERDICT_DENY) {
        return false;
    }

    if (rec->anomaly_score_i8 < KIRA_DARWIN_ANOMALY_AUDIT_THRESHOLD) {
        expected_action = (uint8_t)KIRA_DARWIN_VERDICT_ALLOW;
    } else if (rec->anomaly_score_i8 < KIRA_DARWIN_ANOMALY_DENY_THRESHOLD) {
        expected_action = (uint8_t)KIRA_DARWIN_VERDICT_AUDIT;
    } else {
        expected_action = (uint8_t)KIRA_DARWIN_VERDICT_DENY;
    }
    if (rec->verdict_action != expected_action) {
        return false;
    }

    expected = darwin_fnv1a64(
        0ULL, rec, offsetof(kira_darwin_proof_rec_t, proof_chain_digest));
    return (expected ^ rec->proof_chain_digest) == 0ULL;
}

/*
 * Contract: kira_darwin_abi_selftest
 *   requires:   none.
 *   ensures:    returns KIRA_DARWIN_OK (0) iff all syscall LUT, SUD, LC_RPATH, fixups,
 *               L3 2 MiB arena, INT8 anomaly guard, and KDP1 proof checks pass.
 *   terminates: O(1)
 *   effects:    stack-local buffers plus bounded 6 MiB arena allocation/release.
 */
int kira_darwin_abi_selftest(void) {
    int32_t linux_nr = -1;
    uint16_t flags = 0U;
    volatile uint8_t selector = 0U;
    kira_sud_region_t sud;
    uint8_t rpath_cmd[32];
    kira_darwin_rpath_info_t rinfo;
    uint8_t fix_cmd[16];
    uint8_t fix_img[96];
    kira_darwin_fixups_info_t finfo;
    kira_darwin_l3_arena_t arena;
    kira_darwin_anomaly_verdict_t v_allow;
    kira_darwin_anomaly_verdict_t v_audit;
    kira_darwin_anomaly_verdict_t v_deny;
    kira_darwin_anomaly_verdict_t v_null;
    kira_darwin_proof_rec_t p1;
    kira_darwin_proof_rec_t p2;
    const size_t six_mib = (size_t)6U * 1024U * 1024U;

    if (kira_darwin_syscall_lut_count() != 36U) {
        return -1;
    }
    if (kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 3U, &linux_nr, &flags) != KIRA_DARWIN_OK ||
        linux_nr != 0) {
        return -2;
    }
    if (kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 362U, &linux_nr, &flags) != KIRA_DARWIN_OK ||
        linux_nr != 291 || (flags & KIRA_DARWIN_SC_EMULATED) == 0U) {
        return -3;
    }
    if (kira_darwin_syscall_lookup(0xFFFFFFFFU) != NULL ||
        kira_darwin_syscall_lookup(KIRA_DARWIN_CLASS_BSD | (KIRA_DARWIN_BSD_MAX_NR + 1U)) != NULL ||
        kira_darwin_syscall_lookup(KIRA_DARWIN_CLASS_MACH | (KIRA_DARWIN_MACH_MAX_NR + 1U)) != NULL ||
        kira_darwin_syscall_translate(3U, NULL, &flags) != KIRA_DARWIN_ERR_ARGS) {
        return -4;
    }

    if (kira_sud_region_init(&sud, (uintptr_t)0x10000U, 0x2000U, &selector) != KIRA_DARWIN_OK) {
        return -5;
    }
    if (kira_sud_should_trap(&sud, (uintptr_t)0x20000U) ||
        kira_sud_should_trap(NULL, (uintptr_t)0x20000U)) {
        return -6;
    }
    if (kira_sud_set_selector(&sud, KIRA_SUD_FILTER_BLOCK) != KIRA_DARWIN_OK) {
        return -7;
    }
    if (kira_sud_should_trap(&sud, (uintptr_t)0x10500U)) {
        return -8;
    }
    if (!kira_sud_should_trap(&sud, (uintptr_t)0x20000U)) {
        return -9;
    }

    memset(rpath_cmd, 0, sizeof(rpath_cmd));
    write_u32_le(rpath_cmd + 0U, KIRA_DARWIN_LC_RPATH);
    write_u32_le(rpath_cmd + 4U, 32U);
    write_u32_le(rpath_cmd + 8U, 12U);
    memcpy(rpath_cmd + 12U, "@loader_path/lib", 17U);
    if (kira_darwin_validate_lc_rpath(rpath_cmd, sizeof(rpath_cmd), &rinfo) != KIRA_DARWIN_OK ||
        !rinfo.is_relative_token || strcmp(rinfo.path, "@loader_path/lib") != 0) {
        return -10;
    }

    /* Reject embedded NUL smuggling, malformed @rpath token, and traversal */
    rpath_cmd[30U] = (uint8_t)'X';
    if (kira_darwin_validate_lc_rpath(rpath_cmd, sizeof(rpath_cmd), &rinfo) != KIRA_DARWIN_ERR_BAD_RPATH) {
        return -12;
    }
    memset(rpath_cmd + 12U, 0, 20U);
    memcpy(rpath_cmd + 12U, "@rpath_evil", 12U);
    if (kira_darwin_validate_lc_rpath(rpath_cmd, sizeof(rpath_cmd), &rinfo) != KIRA_DARWIN_ERR_BAD_RPATH) {
        return -13;
    }
    if (kira_darwin_validate_lc_rpath(NULL, sizeof(rpath_cmd), &rinfo) != KIRA_DARWIN_ERR_ARGS) {
        return -14;
    }

    memset(fix_cmd, 0, sizeof(fix_cmd));
    memset(fix_img, 0, sizeof(fix_img));
    write_u32_le(fix_cmd + 0U, KIRA_DARWIN_LC_DYLD_CHAINED_FIXUPS);
    write_u32_le(fix_cmd + 4U, 16U);
    write_u32_le(fix_cmd + 8U, 16U);
    write_u32_le(fix_cmd + 12U, 64U);
    /* dyld_chained_fixups_header at offset 16 */
    write_u32_le(fix_img + 16U + 0U, 0U);  /* fixups_version */
    write_u32_le(fix_img + 16U + 4U, 28U); /* starts_offset */
    write_u32_le(fix_img + 16U + 8U, 44U); /* imports_offset */
    write_u32_le(fix_img + 16U + 12U, 52U);/* symbols_offset */
    write_u32_le(fix_img + 16U + 16U, 2U); /* imports_count */
    write_u32_le(fix_img + 16U + 20U, 1U); /* imports_format = 1 (4B each) */
    write_u32_le(fix_img + 16U + 24U, 0U); /* symbols_format = 0 */
    write_u32_le(fix_img + 16U + 28U, 2U); /* seg_count = 2 */
    if (kira_darwin_validate_chained_fixups(fix_cmd, sizeof(fix_cmd),
                                            fix_img, sizeof(fix_img), &finfo) != KIRA_DARWIN_OK ||
        finfo.imports_count != 2U || finfo.seg_count != 2U) {
        return -11;
    }

    /* Reject out-of-bounds seg_info_offset */
    write_u32_le(fix_img + 16U + 32U, 100U);
    if (kira_darwin_validate_chained_fixups(fix_cmd, sizeof(fix_cmd),
                                            fix_img, sizeof(fix_img), &finfo) != KIRA_DARWIN_ERR_BOUNDS) {
        return -15;
    }

    /* 2 MiB MADV_HUGEPAGE arena: reject < 2 MiB, accept 6 MiB (no 4 MiB cap) */
    if (kira_darwin_l3_arena_init(&arena, KIRA_HUGEPAGE_SIZE - 1U) != KIRA_DARWIN_ERR_BOUNDS) {
        return -16;
    }
    if (kira_darwin_l3_arena_init(&arena, six_mib) != KIRA_DARWIN_OK ||
        !arena.initialized || arena.capacity_bytes < six_mib ||
        arena.buf.ptr == NULL || arena.record_capacity == 0U) {
        kira_darwin_l3_arena_free(&arena);
        return -17;
    }

    /* 0-float INT8 anomaly thresholds: <40 ALLOW, 40..69 AUDIT, >=70 DENY */
    if (kira_darwin_trap_anomaly_i8(&sud, KIRA_DARWIN_CLASS_BSD | 3U, 0U,
                                    false, false, 0U, &v_allow) != KIRA_DARWIN_OK ||
        v_allow.score_i8 >= KIRA_DARWIN_ANOMALY_AUDIT_THRESHOLD ||
        v_allow.action != (uint8_t)KIRA_DARWIN_VERDICT_ALLOW) {
        kira_darwin_l3_arena_free(&arena);
        return -18;
    }
    if (kira_darwin_trap_anomaly_i8(&sud, KIRA_DARWIN_CLASS_BSD | 3U, 0U,
                                    true, false, 0U, &v_audit) != KIRA_DARWIN_OK ||
        v_audit.score_i8 < KIRA_DARWIN_ANOMALY_AUDIT_THRESHOLD ||
        v_audit.score_i8 >= KIRA_DARWIN_ANOMALY_DENY_THRESHOLD ||
        v_audit.action != (uint8_t)KIRA_DARWIN_VERDICT_AUDIT) {
        kira_darwin_l3_arena_free(&arena);
        return -19;
    }
    if (kira_darwin_trap_anomaly_i8(&sud, 0xFFFFFFFFU, 4U,
                                    true, true, 12U, &v_deny) != KIRA_DARWIN_OK ||
        v_deny.score_i8 < KIRA_DARWIN_ANOMALY_DENY_THRESHOLD ||
        v_deny.action != (uint8_t)KIRA_DARWIN_VERDICT_DENY) {
        kira_darwin_l3_arena_free(&arena);
        return -20;
    }
    if (kira_darwin_trap_anomaly_i8(NULL, KIRA_DARWIN_CLASS_BSD | 3U, 0U,
                                    false, false, 0U, &v_null) != KIRA_DARWIN_OK ||
        v_null.score_i8 != 100 ||
        v_null.action != (uint8_t)KIRA_DARWIN_VERDICT_DENY) {
        kira_darwin_l3_arena_free(&arena);
        return -21;
    }

    /* 48 B KDP1 proof emission, chaining, verification, and 1-bit tamper rejection */
    if (kira_darwin_l3_proof_emit(&arena, KIRA_DARWIN_CLASS_BSD | 3U, 0, true,
                                  0x1122334455667788ULL, &v_allow, &p1) != KIRA_DARWIN_OK ||
        !kira_darwin_l3_proof_verify(&p1)) {
        kira_darwin_l3_arena_free(&arena);
        return -22;
    }
    if (kira_darwin_l3_proof_emit(&arena, KIRA_DARWIN_CLASS_BSD | 362U, 291, true,
                                  0x8877665544332211ULL, &v_audit, &p2) != KIRA_DARWIN_OK ||
        !kira_darwin_l3_proof_verify(&p2) ||
        p2.prev_chain_digest != p1.proof_chain_digest ||
        p2.seq != 2U) {
        kira_darwin_l3_arena_free(&arena);
        return -23;
    }

    p2.state_digest ^= 1ULL;
    if (kira_darwin_l3_proof_verify(&p2) || kira_darwin_l3_proof_verify(NULL)) {
        kira_darwin_l3_arena_free(&arena);
        return -24;
    }

    kira_darwin_l3_arena_free(&arena);
    if (arena.initialized || arena.buf.ptr != NULL) {
        return -25;
    }
    return KIRA_DARWIN_OK;
}
