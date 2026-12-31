#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_elf_dyn.h"
#include "kira_hugepage.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#endif
#include <sys/stat.h>
#include <unistd.h>

/* ELF64 header & table fixed sizes */
#define ELF64_EHDR_SIZE   64u
#define ELF64_PHDR_SIZE   56u
#define ELF64_DYN_SIZE    16u

/*
 * Read a 16-bit unsigned integer in little-endian order (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..1] is readable.
 *   ensures:    Returns decoded uint16_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Read a 32-bit unsigned integer in little-endian order (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..3] is readable.
 *   ensures:    Returns decoded uint32_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/*
 * Read a 64-bit unsigned integer in little-endian order (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..7] is readable.
 *   ensures:    Returns decoded uint64_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

/*
 * Overflow-safe range check: offset + size <= total.
 *
 * Contract:
 *   requires:   Any uint64_t offset, size and size_t total.
 *   ensures:    Returns true iff offset <= total and size <= total - offset.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static inline bool range_in_bounds(uint64_t offset, uint64_t size, size_t total) {
    if (offset > (uint64_t)total) {
        return false;
    }
    if (size > (uint64_t)total - offset) {
        return false;
    }
    return true;
}

/*
 * Score ELF64 dynamic hardening posture using 0-float INT8 arithmetic.
 *
 * Contract:
 *   requires:   info == NULL || *info is readable.
 *   ensures:    0-float deterministic INT8 anomaly guard returning [0, 127]
 *               (fail-closed 127 on NULL). Returns 0 for PIE + Full RELRO + NX stack + no RPATH.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; zero floating-point operations, zero memory mutations.
 */
static inline int8_t elfdyn_security_anomaly_guard_i8(const kira_elfdyn_info_t *info) {
    if (info == NULL) {
        return (int8_t)127;
    }
    int32_t score = 0;
    if (info->has_rpath) {
        score += 32;
    }
    if (!info->security.has_nx_stack) {
        score += 32;
    }
    if (!info->security.has_relro) {
        score += 24;
    }
    if (!info->security.has_bind_now) {
        score += 16;
    }
    if (info->e_type == KIRA_ELFDYN_ET_EXEC && !info->security.is_pie) {
        score += 16;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Copy a NUL-terminated string from a strictly bounded byte slice into dst.
 *
 * Contract:
 *   requires:   base == NULL || base[0..max_bytes-1] readable; dst == NULL || writable.
 *   ensures:    Returns true iff NUL terminator found within max_bytes and dst populated.
 *   terminates: Always terminates in O(max_bytes) time.
 *   effects:    Mutates dst[0..dst_cap-1] on success.
 */
static bool copy_bounded_cstr(const uint8_t *base,
                              size_t max_bytes,
                              char *dst,
                              size_t dst_cap) {
    if (!base || !dst || dst_cap == 0 || max_bytes == 0) {
        return false;
    }

    const uint8_t *nul = (const uint8_t *)memchr(base, '\0', max_bytes);
    if (!nul) {
        /* Unterminated string within bounded slice */
        return false;
    }

    size_t slen = (size_t)(nul - base);
    size_t to_copy = slen < (dst_cap - 1u) ? slen : (dst_cap - 1u);
    if (to_copy > 0) {
        memcpy(dst, base, to_copy);
    }
    dst[to_copy] = '\0';
    return true;
}

/*
 * Translate a virtual address to a file offset using parsed PT_LOAD segments.
 *
 * Contract:
 *   requires:   info == NULL || *info is readable; out_offset/out_avail writable when non-NULL.
 *   ensures:    Returns true and sets *out_offset (and *out_avail if non-NULL) iff
 *               vaddr falls within a PT_LOAD [p_vaddr, p_vaddr + p_filesz) range
 *               without p_offset + delta overflow; otherwise returns false.
 *   terminates: Always terminates in O(load_seg_count) time (<= KIRA_ELFDYN_MAX_LOAD_SEGS).
 *   effects:    Writes *out_offset and optional *out_avail on match; no I/O.
 */
bool kira_elfdyn_vaddr_to_offset(const kira_elfdyn_info_t *info,
                                 uint64_t vaddr,
                                 uint64_t *out_offset,
                                 uint64_t *out_avail) {
    if (!info || !out_offset) {
        return false;
    }

    size_t seg_count = info->load_seg_count;
    if (seg_count > KIRA_ELFDYN_MAX_LOAD_SEGS) {
        seg_count = KIRA_ELFDYN_MAX_LOAD_SEGS;
    }

    for (size_t i = 0; i < seg_count; i++) {
        const kira_elfdyn_load_seg_t *seg = &info->load_segs[i];
        if (seg->p_filesz == 0) {
            continue;
        }
        if (vaddr >= seg->p_vaddr && (vaddr - seg->p_vaddr) < seg->p_filesz) {
            uint64_t delta = vaddr - seg->p_vaddr;
            if (seg->p_offset > UINT64_MAX - delta) {
                continue;
            }
            *out_offset = seg->p_offset + delta;
            if (out_avail) {
                *out_avail = seg->p_filesz - delta;
            }
            return true;
        }
    }

    return false;
}

/*
 * Parse PT_DYNAMIC tags and resolve DT_STRTAB strings (DT_NEEDED/SONAME/RPATH/RUNPATH).
 *
 * Contract:
 *   requires:   buf[0..len-1] readable; out != NULL with valid dynamic_offset/filesz.
 *   ensures:    Populates dynamic metadata and strings within bounds; returns KIRA_ELFDYN_OK or ERR_*.
 *   terminates: Always terminates in O(dynamic_filesz / 16 + needed_count) time.
 *   effects:    Mutates *out only; no heap allocation or I/O.
 */
static int parse_dynamic_section(const uint8_t *buf,
                                 size_t len,
                                 kira_elfdyn_info_t *out) {
    if (!range_in_bounds(out->dynamic_offset, out->dynamic_filesz, len)) {
        return KIRA_ELFDYN_ERR_DYN_BOUNDS;
    }

    size_t max_entries = (size_t)(out->dynamic_filesz / ELF64_DYN_SIZE);
    uint64_t needed_offsets[KIRA_ELFDYN_MAX_NEEDED];
    size_t needed_stored = 0;
    size_t needed_total = 0;

    bool has_soname_off = false;
    uint64_t soname_off = 0;

    bool has_rpath_off = false;
    uint64_t rpath_off = 0;

    bool has_runpath_off = false;
    uint64_t runpath_off = 0;

    bool has_strsz = false;
    uint64_t dt_strsz = 0;

    /* Pass 1: collect tags, string table location, and flags */
    for (size_t i = 0; i < max_entries; i++) {
        uint64_t ent_off = out->dynamic_offset + (uint64_t)i * (uint64_t)ELF64_DYN_SIZE;
        if (!range_in_bounds(ent_off, ELF64_DYN_SIZE, len)) {
            return KIRA_ELFDYN_ERR_DYN_BOUNDS;
        }
        const uint8_t *ent = buf + (size_t)ent_off;
        int64_t d_tag = (int64_t)read_u64_le(ent + 0);
        uint64_t d_val = read_u64_le(ent + 8);

        out->dynamic_entry_count++;

        if (d_tag == KIRA_ELFDYN_DT_NULL) {
            break;
        }

        switch (d_tag) {
            case KIRA_ELFDYN_DT_NEEDED:
                if (needed_stored < KIRA_ELFDYN_MAX_NEEDED) {
                    needed_offsets[needed_stored++] = d_val;
                }
                needed_total++;
                break;

            case KIRA_ELFDYN_DT_STRTAB:
                out->has_strtab = true;
                out->strtab_vaddr = d_val;
                break;

            case KIRA_ELFDYN_DT_STRSZ:
                has_strsz = true;
                dt_strsz = d_val;
                break;

            case KIRA_ELFDYN_DT_SONAME:
                has_soname_off = true;
                soname_off = d_val;
                break;

            case KIRA_ELFDYN_DT_RPATH:
                has_rpath_off = true;
                rpath_off = d_val;
                break;

            case KIRA_ELFDYN_DT_RUNPATH:
                has_runpath_off = true;
                runpath_off = d_val;
                break;

            case KIRA_ELFDYN_DT_BIND_NOW:
                out->has_dt_bind_now = true;
                break;

            case KIRA_ELFDYN_DT_FLAGS:
                out->dt_flags |= d_val;
                break;

            case KIRA_ELFDYN_DT_FLAGS_1:
                out->dt_flags_1 |= d_val;
                break;

            default:
                break;
        }
    }

    out->needed_total = needed_total;

    /* Pass 2: translate DT_STRTAB via PT_LOAD and resolve strings */
    bool need_strings = (needed_stored > 0) || has_soname_off || has_rpath_off || has_runpath_off;
    if (out->has_strtab) {
        uint64_t strtab_off = 0;
        uint64_t seg_avail = 0;
        if (!kira_elfdyn_vaddr_to_offset(out, out->strtab_vaddr, &strtab_off, &seg_avail)) {
            return KIRA_ELFDYN_ERR_STRTAB;
        }
        if (strtab_off >= (uint64_t)len) {
            return KIRA_ELFDYN_ERR_STRTAB;
        }

        uint64_t file_avail = (uint64_t)len - strtab_off;
        uint64_t effective_sz = seg_avail < file_avail ? seg_avail : file_avail;
        if (has_strsz) {
            if (dt_strsz > effective_sz) {
                return KIRA_ELFDYN_ERR_STRTAB;
            }
            effective_sz = dt_strsz;
        }
        if (!range_in_bounds(strtab_off, effective_sz, len)) {
            return KIRA_ELFDYN_ERR_STRTAB;
        }

        out->strtab_offset = strtab_off;
        out->strtab_size = effective_sz;

        const uint8_t *strtab_ptr = buf + (size_t)strtab_off;

        for (size_t i = 0; i < needed_stored; i++) {
            uint64_t soff = needed_offsets[i];
            if (soff >= effective_sz) {
                return KIRA_ELFDYN_ERR_STRTAB;
            }
            if (!copy_bounded_cstr(strtab_ptr + (size_t)soff,
                                   (size_t)(effective_sz - soff),
                                   out->needed[out->needed_count],
                                   KIRA_ELFDYN_MAX_NAME)) {
                return KIRA_ELFDYN_ERR_STRTAB;
            }
            out->needed_count++;
        }

        if (has_soname_off) {
            if (soname_off >= effective_sz ||
                !copy_bounded_cstr(strtab_ptr + (size_t)soname_off,
                                   (size_t)(effective_sz - soname_off),
                                   out->soname,
                                   sizeof(out->soname))) {
                return KIRA_ELFDYN_ERR_STRTAB;
            }
            out->has_soname = true;
        }

        if (has_rpath_off) {
            if (rpath_off >= effective_sz ||
                !copy_bounded_cstr(strtab_ptr + (size_t)rpath_off,
                                   (size_t)(effective_sz - rpath_off),
                                   out->rpath,
                                   sizeof(out->rpath))) {
                return KIRA_ELFDYN_ERR_STRTAB;
            }
            out->has_rpath = true;
        }

        if (has_runpath_off) {
            if (runpath_off >= effective_sz ||
                !copy_bounded_cstr(strtab_ptr + (size_t)runpath_off,
                                   (size_t)(effective_sz - runpath_off),
                                   out->runpath,
                                   sizeof(out->runpath))) {
                return KIRA_ELFDYN_ERR_STRTAB;
            }
            out->has_runpath = true;
        }
    } else if (need_strings) {
        return KIRA_ELFDYN_ERR_STRTAB;
    }

    return KIRA_ELFDYN_OK;
}

/*
 * Parse ELF64 headers, program headers, PT_DYNAMIC tags, and hardening flags.
 *
 * Contract:
 *   requires:   buf == NULL || buf[0..len-1] is readable; out == NULL || *out is writable.
 *   ensures:    Zero-initializes *out when non-NULL; returns KIRA_ELFDYN_OK iff ELF64
 *               header, program headers, PT_DYNAMIC, and DT_STRTAB strings are all
 *               within bounds without integer overflow; otherwise KIRA_ELFDYN_ERR_*.
 *   terminates: Always terminates in O(e_phnum + dynamic_entry_count + needed_count) time.
 *   effects:    Writes *out; no heap allocation or I/O.
 */
int kira_elfdyn_parse_buf(const uint8_t *buf, size_t len, kira_elfdyn_info_t *out) {
    if (!buf || !out) {
        return KIRA_ELFDYN_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (len < ELF64_EHDR_SIZE) {
        return KIRA_ELFDYN_ERR_TRUNCATED;
    }

    /* Validate ELF magic */
    if (buf[0] != 0x7fu || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') {
        return KIRA_ELFDYN_ERR_MAGIC;
    }

    /* Validate 64-bit, little-endian, current version */
    if (buf[4] != KIRA_ELFDYN_ELFCLASS64) {
        return KIRA_ELFDYN_ERR_CLASS;
    }
    if (buf[5] != KIRA_ELFDYN_ELFDATA2LSB) {
        return KIRA_ELFDYN_ERR_DATA;
    }
    if (buf[6] != KIRA_ELFDYN_EV_CURRENT) {
        return KIRA_ELFDYN_ERR_VERSION;
    }

    uint16_t e_type = read_u16_le(buf + 16);
    uint16_t e_machine = read_u16_le(buf + 18);
    uint32_t e_version = read_u32_le(buf + 20);
    uint64_t e_entry = read_u64_le(buf + 24);
    uint64_t e_phoff = read_u64_le(buf + 32);
    uint16_t e_ehsize = read_u16_le(buf + 52);
    uint16_t e_phentsize = read_u16_le(buf + 54);
    uint16_t e_phnum = read_u16_le(buf + 56);

    if (e_version != KIRA_ELFDYN_EV_CURRENT) {
        return KIRA_ELFDYN_ERR_VERSION;
    }
    if (e_ehsize < ELF64_EHDR_SIZE || (size_t)e_ehsize > len) {
        return KIRA_ELFDYN_ERR_HEADER;
    }

    out->e_type = e_type;
    out->e_machine = e_machine;
    out->e_entry = e_entry;
    out->e_phoff = e_phoff;
    out->e_phentsize = e_phentsize;
    out->e_phnum = e_phnum;

    if (e_phnum > 0) {
        if (e_phentsize < ELF64_PHDR_SIZE) {
            return KIRA_ELFDYN_ERR_HEADER;
        }
        if (e_phoff < (uint64_t)e_ehsize) {
            return KIRA_ELFDYN_ERR_PHDR_BOUNDS;
        }
        uint64_t ph_table_size = (uint64_t)e_phentsize * (uint64_t)e_phnum;
        if (!range_in_bounds(e_phoff, ph_table_size, len)) {
            return KIRA_ELFDYN_ERR_PHDR_BOUNDS;
        }
    }

    /* Inspect program headers */
    for (uint16_t i = 0; i < e_phnum; i++) {
        uint64_t ph_off = e_phoff + (uint64_t)i * (uint64_t)e_phentsize;
        if (!range_in_bounds(ph_off, ELF64_PHDR_SIZE, len)) {
            return KIRA_ELFDYN_ERR_PHDR_BOUNDS;
        }
        const uint8_t *ph = buf + (size_t)ph_off;

        uint32_t p_type = read_u32_le(ph + 0);
        uint32_t p_flags = read_u32_le(ph + 4);
        uint64_t p_offset = read_u64_le(ph + 8);
        uint64_t p_vaddr = read_u64_le(ph + 16);
        uint64_t p_filesz = read_u64_le(ph + 32);
        uint64_t p_memsz = read_u64_le(ph + 40);

        switch (p_type) {
            case KIRA_ELFDYN_PT_LOAD:
                if (!range_in_bounds(p_offset, p_filesz, len) ||
                    p_filesz > p_memsz ||
                    (p_memsz > 0 && p_vaddr > UINT64_MAX - p_memsz)) {
                    return KIRA_ELFDYN_ERR_SEG_BOUNDS;
                }
                if (out->load_seg_count < KIRA_ELFDYN_MAX_LOAD_SEGS) {
                    kira_elfdyn_load_seg_t *seg = &out->load_segs[out->load_seg_count++];
                    seg->p_offset = p_offset;
                    seg->p_vaddr = p_vaddr;
                    seg->p_filesz = p_filesz;
                    seg->p_memsz = p_memsz;
                    seg->p_flags = p_flags;
                }
                break;

            case KIRA_ELFDYN_PT_INTERP:
                if (p_filesz == 0 || p_offset < (uint64_t)e_ehsize ||
                    !range_in_bounds(p_offset, p_filesz, len)) {
                    return KIRA_ELFDYN_ERR_SEG_BOUNDS;
                }
                if (!copy_bounded_cstr(buf + (size_t)p_offset,
                                       (size_t)p_filesz,
                                       out->interp,
                                       sizeof(out->interp))) {
                    return KIRA_ELFDYN_ERR_SEG_BOUNDS;
                }
                out->has_interp = true;
                break;

            case KIRA_ELFDYN_PT_DYNAMIC:
                if ((p_filesz > 0u && (p_offset < (uint64_t)e_ehsize ||
                                       p_filesz < ELF64_DYN_SIZE)) ||
                    !range_in_bounds(p_offset, p_filesz, len)) {
                    return KIRA_ELFDYN_ERR_DYN_BOUNDS;
                }
                out->has_dynamic = true;
                out->dynamic_offset = p_offset;
                out->dynamic_filesz = p_filesz;
                break;

            case KIRA_ELFDYN_PT_GNU_RELRO:
                if (!range_in_bounds(p_offset, p_filesz, len) ||
                    p_filesz > p_memsz ||
                    (p_memsz > 0 && p_vaddr > UINT64_MAX - p_memsz)) {
                    return KIRA_ELFDYN_ERR_SEG_BOUNDS;
                }
                out->has_gnu_relro = true;
                out->relro_vaddr = p_vaddr;
                out->relro_memsz = p_memsz;
                break;

            case KIRA_ELFDYN_PT_GNU_STACK:
                out->has_gnu_stack = true;
                out->stack_flags = p_flags;
                break;

            default:
                break;
        }
    }

    if (out->has_dynamic) {
        int rc = parse_dynamic_section(buf, len, out);
        if (rc != KIRA_ELFDYN_OK) {
            return rc;
        }
    }

    /* Compute security hardening summary */
    bool df1_pie = (out->dt_flags_1 & KIRA_ELFDYN_DF_1_PIE) != 0;
    out->security.is_pie = (out->e_type == KIRA_ELFDYN_ET_DYN) &&
                           (df1_pie || out->has_interp);
    out->security.has_relro = out->has_gnu_relro;
    out->security.has_bind_now = out->has_dt_bind_now ||
                                 ((out->dt_flags & KIRA_ELFDYN_DF_BIND_NOW) != 0) ||
                                 ((out->dt_flags_1 & KIRA_ELFDYN_DF_1_NOW) != 0);
    out->security.has_nx_stack = out->has_gnu_stack &&
                                 ((out->stack_flags & KIRA_ELFDYN_PF_X) == 0);

    return KIRA_ELFDYN_OK;
}

/*
 * Check whether path contains a '..' traversal component.
 *
 * Contract:
 *   requires:   path != NULL and NUL-terminated.
 *   ensures:    Returns true iff any '/'-delimited component equals "..".
 *   terminates: Always terminates in O(strlen(path)) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static bool has_dotdot_segment(const char *path) {
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        const char *seg = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        if ((size_t)(p - seg) == 2u && seg[0] == '.' && seg[1] == '.') {
            return true;
        }
    }
    return false;
}

static bool has_path_control_chars(const char *path) {
    for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
        if (*p < 0x20u || *p == 0x7Fu) {
            return true;
        }
    }
    return false;
}

/*
 * Read an ELF64 regular file from disk and parse its dynamic metadata.
 *
 * Contract:
 *   requires:   path == NULL || path is NUL-terminated; out == NULL || *out is writable.
 *   ensures:    Rejects control chars and '..' traversal segments; opens with O_NOFOLLOW | O_NONBLOCK (except "/proc/self/exe"),
 *               verifies S_ISREG via fstat and bounds read to KIRA_ELFDYN_MAX_FILE_BYTES;
 *               returns KIRA_ELFDYN_OK and populates *out on success, or KIRA_ELFDYN_ERR_*.
 *   terminates: Always terminates bounded by KIRA_ELFDYN_MAX_FILE_BYTES.
 *   effects:    Opens/reads/closes path, allocates temporary heap buffer, writes *out.
 */
int kira_elfdyn_parse_file(const char *path, kira_elfdyn_info_t *out) {
    if (!out) {
        return KIRA_ELFDYN_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (!path || path[0] == '\0' || has_path_control_chars(path) || has_dotdot_segment(path)) {
        return KIRA_ELFDYN_ERR_ARGS;
    }

    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    if (strcmp(path, "/proc/self/exe") != 0) {
        flags |= O_NOFOLLOW;
    }
    int fd = open(path, flags);
    if (fd < 0) {
        return KIRA_ELFDYN_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return KIRA_ELFDYN_ERR_IO;
    }

    if ((uint64_t)st.st_size > (uint64_t)KIRA_ELFDYN_MAX_FILE_BYTES) {
        close(fd);
        return KIRA_ELFDYN_ERR_TOO_LARGE;
    }

#if defined(__unix__) || defined(__APPLE__)
    /* Fast zero-copy read-only mmap path: avoids full-file private RSS allocation */
    if (st.st_size > 0) {
        size_t map_len = (size_t)st.st_size;
        void *mapped = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
        if (mapped != MAP_FAILED) {
            if (map_len >= KIRA_HUGEPAGE_SIZE) {
                (void)kira_huge_advise_region(mapped, map_len);
            }
            int rc = kira_elfdyn_parse_buf((const uint8_t *)mapped, map_len, out);
            (void)munmap(mapped, map_len);
            close(fd);
            return rc;
        }
    }
#endif

    size_t cap = (st.st_size > 0) ? (size_t)st.st_size : 64u;
    size_t total = 0;
    kira_huge_buf_t hbuf;
    if (!kira_huge_alloc(cap, false, &hbuf)) {
        close(fd);
        return KIRA_ELFDYN_ERR_NOMEM;
    }

    for (;;) {
        if (total == cap) {
            if (cap >= KIRA_ELFDYN_MAX_FILE_BYTES) {
                uint8_t extra = 0;
                ssize_t probe;
                do {
                    probe = read(fd, &extra, 1u);
                } while (probe < 0 && errno == EINTR);
                if (probe < 0) {
                    kira_huge_free(&hbuf);
                    close(fd);
                    return KIRA_ELFDYN_ERR_IO;
                }
                if (probe > 0) {
                    kira_huge_free(&hbuf);
                    close(fd);
                    return KIRA_ELFDYN_ERR_TOO_LARGE;
                }
                break;
            }
            size_t next_cap = (cap > KIRA_ELFDYN_MAX_FILE_BYTES / 2u)
                                  ? KIRA_ELFDYN_MAX_FILE_BYTES
                                  : cap * 2u;
            if (hbuf.mapped_len > 0u || next_cap >= KIRA_HUGEPAGE_SIZE) {
                kira_huge_buf_t next_buf;
                if (!kira_huge_alloc(next_cap, false, &next_buf)) {
                    kira_huge_free(&hbuf);
                    close(fd);
                    return KIRA_ELFDYN_ERR_NOMEM;
                }
                if (total > 0u) {
                    memcpy(next_buf.ptr, hbuf.ptr, total);
                }
                kira_huge_free(&hbuf);
                hbuf = next_buf;
            } else {
                uint8_t *grown = (uint8_t *)realloc(hbuf.ptr, next_cap);
                if (!grown) {
                    kira_huge_free(&hbuf);
                    close(fd);
                    return KIRA_ELFDYN_ERR_NOMEM;
                }
                hbuf.ptr = grown;
            }
            cap = next_cap;
        }

        ssize_t n = read(fd, (uint8_t *)hbuf.ptr + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            kira_huge_free(&hbuf);
            close(fd);
            return KIRA_ELFDYN_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    close(fd);

    int rc = kira_elfdyn_parse_buf((const uint8_t *)hbuf.ptr, total, out);
    kira_huge_free(&hbuf);
    return rc;
}

/*
 * Check whether lib_name is present in the parsed DT_NEEDED list.
 *
 * Contract:
 *   requires:   info == NULL || *info is readable; lib_name == NULL || NUL-terminated.
 *   ensures:    Returns true iff info != NULL, lib_name != NULL, and an entry in
 *               info->needed[0..needed_count-1] equals lib_name.
 *   terminates: Always terminates in O(needed_count) time (<= KIRA_ELFDYN_MAX_NEEDED).
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
bool kira_elfdyn_has_needed(const kira_elfdyn_info_t *info, const char *lib_name) {
    if (!info || !lib_name) {
        return false;
    }
    size_t count = info->needed_count;
    if (count > KIRA_ELFDYN_MAX_NEEDED) {
        count = KIRA_ELFDYN_MAX_NEEDED;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(info->needed[i], lib_name) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Derive the effective RELRO protection level from parsed dynamic flags.
 *
 * Contract:
 *   requires:   info == NULL || *info is readable.
 *   ensures:    Returns NONE if !info or !has_relro, FULL if has_bind_now, else PARTIAL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
kira_elfdyn_relro_t kira_elfdyn_relro_level(const kira_elfdyn_info_t *info) {
    if (!info || !info->security.has_relro) {
        return KIRA_ELFDYN_RELRO_NONE;
    }
    if (info->security.has_bind_now) {
        return KIRA_ELFDYN_RELRO_FULL;
    }
    return KIRA_ELFDYN_RELRO_PARTIAL;
}

/*
 * Map a KIRA_ELFDYN_* status code to a static human-readable description.
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_elfdyn_strerror(int err) {
    switch (err) {
        case KIRA_ELFDYN_OK:             return "ok";
        case KIRA_ELFDYN_ERR_ARGS:       return "invalid arguments";
        case KIRA_ELFDYN_ERR_TRUNCATED:  return "truncated ELF buffer";
        case KIRA_ELFDYN_ERR_MAGIC:      return "invalid ELF magic";
        case KIRA_ELFDYN_ERR_CLASS:      return "unsupported ELF class (expected ELF64)";
        case KIRA_ELFDYN_ERR_DATA:       return "unsupported ELF endianness (expected little-endian)";
        case KIRA_ELFDYN_ERR_VERSION:    return "unsupported ELF version";
        case KIRA_ELFDYN_ERR_HEADER:     return "malformed ELF header";
        case KIRA_ELFDYN_ERR_PHDR_BOUNDS:return "program header table out of bounds";
        case KIRA_ELFDYN_ERR_SEG_BOUNDS: return "program segment out of bounds";
        case KIRA_ELFDYN_ERR_DYN_BOUNDS: return "PT_DYNAMIC section out of bounds";
        case KIRA_ELFDYN_ERR_STRTAB:     return "invalid or out-of-bounds DT_STRTAB";
        case KIRA_ELFDYN_ERR_IO:         return "file I/O error";
        case KIRA_ELFDYN_ERR_TOO_LARGE:  return "file exceeds maximum allowed size";
        case KIRA_ELFDYN_ERR_NOMEM:      return "out of memory";
        default:                         return "unknown error";
    }
}

/*
 * Return the symbolic ELF e_type name for a 16-bit ELF object type.
 *
 * Contract:
 *   requires:   Any uint16_t e_type value.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_elfdyn_etype_name(uint16_t e_type) {
    switch (e_type) {
        case KIRA_ELFDYN_ET_NONE: return "ET_NONE";
        case KIRA_ELFDYN_ET_REL:  return "ET_REL";
        case KIRA_ELFDYN_ET_EXEC: return "ET_EXEC";
        case KIRA_ELFDYN_ET_DYN:  return "ET_DYN";
        case KIRA_ELFDYN_ET_CORE: return "ET_CORE";
        default:                  return "ET_UNKNOWN";
    }
}

/*
 * Return the symbolic ELF e_machine name for a 16-bit machine architecture.
 *
 * Contract:
 *   requires:   Any uint16_t e_machine value.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_elfdyn_machine_name(uint16_t e_machine) {
    switch (e_machine) {
        case 3u:   return "EM_386";
        case 40u:  return "EM_ARM";
        case 62u:  return "EM_X86_64";
        case 183u: return "EM_AARCH64";
        case 243u: return "EM_RISCV";
        default:   return "EM_UNKNOWN";
    }
}
