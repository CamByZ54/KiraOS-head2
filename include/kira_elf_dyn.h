#ifndef KIRA_ELF_DYN_H
#define KIRA_ELF_DYN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.3.0 ELF64 Dynamic Section (PT_DYNAMIC) & Shared Library Inspector
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Parses standard 64-bit little-endian ELF binaries from memory or file:
 *   - Validates ELF64 header and program header table bounds
 *   - Extracts PT_INTERP dynamic linker path
 *   - Maps PT_LOAD segments for vaddr -> file-offset translation
 *   - Parses PT_DYNAMIC entries: DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH,
 *     DT_STRTAB, DT_STRSZ, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1
 *   - Inspects PT_GNU_RELRO and PT_GNU_STACK (NX stack)
 *   - Computes security hardening summary (PIE, RELRO, BIND_NOW, NX stack)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_ELFDYN_OK                  0
#define KIRA_ELFDYN_ERR_ARGS           -1
#define KIRA_ELFDYN_ERR_TRUNCATED      -2
#define KIRA_ELFDYN_ERR_MAGIC          -3
#define KIRA_ELFDYN_ERR_CLASS          -4
#define KIRA_ELFDYN_ERR_DATA           -5
#define KIRA_ELFDYN_ERR_VERSION        -6
#define KIRA_ELFDYN_ERR_HEADER         -7
#define KIRA_ELFDYN_ERR_PHDR_BOUNDS    -8
#define KIRA_ELFDYN_ERR_SEG_BOUNDS     -9
#define KIRA_ELFDYN_ERR_DYN_BOUNDS    -10
#define KIRA_ELFDYN_ERR_STRTAB        -11
#define KIRA_ELFDYN_ERR_IO            -12
#define KIRA_ELFDYN_ERR_TOO_LARGE     -13
#define KIRA_ELFDYN_ERR_NOMEM         -14

/* Capacity limits */
#define KIRA_ELFDYN_MAX_LOAD_SEGS      32
#define KIRA_ELFDYN_MAX_NEEDED         64
#define KIRA_ELFDYN_MAX_PATH          256
#define KIRA_ELFDYN_MAX_NAME          256
#define KIRA_ELFDYN_MAX_RPATH         512
#define KIRA_ELFDYN_MAX_FILE_BYTES    (64u * 1024u * 1024u)

/* ELF64 identification & header constants */
#define KIRA_ELFDYN_ELFCLASS64          2u
#define KIRA_ELFDYN_ELFDATA2LSB         1u
#define KIRA_ELFDYN_EV_CURRENT          1u

/* ELF file types (e_type) */
#define KIRA_ELFDYN_ET_NONE             0u
#define KIRA_ELFDYN_ET_REL              1u
#define KIRA_ELFDYN_ET_EXEC             2u
#define KIRA_ELFDYN_ET_DYN              3u
#define KIRA_ELFDYN_ET_CORE             4u

/* Program header types (p_type) */
#define KIRA_ELFDYN_PT_NULL             0u
#define KIRA_ELFDYN_PT_LOAD             1u
#define KIRA_ELFDYN_PT_DYNAMIC          2u
#define KIRA_ELFDYN_PT_INTERP           3u
#define KIRA_ELFDYN_PT_NOTE             4u
#define KIRA_ELFDYN_PT_PHDR             6u
#define KIRA_ELFDYN_PT_GNU_STACK        0x6474e551u
#define KIRA_ELFDYN_PT_GNU_RELRO        0x6474e552u

/* Program header permission flags (p_flags) */
#define KIRA_ELFDYN_PF_X                0x1u
#define KIRA_ELFDYN_PF_W                0x2u
#define KIRA_ELFDYN_PF_R                0x4u

/* Dynamic section tags (d_tag) */
#define KIRA_ELFDYN_DT_NULL             0
#define KIRA_ELFDYN_DT_NEEDED           1
#define KIRA_ELFDYN_DT_STRTAB           5
#define KIRA_ELFDYN_DT_STRSZ            10
#define KIRA_ELFDYN_DT_SONAME           14
#define KIRA_ELFDYN_DT_RPATH            15
#define KIRA_ELFDYN_DT_BIND_NOW         24
#define KIRA_ELFDYN_DT_RUNPATH          29
#define KIRA_ELFDYN_DT_FLAGS            30
#define KIRA_ELFDYN_DT_FLAGS_1          0x6ffffffb

/* DT_FLAGS bits */
#define KIRA_ELFDYN_DF_ORIGIN           0x00000001u
#define KIRA_ELFDYN_DF_SYMBOLIC         0x00000002u
#define KIRA_ELFDYN_DF_TEXTREL          0x00000004u
#define KIRA_ELFDYN_DF_BIND_NOW         0x00000008u
#define KIRA_ELFDYN_DF_STATIC_TLS       0x00000010u

/* DT_FLAGS_1 bits */
#define KIRA_ELFDYN_DF_1_NOW            0x00000001u
#define KIRA_ELFDYN_DF_1_GLOBAL         0x00000002u
#define KIRA_ELFDYN_DF_1_NODELETE       0x00000008u
#define KIRA_ELFDYN_DF_1_ORIGIN         0x00000080u
#define KIRA_ELFDYN_DF_1_PIE            0x08000000u

typedef enum {
    KIRA_ELFDYN_RELRO_NONE = 0,
    KIRA_ELFDYN_RELRO_PARTIAL = 1,
    KIRA_ELFDYN_RELRO_FULL = 2
} kira_elfdyn_relro_t;

typedef struct {
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint32_t p_flags;
} kira_elfdyn_load_seg_t;

typedef struct {
    bool is_pie;
    bool has_relro;
    bool has_bind_now;
    bool has_nx_stack;
} kira_elfdyn_security_t;

typedef struct {
    /* ELF64 header summary */
    uint16_t e_type;
    uint16_t e_machine;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint16_t e_phentsize;
    uint16_t e_phnum;

    /* PT_LOAD segments for vaddr -> file offset translation */
    kira_elfdyn_load_seg_t load_segs[KIRA_ELFDYN_MAX_LOAD_SEGS];
    size_t load_seg_count;

    /* PT_INTERP */
    bool has_interp;
    char interp[KIRA_ELFDYN_MAX_PATH];

    /* PT_DYNAMIC metadata */
    bool has_dynamic;
    uint64_t dynamic_offset;
    uint64_t dynamic_filesz;
    size_t dynamic_entry_count;

    /* DT_STRTAB / DT_STRSZ */
    bool has_strtab;
    uint64_t strtab_vaddr;
    uint64_t strtab_offset;
    uint64_t strtab_size;

    /* Shared library dependencies (DT_NEEDED) */
    char needed[KIRA_ELFDYN_MAX_NEEDED][KIRA_ELFDYN_MAX_NAME];
    size_t needed_count;
    size_t needed_total;

    /* DT_SONAME, DT_RPATH, DT_RUNPATH */
    bool has_soname;
    char soname[KIRA_ELFDYN_MAX_NAME];

    bool has_rpath;
    char rpath[KIRA_ELFDYN_MAX_RPATH];

    bool has_runpath;
    char runpath[KIRA_ELFDYN_MAX_RPATH];

    /* DT_FLAGS / DT_FLAGS_1 / DT_BIND_NOW */
    uint64_t dt_flags;
    uint64_t dt_flags_1;
    bool has_dt_bind_now;

    /* PT_GNU_RELRO */
    bool has_gnu_relro;
    uint64_t relro_vaddr;
    uint64_t relro_memsz;

    /* PT_GNU_STACK */
    bool has_gnu_stack;
    uint32_t stack_flags;

    /* Security hardening summary */
    kira_elfdyn_security_t security;
} kira_elfdyn_info_t;

/*
 * Parse an ELF64 little-endian binary from an in-memory buffer.
 * Returns KIRA_ELFDYN_OK (0) on success, or a negative KIRA_ELFDYN_ERR_* code.
 *
 * Contract:
 *   requires:   buf == NULL || buf[0..len-1] is readable; out == NULL || *out is writable.
 *   ensures:    Zeroes *out when non-NULL; returns KIRA_ELFDYN_OK iff ELF64 header,
 *               phdrs, PT_DYNAMIC, and DT_STRTAB strings are in bounds without overflow.
 *   terminates: Always terminates in O(e_phnum + dynamic_entry_count + needed_count) time.
 *   effects:    Mutates *out only; no heap allocation or I/O.
 */
int kira_elfdyn_parse_buf(const uint8_t *buf, size_t len, kira_elfdyn_info_t *out);

/*
 * Read an ELF64 little-endian binary from disk (e.g. "/proc/self/exe") and parse it.
 * Returns KIRA_ELFDYN_OK (0) on success, or a negative KIRA_ELFDYN_ERR_* code.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated; out == NULL || *out is writable.
 *   ensures:    Verifies S_ISREG via fstat and bounds read to KIRA_ELFDYN_MAX_FILE_BYTES;
 *               returns KIRA_ELFDYN_OK and populates *out on success, else KIRA_ELFDYN_ERR_*.
 *   terminates: Always terminates bounded by KIRA_ELFDYN_MAX_FILE_BYTES.
 *   effects:    Opens/reads/closes path, may mmap/allocate temporary buffer, writes *out.
 */
int kira_elfdyn_parse_file(const char *path, kira_elfdyn_info_t *out);

/*
 * Translate a virtual address to a file offset using recorded PT_LOAD segments.
 * If out_avail is non-NULL, stores remaining file-backed bytes in the matching segment.
 * Returns true if a matching PT_LOAD segment was found, false otherwise.
 *
 * Contract:
 *   requires:   info == NULL || *info is readable; out_offset/out_avail writable when non-NULL.
 *   ensures:    Returns true and sets *out_offset (and *out_avail) iff vaddr falls in
 *               a PT_LOAD [p_vaddr, p_vaddr + p_filesz) without p_offset + delta overflow.
 *   terminates: Always terminates in O(load_seg_count) time (<= KIRA_ELFDYN_MAX_LOAD_SEGS).
 *   effects:    Writes *out_offset and optional *out_avail on match; no I/O.
 */
bool kira_elfdyn_vaddr_to_offset(const kira_elfdyn_info_t *info,
                                 uint64_t vaddr,
                                 uint64_t *out_offset,
                                 uint64_t *out_avail);

/*
 * Check whether a specific DT_NEEDED library name is present in the parsed info.
 *
 * Contract:
 *   requires:   info == NULL || *info is readable; lib_name == NULL || NUL-terminated.
 *   ensures:    Returns true iff info != NULL, lib_name != NULL, and lib_name is in needed[].
 *   terminates: Always terminates in O(needed_count) time (<= KIRA_ELFDYN_MAX_NEEDED).
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
bool kira_elfdyn_has_needed(const kira_elfdyn_info_t *info, const char *lib_name);

/*
 * Compute RELRO hardening level (NONE, PARTIAL, FULL) from security summary.
 *
 * Contract:
 *   requires:   info == NULL || *info is readable.
 *   ensures:    Returns NONE if !info or !has_relro, FULL if has_bind_now, else PARTIAL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no memory mutations or I/O.
 */
kira_elfdyn_relro_t kira_elfdyn_relro_level(const kira_elfdyn_info_t *info);

/*
 * Human-readable diagnostic helpers.
 *
 * Contract:
 *   requires:   Any err / e_type / e_machine value.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_elfdyn_strerror(int err);
const char *kira_elfdyn_etype_name(uint16_t e_type);
const char *kira_elfdyn_machine_name(uint16_t e_machine);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_DYN_H */
