#ifndef KIRA_ELF_RELOC_H
#define KIRA_ELF_RELOC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.7.0 x86_64 ELF64 RELA Dynamic Relocation Engine
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Applies standard System V AMD64 ELF64 Elf64_Rela relocation entries onto a
 * caller-provided memory image buffer [base_addr, base_addr + image_size) with
 * strict bounds checking, overflow-safe arithmetic (no signed overflow UB),
 * unaligned-safe little-endian writes, and pluggable symbol resolution.
 *
 * Supported x86_64 relocation types:
 *   - R_X86_64_NONE      (0)  : no-op
 *   - R_X86_64_64        (1)  : word64 = S + A
 *   - R_X86_64_PC32      (2)  : word32 = S + A - P  (signed 32-bit checked)
 *   - R_X86_64_GLOB_DAT  (6)  : word64 = S
 *   - R_X86_64_JUMP_SLOT (7)  : word64 = S
 *   - R_X86_64_RELATIVE  (8)  : word64 = B + A
 *   - R_X86_64_32        (10) : word32 = S + A      (unsigned 32-bit checked)
 *   - R_X86_64_32S       (11) : word32 = S + A      (signed 32-bit checked)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Size of a serialized Elf64_Rela record in bytes */
#define KIRA_RELOC_ENTRY_SIZE          24u

/* Status / error codes */
#define KIRA_RELOC_OK                   0
#define KIRA_RELOC_ERR_ARGS            -1
#define KIRA_RELOC_ERR_BOUNDS          -2
#define KIRA_RELOC_ERR_UNSUPPORTED     -3
#define KIRA_RELOC_ERR_NO_RESOLVER     -4
#define KIRA_RELOC_ERR_SYM_RESOLVE     -5
#define KIRA_RELOC_ERR_OVERFLOW        -6
#define KIRA_RELOC_ERR_TRUNCATED       -7
#define KIRA_RELOC_ERR_ALIGN           -8

/* Standard System V AMD64 ELF64 relocation type constants */
#define KIRA_RELOC_X86_64_NONE          0u
#define KIRA_RELOC_X86_64_64            1u
#define KIRA_RELOC_X86_64_PC32          2u
#define KIRA_RELOC_X86_64_GLOB_DAT      6u
#define KIRA_RELOC_X86_64_JUMP_SLOT     7u
#define KIRA_RELOC_X86_64_RELATIVE      8u
#define KIRA_RELOC_X86_64_32           10u
#define KIRA_RELOC_X86_64_32S          11u

/* ELF64 Elf64_Rela representation */
typedef struct {
    uint64_t r_offset;  /* Byte offset within caller memory image [0, image_size) */
    uint64_t r_info;    /* High 32 bits: symbol index; Low 32 bits: reloc type    */
    int64_t  r_addend;  /* Signed constant addend (A)                             */
} kira_reloc_rela_t;

/*
 * Symbol resolver callback.
 * Given a 32-bit dynamic symbol table index `sym_idx`, writes the resolved
 * 64-bit runtime virtual address into `*out_addr` and returns 0 (KIRA_RELOC_OK)
 * on success, or a non-zero error code on failure.
 */
typedef int (*kira_reloc_sym_fn)(uint32_t sym_idx, uint64_t *out_addr, void *user);

/* Optional execution / validation summary */
typedef struct {
    size_t   total_entries;     /* Total entries in the table                  */
    size_t   applied_count;     /* Non-NONE relocations successfully applied   */
    size_t   none_count;        /* R_X86_64_NONE entries skipped               */
    size_t   failed_index;      /* Index of first failing entry (if error)     */
    uint32_t failed_type;       /* Type of first failing entry (if error)      */
    int      error_code;        /* KIRA_RELOC_OK or negative KIRA_RELOC_ERR_*  */
} kira_reloc_stats_t;

/* Helpers for packing and unpacking Elf64_Rela::r_info */
static inline uint32_t kira_reloc_info_sym(uint64_t r_info) {
    return (uint32_t)(r_info >> 32);
}

static inline uint32_t kira_reloc_info_type(uint64_t r_info) {
    return (uint32_t)(r_info & 0xFFFFFFFFu);
}

static inline uint64_t kira_reloc_make_info(uint32_t sym_idx, uint32_t type) {
    return (((uint64_t)sym_idx) << 32) | (uint64_t)type;
}

/*
 * Decode / encode a single 24-byte little-endian Elf64_Rela record.
 *
 * Contract:
 *   requires:   Pointer args NULL-checked; buf readable/writable for len bytes.
 *   ensures:    Returns KIRA_RELOC_OK iff len >= KIRA_RELOC_ENTRY_SIZE; else ERR_ARGS/TRUNCATED.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out (decode) or buf[0..23] (encode) on success.
 */
int kira_reloc_decode_entry(const uint8_t *buf, size_t len, kira_reloc_rela_t *out);
int kira_reloc_encode_entry(const kira_reloc_rela_t *in, uint8_t *buf, size_t len);

/*
 * Apply a single Elf64_Rela entry onto `image` (size `image_size`, virtual
 * load base `base_addr`). Performs strict bounds and overflow checks before
 * writing any bytes.
 *
 * Contract:
 *   requires:   image/entry NULL-checked; image[0..image_size-1] writable.
 *   ensures:    Validates r_offset + width <= image_size, virtual address non-wrap,
 *               and 128-bit relocation arithmetic before writing; returns OK or ERR_*.
 *   terminates: Always terminates in O(1) time plus one sym_fn call if needed.
 *   effects:    Mutates image at r_offset on success; invokes sym_fn if needed.
 */
int kira_reloc_apply_one(uint8_t *image,
                         size_t image_size,
                         uint64_t base_addr,
                         const kira_reloc_rela_t *entry,
                         kira_reloc_sym_fn sym_fn,
                         void *user);

/*
 * Apply a table of `count` Elf64_Rela entries onto `image` [base_addr, image_size).
 * Stops on the first error and populates `out_stats` if non-NULL.
 *
 * Contract:
 *   requires:   image/entries NULL-checked; entries[0..count-1] readable.
 *   ensures:    Applies entries sequentially, stopping on first error and recording out_stats.
 *   terminates: Always terminates in O(count) time.
 *   effects:    Mutates image and optional *out_stats; invokes sym_fn per symbol reloc.
 */
int kira_reloc_apply_table(uint8_t *image,
                           size_t image_size,
                           uint64_t base_addr,
                           const kira_reloc_rela_t *entries,
                           size_t count,
                           kira_reloc_sym_fn sym_fn,
                           void *user,
                           kira_reloc_stats_t *out_stats);

/*
 * Apply a raw little-endian byte buffer of Elf64_Rela records (e.g. .rela.dyn
 * or .rela.plt). `rela_size` must be a multiple of KIRA_RELOC_ENTRY_SIZE (24).
 *
 * Contract:
 *   requires:   image/rela_bytes NULL-checked; rela_bytes[0..rela_size-1] readable.
 *   ensures:    Rejects non-multiple rela_size with ERR_TRUNCATED; decodes and applies entries.
 *   terminates: Always terminates in O(rela_size / 24) time.
 *   effects:    Mutates image and optional *out_stats; invokes sym_fn per symbol reloc.
 */
int kira_reloc_apply_raw_table(uint8_t *image,
                               size_t image_size,
                               uint64_t base_addr,
                               const uint8_t *rela_bytes,
                               size_t rela_size,
                               kira_reloc_sym_fn sym_fn,
                               void *user,
                               kira_reloc_stats_t *out_stats);

/*
 * Dry-run validate a table of `count` Elf64_Rela entries against `[base_addr, image_size)`
 * without mutating any memory. Verifies bounds, supported types, symbol
 * resolution, and 32-bit signed/unsigned range constraints.
 *
 * Contract:
 *   requires:   entries == NULL || entries[0..count-1] readable; out_stats writable if non-NULL.
 *   ensures:    Validates all entries without mutating target image; populates out_stats.
 *   terminates: Always terminates in O(count) time.
 *   effects:    Mutates only optional *out_stats; invokes sym_fn for symbol resolution.
 */
int kira_reloc_validate_table(size_t image_size,
                              uint64_t base_addr,
                              const kira_reloc_rela_t *entries,
                              size_t count,
                              kira_reloc_sym_fn sym_fn,
                              void *user,
                              kira_reloc_stats_t *out_stats);

/*
 * Human-readable names for relocation types and error codes.
 *
 * Contract:
 *   requires:   Any type / err value.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_reloc_type_name(uint32_t type);
const char *kira_reloc_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_RELOC_H */
