#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_elf_reloc.h"
#include "kira_hugepage.h"

#include <string.h>

/*
 * Pure C11 x86_64 ELF64 RELA Dynamic Relocation Engine for KiraOS v2.7.0.
 */

/*
 * Read a 64-bit unsigned integer in little-endian order (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..7] is readable.
 *   ensures:    Returns decoded little-endian uint64_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint64_t kira_reloc_rd64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       |
           ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

/*
 * Write a 32-bit unsigned integer in little-endian order (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..3] is writable.
 *   ensures:    Encodes v in little-endian order at p[0..3].
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates p[0..3] only.
 */
static inline void kira_reloc_wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Write a 64-bit unsigned integer in little-endian order (unaligned-safe).
 *
 * Contract:
 *   requires:   p[0..7] is writable.
 *   ensures:    Encodes v in little-endian order at p[0..7].
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates p[0..7] only.
 */
static inline void kira_reloc_wr64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

/*
 * Overflow-safe bounds check for writing `width` bytes at `r_offset`.
 *
 * Contract:
 *   requires:   Any uint64_t r_offset and size_t width, image_size.
 *   ensures:    Returns true iff [r_offset, r_offset + width) <= image_size without wrap.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static inline bool kira_reloc_in_bounds(uint64_t r_offset, size_t width, size_t image_size) {
    if (r_offset > (uint64_t)image_size) {
        return false;
    }
    if ((uint64_t)width > ((uint64_t)image_size - r_offset)) {
        return false;
    }
    return true;
}

/*
 * Exact 128-bit two's-complement arithmetic in pure ISO C11 (zero UB):
 * Represents a signed 128-bit integer as (hi, lo) where value = hi * 2^64 + lo.
 */
typedef struct {
    int64_t  hi;
    uint64_t lo;
} kira_reloc_i128_t;

/*
 * Add unsigned 64-bit u and signed 64-bit s in exact 128-bit arithmetic.
 *
 * Contract:
 *   requires:   Any uint64_t u and int64_t s.
 *   ensures:    Returns exact 128-bit sum u + s with zero signed overflow UB.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static inline kira_reloc_i128_t kira_reloc_add_u64_i64(uint64_t u, int64_t s) {
    kira_reloc_i128_t r;
    uint64_t su = (uint64_t)s;
    r.lo = u + su;
    int64_t carry = (r.lo < u) ? 1 : 0;
    r.hi = ((s < 0) ? -1 : 0) + carry;
    return r;
}

/*
 * Subtract unsigned 64-bit u from signed 128-bit a in exact 128-bit arithmetic.
 *
 * Contract:
 *   requires:   Any kira_reloc_i128_t a and uint64_t u.
 *   ensures:    Returns exact 128-bit difference a - u.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static inline kira_reloc_i128_t kira_reloc_sub_i128_u64(kira_reloc_i128_t a, uint64_t u) {
    kira_reloc_i128_t r;
    int64_t borrow = (a.lo < u) ? 1 : 0;
    r.lo = a.lo - u;
    r.hi = a.hi - borrow;
    return r;
}

/*
 * Check whether 128-bit value v fits in unsigned 32-bit range [0, UINT32_MAX].
 *
 * Contract:
 *   requires:   out != NULL is writable.
 *   ensures:    Returns true and writes *out iff 0 <= v <= 0xFFFFFFFF.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out on true return.
 */
static inline bool kira_reloc_fits_u32(kira_reloc_i128_t v, uint32_t *out) {
    if (v.hi == 0 && v.lo <= 0xFFFFFFFFULL) {
        *out = (uint32_t)v.lo;
        return true;
    }
    return false;
}

/*
 * Check whether 128-bit value v fits in signed 32-bit range [INT32_MIN, INT32_MAX].
 *
 * Contract:
 *   requires:   out_bits != NULL is writable.
 *   ensures:    Returns true and writes two's-complement *out_bits iff v fits in int32_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_bits on true return.
 */
static inline bool kira_reloc_fits_i32(kira_reloc_i128_t v, uint32_t *out_bits) {
    if ((v.hi == 0 && v.lo <= 0x7FFFFFFFULL) ||
        (v.hi == -1 && v.lo >= 0xFFFFFFFF80000000ULL)) {
        *out_bits = (uint32_t)v.lo;
        return true;
    }
    return false;
}

/*
 * Score an Elf64_Rela relocation entry for anomalies using 0-float INT8 math.
 *
 * Contract:
 *   requires:   entry == NULL || *entry is readable.
 *   ensures:    0-float deterministic INT8 anomaly guard returning [0, 127]
 *               (fail-closed 127 on NULL/unsupported/out-of-bounds/address-wrap).
 *               Returns 0 for a clean, aligned, in-bounds relocation entry.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; zero floating-point operations, zero memory mutations.
 */
static inline int8_t reloc_entry_anomaly_guard_i8(const kira_reloc_rela_t *entry,
                                                  size_t image_size,
                                                  uint64_t base_addr) {
    if (entry == NULL) {
        return (int8_t)127;
    }
    uint32_t type = kira_reloc_info_type(entry->r_info);
    if (type == KIRA_RELOC_X86_64_NONE) {
        return 0;
    }

    size_t width = 0u;
    bool needs_sym = false;
    switch (type) {
    case KIRA_RELOC_X86_64_64:
    case KIRA_RELOC_X86_64_GLOB_DAT:
    case KIRA_RELOC_X86_64_JUMP_SLOT:
        width = 8u;
        needs_sym = true;
        break;
    case KIRA_RELOC_X86_64_RELATIVE:
        width = 8u;
        break;
    case KIRA_RELOC_X86_64_PC32:
    case KIRA_RELOC_X86_64_32:
    case KIRA_RELOC_X86_64_32S:
        width = 4u;
        needs_sym = true;
        break;
    default:
        return (int8_t)127;
    }

    if (!kira_reloc_in_bounds(entry->r_offset, width, image_size)) {
        return (int8_t)127;
    }
    if (entry->r_offset > UINT64_MAX - base_addr ||
        (uint64_t)width > UINT64_MAX - (base_addr + entry->r_offset)) {
        return (int8_t)127;
    }

    int32_t score = 0;
    if (width == 8u && (entry->r_offset & 7ULL) != 0ULL) {
        score += 16;
    } else if (width == 4u && (entry->r_offset & 3ULL) != 0ULL) {
        score += 16;
    }
    if (needs_sym && kira_reloc_info_sym(entry->r_info) == 0u) {
        score += 24;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Core evaluation / application of a single relocation entry.
 * If `image == NULL`, runs in dry-run validation mode without writing.
 *
 * Contract:
 *   requires:   image == NULL || image[0..image_size-1] writable;
 *               entry == NULL || *entry readable.
 *   ensures:    Applies or validates one x86_64 RELA entry with 128-bit overflow
 *               and bounds checks; returns KIRA_RELOC_OK or KIRA_RELOC_ERR_*.
 *   terminates: Always terminates in O(1) time plus one sym_fn call if needed.
 *   effects:    Mutates image at r_offset when image != NULL; invokes sym_fn if needed.
 */
static inline int kira_reloc_eval_one(uint8_t *image,
                               size_t image_size,
                               uint64_t base_addr,
                               const kira_reloc_rela_t *entry,
                               kira_reloc_sym_fn sym_fn,
                               void *user) {
    if (entry == NULL) {
        return KIRA_RELOC_ERR_ARGS;
    }

    uint32_t type = kira_reloc_info_type(entry->r_info);
    uint32_t sym_idx = kira_reloc_info_sym(entry->r_info);
    uint64_t r_offset = entry->r_offset;
    int64_t  addend = entry->r_addend;

    if (type == KIRA_RELOC_X86_64_NONE) {
        return KIRA_RELOC_OK;
    }

    /* Determine write width and whether a symbol lookup is required */
    size_t width = 0;
    bool needs_sym = false;

    switch (type) {
    case KIRA_RELOC_X86_64_64:
    case KIRA_RELOC_X86_64_GLOB_DAT:
    case KIRA_RELOC_X86_64_JUMP_SLOT:
        width = 8u;
        needs_sym = true;
        break;
    case KIRA_RELOC_X86_64_RELATIVE:
        width = 8u;
        needs_sym = false;
        break;
    case KIRA_RELOC_X86_64_PC32:
    case KIRA_RELOC_X86_64_32:
    case KIRA_RELOC_X86_64_32S:
        width = 4u;
        needs_sym = true;
        break;
    default:
        return KIRA_RELOC_ERR_UNSUPPORTED;
    }

    if (!kira_reloc_in_bounds(r_offset, width, image_size)) {
        return KIRA_RELOC_ERR_BOUNDS;
    }

    /* Ensure virtual relocation target [base_addr + r_offset, +width) does not wrap */
    if (r_offset > UINT64_MAX - base_addr ||
        (uint64_t)width > UINT64_MAX - (base_addr + r_offset)) {
        return KIRA_RELOC_ERR_OVERFLOW;
    }

    uint64_t sym_addr = 0u;
    if (needs_sym) {
        if (sym_fn == NULL) {
            return KIRA_RELOC_ERR_NO_RESOLVER;
        }
        int rc = sym_fn(sym_idx, &sym_addr, user);
        if (rc != 0) {
            return KIRA_RELOC_ERR_SYM_RESOLVE;
        }
    }

    switch (type) {
    case KIRA_RELOC_X86_64_64: {
        kira_reloc_i128_t sum = kira_reloc_add_u64_i64(sym_addr, addend);
        if (sum.hi != 0) {
            return KIRA_RELOC_ERR_OVERFLOW;
        }
        if (image != NULL) {
            kira_reloc_wr64_le(image + (size_t)r_offset, sum.lo);
        }
        return KIRA_RELOC_OK;
    }

    case KIRA_RELOC_X86_64_PC32: {
        uint64_t place = base_addr + r_offset;
        kira_reloc_i128_t sum = kira_reloc_add_u64_i64(sym_addr, addend);
        kira_reloc_i128_t diff = kira_reloc_sub_i128_u64(sum, place);
        uint32_t bits = 0u;
        if (!kira_reloc_fits_i32(diff, &bits)) {
            return KIRA_RELOC_ERR_OVERFLOW;
        }
        if (image != NULL) {
            kira_reloc_wr32_le(image + (size_t)r_offset, bits);
        }
        return KIRA_RELOC_OK;
    }

    case KIRA_RELOC_X86_64_GLOB_DAT:
    case KIRA_RELOC_X86_64_JUMP_SLOT: {
        if (image != NULL) {
            kira_reloc_wr64_le(image + (size_t)r_offset, sym_addr);
        }
        return KIRA_RELOC_OK;
    }

    case KIRA_RELOC_X86_64_RELATIVE: {
        kira_reloc_i128_t sum = kira_reloc_add_u64_i64(base_addr, addend);
        if (sum.hi != 0) {
            return KIRA_RELOC_ERR_OVERFLOW;
        }
        if (image != NULL) {
            kira_reloc_wr64_le(image + (size_t)r_offset, sum.lo);
        }
        return KIRA_RELOC_OK;
    }

    case KIRA_RELOC_X86_64_32: {
        kira_reloc_i128_t sum = kira_reloc_add_u64_i64(sym_addr, addend);
        uint32_t val32 = 0u;
        if (!kira_reloc_fits_u32(sum, &val32)) {
            return KIRA_RELOC_ERR_OVERFLOW;
        }
        if (image != NULL) {
            kira_reloc_wr32_le(image + (size_t)r_offset, val32);
        }
        return KIRA_RELOC_OK;
    }

    case KIRA_RELOC_X86_64_32S: {
        kira_reloc_i128_t sum = kira_reloc_add_u64_i64(sym_addr, addend);
        uint32_t bits = 0u;
        if (!kira_reloc_fits_i32(sum, &bits)) {
            return KIRA_RELOC_ERR_OVERFLOW;
        }
        if (image != NULL) {
            kira_reloc_wr32_le(image + (size_t)r_offset, bits);
        }
        return KIRA_RELOC_OK;
    }

    default:
        return KIRA_RELOC_ERR_UNSUPPORTED;
    }
}

/*
 * Decode a little-endian 24-byte Elf64_Rela entry without bounds checks.
 *
 * Contract:
 *   requires:   buf[0..KIRA_RELOC_ENTRY_SIZE-1] readable; out != NULL is writable.
 *   ensures:    Populates *out from little-endian 24-byte Elf64_Rela encoding.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes *out only; no heap allocation or I/O.
 */
static inline void kira_reloc_decode_unchecked(const uint8_t *buf, kira_reloc_rela_t *out) {
    out->r_offset = kira_reloc_rd64_le(buf);
    out->r_info   = kira_reloc_rd64_le(buf + 8);
    uint64_t raw_addend = kira_reloc_rd64_le(buf + 16);
    memcpy(&out->r_addend, &raw_addend, sizeof(out->r_addend));
}

/*
 * Decode a little-endian 24-byte Elf64_Rela entry from buf.
 *
 * Contract:
 *   requires:   buf == NULL || buf[0..len-1] readable; out == NULL || *out writable.
 *   ensures:    Returns KIRA_RELOC_OK and populates *out iff buf != NULL, out != NULL,
 *               and len >= KIRA_RELOC_ENTRY_SIZE; else KIRA_RELOC_ERR_ARGS/TRUNCATED.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes *out on success; no heap allocation or I/O.
 */
int kira_reloc_decode_entry(const uint8_t *buf, size_t len, kira_reloc_rela_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_RELOC_ERR_ARGS;
    }
    if (len < KIRA_RELOC_ENTRY_SIZE) {
        return KIRA_RELOC_ERR_TRUNCATED;
    }
    kira_reloc_decode_unchecked(buf, out);
    return KIRA_RELOC_OK;
}

/*
 * Encode a kira_reloc_rela_t entry into little-endian 24-byte Elf64_Rela form.
 *
 * Contract:
 *   requires:   in == NULL || *in readable; buf == NULL || buf[0..len-1] writable.
 *   ensures:    Returns KIRA_RELOC_OK and writes 24 bytes iff in != NULL, buf != NULL,
 *               and len >= KIRA_RELOC_ENTRY_SIZE; else KIRA_RELOC_ERR_ARGS/TRUNCATED.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes buf[0..23] on success; no heap allocation or I/O.
 */
int kira_reloc_encode_entry(const kira_reloc_rela_t *in, uint8_t *buf, size_t len) {
    if (in == NULL || buf == NULL) {
        return KIRA_RELOC_ERR_ARGS;
    }
    if (len < KIRA_RELOC_ENTRY_SIZE) {
        return KIRA_RELOC_ERR_TRUNCATED;
    }
    uint64_t raw_addend = 0u;
    memcpy(&raw_addend, &in->r_addend, sizeof(raw_addend));
    kira_reloc_wr64_le(buf,      in->r_offset);
    kira_reloc_wr64_le(buf + 8,  in->r_info);
    kira_reloc_wr64_le(buf + 16, raw_addend);
    return KIRA_RELOC_OK;
}

/*
 * Validate and apply a single x86_64 ELF64 RELA relocation to image.
 *
 * Contract:
 *   requires:   image == NULL || image[0..image_size-1] writable; entry == NULL || *entry readable.
 *   ensures:    Verifies offset bounds, virtual address non-wrap, and 128-bit range
 *               before writing 4 or 8 bytes; returns KIRA_RELOC_OK or KIRA_RELOC_ERR_*.
 *   terminates: Always terminates in O(1) time plus one sym_fn call if needed.
 *   effects:    Mutates image at r_offset on success; invokes sym_fn when needed.
 */
int kira_reloc_apply_one(uint8_t *image,
                         size_t image_size,
                         uint64_t base_addr,
                         const kira_reloc_rela_t *entry,
                         kira_reloc_sym_fn sym_fn,
                         void *user) {
    if (image == NULL || entry == NULL) {
        return KIRA_RELOC_ERR_ARGS;
    }
    return kira_reloc_eval_one(image, image_size, base_addr, entry, sym_fn, user);
}

/*
 * Internal table runner for applying or dry-run validating count RELA entries.
 *
 * Contract:
 *   requires:   image == NULL || image[0..image_size-1] writable;
 *               entries[0..count-1] readable when count > 0; out_stats == NULL || writable.
 *   ensures:    Stops at first error (recording stats) or processes all count entries.
 *   terminates: Always terminates in O(count) time.
 *   effects:    Mutates image (when non-NULL) and *out_stats (when non-NULL).
 */
static int kira_reloc_run_table(uint8_t *image,
                                size_t image_size,
                                uint64_t base_addr,
                                const kira_reloc_rela_t *entries,
                                size_t count,
                                kira_reloc_sym_fn sym_fn,
                                void *user,
                                kira_reloc_stats_t *out_stats) {
    kira_reloc_stats_t st;
    memset(&st, 0, sizeof(st));
    st.total_entries = count;
    st.error_code = KIRA_RELOC_OK;

    for (size_t i = 0; i < count; ++i) {
        uint32_t type = kira_reloc_info_type(entries[i].r_info);
        int rc = kira_reloc_eval_one(image, image_size, base_addr, &entries[i], sym_fn, user);
        if (rc != KIRA_RELOC_OK) {
            st.failed_index = i;
            st.failed_type = type;
            st.error_code = rc;
            if (out_stats != NULL) {
                *out_stats = st;
            }
            return rc;
        }
        if (type == KIRA_RELOC_X86_64_NONE) {
            st.none_count++;
        } else {
            st.applied_count++;
        }
    }

    if (out_stats != NULL) {
        *out_stats = st;
    }
    return KIRA_RELOC_OK;
}

/*
 * Apply an array of count decoded Elf64_Rela entries to image.
 *
 * Contract:
 *   requires:   image == NULL || image[0..image_size-1] writable;
 *               entries == NULL || entries[0..count-1] readable; out_stats writable if non-NULL.
 *   ensures:    Stops at first error (recording failed_index/error_code in *out_stats)
 *               or applies all count entries and returns KIRA_RELOC_OK.
 *   terminates: Always terminates in O(count) time.
 *   effects:    Mutates image and *out_stats; invokes sym_fn for symbol-bearing relocs.
 */
int kira_reloc_apply_table(uint8_t *image,
                           size_t image_size,
                           uint64_t base_addr,
                           const kira_reloc_rela_t *entries,
                           size_t count,
                           kira_reloc_sym_fn sym_fn,
                           void *user,
                           kira_reloc_stats_t *out_stats) {
    if (image == NULL || (count > 0u && entries == NULL)) {
        if (out_stats != NULL) {
            memset(out_stats, 0, sizeof(*out_stats));
            out_stats->error_code = KIRA_RELOC_ERR_ARGS;
        }
        return KIRA_RELOC_ERR_ARGS;
    }
    if (count > 0u && image_size >= KIRA_HUGEPAGE_SIZE) {
        (void)kira_huge_advise_region(image, image_size);
    }
    return kira_reloc_run_table(image, image_size, base_addr, entries, count, sym_fn, user, out_stats);
}

/*
 * Decode and apply a raw little-endian .rela byte table of size rela_size.
 *
 * Contract:
 *   requires:   image == NULL || image[0..image_size-1] writable;
 *               rela_bytes == NULL || rela_bytes[0..rela_size-1] readable.
 *   ensures:    Requires rela_size % KIRA_RELOC_ENTRY_SIZE == 0; decodes and applies
 *               each entry in order, updating *out_stats if non-NULL.
 *   terminates: Always terminates in O(rela_size / KIRA_RELOC_ENTRY_SIZE) time.
 *   effects:    Mutates image and *out_stats; invokes sym_fn for symbol-bearing relocs.
 */
int kira_reloc_apply_raw_table(uint8_t *image,
                               size_t image_size,
                               uint64_t base_addr,
                               const uint8_t *rela_bytes,
                               size_t rela_size,
                               kira_reloc_sym_fn sym_fn,
                               void *user,
                               kira_reloc_stats_t *out_stats) {
    if (image == NULL || (rela_size > 0u && rela_bytes == NULL)) {
        if (out_stats != NULL) {
            memset(out_stats, 0, sizeof(*out_stats));
            out_stats->error_code = KIRA_RELOC_ERR_ARGS;
        }
        return KIRA_RELOC_ERR_ARGS;
    }
    if ((rela_size % KIRA_RELOC_ENTRY_SIZE) != 0u) {
        if (out_stats != NULL) {
            memset(out_stats, 0, sizeof(*out_stats));
            out_stats->error_code = KIRA_RELOC_ERR_ALIGN;
        }
        return KIRA_RELOC_ERR_ALIGN;
    }

    if (rela_size > 0u && image_size >= KIRA_HUGEPAGE_SIZE) {
        (void)kira_huge_advise_region(image, image_size);
    }

    size_t count = rela_size / KIRA_RELOC_ENTRY_SIZE;
    kira_reloc_stats_t st;
    memset(&st, 0, sizeof(st));
    st.total_entries = count;
    st.error_code = KIRA_RELOC_OK;

    const uint8_t *p = rela_bytes;
    for (size_t i = 0; i < count; ++i, p += KIRA_RELOC_ENTRY_SIZE) {
        kira_reloc_rela_t entry;
        kira_reloc_decode_unchecked(p, &entry);
        uint32_t type = kira_reloc_info_type(entry.r_info);
        int rc = kira_reloc_eval_one(image, image_size, base_addr, &entry, sym_fn, user);
        if (rc != KIRA_RELOC_OK) {
            st.failed_index = i;
            st.failed_type = type;
            st.error_code = rc;
            if (out_stats != NULL) {
                *out_stats = st;
            }
            return rc;
        }
        if (type == KIRA_RELOC_X86_64_NONE) {
            st.none_count++;
        } else {
            st.applied_count++;
        }
    }

    if (out_stats != NULL) {
        *out_stats = st;
    }
    return KIRA_RELOC_OK;
}

/*
 * Dry-run validate a relocation table against image_size and base_addr without writes.
 *
 * Contract:
 *   requires:   entries == NULL || entries[0..count-1] readable; out_stats writable if non-NULL.
 *   ensures:    Performs full bounds, overflow, and symbol checks without modifying any
 *               image buffer; returns KIRA_RELOC_OK iff all entries are valid.
 *   terminates: Always terminates in O(count) time.
 *   effects:    Writes *out_stats if non-NULL; invokes sym_fn when needed.
 */
int kira_reloc_validate_table(size_t image_size,
                              uint64_t base_addr,
                              const kira_reloc_rela_t *entries,
                              size_t count,
                              kira_reloc_sym_fn sym_fn,
                              void *user,
                              kira_reloc_stats_t *out_stats) {
    if (count > 0u && entries == NULL) {
        if (out_stats != NULL) {
            memset(out_stats, 0, sizeof(*out_stats));
            out_stats->error_code = KIRA_RELOC_ERR_ARGS;
        }
        return KIRA_RELOC_ERR_ARGS;
    }
    return kira_reloc_run_table(NULL, image_size, base_addr, entries, count, sym_fn, user, out_stats);
}

/*
 * Return the symbolic x86_64 relocation name for type.
 *
 * Contract:
 *   requires:   Any uint32_t relocation type.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_reloc_type_name(uint32_t type) {
    switch (type) {
    case KIRA_RELOC_X86_64_NONE:      return "R_X86_64_NONE";
    case KIRA_RELOC_X86_64_64:        return "R_X86_64_64";
    case KIRA_RELOC_X86_64_PC32:      return "R_X86_64_PC32";
    case KIRA_RELOC_X86_64_GLOB_DAT:  return "R_X86_64_GLOB_DAT";
    case KIRA_RELOC_X86_64_JUMP_SLOT: return "R_X86_64_JUMP_SLOT";
    case KIRA_RELOC_X86_64_RELATIVE:  return "R_X86_64_RELATIVE";
    case KIRA_RELOC_X86_64_32:        return "R_X86_64_32";
    case KIRA_RELOC_X86_64_32S:       return "R_X86_64_32S";
    default:                          return "R_X86_64_UNKNOWN";
    }
}

/*
 * Map a KIRA_RELOC_* status code to a static human-readable description.
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_reloc_strerror(int err) {
    switch (err) {
    case KIRA_RELOC_OK:              return "ok";
    case KIRA_RELOC_ERR_ARGS:        return "invalid arguments";
    case KIRA_RELOC_ERR_BOUNDS:      return "relocation offset out of image bounds";
    case KIRA_RELOC_ERR_UNSUPPORTED: return "unsupported x86_64 relocation type";
    case KIRA_RELOC_ERR_NO_RESOLVER: return "missing symbol resolver callback";
    case KIRA_RELOC_ERR_SYM_RESOLVE: return "symbol resolution failed";
    case KIRA_RELOC_ERR_OVERFLOW:    return "relocation value overflow";
    case KIRA_RELOC_ERR_TRUNCATED:   return "truncated RELA entry";
    case KIRA_RELOC_ERR_ALIGN:       return "raw RELA table size not a multiple of 24";
    default:                         return "unknown relocation error";
    }
}
