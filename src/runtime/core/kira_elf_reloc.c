#include "kira_elf_reloc.h"

#include <string.h>

/*
 * Pure C11 x86_64 ELF64 RELA Dynamic Relocation Engine for KiraOS v2.7.0.
 */

/* Little-endian serialization helpers (strict-aliasing & unaligned safe) */
static uint64_t kira_reloc_rd64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       |
           ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static void kira_reloc_wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void kira_reloc_wr64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

/* Overflow-safe bounds check for writing `width` bytes at `r_offset` */
static bool kira_reloc_in_bounds(uint64_t r_offset, size_t width, size_t image_size) {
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

static kira_reloc_i128_t kira_reloc_add_u64_i64(uint64_t u, int64_t s) {
    kira_reloc_i128_t r;
    uint64_t su = (uint64_t)s;
    r.lo = u + su;
    int64_t carry = (r.lo < u) ? 1 : 0;
    r.hi = ((s < 0) ? -1 : 0) + carry;
    return r;
}

static kira_reloc_i128_t kira_reloc_sub_i128_u64(kira_reloc_i128_t a, uint64_t u) {
    kira_reloc_i128_t r;
    int64_t borrow = (a.lo < u) ? 1 : 0;
    r.lo = a.lo - u;
    r.hi = a.hi - borrow;
    return r;
}

static bool kira_reloc_fits_u32(kira_reloc_i128_t v, uint32_t *out) {
    if (v.hi == 0 && v.lo <= 0xFFFFFFFFULL) {
        *out = (uint32_t)v.lo;
        return true;
    }
    return false;
}

static bool kira_reloc_fits_i32(kira_reloc_i128_t v, uint32_t *out_bits) {
    if ((v.hi == 0 && v.lo <= 0x7FFFFFFFULL) ||
        (v.hi == -1 && v.lo >= 0xFFFFFFFF80000000ULL)) {
        *out_bits = (uint32_t)v.lo;
        return true;
    }
    return false;
}

/* Core evaluation / application of a single relocation entry.
 * If `image == NULL`, runs in dry-run validation mode without writing. */
static int kira_reloc_eval_one(uint8_t *image,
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

int kira_reloc_decode_entry(const uint8_t *buf, size_t len, kira_reloc_rela_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_RELOC_ERR_ARGS;
    }
    if (len < KIRA_RELOC_ENTRY_SIZE) {
        return KIRA_RELOC_ERR_TRUNCATED;
    }
    out->r_offset = kira_reloc_rd64_le(buf);
    out->r_info   = kira_reloc_rd64_le(buf + 8);
    uint64_t raw_addend = kira_reloc_rd64_le(buf + 16);
    memcpy(&out->r_addend, &raw_addend, sizeof(out->r_addend));
    return KIRA_RELOC_OK;
}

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
    return kira_reloc_run_table(image, image_size, base_addr, entries, count, sym_fn, user, out_stats);
}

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

    size_t count = rela_size / KIRA_RELOC_ENTRY_SIZE;
    kira_reloc_stats_t st;
    memset(&st, 0, sizeof(st));
    st.total_entries = count;
    st.error_code = KIRA_RELOC_OK;

    for (size_t i = 0; i < count; ++i) {
        size_t entry_off = i * KIRA_RELOC_ENTRY_SIZE;
        if (entry_off > rela_size || KIRA_RELOC_ENTRY_SIZE > rela_size - entry_off) {
            st.failed_index = i;
            st.error_code = KIRA_RELOC_ERR_TRUNCATED;
            if (out_stats != NULL) {
                *out_stats = st;
            }
            return KIRA_RELOC_ERR_TRUNCATED;
        }
        kira_reloc_rela_t entry;
        int drc = kira_reloc_decode_entry(rela_bytes + entry_off,
                                          KIRA_RELOC_ENTRY_SIZE, &entry);
        if (drc != KIRA_RELOC_OK) {
            st.failed_index = i;
            st.error_code = drc;
            if (out_stats != NULL) {
                *out_stats = st;
            }
            return drc;
        }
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

int kira_elf_apply_dt_relr(uint8_t *image,
                           size_t image_size,
                           uint64_t base_addr,
                           const uint64_t *relr_entries,
                           size_t relr_count,
                           size_t *out_applied) {
    uint64_t where = 0u;
    size_t applied = 0u;
    if (!image || image_size < 8u || (relr_count > 0u && !relr_entries)) {
        return KIRA_RELOC_ERR_ARGS;
    }
    for (size_t i = 0u; i < relr_count; ++i) {
        uint64_t entry = relr_entries[i];
        if ((entry & 1ULL) == 0ULL) {
            where = entry;
            if (where > (uint64_t)(image_size - 8u) || (where & 7ULL) != 0ULL) {
                return KIRA_RELOC_ERR_BOUNDS;
            }
            uint64_t val = kira_reloc_rd64_le(image + where);
            val += base_addr;
            kira_reloc_wr64_le(image + where, val);
            where += 8ULL;
            applied++;
        } else {
            if (where == 0u) {
                return KIRA_RELOC_ERR_ARGS;
            }
            uint64_t bitmap = entry >> 1;
            for (uint32_t bit = 0u; bit < 63u; ++bit) {
                if ((bitmap & (1ULL << bit)) != 0ULL) {
                    uint64_t off = where + ((uint64_t)bit * 8ULL);
                    if (off > (uint64_t)(image_size - 8u)) {
                        return KIRA_RELOC_ERR_BOUNDS;
                    }
                    uint64_t val = kira_reloc_rd64_le(image + off);
                    val += base_addr;
                    kira_reloc_wr64_le(image + off, val);
                    applied++;
                }
            }
            where += 63ULL * 8ULL;
        }
    }
    if (out_applied) {
        *out_applied = applied;
    }
    return KIRA_RELOC_OK;
}

int kira_reloc_dt_relr_selftest(void) {
    uint8_t img[128];
    memset(img, 0, sizeof(img));
    kira_reloc_wr64_le(img + 16u, 0x100ULL);
    kira_reloc_wr64_le(img + 24u, 0x200ULL);
    kira_reloc_wr64_le(img + 40u, 0x300ULL);
    const uint64_t relr[2] = { 16ULL, 0x1ULL | (1ULL << 1) | (1ULL << 3) };
    size_t applied = 0u;
    if (kira_elf_apply_dt_relr(img, sizeof(img), 0x400000ULL, relr, 2u, &applied) != KIRA_RELOC_OK) {
        return -1;
    }
    if (applied != 3u ||
        kira_reloc_rd64_le(img + 16u) != 0x400100ULL ||
        kira_reloc_rd64_le(img + 24u) != 0x400200ULL ||
        kira_reloc_rd64_le(img + 40u) != 0x400300ULL) {
        return -2;
    }
    const uint64_t bad_relr[1] = { 124ULL };
    if (kira_elf_apply_dt_relr(img, sizeof(img), 0x400000ULL, bad_relr, 1u, NULL) != KIRA_RELOC_ERR_BOUNDS) {
        return -3;
    }
    return 0;
}
