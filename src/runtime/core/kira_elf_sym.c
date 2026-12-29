#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_elf_sym.h"
#include "kira_hugepage.h"

#include <stdlib.h>
#include <string.h>

/*
 * Multiply two size_t values with overflow detection.
 *
 * Contract:
 *   requires:   out != NULL is writable.
 *   ensures:    Returns true and sets *out = a * b iff a * b <= SIZE_MAX; else false.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out on true return.
 */
static bool kira_elfsym_mul_size(size_t a, size_t b, size_t *out) {
    if (a != 0u && b > SIZE_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
}

/*
 * Add two size_t values with overflow detection.
 *
 * Contract:
 *   requires:   out != NULL is writable.
 *   ensures:    Returns true and sets *out = a + b iff a + b <= SIZE_MAX; else false.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out on true return.
 */
static bool kira_elfsym_add_size(size_t a, size_t b, size_t *out) {
    if (b > SIZE_MAX - a) {
        return false;
    }
    *out = a + b;
    return true;
}

/*
 * Decode little-endian uint16_t from unaligned byte pointer p.
 *
 * Contract:
 *   requires:   p[0..1] is readable.
 *   ensures:    Returns decoded uint16_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint16_t kira_elfsym_rd16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Decode little-endian uint32_t from unaligned byte pointer p.
 *
 * Contract:
 *   requires:   p[0..3] is readable.
 *   ensures:    Returns decoded uint32_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint32_t kira_elfsym_rd32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Decode little-endian uint64_t from unaligned byte pointer p.
 *
 * Contract:
 *   requires:   p[0..7] is readable.
 *   ensures:    Returns decoded uint64_t.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static inline uint64_t kira_elfsym_rd64(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

/*
 * Encode uint16_t v in little-endian order at p[0..1].
 *
 * Contract:
 *   requires:   p[0..1] is writable.
 *   ensures:    p[0..1] holds little-endian encoding of v.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates p[0..1] only.
 */
static inline void kira_elfsym_wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

/*
 * Encode uint32_t v in little-endian order at p[0..3].
 *
 * Contract:
 *   requires:   p[0..3] is writable.
 *   ensures:    p[0..3] holds little-endian encoding of v.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates p[0..3] only.
 */
static inline void kira_elfsym_wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Encode uint64_t v in little-endian order at p[0..7].
 *
 * Contract:
 *   requires:   p[0..7] is writable.
 *   ensures:    p[0..7] holds little-endian encoding of v.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates p[0..7] only.
 */
static inline void kira_elfsym_wr64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

/* Exact standard GNU hash: h = 5381; h = h * 33 + c */
/*
 * Compute the standard 32-bit ELF DT_GNU_HASH (djb2) digest for name.
 *
 * Contract:
 *   requires:   name == NULL || name is NUL-terminated.
 *   ensures:    Returns 0 if name == NULL, else the unsigned 32-bit GNU hash.
 *   terminates: Always terminates in O(strlen(name)) time.
 *   effects:    Pure read-only computation; no memory mutations or I/O.
 */
static inline uint32_t kira_elfsym_gnu_hash_len(const char *name, size_t *out_len) {
    if (name == NULL) {
        if (out_len != NULL) {
            *out_len = 0u;
        }
        return 0u;
    }
    uint32_t h = 5381u;
    const unsigned char *p = (const unsigned char *)name;
    while (*p != '\0') {
        h = (h << 5) + h + (uint32_t)(*p);
        ++p;
    }
    if (out_len) {
        *out_len = (size_t)(p - (const unsigned char *)name);
    }
    return h;
}

/*
 * Compute the standard 32-bit ELF SysV DT_HASH digest and string length for name.
 *
 * Contract:
 *   requires:   name != NULL and NUL-terminated; out_len == NULL || writable.
 *   ensures:    Returns SysV hash and stores strlen(name) in *out_len when non-NULL.
 *   terminates: Always terminates in O(strlen(name)) time.
 *   effects:    Writes optional *out_len; no heap allocation or I/O.
 */
static inline uint32_t kira_elfsym_sysv_hash_len(const char *name, size_t *out_len) {
    uint32_t h = 0u;
    const unsigned char *p = (const unsigned char *)name;
    while (*p != '\0') {
        h = (h << 4) + (uint32_t)(*p);
        uint32_t g = h & 0xF0000000u;
        if (g != 0u) {
            h ^= (g >> 24);
        }
        h &= ~g;
        ++p;
    }
    if (out_len) {
        *out_len = (size_t)(p - (const unsigned char *)name);
    }
    return h;
}

/*
 * Compute the standard 32-bit ELF DT_GNU_HASH digest for a symbol name.
 *
 * Contract:
 *   requires:   name == NULL || name is NUL-terminated.
 *   ensures:    Returns 0 if name == NULL, else the unsigned 32-bit GNU hash.
 *   terminates: Always terminates in O(strlen(name)) time.
 *   effects:    Pure read-only computation; no side effects.
 */
uint32_t kira_elfsym_gnu_hash(const char *name) {
    if (!name) {
        return 0u;
    }
    return kira_elfsym_gnu_hash_len(name, NULL);
}

/* Exact standard System V ABI ELF hash */
/*
 * Compute the standard 32-bit ELF SysV DT_HASH digest for name.
 *
 * Contract:
 *   requires:   name == NULL || name is NUL-terminated.
 *   ensures:    Returns 0 if name == NULL, else the unsigned 32-bit SysV hash.
 *   terminates: Always terminates in O(strlen(name)) time.
 *   effects:    Pure read-only computation; no memory mutations or I/O.
 */
uint32_t kira_elfsym_sysv_hash(const char *name) {
    if (!name) {
        return 0u;
    }
    return kira_elfsym_sysv_hash_len(name, NULL);
}

/*
 * Decode a little-endian 24-byte Elf64_Sym entry from buf.
 *
 * Contract:
 *   requires:   buf == NULL || buf[0..len-1] readable; out == NULL || *out writable.
 *   ensures:    Returns KIRA_ELFSYM_OK and populates *out iff buf != NULL, out != NULL,
 *               and len >= KIRA_ELFSYM_SYM_SIZE; else KIRA_ELFSYM_ERR_ARGS/BOUNDS.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes *out on success; no heap allocation or I/O.
 */
int kira_elfsym_decode_sym(const uint8_t *buf, size_t len, kira_elfsym_sym_t *out) {
    if (!buf || !out) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    if (len < KIRA_ELFSYM_SYM_SIZE) {
        return KIRA_ELFSYM_ERR_BOUNDS;
    }
    out->st_name  = kira_elfsym_rd32(buf + 0);
    out->st_info  = buf[4];
    out->st_other = buf[5];
    out->st_shndx = kira_elfsym_rd16(buf + 6);
    out->st_value = kira_elfsym_rd64(buf + 8);
    out->st_size  = kira_elfsym_rd64(buf + 16);
    return KIRA_ELFSYM_OK;
}

/*
 * Encode a kira_elfsym_sym_t into little-endian 24-byte Elf64_Sym format.
 *
 * Contract:
 *   requires:   in == NULL || *in readable; buf == NULL || buf[0..len-1] writable.
 *   ensures:    Returns KIRA_ELFSYM_OK and writes 24 bytes iff in != NULL, buf != NULL,
 *               and len >= KIRA_ELFSYM_SYM_SIZE; else KIRA_ELFSYM_ERR_ARGS/BOUNDS.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes buf[0..23] on success; no heap allocation or I/O.
 */
int kira_elfsym_encode_sym(const kira_elfsym_sym_t *in, uint8_t *buf, size_t len) {
    if (!in || !buf) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    if (len < KIRA_ELFSYM_SYM_SIZE) {
        return KIRA_ELFSYM_ERR_BOUNDS;
    }
    kira_elfsym_wr32(buf + 0, in->st_name);
    buf[4] = in->st_info;
    buf[5] = in->st_other;
    kira_elfsym_wr16(buf + 6, in->st_shndx);
    kira_elfsym_wr64(buf + 8, in->st_value);
    kira_elfsym_wr64(buf + 16, in->st_size);
    return KIRA_ELFSYM_OK;
}

/*
 * Parse and validate the 16-byte DT_GNU_HASH header.
 *
 * Contract:
 *   requires:   buf == NULL || buf[0..len-1] readable; out == NULL || *out writable.
 *   ensures:    Returns KIRA_ELFSYM_OK iff len >= KIRA_ELFSYM_GNU_HEADER_SIZE and
 *               nbuckets > 0 and bloom_size > 0; else KIRA_ELFSYM_ERR_*.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes *out on success; no heap allocation or I/O.
 */
int kira_elfsym_parse_gnu_header(const uint8_t *buf, size_t len,
                                 kira_elfsym_gnu_header_t *out) {
    if (!out) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (!buf) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    if (len < KIRA_ELFSYM_GNU_HEADER_SIZE) {
        return KIRA_ELFSYM_ERR_BOUNDS;
    }
    out->nbuckets    = kira_elfsym_rd32(buf + 0);
    out->symoffset   = kira_elfsym_rd32(buf + 4);
    out->bloom_size  = kira_elfsym_rd32(buf + 8);
    out->bloom_shift = kira_elfsym_rd32(buf + 12);

    if (out->nbuckets == 0u || out->bloom_size == 0u) {
        memset(out, 0, sizeof(*out));
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    return KIRA_ELFSYM_OK;
}

/*
 * Parse and validate the 8-byte SysV DT_HASH header.
 *
 * Contract:
 *   requires:   buf == NULL || buf[0..len-1] readable; out == NULL || *out writable.
 *   ensures:    Returns KIRA_ELFSYM_OK iff len >= KIRA_ELFSYM_SYSV_HEADER_SIZE and
 *               nbucket > 0; else KIRA_ELFSYM_ERR_*.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes *out on success; no heap allocation or I/O.
 */
int kira_elfsym_parse_sysv_header(const uint8_t *buf, size_t len,
                                  kira_elfsym_sysv_header_t *out) {
    if (!out) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (!buf) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    if (len < KIRA_ELFSYM_SYSV_HEADER_SIZE) {
        return KIRA_ELFSYM_ERR_BOUNDS;
    }
    out->nbucket = kira_elfsym_rd32(buf + 0);
    out->nchain  = kira_elfsym_rd32(buf + 4);

    if (out->nbucket == 0u) {
        memset(out, 0, sizeof(*out));
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    return KIRA_ELFSYM_OK;
}

/*
 * Initialize an empty symbol table builder.
 *
 * Contract:
 *   requires:   b == NULL || *b is writable.
 *   ensures:    If b != NULL, sets names=NULL, syms=NULL, count=0, capacity=0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *b if non-NULL; no heap allocation or I/O.
 */
void kira_elfsym_builder_init(kira_elfsym_builder_t *b) {
    if (!b) {
        return;
    }
    b->names    = NULL;
    b->syms     = NULL;
    b->count    = 0u;
    b->capacity = 0u;
}

/*
 * Release all heap memory owned by a symbol table builder and reset it.
 *
 * Contract:
 *   requires:   b == NULL || *b was initialized by kira_elfsym_builder_init.
 *   ensures:    Frees all stored symbol names, arrays, and zeroes builder fields.
 *   terminates: Always terminates in O(b->count) time.
 *   effects:    Frees heap allocations and mutates *b.
 */
void kira_elfsym_builder_free(kira_elfsym_builder_t *b) {
    if (!b) {
        return;
    }
    if (b->names) {
        for (size_t i = 0; i < b->count; ++i) {
            free(b->names[i]);
        }
        free(b->names);
    }
    free(b->syms);
    b->names    = NULL;
    b->syms     = NULL;
    b->count    = 0u;
    b->capacity = 0u;
}

/*
 * Duplicate NUL-terminated string s into a newly allocated heap buffer.
 *
 * Contract:
 *   requires:   s != NULL and NUL-terminated.
 *   ensures:    Returns heap copy of s on success, or NULL on allocation failure.
 *   terminates: Always terminates in O(strlen(s)) time.
 *   effects:    Allocates heap memory via malloc.
 */
static char *kira_elfsym_strdup(const char *s) {
    size_t n = strlen(s) + 1u;
    char *copy = (char *)malloc(n);
    if (!copy) {
        return NULL;
    }
    memcpy(copy, s, n);
    return copy;
}

/*
 * Append a symbol definition to a symbol table builder.
 *
 * Contract:
 *   requires:   b == NULL || *b is initialized; in == NULL || (*in readable, in->name NUL-terminated).
 *   ensures:    Duplicates in->name and appends symbol with overflow-checked capacity
 *               growth; returns KIRA_ELFSYM_OK or KIRA_ELFSYM_ERR_ARGS/OVERFLOW/NOMEM.
 *   terminates: Always terminates in amortized O(1) + O(strlen(in->name)) time.
 *   effects:    Allocates/reallocates heap buffers and mutates *b.
 */
int kira_elfsym_builder_add(kira_elfsym_builder_t *b, const kira_elfsym_input_t *in) {
    if (!b || !in || !in->name) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    if (b->count == b->capacity) {
        size_t new_cap;
        if (b->capacity == 0u) {
            new_cap = 16u;
        } else {
            if (b->capacity > SIZE_MAX / 2u) {
                return KIRA_ELFSYM_ERR_OVERFLOW;
            }
            new_cap = b->capacity * 2u;
        }
        size_t names_bytes = 0u;
        size_t syms_bytes  = 0u;
        if (!kira_elfsym_mul_size(new_cap, sizeof(char *), &names_bytes) ||
            !kira_elfsym_mul_size(new_cap, sizeof(kira_elfsym_sym_t), &syms_bytes)) {
            return KIRA_ELFSYM_ERR_OVERFLOW;
        }
        char **new_names = (char **)realloc(b->names, names_bytes);
        if (!new_names) {
            return KIRA_ELFSYM_ERR_NOMEM;
        }
        b->names = new_names;
        kira_elfsym_sym_t *new_syms =
            (kira_elfsym_sym_t *)realloc(b->syms, syms_bytes);
        if (!new_syms) {
            return KIRA_ELFSYM_ERR_NOMEM;
        }
        b->syms     = new_syms;
        b->capacity = new_cap;
    }

    char *dup = kira_elfsym_strdup(in->name);
    if (!dup) {
        return KIRA_ELFSYM_ERR_NOMEM;
    }

    kira_elfsym_sym_t sym;
    sym.st_name  = 0u; /* Assigned during build */
    sym.st_info  = kira_elfsym_st_info(in->bind, in->type);
    sym.st_other = kira_elfsym_st_visibility(in->visibility);
    sym.st_shndx = in->shndx;
    sym.st_value = in->value;
    sym.st_size  = in->size;

    b->names[b->count] = dup;
    b->syms[b->count]  = sym;
    b->count++;
    return KIRA_ELFSYM_OK;
}

/*
 * Determine whether a symbol participates in DT_GNU_HASH (defined, non-local).
 *
 * Contract:
 *   requires:   s != NULL is readable; name == NULL || NUL-terminated.
 *   ensures:    Returns true iff name is non-empty, s->st_shndx != SHN_UNDEF,
 *               and binding is not STB_LOCAL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only predicate; no side effects.
 */
static bool kira_elfsym_is_gnu_hashed(const kira_elfsym_sym_t *s, const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    if (s->st_shndx == KIRA_ELFSYM_SHN_UNDEF) {
        return false;
    }
    if (kira_elfsym_st_bind(s->st_info) == KIRA_ELFSYM_STB_LOCAL) {
        return false;
    }
    return true;
}

/*
 * Round uint32_t v up to the next power of two (clamped at 0x80000000u).
 *
 * Contract:
 *   requires:   Any uint32_t value v.
 *   ensures:    Returns smallest power of two >= v (1 for v <= 1, 2^31 for v > 2^31).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static uint32_t kira_elfsym_next_pow2(uint32_t v) {
    if (v <= 1u) {
        return 1u;
    }
    if (v > 0x80000000u) {
        return 0x80000000u;
    }
    v--;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    return v + 1u;
}

typedef struct {
    uint32_t orig_idx;
    uint32_t gnu_hash;
    uint32_t bucket;
} kira_elfsym_sort_item_t;

/*
 * Score ELF64 symbol/hash view anomalies using 0-float INT8 arithmetic.
 *
 * Contract:
 *   requires:   view == NULL || *view is readable.
 *   ensures:    0-float deterministic INT8 anomaly guard returning [0, 127]
 *               (fail-closed 127 on NULL/corrupt/missing tables).
 *               Returns 0 for a clean DT_GNU_HASH-backed lookup with <= 16 probes.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; zero floating-point operations, zero memory mutations.
 */
static int8_t elfsym_view_anomaly_guard_i8(const kira_elfsym_view_t *view,
                                           uint32_t chain_probes,
                                           bool corrupt) {
    if (view == NULL || view->dynsym == NULL || view->dynstr == NULL || corrupt) {
        return (int8_t)127;
    }
    if (view->gnu_hash == NULL && view->sysv_hash == NULL) {
        return (int8_t)127;
    }
    int32_t score = 0;
    if (view->gnu_hash == NULL) {
        score += 24;
    }
    if (chain_probes > 16u) {
        score += 32;
    }
    if ((view->dynsym_len % KIRA_ELFSYM_SYM_SIZE) != 0u) {
        score += 48;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Allocate zero-initialized output buffer; advise 2 MiB THP for >= 2 MiB tables.
 *
 * Contract:
 *   requires:   Any size_t allocation size.
 *   ensures:    Returns zeroed heap buffer (2 MiB aligned + MADV_HUGEPAGE when
 *               size >= KIRA_HUGEPAGE_SIZE) or NULL on OOM.
 *   terminates: Always terminates in O(size) time.
 *   effects:    Allocates heap memory via aligned_alloc or calloc.
 */
static uint8_t *kira_elfsym_alloc_zeroed_output(size_t size) {
    if (size == 0u) {
        size = 1u;
    }
    if (size >= KIRA_HUGEPAGE_SIZE) {
        size_t aligned_sz = kira_huge_align_up(size, KIRA_HUGEPAGE_SIZE);
        if (aligned_sz != 0u) {
            uint8_t *p = (uint8_t *)aligned_alloc(KIRA_HUGEPAGE_SIZE, aligned_sz);
            if (p) {
                (void)kira_huge_advise_region(p, aligned_sz);
                memset(p, 0, size);
                return p;
            }
        }
    }
    return (uint8_t *)calloc(1u, size);
}

/*
 * qsort comparator ordering hashed symbols by (bucket, orig_idx).
 *
 * Contract:
 *   requires:   a != NULL and b != NULL point to readable kira_elfsym_sort_item_t.
 *   ensures:    Returns -1, 0, or 1 defining a strict weak ordering.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only comparison; no side effects.
 */
static int kira_elfsym_cmp_bucket(const void *a, const void *b) {
    const kira_elfsym_sort_item_t *ia = (const kira_elfsym_sort_item_t *)a;
    const kira_elfsym_sort_item_t *ib = (const kira_elfsym_sort_item_t *)b;
    if (ia->bucket < ib->bucket) return -1;
    if (ia->bucket > ib->bucket) return 1;
    if (ia->orig_idx < ib->orig_idx) return -1;
    if (ia->orig_idx > ib->orig_idx) return 1;
    return 0;
}

/*
 * Compute 64-bit DT_GNU_HASH Bloom filter bitmask for hash and bloom_shift.
 *
 * Contract:
 *   requires:   Any uint32_t hash and bloom_shift.
 *   ensures:    Returns 2-bit 64-bit mask without shift >= 32 undefined behavior.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static uint64_t kira_elfsym_bloom_mask(uint32_t hash, uint32_t bloom_shift) {
    uint32_t bit1 = hash & 63u;
    uint32_t shifted = (bloom_shift < 32u) ? (hash >> bloom_shift) : 0u;
    uint32_t bit2 = shifted & 63u;
    return (1ULL << bit1) | (1ULL << bit2);
}

/*
 * Release all heap-allocated ELF symbol/hash tables owned by img.
 *
 * Contract:
 *   requires:   img == NULL || *img was populated by kira_elfsym_builder_build or zeroed.
 *   ensures:    Frees dynsym, dynstr, gnu_hash, sysv_hash and zeroes *img.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Frees heap allocations and mutates *img.
 */
void kira_elfsym_image_free(kira_elfsym_image_t *img) {
    if (!img) {
        return;
    }
    free(img->dynsym);
    free(img->dynstr);
    free(img->gnu_hash);
    free(img->sysv_hash);
    memset(img, 0, sizeof(*img));
}

/*
 * Build .dynsym, .dynstr, DT_GNU_HASH, and SysV DT_HASH tables from builder b.
 *
 * Contract:
 *   requires:   b == NULL || *b is valid; opts == NULL || *opts readable; out writable if non-NULL.
 *   ensures:    Partitions symbols into unhashed/hashed, computes overflow-safe table
 *               sizes, and populates *out with heap buffers on KIRA_ELFSYM_OK.
 *   terminates: Always terminates in O(count log count) time.
 *   effects:    Allocates temporary and output heap buffers; mutates *out.
 */
int kira_elfsym_builder_build(const kira_elfsym_builder_t *b,
                              const kira_elfsym_build_opts_t *opts,
                              kira_elfsym_image_t *out) {
    if (!b || !out || (b->count > 0u && (!b->syms || !b->names))) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    /* Partition symbols into unhashed [1..symoffset-1] and hashed [symoffset..nsyms-1] */
    size_t unhashed_cnt = 0u;
    size_t hashed_cnt   = 0u;
    for (size_t i = 0; i < b->count; ++i) {
        if (kira_elfsym_is_gnu_hashed(&b->syms[i], b->names[i])) {
            hashed_cnt++;
        } else {
            unhashed_cnt++;
        }
    }

    if (b->count > (size_t)(UINT32_MAX - 1u)) {
        return KIRA_ELFSYM_ERR_OVERFLOW;
    }
    uint32_t nsyms     = (uint32_t)(1u + b->count); /* index 0 = STN_UNDEF */
    uint32_t symoffset = (uint32_t)(1u + unhashed_cnt);

    uint32_t nbuckets    = (opts && opts->gnu_nbuckets > 0u)
                               ? opts->gnu_nbuckets
                               : (uint32_t)(hashed_cnt > 0u ? (hashed_cnt / 2u + 1u) : 1u);
    uint32_t bloom_shift = (opts && opts->gnu_bloom_shift > 0u)
                               ? opts->gnu_bloom_shift
                               : 6u;
    uint32_t bloom_size;
    if (opts && opts->gnu_bloom_size > 0u) {
        bloom_size = opts->gnu_bloom_size;
    } else {
        /* ~12 bits per hashed symbol -> bloom_words = next_pow2(ceil(hashed * 12 / 64)) */
        size_t bits = 0u;
        if (!kira_elfsym_mul_size(hashed_cnt, 12u, &bits) ||
            !kira_elfsym_add_size(bits, 63u, &bits)) {
            return KIRA_ELFSYM_ERR_OVERFLOW;
        }
        size_t words_sz = bits / 64u;
        uint32_t words = (words_sz == 0u) ? 1u
                         : ((words_sz > 0x80000000u) ? 0x80000000u : (uint32_t)words_sz);
        bloom_size = kira_elfsym_next_pow2(words);
    }

    uint32_t sysv_nbucket = (opts && opts->sysv_nbucket > 0u)
                                ? opts->sysv_nbucket
                                : (uint32_t)(nsyms > 1u ? (nsyms / 2u + 1u) : 1u);

    /* Overflow-safe table size calculations */
    size_t dynsym_len = 0u;
    size_t bloom_bytes = 0u;
    size_t gnu_bucket_bytes = 0u;
    size_t gnu_chain_bytes = 0u;
    size_t gnu_hash_len = (size_t)KIRA_ELFSYM_GNU_HEADER_SIZE;
    size_t sysv_bucket_bytes = 0u;
    size_t sysv_chain_bytes = 0u;
    size_t sysv_hash_len = (size_t)KIRA_ELFSYM_SYSV_HEADER_SIZE;

    if (!kira_elfsym_mul_size((size_t)nsyms, KIRA_ELFSYM_SYM_SIZE, &dynsym_len) ||
        !kira_elfsym_mul_size((size_t)bloom_size, 8u, &bloom_bytes) ||
        !kira_elfsym_mul_size((size_t)nbuckets, 4u, &gnu_bucket_bytes) ||
        !kira_elfsym_mul_size(hashed_cnt, 4u, &gnu_chain_bytes) ||
        !kira_elfsym_add_size(gnu_hash_len, bloom_bytes, &gnu_hash_len) ||
        !kira_elfsym_add_size(gnu_hash_len, gnu_bucket_bytes, &gnu_hash_len) ||
        !kira_elfsym_add_size(gnu_hash_len, gnu_chain_bytes, &gnu_hash_len) ||
        !kira_elfsym_mul_size((size_t)sysv_nbucket, 4u, &sysv_bucket_bytes) ||
        !kira_elfsym_mul_size((size_t)nsyms, 4u, &sysv_chain_bytes) ||
        !kira_elfsym_add_size(sysv_hash_len, sysv_bucket_bytes, &sysv_hash_len) ||
        !kira_elfsym_add_size(sysv_hash_len, sysv_chain_bytes, &sysv_hash_len)) {
        return KIRA_ELFSYM_ERR_OVERFLOW;
    }

    /* Collect unhashed directly into final_order[0..unhashed_cnt-1] and hashed into hashed_items */
    kira_huge_buf_t hashed_buf = {NULL, 0u, false};
    kira_huge_buf_t order_buf  = {NULL, 0u, false};
    kira_elfsym_sort_item_t *hashed_items = NULL;
    uint32_t *final_order = NULL; /* maps final sym_idx [1..nsyms-1] -> builder idx */

    if (hashed_cnt > 0u) {
        size_t bytes = 0u;
        if (!kira_elfsym_mul_size(hashed_cnt, sizeof(kira_elfsym_sort_item_t), &bytes)) {
            return KIRA_ELFSYM_ERR_OVERFLOW;
        }
        if (!kira_huge_alloc(bytes, false, &hashed_buf)) {
            return KIRA_ELFSYM_ERR_NOMEM;
        }
        hashed_items = (kira_elfsym_sort_item_t *)hashed_buf.ptr;
    }
    if (b->count > 0u) {
        size_t bytes = 0u;
        if (!kira_elfsym_mul_size(b->count, sizeof(uint32_t), &bytes)) {
            kira_huge_free(&hashed_buf);
            return KIRA_ELFSYM_ERR_OVERFLOW;
        }
        if (!kira_huge_alloc(bytes, false, &order_buf)) {
            kira_huge_free(&hashed_buf);
            return KIRA_ELFSYM_ERR_NOMEM;
        }
        final_order = (uint32_t *)order_buf.ptr;
    }

    size_t u_pos = 0u;
    size_t h_pos = 0u;
    bool nbuckets_pow2 = kira_huge_truss_is_pow2((size_t)nbuckets);
    uint32_t nbuckets_mask = nbuckets - 1u;
    for (size_t i = 0; i < b->count; ++i) {
        if (kira_elfsym_is_gnu_hashed(&b->syms[i], b->names[i])) {
            uint32_t h = kira_elfsym_gnu_hash(b->names[i]);
            hashed_items[h_pos].orig_idx = (uint32_t)i;
            hashed_items[h_pos].gnu_hash = h;
            hashed_items[h_pos].bucket   = nbuckets_pow2 ? (h & nbuckets_mask) : (h % nbuckets);
            h_pos++;
        } else {
            final_order[u_pos++] = (uint32_t)i;
        }
    }

    if (hashed_cnt > 1u) {
        qsort(hashed_items, hashed_cnt, sizeof(kira_elfsym_sort_item_t),
              kira_elfsym_cmp_bucket);
    }

    for (size_t i = 0; i < hashed_cnt; ++i) {
        final_order[unhashed_cnt + i] = hashed_items[i].orig_idx;
    }

    /* Calculate .dynstr size: starts with NUL byte at offset 0; bounded by UINT32_MAX for st_name */
    size_t dynstr_len = 1u;
    for (size_t i = 0; i < b->count; ++i) {
        const char *nm = b->names[final_order[i]];
        if (nm && nm[0] != '\0') {
            size_t slen = strlen(nm) + 1u;
            if (slen > (size_t)UINT32_MAX - dynstr_len) {
                kira_huge_free(&hashed_buf);
                kira_huge_free(&order_buf);
                return KIRA_ELFSYM_ERR_OVERFLOW;
            }
            dynstr_len += slen;
        }
    }

    uint8_t *dynsym    = kira_elfsym_alloc_zeroed_output(dynsym_len);
    uint8_t *dynstr    = kira_elfsym_alloc_zeroed_output(dynstr_len);
    uint8_t *gnu_hash  = kira_elfsym_alloc_zeroed_output(gnu_hash_len);
    uint8_t *sysv_hash = kira_elfsym_alloc_zeroed_output(sysv_hash_len);

    if (!dynsym || !dynstr || !gnu_hash || !sysv_hash) {
        kira_huge_free(&hashed_buf);
        kira_huge_free(&order_buf);
        free(dynsym);
        free(dynstr);
        free(gnu_hash);
        free(sysv_hash);
        return KIRA_ELFSYM_ERR_NOMEM;
    }

    /* Populate .dynstr and .dynsym (index 0 remains all-zero STN_UNDEF) */
    size_t str_cursor = 1u;
    for (size_t i = 0; i < b->count; ++i) {
        uint32_t orig = final_order[i];
        kira_elfsym_sym_t sym = b->syms[orig];
        const char *nm = b->names[orig];
        if (nm && nm[0] != '\0') {
            size_t slen = strlen(nm) + 1u;
            sym.st_name = (uint32_t)str_cursor;
            memcpy(dynstr + str_cursor, nm, slen);
            str_cursor += slen;
        } else {
            sym.st_name = 0u;
        }
        kira_elfsym_encode_sym(&sym, dynsym + ((size_t)(i + 1u) * KIRA_ELFSYM_SYM_SIZE),
                               KIRA_ELFSYM_SYM_SIZE);
    }

    /* Populate DT_GNU_HASH */
    kira_elfsym_wr32(gnu_hash + 0,  nbuckets);
    kira_elfsym_wr32(gnu_hash + 4,  symoffset);
    kira_elfsym_wr32(gnu_hash + 8,  bloom_size);
    kira_elfsym_wr32(gnu_hash + 12, bloom_shift);

    uint8_t *bloom_ptr  = gnu_hash + KIRA_ELFSYM_GNU_HEADER_SIZE;
    uint8_t *bucket_ptr = bloom_ptr + bloom_bytes;
    uint8_t *chain_ptr  = bucket_ptr + gnu_bucket_bytes;

    bool bloom_pow2 = kira_huge_truss_is_pow2((size_t)bloom_size);
    uint32_t bloom_mask = bloom_size - 1u;
    for (size_t i = 0; i < hashed_cnt; ++i) {
        uint32_t sym_idx = symoffset + (uint32_t)i;
        uint32_t h       = hashed_items[i].gnu_hash;
        uint32_t bucket  = hashed_items[i].bucket;

        /* Update 64-bit bloom filter */
        uint32_t word_idx = bloom_pow2 ? ((h >> 6) & bloom_mask) : ((h / 64u) % bloom_size);
        uint64_t word = kira_elfsym_rd64(bloom_ptr + (size_t)word_idx * 8u);
        word |= kira_elfsym_bloom_mask(h, bloom_shift);
        kira_elfsym_wr64(bloom_ptr + (size_t)word_idx * 8u, word);

        /* Record first symbol index for this bucket */
        if (kira_elfsym_rd32(bucket_ptr + (size_t)bucket * 4u) == 0u) {
            kira_elfsym_wr32(bucket_ptr + (size_t)bucket * 4u, sym_idx);
        }

        /* Write chain hash with bit-0 sentinel on last symbol in bucket */
        bool is_last = (i + 1u == hashed_cnt) ||
                       (hashed_items[i + 1u].bucket != bucket);
        uint32_t chain_val = is_last ? (h | 1u) : (h & ~1u);
        kira_elfsym_wr32(chain_ptr + i * 4u, chain_val);
    }

    /* Populate DT_HASH (SysV): preserve symbol order via per-bucket tail tracking */
    kira_elfsym_wr32(sysv_hash + 0, sysv_nbucket);
    kira_elfsym_wr32(sysv_hash + 4, nsyms);

    uint8_t *sv_bucket_ptr = sysv_hash + KIRA_ELFSYM_SYSV_HEADER_SIZE;
    uint8_t *sv_chain_ptr  = sv_bucket_ptr + sysv_bucket_bytes;

    size_t sv_tail_bytes = 0u;
    if (!kira_elfsym_mul_size((size_t)sysv_nbucket, sizeof(uint32_t), &sv_tail_bytes)) {
        kira_huge_free(&hashed_buf);
        kira_huge_free(&order_buf);
        free(dynsym);
        free(dynstr);
        free(gnu_hash);
        free(sysv_hash);
        return KIRA_ELFSYM_ERR_OVERFLOW;
    }
    kira_huge_buf_t sv_tail_buf = {NULL, 0u, false};
    if (!kira_huge_alloc(sv_tail_bytes, true, &sv_tail_buf)) {
        kira_huge_free(&hashed_buf);
        kira_huge_free(&order_buf);
        free(dynsym);
        free(dynstr);
        free(gnu_hash);
        free(sysv_hash);
        return KIRA_ELFSYM_ERR_NOMEM;
    }
    uint32_t *sv_tail = (uint32_t *)sv_tail_buf.ptr;

    for (uint32_t sym_idx = 1u; sym_idx < nsyms; ++sym_idx) {
        const char *nm = b->names[final_order[sym_idx - 1u]];
        if (!nm || nm[0] == '\0') {
            continue;
        }
        uint32_t h = kira_elfsym_sysv_hash(nm);
        uint32_t bucket = h % sysv_nbucket;
        if (sv_tail[bucket] == 0u) {
            kira_elfsym_wr32(sv_bucket_ptr + (size_t)bucket * 4u, sym_idx);
        } else {
            kira_elfsym_wr32(sv_chain_ptr + (size_t)sv_tail[bucket] * 4u, sym_idx);
        }
        sv_tail[bucket] = sym_idx;
    }

    kira_huge_free(&sv_tail_buf);
    kira_huge_free(&hashed_buf);
    kira_huge_free(&order_buf);

    out->dynsym               = dynsym;
    out->dynsym_len           = dynsym_len;
    out->dynstr               = dynstr;
    out->dynstr_len           = dynstr_len;
    out->gnu_hash             = gnu_hash;
    out->gnu_hash_len         = gnu_hash_len;
    out->sysv_hash            = sysv_hash;
    out->sysv_hash_len        = sysv_hash_len;
    out->nsyms                = nsyms;
    out->gnu_hdr.nbuckets     = nbuckets;
    out->gnu_hdr.symoffset    = symoffset;
    out->gnu_hdr.bloom_size   = bloom_size;
    out->gnu_hdr.bloom_shift  = bloom_shift;
    out->sysv_hdr.nbucket     = sysv_nbucket;
    out->sysv_hdr.nchain      = nsyms;
    return KIRA_ELFSYM_OK;
}

/*
 * Construct a non-owning read-only view over a built kira_elfsym_image_t.
 *
 * Contract:
 *   requires:   img == NULL || *img is readable.
 *   ensures:    Returns a zeroed view if img == NULL, else a view aliasing img buffers.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only projection; no heap allocation or I/O.
 */
kira_elfsym_view_t kira_elfsym_view_from_image(const kira_elfsym_image_t *img) {
    kira_elfsym_view_t v;
    memset(&v, 0, sizeof(v));
    if (!img) {
        return v;
    }
    v.dynsym        = img->dynsym;
    v.dynsym_len    = img->dynsym_len;
    v.dynstr        = img->dynstr;
    v.dynstr_len    = img->dynstr_len;
    v.gnu_hash      = img->gnu_hash;
    v.gnu_hash_len  = img->gnu_hash_len;
    v.sysv_hash     = img->sysv_hash;
    v.sysv_hash_len = img->sysv_hash_len;
    return v;
}

/*
 * Safe bounded C-string compare against .dynstr[st_name..dynstr_len).
 *
 * Contract:
 *   requires:   dynstr[0..dynstr_len-1] readable; target[0..target_len] readable;
 *               out_eq != NULL is writable.
 *   ensures:    Verifies st_name < dynstr_len and NUL termination within bounds;
 *               sets *out_eq and returns KIRA_ELFSYM_OK, else KIRA_ELFSYM_ERR_CORRUPT.
 *   terminates: Always terminates in O(dynstr_len - st_name) time.
 *   effects:    Mutates *out_eq on KIRA_ELFSYM_OK; no heap allocation or I/O.
 */
static int kira_elfsym_dynstr_eq(const uint8_t *dynstr, size_t dynstr_len,
                                 uint32_t st_name, const char *target,
                                 size_t target_len, bool *out_eq) {
    if ((size_t)st_name >= dynstr_len) {
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    const uint8_t *p = dynstr + (size_t)st_name;
    size_t max_len = dynstr_len - (size_t)st_name;
    /* Single-pass match when bounded buffer can hold target + NUL */
    if (max_len > target_len && memcmp(p, target, target_len + 1u) == 0) {
        *out_eq = true;
        return KIRA_ELFSYM_OK;
    }
    /* Verify NUL termination strictly within dynstr bounds */
    if (!memchr(p, '\0', max_len)) {
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    *out_eq = false;
    return KIRA_ELFSYM_OK;
}

/*
 * Resolve the NUL-terminated symbol name for sym_idx in view.
 *
 * Contract:
 *   requires:   view == NULL || *view readable; out_name writable if non-NULL.
 *   ensures:    Verifies sym_idx < nsyms and NUL termination within .dynstr; on
 *               KIRA_ELFSYM_OK sets *out_name into view->dynstr; else KIRA_ELFSYM_ERR_*.
 *   terminates: Always terminates in O(dynstr_len - st_name) time.
 *   effects:    Writes *out_name on success; no heap allocation or I/O.
 */
int kira_elfsym_get_sym_name(const kira_elfsym_view_t *view,
                             uint32_t sym_idx,
                             const char **out_name) {
    if (!out_name) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    *out_name = NULL;
    if (!view || !view->dynsym || !view->dynstr) {
        return KIRA_ELFSYM_ERR_ARGS;
    }
    if ((view->dynsym_len % KIRA_ELFSYM_SYM_SIZE) != 0u) {
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    size_t nsyms = view->dynsym_len / KIRA_ELFSYM_SYM_SIZE;
    if ((size_t)sym_idx >= nsyms) {
        return KIRA_ELFSYM_ERR_BOUNDS;
    }
    kira_elfsym_sym_t sym;
    int rc = kira_elfsym_decode_sym(view->dynsym + (size_t)sym_idx * KIRA_ELFSYM_SYM_SIZE,
                                    KIRA_ELFSYM_SYM_SIZE, &sym);
    if (rc != KIRA_ELFSYM_OK) {
        return rc;
    }
    if ((size_t)sym.st_name >= view->dynstr_len) {
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    const uint8_t *p = view->dynstr + (size_t)sym.st_name;
    if (!memchr(p, '\0', view->dynstr_len - (size_t)sym.st_name)) {
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    *out_name = (const char *)p;
    return KIRA_ELFSYM_OK;
}

/*
 * Look up symbol name in view using the DT_GNU_HASH bloom filter and chains.
 *
 * Contract:
 *   requires:   view == NULL || *view readable; name == NULL || NUL-terminated;
 *               out_idx, out_sym, out_stats writable when non-NULL.
 *   ensures:    Validates all table extents without overflow; returns KIRA_ELFSYM_OK
 *               on exact match, KIRA_ELFSYM_ERR_NOT_FOUND, or KIRA_ELFSYM_ERR_*.
 *   terminates: Always terminates bounded by chain_avail_entries.
 *   effects:    Writes optional out_idx, out_sym, out_stats; no heap allocation or I/O.
 */
int kira_elfsym_lookup_gnu(const kira_elfsym_view_t *view,
                           const char *name,
                           uint32_t *out_idx,
                           kira_elfsym_sym_t *out_sym,
                           kira_elfsym_lookup_stats_t *out_stats) {
    kira_elfsym_lookup_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    stats.used_gnu_hash = true;

    if (!view || !name || !view->dynsym || !view->dynstr || !view->gnu_hash) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_ARGS;
    }

    kira_elfsym_gnu_header_t hdr;
    int rc = kira_elfsym_parse_gnu_header(view->gnu_hash, view->gnu_hash_len, &hdr);
    if (rc != KIRA_ELFSYM_OK) {
        if (out_stats) *out_stats = stats;
        return rc;
    }

    /* Validate bloom + bucket extents without integer overflow */
    size_t bloom_bytes  = 0u;
    size_t bucket_bytes = 0u;
    if (!kira_elfsym_mul_size((size_t)hdr.bloom_size, 8u, &bloom_bytes) ||
        !kira_elfsym_mul_size((size_t)hdr.nbuckets, 4u, &bucket_bytes)) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_OVERFLOW;
    }
    if ((size_t)KIRA_ELFSYM_GNU_HEADER_SIZE > view->gnu_hash_len ||
        bloom_bytes > view->gnu_hash_len - KIRA_ELFSYM_GNU_HEADER_SIZE ||
        bucket_bytes > view->gnu_hash_len - KIRA_ELFSYM_GNU_HEADER_SIZE - bloom_bytes) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_BOUNDS;
    }

    const uint8_t *bloom_ptr  = view->gnu_hash + KIRA_ELFSYM_GNU_HEADER_SIZE;
    const uint8_t *bucket_ptr = bloom_ptr + bloom_bytes;
    const uint8_t *chain_ptr  = bucket_ptr + bucket_bytes;
    size_t chain_avail_entries =
        (view->gnu_hash_len - KIRA_ELFSYM_GNU_HEADER_SIZE - bloom_bytes - bucket_bytes) / 4u;
    if ((view->dynsym_len % KIRA_ELFSYM_SYM_SIZE) != 0u) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    size_t nsyms = view->dynsym_len / KIRA_ELFSYM_SYM_SIZE;

    size_t name_len = 0u;
    uint32_t h = kira_elfsym_gnu_hash_len(name, &name_len);
    stats.hash_value = h;

    /* Step 1: O(1) 64-bit Bloom filter test */
    uint32_t word_idx = kira_huge_truss_is_pow2((size_t)hdr.bloom_size)
                            ? ((h >> 6) & (hdr.bloom_size - 1u))
                            : ((h / 64u) % hdr.bloom_size);
    uint64_t word = kira_elfsym_rd64(bloom_ptr + (size_t)word_idx * 8u);
    uint64_t mask = kira_elfsym_bloom_mask(h, hdr.bloom_shift);
    if ((word & mask) != mask) {
        stats.bloom_rejected = true;
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_NOT_FOUND;
    }

    /* Step 2: Bucket lookup */
    uint32_t bucket_idx = kira_huge_truss_is_pow2((size_t)hdr.nbuckets)
                              ? (h & (hdr.nbuckets - 1u))
                              : (h % hdr.nbuckets);
    uint32_t sym_idx = kira_elfsym_rd32(bucket_ptr + (size_t)bucket_idx * 4u);
    if (sym_idx == 0u) {
        stats.bucket_empty = true;
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_NOT_FOUND;
    }
    if (sym_idx < hdr.symoffset) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_CORRUPT;
    }

    /* Step 3: Linear chain walk with bit-0 end-of-chain sentinel */
    for (;;) {
        size_t chain_idx = (size_t)(sym_idx - hdr.symoffset);
        if ((size_t)sym_idx >= nsyms || chain_idx >= chain_avail_entries) {
            if (out_stats) *out_stats = stats;
            return KIRA_ELFSYM_ERR_CORRUPT;
        }
        uint32_t chain_val = kira_elfsym_rd32(chain_ptr + chain_idx * 4u);
        stats.chain_probes++;

        /* Compare upper 31 bits of hash before touching .dynsym/.dynstr */
        if (((chain_val ^ h) & ~1u) == 0u) {
            kira_elfsym_sym_t sym;
            rc = kira_elfsym_decode_sym(
                view->dynsym + (size_t)sym_idx * KIRA_ELFSYM_SYM_SIZE,
                KIRA_ELFSYM_SYM_SIZE, &sym);
            if (rc != KIRA_ELFSYM_OK) {
                if (out_stats) *out_stats = stats;
                return rc;
            }
            bool eq = false;
            stats.strcmp_calls++;
            rc = kira_elfsym_dynstr_eq(view->dynstr, view->dynstr_len,
                                       sym.st_name, name, name_len, &eq);
            if (rc != KIRA_ELFSYM_OK) {
                if (out_stats) *out_stats = stats;
                return rc;
            }
            if (eq) {
                if (out_idx)   *out_idx   = sym_idx;
                if (out_sym)   *out_sym   = sym;
                if (out_stats) *out_stats = stats;
                return KIRA_ELFSYM_OK;
            }
        }

        if ((chain_val & 1u) != 0u) {
            break;
        }
        if (sym_idx == UINT32_MAX) {
            if (out_stats) *out_stats = stats;
            return KIRA_ELFSYM_ERR_CORRUPT;
        }
        sym_idx++;
    }

    if (out_stats) *out_stats = stats;
    return KIRA_ELFSYM_ERR_NOT_FOUND;
}

/*
 * Look up symbol name in view using the SysV DT_HASH bucket and chain table.
 *
 * Contract:
 *   requires:   view == NULL || *view readable; name == NULL || NUL-terminated;
 *               out_idx, out_sym, out_stats writable when non-NULL.
 *   ensures:    Validates extents and walks chains bounded by hdr.nchain (cycle-safe);
 *               returns KIRA_ELFSYM_OK, KIRA_ELFSYM_ERR_NOT_FOUND, or KIRA_ELFSYM_ERR_*.
 *   terminates: Always terminates in at most hdr.nchain chain steps.
 *   effects:    Writes optional out_idx, out_sym, out_stats; no heap allocation or I/O.
 */
int kira_elfsym_lookup_sysv(const kira_elfsym_view_t *view,
                            const char *name,
                            uint32_t *out_idx,
                            kira_elfsym_sym_t *out_sym,
                            kira_elfsym_lookup_stats_t *out_stats) {
    kira_elfsym_lookup_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    stats.used_gnu_hash = false;

    if (!view || !name || !view->dynsym || !view->dynstr || !view->sysv_hash) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_ARGS;
    }

    kira_elfsym_sysv_header_t hdr;
    int rc = kira_elfsym_parse_sysv_header(view->sysv_hash, view->sysv_hash_len, &hdr);
    if (rc != KIRA_ELFSYM_OK) {
        if (out_stats) *out_stats = stats;
        return rc;
    }

    size_t bucket_bytes = 0u;
    size_t chain_bytes  = 0u;
    if (!kira_elfsym_mul_size((size_t)hdr.nbucket, 4u, &bucket_bytes) ||
        !kira_elfsym_mul_size((size_t)hdr.nchain, 4u, &chain_bytes)) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_OVERFLOW;
    }
    if ((size_t)KIRA_ELFSYM_SYSV_HEADER_SIZE > view->sysv_hash_len ||
        bucket_bytes > view->sysv_hash_len - KIRA_ELFSYM_SYSV_HEADER_SIZE ||
        chain_bytes > view->sysv_hash_len - KIRA_ELFSYM_SYSV_HEADER_SIZE - bucket_bytes) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_BOUNDS;
    }

    const uint8_t *bucket_ptr = view->sysv_hash + KIRA_ELFSYM_SYSV_HEADER_SIZE;
    const uint8_t *chain_ptr  = bucket_ptr + bucket_bytes;
    if ((view->dynsym_len % KIRA_ELFSYM_SYM_SIZE) != 0u) {
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_CORRUPT;
    }
    size_t nsyms = view->dynsym_len / KIRA_ELFSYM_SYM_SIZE;

    size_t name_len = 0u;
    uint32_t h = kira_elfsym_sysv_hash_len(name, &name_len);
    stats.hash_value = h;

    uint32_t bucket_idx = kira_huge_truss_is_pow2((size_t)hdr.nbucket)
                              ? (h & (hdr.nbucket - 1u))
                              : (h % hdr.nbucket);
    uint32_t sym_idx = kira_elfsym_rd32(bucket_ptr + (size_t)bucket_idx * 4u);
    if (sym_idx == KIRA_ELFSYM_STN_UNDEF) {
        stats.bucket_empty = true;
        if (out_stats) *out_stats = stats;
        return KIRA_ELFSYM_ERR_NOT_FOUND;
    }

    /* Cycle-safe chain walk bounded by hdr.nchain */
    uint32_t steps = 0u;
    while (sym_idx != KIRA_ELFSYM_STN_UNDEF) {
        if (steps >= hdr.nchain || sym_idx >= hdr.nchain || (size_t)sym_idx >= nsyms) {
            if (out_stats) *out_stats = stats;
            return KIRA_ELFSYM_ERR_CORRUPT;
        }
        steps++;
        stats.chain_probes++;

        kira_elfsym_sym_t sym;
        rc = kira_elfsym_decode_sym(
            view->dynsym + (size_t)sym_idx * KIRA_ELFSYM_SYM_SIZE,
            KIRA_ELFSYM_SYM_SIZE, &sym);
        if (rc != KIRA_ELFSYM_OK) {
            if (out_stats) *out_stats = stats;
            return rc;
        }
        bool eq = false;
        stats.strcmp_calls++;
        rc = kira_elfsym_dynstr_eq(view->dynstr, view->dynstr_len,
                                   sym.st_name, name, name_len, &eq);
        if (rc != KIRA_ELFSYM_OK) {
            if (out_stats) *out_stats = stats;
            return rc;
        }
        if (eq) {
            if (out_idx)   *out_idx   = sym_idx;
            if (out_sym)   *out_sym   = sym;
            if (out_stats) *out_stats = stats;
            return KIRA_ELFSYM_OK;
        }

        sym_idx = kira_elfsym_rd32(chain_ptr + (size_t)sym_idx * 4u);
    }

    if (out_stats) *out_stats = stats;
    return KIRA_ELFSYM_ERR_NOT_FOUND;
}

/*
 * Look up symbol name in view, preferring DT_GNU_HASH and falling back to SysV.
 *
 * Contract:
 *   requires:   view == NULL || *view readable; name == NULL || NUL-terminated.
 *   ensures:    Dispatches to kira_elfsym_lookup_gnu if gnu_hash is present, else
 *               kira_elfsym_lookup_sysv if sysv_hash is present, else KIRA_ELFSYM_ERR_ARGS.
 *   terminates: Always terminates bounded by hash table size.
 *   effects:    Writes optional out_idx, out_sym, out_stats; no heap allocation or I/O.
 */
int kira_elfsym_lookup(const kira_elfsym_view_t *view,
                       const char *name,
                       uint32_t *out_idx,
                       kira_elfsym_sym_t *out_sym,
                       kira_elfsym_lookup_stats_t *out_stats) {
    if (!view || !name || elfsym_view_anomaly_guard_i8(view, 0u, false) == (int8_t)127) {
        if (out_stats) {
            memset(out_stats, 0, sizeof(*out_stats));
        }
        return KIRA_ELFSYM_ERR_ARGS;
    }
    if (view->gnu_hash && view->gnu_hash_len >= KIRA_ELFSYM_GNU_HEADER_SIZE) {
        return kira_elfsym_lookup_gnu(view, name, out_idx, out_sym, out_stats);
    }
    if (view->sysv_hash && view->sysv_hash_len >= KIRA_ELFSYM_SYSV_HEADER_SIZE) {
        return kira_elfsym_lookup_sysv(view, name, out_idx, out_sym, out_stats);
    }
    if (view->gnu_hash) {
        return kira_elfsym_lookup_gnu(view, name, out_idx, out_sym, out_stats);
    }
    if (view->sysv_hash) {
        return kira_elfsym_lookup_sysv(view, name, out_idx, out_sym, out_stats);
    }
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }
    return KIRA_ELFSYM_ERR_ARGS;
}

/*
 * Map a KIRA_ELFSYM_* status code to a static human-readable description.
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_elfsym_strerror(int err) {
    switch (err) {
        case KIRA_ELFSYM_OK:              return "OK";
        case KIRA_ELFSYM_ERR_ARGS:        return "invalid arguments";
        case KIRA_ELFSYM_ERR_NOMEM:       return "out of memory";
        case KIRA_ELFSYM_ERR_BOUNDS:      return "buffer bounds exceeded";
        case KIRA_ELFSYM_ERR_CORRUPT:     return "corrupt ELF symbol or hash table";
        case KIRA_ELFSYM_ERR_NOT_FOUND:   return "symbol not found";
        case KIRA_ELFSYM_ERR_UNSUPPORTED: return "unsupported format";
        case KIRA_ELFSYM_ERR_OVERFLOW:    return "integer overflow";
        default:                          return "unknown error";
    }
}
