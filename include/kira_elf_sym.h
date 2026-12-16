#ifndef KIRA_ELF_SYM_H
#define KIRA_ELF_SYM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.8.0 ELF64 GNU Hash (DT_GNU_HASH) & SysV Hash (DT_HASH)
 * Dynamic Symbol Table Builder & O(1) Lookup Engine.
 *
 * Pure C11, self-contained, zero external dependencies.
 * All public identifiers are prefixed with kira_elfsym_ / KIRA_ELFSYM_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Serialized Elf64_Sym record size in bytes */
#define KIRA_ELFSYM_SYM_SIZE            24u
#define KIRA_ELFSYM_GNU_HEADER_SIZE     16u
#define KIRA_ELFSYM_SYSV_HEADER_SIZE     8u

/* Status / error codes */
#define KIRA_ELFSYM_OK                   0
#define KIRA_ELFSYM_ERR_ARGS            -1
#define KIRA_ELFSYM_ERR_NOMEM           -2
#define KIRA_ELFSYM_ERR_BOUNDS          -3
#define KIRA_ELFSYM_ERR_CORRUPT         -4
#define KIRA_ELFSYM_ERR_NOT_FOUND       -5
#define KIRA_ELFSYM_ERR_UNSUPPORTED     -6
#define KIRA_ELFSYM_ERR_OVERFLOW        -7

/* Standard ELF64 symbol bindings (st_info >> 4) */
#define KIRA_ELFSYM_STB_LOCAL            0u
#define KIRA_ELFSYM_STB_GLOBAL           1u
#define KIRA_ELFSYM_STB_WEAK             2u

/* Standard ELF64 symbol types (st_info & 0xF) */
#define KIRA_ELFSYM_STT_NOTYPE           0u
#define KIRA_ELFSYM_STT_OBJECT           1u
#define KIRA_ELFSYM_STT_FUNC             2u
#define KIRA_ELFSYM_STT_SECTION          3u
#define KIRA_ELFSYM_STT_FILE             4u
#define KIRA_ELFSYM_STT_COMMON           5u
#define KIRA_ELFSYM_STT_TLS              6u
#define KIRA_ELFSYM_STT_GNU_IFUNC       10u

/* Standard ELF64 symbol visibility (st_other & 0x3) */
#define KIRA_ELFSYM_STV_DEFAULT          0u
#define KIRA_ELFSYM_STV_INTERNAL         1u
#define KIRA_ELFSYM_STV_HIDDEN           2u
#define KIRA_ELFSYM_STV_PROTECTED        3u

/* Standard ELF64 special section indices */
#define KIRA_ELFSYM_SHN_UNDEF            0u
#define KIRA_ELFSYM_SHN_ABS         0xFFF1u
#define KIRA_ELFSYM_SHN_COMMON      0xFFF2u

/* Standard ELF64 null symbol index */
#define KIRA_ELFSYM_STN_UNDEF            0u

/* ELF64 Elf64_Sym representation */
typedef struct {
    uint32_t st_name;   /* Byte offset into .dynstr */
    uint8_t  st_info;   /* Binding (high nibble) and type (low nibble) */
    uint8_t  st_other;  /* Visibility (low 2 bits) */
    uint16_t st_shndx;  /* Section header index (0 = SHN_UNDEF) */
    uint64_t st_value;  /* Virtual address or value */
    uint64_t st_size;   /* Object/function size in bytes */
} kira_elfsym_sym_t;

/* Decoded DT_GNU_HASH header (ELF64: 64-bit bloom filter words) */
typedef struct {
    uint32_t nbuckets;
    uint32_t symoffset;
    uint32_t bloom_size;
    uint32_t bloom_shift;
} kira_elfsym_gnu_header_t;

/* Decoded DT_HASH (SysV) header */
typedef struct {
    uint32_t nbucket;
    uint32_t nchain;
} kira_elfsym_sysv_header_t;

/* Builder configuration options (0 values choose sensible automatic defaults) */
typedef struct {
    uint32_t gnu_nbuckets;     /* 0 = auto based on hashed symbol count */
    uint32_t gnu_bloom_size;   /* 0 = auto power-of-two 64-bit bloom words */
    uint32_t gnu_bloom_shift;  /* 0 = default (6 for ELF64) */
    uint32_t sysv_nbucket;     /* 0 = auto based on total symbol count */
} kira_elfsym_build_opts_t;

/* Diagnostic telemetry populated during symbol lookup */
typedef struct {
    bool     used_gnu_hash;    /* True if DT_GNU_HASH was used, false for DT_HASH */
    bool     bloom_rejected;   /* True if O(1) 64-bit bloom filter rejected symbol */
    bool     bucket_empty;     /* True if bucket entry was 0 (empty) */
    uint32_t hash_value;       /* Computed GNU or SysV hash */
    uint32_t chain_probes;     /* Number of chain entries examined */
    uint32_t strcmp_calls;     /* Number of .dynstr string comparisons performed */
} kira_elfsym_lookup_stats_t;

/* Input descriptor for adding a symbol to the builder */
typedef struct {
    const char *name;          /* NUL-terminated symbol name */
    uint8_t     bind;          /* KIRA_ELFSYM_STB_* */
    uint8_t     type;          /* KIRA_ELFSYM_STT_* */
    uint8_t     visibility;    /* KIRA_ELFSYM_STV_* */
    uint16_t    shndx;         /* Section index (0 = SHN_UNDEF -> unhashed in GNU hash) */
    uint64_t    value;         /* Symbol value / address */
    uint64_t    size;          /* Symbol size */
} kira_elfsym_input_t;

/* Opaque-friendly builder state */
typedef struct {
    char             **names;
    kira_elfsym_sym_t *syms;
    size_t             count;
    size_t             capacity;
} kira_elfsym_builder_t;

/* Built binary ELF64 dynamic symbol & hash tables */
typedef struct {
    uint8_t *dynsym;
    size_t   dynsym_len;
    uint8_t *dynstr;
    size_t   dynstr_len;
    uint8_t *gnu_hash;
    size_t   gnu_hash_len;
    uint8_t *sysv_hash;
    size_t   sysv_hash_len;
    uint32_t nsyms;
    kira_elfsym_gnu_header_t  gnu_hdr;
    kira_elfsym_sysv_header_t sysv_hdr;
} kira_elfsym_image_t;

/* Zero-copy read-only binary view over .dynsym / .dynstr / .gnu.hash / .hash */
typedef struct {
    const uint8_t *dynsym;
    size_t         dynsym_len;
    const uint8_t *dynstr;
    size_t         dynstr_len;
    const uint8_t *gnu_hash;
    size_t         gnu_hash_len;
    const uint8_t *sysv_hash;
    size_t         sysv_hash_len;
} kira_elfsym_view_t;

/* Inline ELF64 symbol info helpers */
static inline uint8_t kira_elfsym_st_bind(uint8_t st_info) {
    return (uint8_t)(st_info >> 4);
}

static inline uint8_t kira_elfsym_st_type(uint8_t st_info) {
    return (uint8_t)(st_info & 0x0Fu);
}

static inline uint8_t kira_elfsym_st_info(uint8_t bind, uint8_t type) {
    return (uint8_t)(((bind & 0x0Fu) << 4) | (type & 0x0Fu));
}

static inline uint8_t kira_elfsym_st_visibility(uint8_t st_other) {
    return (uint8_t)(st_other & 0x03u);
}

/* Exact standard hash functions
 *
 * Contract:
 *   requires:   name == NULL || name is NUL-terminated.
 *   ensures:    Returns 0 if name == NULL, else the 32-bit GNU / SysV ELF hash.
 *   terminates: Always terminates in O(strlen(name)) time.
 *   effects:    Pure read-only computation; no memory mutations or I/O.
 */
uint32_t kira_elfsym_gnu_hash(const char *name);
uint32_t kira_elfsym_sysv_hash(const char *name);

/* Little-endian Elf64_Sym & hash header codecs
 *
 * Contract:
 *   requires:   Pointer args NULL-checked; buffers readable/writable for len bytes.
 *   ensures:    Returns KIRA_ELFSYM_OK iff len >= record/header size and header counts
 *               (nbuckets > 0, bloom_size > 0 for GNU; nbucket > 0 for SysV) are valid.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes *out (decode/parse) or buf[0..23] (encode) on success.
 */
int kira_elfsym_decode_sym(const uint8_t *buf, size_t len, kira_elfsym_sym_t *out);
int kira_elfsym_encode_sym(const kira_elfsym_sym_t *in, uint8_t *buf, size_t len);
int kira_elfsym_parse_gnu_header(const uint8_t *buf, size_t len,
                                 kira_elfsym_gnu_header_t *out);
int kira_elfsym_parse_sysv_header(const uint8_t *buf, size_t len,
                                  kira_elfsym_sysv_header_t *out);

/* Dynamic symbol table builder lifecycle
 *
 * Contract:
 *   requires:   b/img/in/opts/out valid or NULL-checked.
 *   ensures:    Overflow-checked capacity growth and table serialization; free zeroes state.
 *   terminates: Always terminates bounded by b->count and total symbol name lengths.
 *   effects:    Allocates/frees heap buffers and mutates *b / *out / *img.
 */
void kira_elfsym_builder_init(kira_elfsym_builder_t *b);
void kira_elfsym_builder_free(kira_elfsym_builder_t *b);
int  kira_elfsym_builder_add(kira_elfsym_builder_t *b, const kira_elfsym_input_t *in);
int  kira_elfsym_builder_build(const kira_elfsym_builder_t *b,
                               const kira_elfsym_build_opts_t *opts,
                               kira_elfsym_image_t *out);
void kira_elfsym_image_free(kira_elfsym_image_t *img);

/* Construct a zero-copy lookup view from a built image
 *
 * Contract:
 *   requires:   img == NULL || *img is readable.
 *   ensures:    Returns zeroed view if img == NULL, else aliases img buffers.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only projection; no heap allocation or I/O.
 */
kira_elfsym_view_t kira_elfsym_view_from_image(const kira_elfsym_image_t *img);

/*
 * Lookup APIs:
 *  - kira_elfsym_lookup_gnu:  strict DT_GNU_HASH O(1) bloom-filtered lookup
 *  - kira_elfsym_lookup_sysv: strict DT_HASH (SysV) bucket/chain lookup
 *  - kira_elfsym_lookup:      prefers DT_GNU_HASH if present, falls back to DT_HASH
 *
 * On KIRA_ELFSYM_OK, writes symbol index to *out_idx (if non-NULL) and decoded
 * Elf64_Sym to *out_sym (if non-NULL). Always populates *out_stats if non-NULL.
 *
 * Contract:
 *   requires:   view == NULL || *view readable; name == NULL || NUL-terminated;
 *               out_idx, out_sym, out_stats writable when non-NULL.
 *   ensures:    Validates all table extents without integer overflow and verifies
 *               .dynstr NUL-termination; returns OK, ERR_NOT_FOUND, or ERR_*.
 *   terminates: Always terminates bounded by chain_avail_entries / hdr.nchain.
 *   effects:    Writes optional out_idx, out_sym, out_stats; no heap allocation or I/O.
 */
int kira_elfsym_lookup_gnu(const kira_elfsym_view_t *view,
                           const char *name,
                           uint32_t *out_idx,
                           kira_elfsym_sym_t *out_sym,
                           kira_elfsym_lookup_stats_t *out_stats);

int kira_elfsym_lookup_sysv(const kira_elfsym_view_t *view,
                            const char *name,
                            uint32_t *out_idx,
                            kira_elfsym_sym_t *out_sym,
                            kira_elfsym_lookup_stats_t *out_stats);

int kira_elfsym_lookup(const kira_elfsym_view_t *view,
                       const char *name,
                       uint32_t *out_idx,
                       kira_elfsym_sym_t *out_sym,
                       kira_elfsym_lookup_stats_t *out_stats);

/* Fetch symbol name pointer within view->dynstr with bounds validation
 *
 * Contract:
 *   requires:   view == NULL || *view readable; out_name writable if non-NULL.
 *   ensures:    Verifies sym_idx < nsyms and NUL-termination within .dynstr;
 *               sets *out_name on KIRA_ELFSYM_OK, else KIRA_ELFSYM_ERR_*.
 *   terminates: Always terminates in O(dynstr_len - st_name) time.
 *   effects:    Writes *out_name on success; no heap allocation or I/O.
 */
int kira_elfsym_get_sym_name(const kira_elfsym_view_t *view,
                             uint32_t sym_idx,
                             const char **out_name);

/* Human-readable error string
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_elfsym_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_SYM_H */
