#ifndef KIRA_REG_H
#define KIRA_REG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.7.0 Wine / Proton Windows Registry (.reg) Parser & Editor
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements:
 *   - Wine / Proton .reg header parsing ("WINE REGISTRY Version 2",
 *     plus compatibility with "Windows Registry Editor Version 5.00" and "REGEDIT4")
 *   - Wine directives (#arch=win64 / #arch=win32, #time=...) and ';' comments
 *   - [Section\\Key] headers (with optional Wine Unix timestamps) and [-Section\\Key] deletions
 *   - String values ("Name"="String") with escape decoding/encoding (\\, \", \n, \r, \t)
 *   - Default values (@="String" or @=dword:...)
 *   - 32-bit DWORD values ("Dpi"=dword:00000060)
 *   - Lossless preservation of hex:/hex(N): and str(N): values (including '\' line continuations)
 *   - Value deletion markers ("Name"=-)
 *   - Case-insensitive Windows/Wine section and value lookup while preserving original case
 *   - Query, edit, delete, and serialization back to valid Wine/Proton .reg format
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_REG_OK              0
#define KIRA_REG_ERR_ARGS       -1
#define KIRA_REG_ERR_NOMEM      -2
#define KIRA_REG_ERR_SYNTAX     -3
#define KIRA_REG_ERR_NOT_FOUND  -4
#define KIRA_REG_ERR_TYPE       -5
#define KIRA_REG_ERR_IO         -6
#define KIRA_REG_ERR_OVERFLOW   -7

/* Registry value types */
typedef enum {
    KIRA_REG_SZ     = 1,   /* "Name"="String" */
    KIRA_REG_DWORD  = 4,   /* "Name"=dword:00000060 */
    KIRA_REG_RAW    = 100  /* Preserved raw typed value (hex:..., hex(N):..., str(N):...) */
} kira_reg_type_t;

/* Parse error diagnostics */
typedef struct {
    int    code;
    size_t line;
    size_t col;
    char   message[128];
} kira_reg_error_t;

/* Single registry value */
typedef struct {
    char            *name;       /* "" for default (@) value */
    kira_reg_type_t  type;
    char            *str_val;    /* Used for KIRA_REG_SZ (unescaped) and KIRA_REG_RAW (verbatim rhs) */
    uint32_t         dword_val;  /* Used for KIRA_REG_DWORD */
} kira_reg_value_t;

/* Single registry section ([Section\\Key]) */
typedef struct {
    char             *path;      /* Logical single-backslash path, e.g. "Software\\Wine\\Direct3D" */
    int64_t           timestamp; /* Optional Wine Unix timestamp (0 if absent) */
    bool              has_timestamp;
    kira_reg_value_t *values;
    size_t            value_count;
    size_t            value_cap;
} kira_reg_section_t;

/* Registry document */
typedef struct {
    char               *header;  /* Defaults to "WINE REGISTRY Version 2" */
    char               *arch;    /* Optional Wine #arch directive (e.g. "win64"), NULL if absent */
    kira_reg_section_t *sections;
    size_t              section_count;
    size_t              section_cap;
} kira_reg_t;

/* Lifecycle */
/*
 * Contract: kira_reg_init / kira_reg_free
 *   requires:   reg != NULL (no-op if NULL).
 *   ensures:    initializes empty registry or frees all owned heap strings/sections and zeroes *reg.
 *   terminates: O(1) for init; bounded by section_count and value_count for free.
 *   effects:    mutates *reg; releases heap memory on free.
 */
void kira_reg_init(kira_reg_t *reg);
void kira_reg_free(kira_reg_t *reg);

/* Parsing */
/*
 * Contract: kira_reg_parse / kira_reg_parse_file
 *   requires:   reg != NULL; input != NULL when len > 0 (or path != NULL && path[0] != '\0').
 *   ensures:    rejects embedded NUL bytes, checks timestamp/DWORD overflows, opens files with
 *               O_NOFOLLOW | O_NONBLOCK, maps large streams via mmap + kira_huge_advise_region,
 *               and populates *reg or cleans up on error.
 *   terminates: bounded by input len or regular file size (< SIZE_MAX).
 *   effects:    mutates *reg and optional *err (parse_file reads filesystem / maps fd).
 */
int kira_reg_parse(kira_reg_t *reg, const char *input, size_t len, kira_reg_error_t *err);
int kira_reg_parse_file(kira_reg_t *reg, const char *path, kira_reg_error_t *err);

/* Querying & Editing
 * Note: For default (@) values, pass "" or "@" as `name`.
 * Section paths may be passed with single backslashes (e.g. "Software\\Wine\\Direct3D" in C).
 */
/*
 * Contract: kira_reg_get_* / kira_reg_set_* / kira_reg_delete_* / kira_reg_has_section / count
 *   requires:   reg != NULL && section != NULL (plus non-NULL out pointers on getters).
 *   ensures:    performs case-insensitive section/value lookup or mutation with no dangling pointers.
 *   terminates: linear scan of sections and values.
 *   effects:    mutates *reg on set/delete; writes *out_* on get success only.
 */
int kira_reg_get_str(const kira_reg_t *reg, const char *section, const char *name,
                     const char **out_val);
int kira_reg_set_str(kira_reg_t *reg, const char *section, const char *name,
                     const char *val);

int kira_reg_get_dword(const kira_reg_t *reg, const char *section, const char *name,
                       uint32_t *out_val);
int kira_reg_set_dword(kira_reg_t *reg, const char *section, const char *name,
                       uint32_t val);

int kira_reg_get_type(const kira_reg_t *reg, const char *section, const char *name,
                      kira_reg_type_t *out_type);

int kira_reg_delete_value(kira_reg_t *reg, const char *section, const char *name);
int kira_reg_delete_section(kira_reg_t *reg, const char *section);

bool   kira_reg_has_section(const kira_reg_t *reg, const char *section);
size_t kira_reg_section_count(const kira_reg_t *reg);
size_t kira_reg_value_count(const kira_reg_t *reg, const char *section);

/* Serialization
 * `kira_reg_serialize` allocates a NUL-terminated buffer in `*out_buf` (caller must `free()`).
 */
/*
 * Contract: kira_reg_serialize / kira_reg_write_file / kira_reg_strerror
 *   requires:   reg != NULL && out_buf != NULL (or path != NULL && path[0] != '\0' for write_file).
 *   ensures:    serializes with overflow-checked buffer growth; write_file uses O_EXCL | O_NOFOLLOW
 *               temp file + fsync + atomic rename and refuses pre-existing symlinks.
 *   terminates: bounded by section/value counts and 16 temp-file attempts.
 *   effects:    allocates *out_buf or writes filesystem.
 */
int kira_reg_serialize(const kira_reg_t *reg, char **out_buf, size_t *out_len);
int kira_reg_write_file(const kira_reg_t *reg, const char *path);

/* Error description */
const char *kira_reg_strerror(int code);

/* Transacted offset-only Sealed KV Hive (2 MiB HugePage-advisable arena; 0 B static .bss) */
#define KIRA_HIVE_ARENA_BYTES (2u * 1024u * 1024u)
#define KIRA_HIVE_MAX_CELLS   64u

typedef struct {
    uint64_t epoch;
    uint32_t used_bytes;
    uint32_t crc32c;
} kira_hive_super_t;

typedef struct {
    uint32_t offset;
    uint32_t len;
    uint32_t serial;
    uint32_t key_hash;
} kira_hive_cell_t;

typedef struct {
    kira_hive_super_t super[2];
    kira_hive_cell_t  cells[KIRA_HIVE_MAX_CELLS];
    uint8_t           arena[KIRA_HIVE_ARENA_BYTES];
    uint32_t          cell_count;
    uint32_t          active_super;
} kira_hive_kv_t;

/*
 * Contract: kira_hive_crc32c / kira_hive_init / kira_hive_write_cell / kira_hive_read_serial / selftest
 *   requires:   non-NULL hive/data/out_buf pointers; key_hash != 0; val_len <= KIRA_HIVE_ARENA_BYTES.
 *   ensures:    fail-closed CRC32C superblock verification, bounds-checked arena reads/writes.
 *   terminates: O(cell_count + used_bytes).
 *   effects:    mutates *hive or *out_buf and *out_len.
 */
uint32_t kira_hive_crc32c(const void *data, size_t len);
void kira_hive_init(kira_hive_kv_t *hive);
int kira_hive_write_cell(kira_hive_kv_t *hive, uint32_t key_hash, const void *val, uint32_t val_len);
int kira_hive_read_serial(const kira_hive_kv_t *hive, uint32_t key_hash, void *out_buf, uint32_t cap, uint32_t *out_len);
int kira_sealed_hive_selftest(void);

/* =========================================================================
 * Layer-3 HugePage Bin Cache Hive (kira_hive_v2_t)
 *   - ~96 B handle managing unbounded 2 MiB MADV_HUGEPAGE bins via kira_huge_alloc
 *   - Per-bin bin_crc32c + directory dir_crc32c integrity headers
 *   - Slicing-by-8 / __SSE4_2__ Castagnoli CRC32C
 *   - Iterative kira_hive_verify() (zero recursion)
 *   - O(1) dual FNV-1a / XXH32 open-addressing hash index
 * ========================================================================= */
#define KIRA_HIVE_V2_MAGIC          0x4B49524856320001ULL
#define KIRA_HIVE_BIN_MAGIC         0x4E42484Bu
#define KIRA_HIVE_CELL_MAGIC        0x4C43484Bu
#define KIRA_HIVE_V2_BIN_BYTES      (2u * 1024u * 1024u)
#define KIRA_HIVE_V2_INIT_INDEX_CAP 4096u

typedef struct {
    uint32_t magic;       /* KIRA_HIVE_BIN_MAGIC */
    uint32_t bin_id;
    uint32_t capacity;    /* total mapped bytes in bin (>= 2 MiB) */
    uint32_t used_bytes;  /* bytes used including this header */
    uint32_t cell_count;
    uint32_t bin_crc32c;  /* CRC32C over bin header (excluding bin_crc32c) + payload */
    uint64_t epoch;
} kira_hive_bin_hdr_t;

typedef struct {
    uint32_t magic;       /* KIRA_HIVE_CELL_MAGIC */
    uint32_t key_hash;    /* FNV-1a 32-bit hash (non-zero) */
    uint32_t xxh32_hash;  /* XXH32 32-bit hash */
    uint32_t key_len;     /* Exact key length in bytes */
    uint32_t val_len;
    uint32_t serial;      /* even = committed, odd = write in progress */
    uint32_t cell_crc32c; /* CRC32C over key_hash, xxh32_hash, key_len, val_len, key, val */
    uint32_t reserved;    /* 0 (8-byte alignment padding) */
} kira_hive_cell_v2_t;

typedef struct {
    uint32_t key_hash;    /* FNV-1a 32-bit (0 = empty) */
    uint32_t xxh32_hash;  /* XXH32 32-bit */
    uint32_t key_len;     /* Exact key length in bytes */
    uint32_t bin_id;
    uint32_t cell_offset; /* byte offset of kira_hive_cell_v2_t in bin */
    uint32_t val_len;
    uint32_t serial;
} kira_hive_idx_slot_t;

typedef struct {
    void    *ptr;
    size_t   mapped_len;
    uint32_t capacity;
    uint32_t used_bytes;
    uint32_t cell_count;
    uint32_t bin_crc32c;
    bool     hugepage_hint;
} kira_hive_bin_t;

typedef struct {
    uint64_t         magic;
    uint64_t         epoch;
    void            *dir_ptr;
    size_t           dir_mapped_len;
    kira_hive_bin_t *bins;
    uint32_t         bin_count;
    uint32_t         bin_cap;
    uint32_t         cell_count;
    uint32_t         index_cap;
    uint32_t         index_mask;
    uint32_t         index_used;
    uint32_t         dir_crc32c;
    uint32_t         flags;
    uint64_t         total_payload_bytes;
    uint64_t         total_allocated_bytes;
    size_t           bins_mapped_len;
    bool             dir_hugepage_hint;
    bool             bins_hugepage_hint;
} kira_hive_v2_t;

/*
 * Contract: kira_hive_fnv1a_32 / kira_hive_xxh32 / kira_hive_v2_* / kira_hive_verify
 *   requires:   hive != NULL; key/val non-NULL when length > 0; out_len != NULL for get.
 *   ensures:    fail-closed dir/bin/cell CRC32C checks, O(1) dual-hash lookup with exact
 *               key-byte verification (no hash-collision aliasing), iterative verify.
 *   terminates: O(1) expected for put/get; bounded by bin_count + cell_count + index_cap for verify.
 *   effects:    allocates/unmaps 2 MiB HugePage mappings and mutates *hive.
 */
uint32_t kira_hive_fnv1a_32(const void *data, size_t len);
uint32_t kira_hive_xxh32(const void *data, size_t len, uint32_t seed);
int kira_hive_v2_init(kira_hive_v2_t *hive);
void kira_hive_v2_free(kira_hive_v2_t *hive);
int kira_hive_v2_put(kira_hive_v2_t *hive, const void *key, size_t key_len,
                     const void *val, uint32_t val_len);
int kira_hive_v2_get(const kira_hive_v2_t *hive, const void *key, size_t key_len,
                     void *out_buf, uint32_t cap, uint32_t *out_len);
int kira_hive_verify(const kira_hive_v2_t *hive);
int kira_hive_v2_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_REG_H */
