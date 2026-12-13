#ifndef KIRA_DYLD_CACHE_H
#define KIRA_DYLD_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-DyldCache — Clean-Room dyld Shared Cache Header & Image Index Validator
 * Pure C11, zero heap, zero static mutable state, bounded offset validation.
 */

#define KIRA_DYLD_MAGIC_LEN           16u
#define KIRA_DYLD_MAX_MAPPINGS        16u
#define KIRA_DYLD_MAX_IMAGES          4096u
#define KIRA_DYLD_MIN_HEADER_SIZE     64u
#define KIRA_DYLD_MAX_SUBCACHES       64u
#define KIRA_DYLD_SUBCACHE_SUFFIX_LEN 32u
#define KIRA_DYLD_UUID_LEN            16u

/* Parse flags for kira_dyld_parse_header_ex() and kira_dyld_parse_slide_mappings() */
#define KIRA_DYLD_PARSE_DEFAULT       0u
#define KIRA_DYLD_PARSE_STRICT_WX     (1u << 0)

typedef enum {
    KIRA_DYLD_OK = 0,
    KIRA_DYLD_ERR_ARG = -1,
    KIRA_DYLD_ERR_TRUNCATED = -2,
    KIRA_DYLD_ERR_MAGIC = -3,
    KIRA_DYLD_ERR_BOUNDS = -4,
    KIRA_DYLD_ERR_LIMIT = -5,
    KIRA_DYLD_ERR_OVERLAP = -6,
    KIRA_DYLD_ERR_WX_VIOLATION = -7,
    KIRA_DYLD_ERR_SUFFIX = -8,
    KIRA_DYLD_ERR_NOT_FOUND = -9
} kira_dyld_rc_t;

typedef enum {
    KIRA_DYLD_ARCH_UNKNOWN = 0,
    KIRA_DYLD_ARCH_X86_64  = 1,
    KIRA_DYLD_ARCH_X86_64H = 2,
    KIRA_DYLD_ARCH_ARM64   = 3,
    KIRA_DYLD_ARCH_ARM64E  = 4
} kira_dyld_arch_t;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint64_t file_offset;
    uint32_t max_prot;
    uint32_t init_prot;
} kira_dyld_mapping_t;

typedef struct {
    char             magic[KIRA_DYLD_MAGIC_LEN + 1u];
    kira_dyld_arch_t arch;
    uint32_t         mapping_offset;
    uint32_t         mapping_count;
    uint32_t         images_offset;
    uint32_t         images_count;
    uint64_t         dyld_base_address;
    bool             has_wx_violation;
    bool             has_uuid;
    uint8_t          uuid[KIRA_DYLD_UUID_LEN];
    uint32_t         mapping_with_slide_offset;
    uint32_t         mapping_with_slide_count;
} kira_dyld_header_t;

typedef struct {
    uint8_t  uuid[KIRA_DYLD_UUID_LEN];
    uint64_t vm_offset;
    char     file_suffix[KIRA_DYLD_SUBCACHE_SUFFIX_LEN];
    bool     has_explicit_suffix;
} kira_dyld_subcache_entry_t;

typedef struct {
    uint32_t                   count;
    bool                       is_v2;
    bool                       has_symbols_subcache;
    uint8_t                    symbol_file_uuid[KIRA_DYLD_UUID_LEN];
    kira_dyld_subcache_entry_t entries[KIRA_DYLD_MAX_SUBCACHES];
} kira_dyld_subcache_table_t;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint64_t file_offset;
    uint64_t slide_info_off;
    uint64_t slide_info_size;
    uint64_t flags;
    uint32_t max_prot;
    uint32_t init_prot;
} kira_dyld_slide_mapping_t;

/* Parse and validate a dyld_v1 shared cache header and mapping table from memory. */
int kira_dyld_parse_header(const uint8_t *buf, size_t len,
                           kira_dyld_header_t *out_hdr,
                           kira_dyld_mapping_t *out_maps,
                           size_t max_maps);

/* Extended header parser supporting parse flags (e.g. KIRA_DYLD_PARSE_STRICT_WX). */
int kira_dyld_parse_header_ex(const uint8_t *buf, size_t len, uint32_t flags,
                              kira_dyld_header_t *out_hdr,
                              kira_dyld_mapping_t *out_maps,
                              size_t max_maps);

/* Validate a subcache file suffix (leading dot, safe characters, no ".."). */
int kira_dyld_validate_subcache_suffix(const char *suffix, size_t max_len);

/* Parse v1 (24B) or v2 (56B) subcache table from a validated dyld shared cache buffer. */
int kira_dyld_parse_subcaches(const uint8_t *buf, size_t len,
                              const kira_dyld_header_t *hdr,
                              kira_dyld_subcache_table_t *out_table);

/* Parse 56-byte mapping-with-slide entries with overflow, overlap, and W^X checks. */
int kira_dyld_parse_slide_mappings(const uint8_t *buf, size_t len,
                                   const kira_dyld_header_t *hdr,
                                   uint32_t flags,
                                   kira_dyld_slide_mapping_t *out_maps,
                                   size_t max_maps,
                                   uint32_t *out_count);

/* Resolve a VM address to primary (-1) or subcache index and relative VM offset. */
int kira_dyld_resolve_subcache_vm(const kira_dyld_header_t *hdr,
                                  const kira_dyld_subcache_table_t *table,
                                  uint64_t vm_addr,
                                  int32_t *out_subcache_idx,
                                  uint64_t *out_rel_vm_offset);

/* Look up an image path in a validated dyld_v1 buffer; writes vm_addr if found. */
int kira_dyld_find_image(const uint8_t *buf, size_t len,
                         const kira_dyld_header_t *hdr,
                         const char *target_path,
                         uint64_t *out_vm_addr);

/* Return human-readable arch string. */
const char *kira_dyld_arch_name(kira_dyld_arch_t arch);

/* Built-in selftest (0 on pass). */
int kira_dyld_cache_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DYLD_CACHE_H */
