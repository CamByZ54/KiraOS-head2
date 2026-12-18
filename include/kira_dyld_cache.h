#ifndef KIRA_DYLD_CACHE_H
#define KIRA_DYLD_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-DyldCache — Clean-Room dyld Shared Cache Header & Image Index Validator
 * Pure ISO C11, zero static mutable state (0 B .bss), bounded offset validation,
 * and 2 MiB MADV_HUGEPAGE arena support for unbounded mapping/image/subcache tables.
 */

#define KIRA_DYLD_MAGIC_LEN           16u
#define KIRA_DYLD_MAX_MAPPINGS        16u
#define KIRA_DYLD_MAX_IMAGES          4096u
#define KIRA_DYLD_MIN_HEADER_SIZE     64u
#define KIRA_DYLD_MAX_SUBCACHES       64u
#define KIRA_DYLD_SUBCACHE_SUFFIX_LEN 32u
#define KIRA_DYLD_UUID_LEN            16u

/* Parse flags for kira_dyld_parse_header_ex(), kira_dyld_parse_slide_mappings(), and kira_dyld_build_index() */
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
    uint64_t vm_addr;
    uint64_t mod_time;
    uint64_t inode;
    uint32_t path_offset;
    uint32_t path_len;
} kira_dyld_image_entry_t;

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
    uint32_t                    count;
    bool                        is_v2;
    bool                        has_symbols_subcache;
    uint8_t                     symbol_file_uuid[KIRA_DYLD_UUID_LEN];
    kira_dyld_subcache_entry_t *entries;
    kira_huge_buf_t             arena;
} kira_dyld_subcache_arena_t;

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

typedef struct {
    uint32_t version;
    uint32_t page_size;
    uint32_t page_starts_offset;
    uint32_t page_starts_count;
    uint32_t page_extras_offset;
    uint32_t page_extras_count;
    uint64_t delta_mask;
    uint64_t value_add;
} kira_dyld_slide_info_t;

typedef struct {
    kira_dyld_header_t         hdr;
    kira_dyld_mapping_t       *mappings;
    uint32_t                   mapping_count;
    kira_huge_buf_t            mappings_arena;
    kira_dyld_image_entry_t   *images;
    uint32_t                   image_count;
    kira_huge_buf_t            images_arena;
    kira_dyld_slide_mapping_t *slide_mappings;
    uint32_t                   slide_mapping_count;
    kira_huge_buf_t            slide_arena;
    kira_dyld_subcache_arena_t subcaches;
} kira_dyld_cache_index_t;

/* Stack-frame safety guards: no public struct may reach 64 KiB. */
#if !defined(__cplusplus)
_Static_assert(sizeof(kira_dyld_mapping_t) == 32u, "kira_dyld_mapping_t must be 32B");
_Static_assert(sizeof(kira_dyld_header_t) < 65536u, "kira_dyld_header_t must be < 64 KiB");
_Static_assert(sizeof(kira_dyld_image_entry_t) == 32u, "kira_dyld_image_entry_t must be 32B");
_Static_assert(sizeof(kira_dyld_subcache_entry_t) < 65536u, "kira_dyld_subcache_entry_t must be < 64 KiB");
_Static_assert(sizeof(kira_dyld_subcache_table_t) < 65536u, "kira_dyld_subcache_table_t must be < 64 KiB");
_Static_assert(sizeof(kira_dyld_subcache_arena_t) < 65536u, "kira_dyld_subcache_arena_t must be < 64 KiB");
_Static_assert(sizeof(kira_dyld_slide_mapping_t) == 56u, "kira_dyld_slide_mapping_t must be 56B");
_Static_assert(sizeof(kira_dyld_slide_info_t) == 40u, "kira_dyld_slide_info_t must be 40B");
_Static_assert(sizeof(kira_dyld_cache_index_t) < 65536u, "kira_dyld_cache_index_t must be < 64 KiB");
#endif

/*
 * Parse and validate a dyld_v1 shared cache header and mapping table from memory.
 * requires:   buf != NULL, out_hdr != NULL, (out_maps != NULL || max_maps == 0).
 * ensures:    on KIRA_DYLD_OK, out_hdr and up to max_maps entries are populated;
 *             on error, out_hdr is zeroed.
 * terminates: O(mapping_count * log(mapping_count)) bounded by buf length.
 * effects:    writes out_hdr, writes up to max_maps of out_maps, temporary arena alloc/free.
 */
int kira_dyld_parse_header(const uint8_t *buf, size_t len,
                           kira_dyld_header_t *out_hdr,
                           kira_dyld_mapping_t *out_maps,
                           size_t max_maps);

/*
 * Extended header parser supporting parse flags (e.g. KIRA_DYLD_PARSE_STRICT_WX).
 * requires:   buf != NULL, out_hdr != NULL, (out_maps != NULL || max_maps == 0).
 * ensures:    on KIRA_DYLD_OK, validates magic, bounds, overlaps, and optional strict W^X;
 *             on error, out_hdr is zeroed.
 * terminates: O(mapping_count * log(mapping_count)) bounded by buf length.
 * effects:    writes out_hdr, writes up to max_maps of out_maps, temporary arena alloc/free.
 */
int kira_dyld_parse_header_ex(const uint8_t *buf, size_t len, uint32_t flags,
                              kira_dyld_header_t *out_hdr,
                              kira_dyld_mapping_t *out_maps,
                              size_t max_maps);

/*
 * Translate a cache file offset to its mapped VM address with overflow-safe bounds checks.
 * requires:   maps != NULL, map_count > 0, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr holds the mapped VM address for file_offset;
 *             returns KIRA_DYLD_ERR_NOT_FOUND if unmapped; on error, *out_vm_addr is 0.
 * terminates: O(map_count).
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_offset_to_vmaddr(const kira_dyld_mapping_t *maps, uint32_t map_count,
                               uint64_t file_offset, uint64_t *out_vm_addr);

/*
 * Translate a contiguous cache file range [file_offset, file_offset + range_size) to its VM address.
 * requires:   maps != NULL, map_count > 0, range_size > 0, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, the entire range lies within a single mapping and *out_vm_addr is set;
 *             on error, *out_vm_addr is 0.
 * terminates: O(map_count).
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_translate_range_to_vmaddr(const kira_dyld_mapping_t *maps, uint32_t map_count,
                                        uint64_t file_offset, uint64_t range_size,
                                        uint64_t *out_vm_addr);

/*
 * Translate a mapped VM address to its cache file offset with overflow-safe bounds checks.
 * requires:   maps != NULL, map_count > 0, out_file_offset != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_file_offset holds the file offset for vm_addr;
 *             returns KIRA_DYLD_ERR_NOT_FOUND if unmapped; on error, *out_file_offset is 0.
 * terminates: O(map_count).
 * effects:    writes *out_file_offset.
 */
int kira_dyld_vmaddr_to_offset(const kira_dyld_mapping_t *maps, uint32_t map_count,
                               uint64_t vm_addr, uint64_t *out_file_offset);

/*
 * Validate a subcache file suffix (leading dot, safe characters, no "..").
 * requires:   suffix != NULL, max_len > 0.
 * ensures:    returns KIRA_DYLD_OK iff suffix is NUL-terminated within bound, starts with '.',
 *             has length >= 2, contains only [A-Za-z0-9._-], and has no "..".
 * terminates: O(min(max_len, KIRA_DYLD_SUBCACHE_SUFFIX_LEN)).
 * effects:    none (read-only).
 */
int kira_dyld_validate_subcache_suffix(const char *suffix, size_t max_len);

/*
 * Parse v1 (24B) or v2 (56B) subcache table from a validated dyld shared cache buffer.
 * requires:   buf != NULL, hdr != NULL, out_table != NULL.
 * ensures:    on KIRA_DYLD_OK, out_table->count <= KIRA_DYLD_MAX_SUBCACHES with strictly
 *             increasing non-zero vm_offset values and overflow-safe (dyld_base_address + vm_offset);
 *             on error, out_table is zeroed.
 * terminates: O(count) bounded by KIRA_DYLD_MAX_SUBCACHES.
 * effects:    writes out_table.
 */
int kira_dyld_parse_subcaches(const uint8_t *buf, size_t len,
                              const kira_dyld_header_t *hdr,
                              kira_dyld_subcache_table_t *out_table);

/*
 * Parse unbounded v1 (24B) or v2 (56B) subcache table into a 2 MiB HugePage-capable arena.
 * requires:   buf != NULL, hdr != NULL, out_arena != NULL.
 * ensures:    on KIRA_DYLD_OK, out_arena->entries holds out_arena->count validated entries
 *             with strictly increasing non-zero vm_offset values and overflow-safe
 *             (dyld_base_address + vm_offset); on error, out_arena is zeroed.
 * terminates: O(count) bounded by buf length.
 * effects:    writes out_arena, allocates out_arena->arena via kira_huge_alloc when count > 0.
 */
int kira_dyld_parse_subcaches_arena(const uint8_t *buf, size_t len,
                                    const kira_dyld_header_t *hdr,
                                    kira_dyld_subcache_arena_t *out_arena);

/*
 * Release an arena-backed subcache table allocated by kira_dyld_parse_subcaches_arena().
 * requires:   none (NULL-safe).
 * ensures:    arena memory is freed and out_arena is zeroed.
 * terminates: O(1).
 * effects:    frees out_arena->arena and zeroes out_arena.
 */
void kira_dyld_free_subcaches_arena(kira_dyld_subcache_arena_t *out_arena);

/*
 * Parse 56-byte mapping-with-slide entries with overflow, overlap, and W^X checks.
 * requires:   buf != NULL, hdr != NULL, out_count != NULL, (out_maps != NULL || max_maps == 0).
 * ensures:    on KIRA_DYLD_OK, *out_count equals validated slide mapping count and up to max_maps
 *             entries are copied to out_maps; on error, *out_count is 0.
 * terminates: O(mapping_with_slide_count * log(mapping_with_slide_count)) bounded by buf length.
 * effects:    writes *out_count, writes up to max_maps of out_maps, temporary arena alloc/free.
 */
int kira_dyld_parse_slide_mappings(const uint8_t *buf, size_t len,
                                   const kira_dyld_header_t *hdr,
                                   uint32_t flags,
                                   kira_dyld_slide_mapping_t *out_maps,
                                   size_t max_maps,
                                   uint32_t *out_count);

/*
 * Parse and validate a dyld_cache_slide_info (v1..v5) header from a slide mapping.
 * requires:   buf != NULL, smap != NULL, out_info != NULL.
 * ensures:    on KIRA_DYLD_OK, out_info holds validated version, page_size, and table bounds
 *             within [smap->slide_info_off, smap->slide_info_off + smap->slide_info_size);
 *             on error, out_info is zeroed.
 * terminates: O(1).
 * effects:    writes out_info.
 */
int kira_dyld_parse_slide_info(const uint8_t *buf, size_t len,
                               const kira_dyld_slide_mapping_t *smap,
                               kira_dyld_slide_info_t *out_info);

/*
 * Resolve a VM address to primary (-1) or subcache index and relative VM offset.
 * requires:   hdr != NULL, table != NULL, out_subcache_idx != NULL, out_rel_vm_offset != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_subcache_idx is -1 (primary) or [0, table->count - 1].
 * terminates: O(log(table->count)).
 * effects:    writes *out_subcache_idx and *out_rel_vm_offset.
 */
int kira_dyld_resolve_subcache_vm(const kira_dyld_header_t *hdr,
                                  const kira_dyld_subcache_table_t *table,
                                  uint64_t vm_addr,
                                  int32_t *out_subcache_idx,
                                  uint64_t *out_rel_vm_offset);

/*
 * Resolve a VM address against an unbounded arena-backed subcache table.
 * requires:   hdr != NULL, arena != NULL, out_subcache_idx != NULL, out_rel_vm_offset != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_subcache_idx is -1 (primary) or [0, arena->count - 1].
 * terminates: O(log(arena->count)).
 * effects:    writes *out_subcache_idx and *out_rel_vm_offset.
 */
int kira_dyld_resolve_subcache_vm_arena(const kira_dyld_header_t *hdr,
                                        const kira_dyld_subcache_arena_t *arena,
                                        uint64_t vm_addr,
                                        int32_t *out_subcache_idx,
                                        uint64_t *out_rel_vm_offset);

/*
 * Look up an image path in a validated dyld_v1 buffer; writes vm_addr if found.
 * requires:   buf != NULL, hdr != NULL, target_path != NULL, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr is the matched image VM address; returns
 *             KIRA_DYLD_ERR_NOT_FOUND if absent, or KIRA_DYLD_ERR_BOUNDS on corrupt paths.
 * terminates: O(images_count * path_len) bounded by buf length.
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_find_image(const uint8_t *buf, size_t len,
                         const kira_dyld_header_t *hdr,
                         const char *target_path,
                         uint64_t *out_vm_addr);

/*
 * Build a full 2 MiB MADV_HUGEPAGE arena-backed cache index (mappings, images, subcaches, slide mappings).
 * requires:   buf != NULL, out_index != NULL.
 * ensures:    on KIRA_DYLD_OK, out_index holds validated header, mappings, image index,
 *             subcaches, and slide mappings with no artificial 4 MiB cap; on error, out_index is zeroed.
 * terminates: O(mapping_count * log(mapping_count) + images_count * path_len + subcache_count + slide_count * log(slide_count)).
 * effects:    writes out_index and allocates HugePage-capable arenas via kira_huge_alloc.
 */
int kira_dyld_build_index(const uint8_t *buf, size_t len, uint32_t flags,
                          kira_dyld_cache_index_t *out_index);

/*
 * Release all arenas owned by a kira_dyld_cache_index_t.
 * requires:   none (NULL-safe).
 * ensures:    all arenas are freed and *index is zeroed.
 * terminates: O(1).
 * effects:    frees mappings_arena, images_arena, slide_arena, subcaches, and zeroes *index.
 */
void kira_dyld_free_index(kira_dyld_cache_index_t *index);

/*
 * Look up an image path using a pre-validated arena-backed cache index.
 * requires:   buf != NULL, index != NULL, target_path != NULL, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr holds the matched image VM address;
 *             returns KIRA_DYLD_ERR_NOT_FOUND if absent; on error, *out_vm_addr is 0.
 * terminates: O(image_count * path_len) bounded by index->image_count.
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_index_find_image(const uint8_t *buf, size_t len,
                               const kira_dyld_cache_index_t *index,
                               const char *target_path,
                               uint64_t *out_vm_addr);

/*
 * Translate a cache file offset to a VM address using an arena-backed cache index.
 * requires:   index != NULL, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr holds the mapped VM address; on error, *out_vm_addr is 0.
 * terminates: O(index->mapping_count).
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_index_offset_to_vmaddr(const kira_dyld_cache_index_t *index,
                                     uint64_t file_offset,
                                     uint64_t *out_vm_addr);

/*
 * Translate a VM address to a cache file offset using an arena-backed cache index.
 * requires:   index != NULL, out_file_offset != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_file_offset holds the file offset; on error, *out_file_offset is 0.
 * terminates: O(index->mapping_count).
 * effects:    writes *out_file_offset.
 */
int kira_dyld_index_vmaddr_to_offset(const kira_dyld_cache_index_t *index,
                                     uint64_t vm_addr,
                                     uint64_t *out_file_offset);

/*
 * Return human-readable arch string.
 * requires:   none.
 * ensures:    returns static string literal for arch.
 * terminates: O(1).
 * effects:    none (pure).
 */
const char *kira_dyld_arch_name(kira_dyld_arch_t arch);

/*
 * Built-in selftest (0 on pass).
 * requires:   none.
 * ensures:    returns 0 iff all parser, arena, translation, slide, and resolver checks pass.
 * terminates: bounded.
 * effects:    temporary stack and HugePage arena allocations, freed before return.
 */
int kira_dyld_cache_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DYLD_CACHE_H */
