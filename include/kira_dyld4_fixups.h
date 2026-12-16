#ifndef KIRA_DYLD4_FIXUPS_H
#define KIRA_DYLD4_FIXUPS_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-Dyld4Fixups — Clean-Room macOS/iOS Mach-O dyld4 Chained Fixups,
 * FairPlay Fail-Closed Gate, Bundle Confinement, and Entitlement Verifier.
 *
 * Pure ISO C11, 0 B static .bss (caller-owned structs only), zero libm.
 * Supports 2 MiB MADV_HUGEPAGE arenas via kira_huge_alloc for large fixup
 * and import tables without any 4 MiB cap.
 * Strictly uses kira_dyld4_* / KIRA_DYLD4_* prefix to avoid collisions with
 * kira_dyld_cache.h and kira_macho.h.
 */

/* Return codes */
#define KIRA_DYLD4_OK                  0
#define KIRA_DYLD4_ERR_ARG            -1
#define KIRA_DYLD4_ERR_TRUNCATED      -2
#define KIRA_DYLD4_ERR_VERSION        -3
#define KIRA_DYLD4_ERR_FORMAT         -4
#define KIRA_DYLD4_ERR_BOUNDS         -5
#define KIRA_DYLD4_ERR_OVERFLOW       -6
#define KIRA_DYLD4_ERR_ORDINAL        -7
#define KIRA_DYLD4_ERR_CHAIN_CYCLE    -8
#define KIRA_DYLD4_ERR_NOFOLLOW       -9
#define KIRA_DYLD4_ERR_PATH_ESCAPE   -10
#define KIRA_DYLD4_ERR_ENTITLEMENT   -11
#define KIRA_DYLD4_ERR_MAGIC         -12

#ifdef EACCES
#define KIRA_DYLD4_ERR_ENCRYPTED     (-EACCES)
#else
#define KIRA_DYLD4_ERR_ENCRYPTED     (-13)
#endif

#define KIRA_DYLD4_ERR_POLICY        -14
#define KIRA_DYLD4_ERR_CLOSURE       -15
#define KIRA_DYLD4_ERR_UNRESOLVED    -16
#define KIRA_DYLD4_ERR_TRUST_DOMAIN  -17
#define KIRA_DYLD4_ERR_PAC_DIVERSITY -18
#define KIRA_DYLD4_ERR_NOMEM         -19

/* dyld4 chained fixups header constants */
#define KIRA_DYLD4_FIXUPS_HDR_SIZE        28U
#define KIRA_DYLD4_FIXUPS_VERSION_0        0U
#define KIRA_DYLD4_SYMBOLS_UNCOMPRESSED    0U
#define KIRA_DYLD4_MAX_IMPORTS       1048576U
#define KIRA_DYLD4_MAX_CHAIN_STEPS   1048576U

/* dyld4 starts-in-segment, prebuilt closure & rpath policy constants */
#define KIRA_DYLD4_PTR_START_NONE        0xFFFFU
#define KIRA_DYLD4_PTR_START_MULTI       0x8000U
#define KIRA_DYLD4_PTR_START_LAST        0x8000U
#define KIRA_DYLD4_MAX_SEGMENTS          64U
#define KIRA_DYLD4_PAGE_WINDOW_SIZE      256U
#define KIRA_DYLD4_MAX_SEG_PAGES         65535U
#define KIRA_DYLD4_MAX_MULTI_PER_PAGE    64U
#define KIRA_DYLD4_PREBUILT_VERSION      1U
#define KIRA_DYLD4_MAX_PREBUILT_DEPS     32U
#define KIRA_DYLD4_MAX_PERMITTED_PREFIX  4U

/* Bounded ULEB128 and dyld4 exports trie constants */
#define KIRA_DYLD4_ULEB128_MAX_BYTES     10U
#define KIRA_DYLD4_MAX_TRIE_DEPTH        256U
#define KIRA_DYLD4_MAX_EXPORTS           1048576U
#define KIRA_DYLD4_MAX_EXPORT_NAME       256U

#define KIRA_DYLD4_EXPORT_KIND_MASK         0x03ULL
#define KIRA_DYLD4_EXPORT_KIND_REGULAR      0x00ULL
#define KIRA_DYLD4_EXPORT_KIND_THREAD_LOCAL 0x01ULL
#define KIRA_DYLD4_EXPORT_KIND_ABSOLUTE     0x02ULL
#define KIRA_DYLD4_EXPORT_WEAK_DEFINITION   0x04ULL
#define KIRA_DYLD4_EXPORT_REEXPORT          0x08ULL
#define KIRA_DYLD4_EXPORT_STUB_AND_RESOLVER 0x10ULL
#define KIRA_DYLD4_EXPORT_VALID_FLAGS_MASK  0x1FULL

/* ARM64E PAC key bitmask for diversity validation */
#define KIRA_DYLD4_PAC_KEY_IA            (1U << 0)
#define KIRA_DYLD4_PAC_KEY_IB            (1U << 1)
#define KIRA_DYLD4_PAC_KEY_DA            (1U << 2)
#define KIRA_DYLD4_PAC_KEY_DB            (1U << 3)
#define KIRA_DYLD4_PAC_KEYS_ALL          0x0FU

/* Closure & DynLoad-Isolation policy bitmask */
#define KIRA_DYLD4_POLICY_HAS_CACHE        (1U << 0)
#define KIRA_DYLD4_POLICY_INSERT_LIBS      (1U << 1)
#define KIRA_DYLD4_POLICY_ENV_PATHS        (1U << 2)
#define KIRA_DYLD4_POLICY_IMAGE_SUFFIX     (1U << 3)
#define KIRA_DYLD4_POLICY_INTERPOSE        (1U << 4)
#define KIRA_DYLD4_POLICY_HARDENED_RUNTIME (1U << 5)

/* dyld4 import table formats (matching Apple DYLD_CHAINED_IMPORT*) */
#define KIRA_DYLD4_CHAINED_IMPORT          1U
#define KIRA_DYLD4_CHAINED_IMPORT_ADDEND   2U
#define KIRA_DYLD4_CHAINED_IMPORT_ADDEND64 3U

/* Mach-O FairPlay encryption load command constants */
#define KIRA_DYLD4_MACHO_MAGIC_64          0xFEEDFACFU
#define KIRA_DYLD4_MACHO_HEADER64_SIZE     32U
#define KIRA_DYLD4_MACHO_MAX_LOAD_CMDS   4096U
#define KIRA_DYLD4_LC_ENCRYPTION_INFO      0x00000021U
#define KIRA_DYLD4_LC_ENCRYPTION_INFO_64   0x0000002CU
#define KIRA_DYLD4_LC_ENC_INFO_SIZE        20U
#define KIRA_DYLD4_LC_ENC_INFO_64_SIZE     24U

/* Bundle confinement and entitlement limits */
#define KIRA_DYLD4_MAX_PATH              1024U
#define KIRA_DYLD4_MAX_ENTITLEMENTS_SIZE 65536U

/* Portable O_NOFOLLOW bit matching host ABI even under strict -std=c11 */
#ifdef O_NOFOLLOW
#define KIRA_DYLD4_O_NOFOLLOW ((uint32_t)O_NOFOLLOW)
#elif defined(__APPLE__)
#define KIRA_DYLD4_O_NOFOLLOW 0x00000100U
#elif defined(__aarch64__)
#define KIRA_DYLD4_O_NOFOLLOW 0x00010000U
#else
#define KIRA_DYLD4_O_NOFOLLOW 0x00020000U
#endif

/* Supported dyld4 chained pointer formats */
typedef enum {
    KIRA_DYLD4_PTR_ARM64E            = 1, /* DYLD_CHAINED_PTR_ARM64E            (stride = 8 bytes) */
    KIRA_DYLD4_PTR_64                = 2, /* DYLD_CHAINED_PTR_64                (stride = 4 bytes) */
    KIRA_DYLD4_PTR_64_OFFSET         = 6, /* DYLD_CHAINED_PTR_64_OFFSET         (stride = 4 bytes) */
    KIRA_DYLD4_PTR_ARM64E_USERLAND   = 9, /* DYLD_CHAINED_PTR_ARM64E_USERLAND   (stride = 8 bytes) */
    KIRA_DYLD4_PTR_ARM64E_USERLAND24 = 12 /* DYLD_CHAINED_PTR_ARM64E_USERLAND24 (stride = 8 bytes) */
} kira_dyld4_ptr_format_t;

/* Entitlement verification mode */
typedef enum {
    KIRA_DYLD4_MODE_RELEASE = 0,
    KIRA_DYLD4_MODE_DEBUG   = 1
} kira_dyld4_build_mode_t;

/* Parsed dyld_chained_fixups_header (28 bytes on disk, little-endian) */
typedef struct {
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
} kira_dyld4_fixups_hdr_t;

/* Decoded 64-bit chained fixup pointer */
typedef struct {
    bool     is_bind;
    bool     is_auth;
    bool     has_next;
    uint32_t next_raw;
    size_t   next_offset;
    uint32_t ordinal;
    int64_t  addend;
    uint64_t target;
    uint8_t  high8;
    uint16_t diversity;
    uint8_t  key;
    bool     addr_div;
} kira_dyld4_decoded_ptr_t;

/* FairPlay LC_ENCRYPTION_INFO(_64) inspection output */
typedef struct {
    bool     found;
    uint32_t cmd;
    uint32_t cryptoff;
    uint32_t cryptsize;
    uint32_t cryptid;
} kira_dyld4_fairplay_info_t;

/* Parsed dyld_chained_starts_in_segment */
typedef struct {
    uint32_t size;
    uint16_t page_size;
    uint16_t pointer_format;
    uint64_t segment_offset;
    uint32_t max_valid_pointer;
    uint16_t page_count;
    size_t   page_starts_offset; /* Byte offset of page_start[0] inside fixups_buf */
} kira_dyld4_seg_starts_t;

/* Decoded dyld_chained_import* entry */
typedef struct {
    int32_t  lib_ordinal;
    bool     weak_import;
    uint32_t name_offset;
    int64_t  addend;
} kira_dyld4_import_t;

/* Materialized import table backed by 2 MiB MADV_HUGEPAGE arena when large */
typedef struct {
    kira_huge_buf_t      arena;
    kira_dyld4_import_t *entries;
    uint32_t             count;
    bool                 uses_hugepage;
} kira_dyld4_import_table_t;

/* Post-fixup RO_CONST segment seal (SipHash-2-4 128-bit) */
typedef struct {
    uint64_t segment_offset;
    uint64_t segment_size;
    uint64_t digest_lo;
    uint64_t digest_hi;
    uint32_t fixups_applied;
    uint32_t auth_slots_verified;
    bool     sealed;
} kira_dyld4_ro_const_seal_t;

/* arm64e PAC tuple digest: (key, addr_div, diversity, slot_va, target_va) */
typedef struct {
    uint8_t  key;
    bool     addr_div;
    uint16_t diversity;
    uint64_t slot_va;
    uint64_t target_va;
    uint64_t digest_lo;
    uint64_t digest_hi;
} kira_dyld4_pac_tuple_t;

/* Mapped Mach-O segment descriptor for multi-segment fixup application */
typedef struct {
    uint8_t *seg_mem;
    size_t   seg_len;
    uint64_t seg_vmaddr;
    uint64_t seg_fileoff;
    bool     is_ro_const;
} kira_dyld4_mapped_segment_t;

/* Aggregated report from mapped Mach-O segment fixup application */
typedef struct {
    uint32_t seg_count;
    uint32_t segments_patched;
    uint32_t fixups_applied;
    uint32_t auth_slots_verified;
    uint32_t ro_const_sealed_count;
    bool     import_arena_hugepage;
} kira_dyld4_fixup_report_t;

/* Prebuilt closure loader record authenticated by SipHash-2-4 128-bit MAC */
typedef struct {
    uint32_t version;
    uint8_t  image_uuid[16];
    uint8_t  cache_uuid[16];
    uint8_t  boot_nonce[16];
    uint32_t trust_domain_id;
    uint32_t dep_count;
    uint32_t dep_cache_indices[KIRA_DYLD4_MAX_PREBUILT_DEPS];
    uint32_t fixups_applied;
    uint32_t auth_slots_verified;
    bool     ro_const_sealed;
    uint64_t digest_lo;
    uint64_t digest_hi;
} kira_dyld4_prebuilt_loader_t;

/* DynLoad-Isolation @rpath resolution policy */
typedef struct {
    uint32_t policy_flags;
    uint32_t trust_domain_id;
    uint32_t permitted_count;
    const char *permitted_prefixes[KIRA_DYLD4_MAX_PERMITTED_PREFIX];
} kira_dyld4_rpath_policy_t;

/* Decoded dyld4 exports trie symbol metadata */
typedef struct {
    uint64_t flags;
    uint64_t address;
    uint64_t resolver_offset;
    uint64_t reexport_ordinal;
    bool     is_reexport;
    bool     is_weak;
    bool     has_resolver;
    char     import_name[KIRA_DYLD4_MAX_EXPORT_NAME];
} kira_dyld4_export_info_t;

/* Materialized exports trie entry */
typedef struct {
    uint32_t                 node_offset;
    kira_dyld4_export_info_t info;
    char                     symbol_name[KIRA_DYLD4_MAX_EXPORT_NAME];
} kira_dyld4_export_entry_t;

/* Materialized exports table backed by 2 MiB MADV_HUGEPAGE arena when large */
typedef struct {
    kira_huge_buf_t            arena;
    kira_dyld4_export_entry_t *entries;
    uint32_t                   count;
    bool                       uses_hugepage;
} kira_dyld4_export_table_t;

/* Caller-provided symbol resolution callback for chained binds */
typedef int (*kira_dyld4_resolve_sym_fn)(void *ctx,
                                         int32_t lib_ordinal,
                                         const char *sym_name,
                                         bool weak_import,
                                         uint64_t *out_addr);

/*
 * Contract: kira_dyld4_import_entry_size
 *   requires:   none.
 *   ensures:    returns 4, 8, or 16 for valid formats, else 0.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
size_t kira_dyld4_import_entry_size(uint32_t imports_format);

/*
 * Contract: kira_dyld4_parse_fixups_header
 *   requires:   buf != NULL, out_hdr != NULL.
 *   ensures:    validates version == 0, imports_format in {1..3}, symbols_format == 0, and non-overlapping bounds.
 *   terminates: O(1)
 *   effects:    writes *out_hdr (zeroed on error).
 */
int kira_dyld4_parse_fixups_header(const uint8_t *buf, size_t len,
                                   kira_dyld4_fixups_hdr_t *out_hdr);

/*
 * Contract: kira_dyld4_decode_ptr64
 *   requires:   out_ptr != NULL.
 *   ensures:    decodes chained pointer, checks reserved bits == 0, ordinal < max_imports, and forward next bounds.
 *   terminates: O(1)
 *   effects:    writes *out_ptr.
 */
int kira_dyld4_decode_ptr64(uint64_t raw_ptr,
                            kira_dyld4_ptr_format_t fmt,
                            size_t cur_offset,
                            size_t region_size,
                            uint32_t max_imports,
                            kira_dyld4_decoded_ptr_t *out_ptr);

/*
 * Contract: kira_dyld4_validate_pac_diversity
 *   requires:   dec != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff auth pointer satisfies allowed_keys_mask and diversity policy.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_dyld4_validate_pac_diversity(const kira_dyld4_decoded_ptr_t *dec,
                                      uint8_t allowed_keys_mask,
                                      bool require_addr_div,
                                      bool reject_zero_diversity);

/*
 * Contract: kira_dyld4_validate_chain
 *   requires:   region != NULL.
 *   ensures:    validates chained pointer list with strict forward progression and max_steps cap.
 *   terminates: bounded by min(max_steps, region_size / 8).
 *   effects:    writes *out_count (if non-NULL).
 */
int kira_dyld4_validate_chain(const uint8_t *region,
                              size_t region_size,
                              size_t start_offset,
                              kira_dyld4_ptr_format_t fmt,
                              uint32_t max_imports,
                              uint32_t max_steps,
                              uint32_t *out_count);

/*
 * Contract: kira_dyld4_parse_starts_in_image
 *   requires:   fixups_buf != NULL, hdr != NULL, out_seg_count != NULL.
 *   ensures:    validates seg_count <= KIRA_DYLD4_MAX_SEGMENTS and per-segment offset table bounds.
 *   terminates: O(seg_count)
 *   effects:    writes *out_seg_count.
 */
int kira_dyld4_parse_starts_in_image(const uint8_t *fixups_buf, size_t fixups_len,
                                     const kira_dyld4_fixups_hdr_t *hdr,
                                     uint32_t *out_seg_count);

/*
 * Contract: kira_dyld4_parse_starts_in_segment
 *   requires:   fixups_buf != NULL, hdr != NULL, out_seg != NULL.
 *   ensures:    validates segment starts header, page_size, pointer_format, and page_starts bounds.
 *   terminates: O(seg_count)
 *   effects:    writes *out_seg.
 */
int kira_dyld4_parse_starts_in_segment(const uint8_t *fixups_buf, size_t fixups_len,
                                       const kira_dyld4_fixups_hdr_t *hdr,
                                       uint32_t seg_index,
                                       kira_dyld4_seg_starts_t *out_seg);

/*
 * Contract: kira_dyld4_read_import
 *   requires:   fixups_buf != NULL, hdr != NULL, out_imp != NULL.
 *   ensures:    decodes import entry ordinal and copies NUL-terminated symbol name within fixups_len.
 *   terminates: O(sym_len) bounded by fixups_len.
 *   effects:    writes *out_imp and out_name (if non-NULL).
 */
int kira_dyld4_read_import(const uint8_t *fixups_buf, size_t fixups_len,
                           const kira_dyld4_fixups_hdr_t *hdr,
                           uint32_t ordinal,
                           kira_dyld4_import_t *out_imp,
                           char *out_name, size_t out_name_sz);

/*
 * Contract: kira_dyld4_import_table_build
 *   requires:   fixups_buf != NULL, hdr != NULL, out_table != NULL.
 *   ensures:    allocates hugepage-capable arena and validates all imports_count entries & symbol NULs.
 *   terminates: O(imports_count)
 *   effects:    allocates out_table->arena; writes *out_table.
 */
int kira_dyld4_import_table_build(const uint8_t *fixups_buf, size_t fixups_len,
                                  const kira_dyld4_fixups_hdr_t *hdr,
                                  kira_dyld4_import_table_t *out_table);
/*
 * Contract: kira_dyld4_import_table_free
 *   requires:   none (NULL-safe).
 *   ensures:    frees out_table->arena and zeroes *table.
 *   terminates: O(1)
 *   effects:    unmaps/frees table->arena.
 */
void kira_dyld4_import_table_free(kira_dyld4_import_table_t *table);

/*
 * Contract: kira_dyld4_arena_alloc_fixups
 *   requires:   byte_len > 0, out_arena != NULL.
 *   ensures:    allocates zeroed arena (2 MiB MADV_HUGEPAGE when >= KIRA_HUGEPAGE_SIZE).
 *   terminates: O(1)
 *   effects:    allocates *out_arena.
 */
int kira_dyld4_arena_alloc_fixups(size_t byte_len, kira_huge_buf_t *out_arena);
/*
 * Contract: kira_dyld4_arena_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases *arena.
 *   terminates: O(1)
 *   effects:    unmaps/frees *arena.
 */
void kira_dyld4_arena_free(kira_huge_buf_t *arena);

/*
 * Contract: kira_dyld4_apply_real_fixup_slot
 *   requires:   seg_mem != NULL, fixups_buf != NULL, hdr != NULL, seg_starts != NULL.
 *   ensures:    decodes, validates bounds/overflow, resolves bind/rebase, and patches seg_mem[slot_offset].
 *   terminates: O(1) + resolver callback.
 *   effects:    patches 8 bytes in seg_mem; writes *out_dec and *out_written_val (if non-NULL).
 */
int kira_dyld4_apply_real_fixup_slot(uint8_t *seg_mem, size_t seg_len,
                                     size_t slot_offset,
                                     uint64_t image_base_vmaddr,
                                     uint64_t image_size,
                                     uint64_t slide,
                                     const uint8_t *fixups_buf, size_t fixups_len,
                                     const kira_dyld4_fixups_hdr_t *hdr,
                                     const kira_dyld4_seg_starts_t *seg_starts,
                                     kira_dyld4_resolve_sym_fn resolver,
                                     void *resolver_ctx,
                                     const uint8_t *boot_nonce,
                                     kira_dyld4_decoded_ptr_t *out_dec,
                                     uint64_t *out_written_val);

/*
 * Contract: kira_dyld4_apply_segment_fixups
 *   requires:   seg_mem != NULL, fixups_buf != NULL, hdr != NULL, seg_starts != NULL.
 *   ensures:    applies all chained fixups across seg_starts->page_count pages.
 *   terminates: bounded by seg_len / 8.
 *   effects:    patches seg_mem; writes *out_applied and *out_auth_slots (if non-NULL).
 */
int kira_dyld4_apply_segment_fixups(uint8_t *seg_mem, size_t seg_len,
                                    uint64_t image_base_vmaddr, uint64_t slide,
                                    const uint8_t *fixups_buf, size_t fixups_len,
                                    const kira_dyld4_fixups_hdr_t *hdr,
                                    const kira_dyld4_seg_starts_t *seg_starts,
                                    kira_dyld4_resolve_sym_fn resolver,
                                    void *resolver_ctx,
                                    uint32_t *out_applied,
                                    uint32_t *out_auth_slots);

/*
 * Contract: kira_dyld4_apply_mapped_segments
 *   requires:   segments != NULL, fixups_buf != NULL, out_report != NULL.
 *   ensures:    applies fixups across all segments and optionally seals RO_CONST segments.
 *   terminates: bounded by seg_count and total fixup slots.
 *   effects:    patches segments, writes *out_seals and *out_report.
 */
int kira_dyld4_apply_mapped_segments(kira_dyld4_mapped_segment_t *segments,
                                     uint32_t seg_count,
                                     uint64_t image_base_vmaddr,
                                     uint64_t image_size,
                                     uint64_t slide,
                                     const uint8_t *fixups_buf,
                                     size_t fixups_len,
                                     kira_dyld4_resolve_sym_fn resolver,
                                     void *resolver_ctx,
                                     const uint8_t *boot_nonce,
                                     kira_dyld4_ro_const_seal_t *out_seals,
                                     uint32_t max_seals,
                                     kira_dyld4_fixup_report_t *out_report);

/*
 * Contract: kira_dyld4_prebuilt_build
 *   requires:   image_uuid, cache_uuid, boot_nonce, and out_loader != NULL.
 *   ensures:    builds SipHash-2-4 MAC-authenticated prebuilt closure record in *out_loader.
 *   terminates: O(dep_count) bounded by KIRA_DYLD4_MAX_PREBUILT_DEPS.
 *   effects:    writes *out_loader.
 */
int kira_dyld4_prebuilt_build(const uint8_t image_uuid[16],
                              const uint8_t cache_uuid[16],
                              const uint8_t boot_nonce[16],
                              uint32_t trust_domain_id,
                              uint32_t policy_flags,
                              const uint32_t *dep_indices, uint32_t dep_count,
                              uint32_t fixups_applied, uint32_t auth_slots,
                              bool ro_const_sealed,
                              kira_dyld4_prebuilt_loader_t *out_loader);

/*
 * Contract: kira_dyld4_prebuilt_validate
 *   requires:   loader, image_uuid, cache_uuid, and boot_nonce != NULL.
 *   ensures:    verifies magic, version, UUIDs, policy, and SipHash-2-4 MAC in constant time.
 *   terminates: O(dep_count)
 *   effects:    none (pure)
 */
int kira_dyld4_prebuilt_validate(const kira_dyld4_prebuilt_loader_t *loader,
                                 const uint8_t image_uuid[16],
                                 const uint8_t cache_uuid[16],
                                 const uint8_t boot_nonce[16],
                                 uint32_t trust_domain_id,
                                 uint32_t policy_flags);

/*
 * Contract: kira_dyld4_resolve_rpath
 *   requires:   dylib_install_name != NULL, policy != NULL, out_path != NULL, out_path_sz > 0.
 *   ensures:    resolves dylib path without '..' traversal, enforcing hardened runtime & prefix policy.
 *   terminates: O(rpath_count * KIRA_DYLD4_MAX_PATH)
 *   effects:    writes out_path.
 */
int kira_dyld4_resolve_rpath(const char *dylib_install_name,
                             const char *loader_dir,
                             const char *exec_dir,
                             const char (*rpaths)[256], uint32_t rpath_count,
                             const kira_dyld4_rpath_policy_t *policy,
                             uint32_t candidate_trust_domain,
                             char *out_path, size_t out_path_sz);

/*
 * Contract: kira_dyld4_check_fairplay_failclosed
 *   requires:   macho_buf != NULL when macho_len > 0.
 *   ensures:    returns KIRA_DYLD4_OK iff all load commands are in-bounds and cryptid == 0.
 *   terminates: O(ncmds) bounded by KIRA_DYLD4_MACHO_MAX_LOAD_CMDS.
 *   effects:    writes *out_info (if non-NULL).
 */
int kira_dyld4_check_fairplay_failclosed(const uint8_t *macho_buf,
                                         size_t macho_len,
                                         kira_dyld4_fairplay_info_t *out_info);

/*
 * Contract: kira_dyld4_verify_bundle_confinement
 *   requires:   bundle_root != NULL, rel_path != NULL.
 *   ensures:    enforces O_NOFOLLOW, .app/.ipa anchor, and rejects traversal/backslash/drive escapes.
 *   terminates: O(KIRA_DYLD4_MAX_PATH)
 *   effects:    none (pure)
 */
int kira_dyld4_verify_bundle_confinement(const char *bundle_root,
                                         const char *rel_path,
                                         uint32_t open_flags);

/*
 * Contract: kira_dyld4_verify_entitlements
 *   requires:   entitlements_xml != NULL when entitlements_len > 0.
 *   ensures:    rejects embedded NULs, DOCTYPE/ENTITY, skip-library-validation, and release get-task-allow.
 *   terminates: O(entitlements_len)
 *   effects:    none (pure)
 */
int kira_dyld4_verify_entitlements(const char *entitlements_xml,
                                   size_t entitlements_len,
                                   kira_dyld4_build_mode_t mode);

/*
 * Contract: kira_dyld4_validate_fixup_bounds
 *   requires:   seg_starts != NULL, dec != NULL.
 *   ensures:    validates page alignment (4K/16K), slide+image bounds, and resolved target.
 *   terminates: O(1)
 *   effects:    writes *out_resolved_target (if non-NULL).
 */
int kira_dyld4_validate_fixup_bounds(const kira_dyld4_seg_starts_t *seg_starts,
                                     const kira_dyld4_decoded_ptr_t *dec,
                                     kira_dyld4_ptr_format_t fmt, uint64_t image_base_vmaddr,
                                     uint64_t image_size, uint64_t slide,
                                     uint32_t max_imports, uint64_t *out_resolved_target);
/*
 * Contract: kira_dyld4_fixups_bounds_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff fixup bounds validation checks pass.
 *   terminates: O(1)
 *   effects:    none (stack-only)
 */
int kira_dyld4_fixups_bounds_selftest(void);

/*
 * Contract: kira_dyld4_apply_segment_fixups_window
 *   requires:   seg_mem != NULL, fixups_buf != NULL, hdr != NULL, seg_starts != NULL.
 *   ensures:    applies fixups for page window [win_start_page, win_start_page + win_page_count).
 *   terminates: bounded by win_page_count and seg_len / 8.
 *   effects:    patches seg_mem; updates *io_applied and *io_auth_slots (if non-NULL).
 */
int kira_dyld4_apply_segment_fixups_window(uint8_t *seg_mem, size_t seg_len,
                                           uint64_t image_base_vmaddr, uint64_t slide,
                                           const uint8_t *fixups_buf, size_t fixups_len,
                                           const kira_dyld4_fixups_hdr_t *hdr,
                                           const kira_dyld4_seg_starts_t *seg_starts,
                                           uint32_t win_start_page,
                                           uint32_t win_page_count,
                                           kira_dyld4_resolve_sym_fn resolver,
                                           void *resolver_ctx,
                                           uint32_t *io_applied,
                                           uint32_t *io_auth_slots);

/*
 * Contract: kira_dyld4_seal_ro_const
 *   requires:   seg_mem != NULL, boot_nonce != NULL, out_seal != NULL.
 *   ensures:    computes SipHash-2-4 MAC seal over immutable RO_CONST segment.
 *   terminates: O(seg_len)
 *   effects:    writes *out_seal.
 */
int kira_dyld4_seal_ro_const(const uint8_t *seg_mem, size_t seg_len,
                             uint64_t segment_offset,
                             const uint8_t boot_nonce[16],
                             uint32_t fixups_applied,
                             uint32_t auth_slots_verified,
                             kira_dyld4_ro_const_seal_t *out_seal);

/*
 * Contract: kira_dyld4_verify_ro_const_seal
 *   requires:   seg_mem != NULL, boot_nonce != NULL, seal != NULL.
 *   ensures:    verifies RO_CONST segment integrity in constant time.
 *   terminates: O(seg_len)
 *   effects:    none (pure)
 */
int kira_dyld4_verify_ro_const_seal(const uint8_t *seg_mem, size_t seg_len,
                                    const uint8_t boot_nonce[16],
                                    const kira_dyld4_ro_const_seal_t *seal);

/*
 * Contract: kira_dyld4_pac_tuple_digest
 *   requires:   boot_nonce != NULL, dec != NULL, out_tuple != NULL.
 *   ensures:    computes keyed PAC tuple digest binding key, diversity, slot_va, and target.
 *   terminates: O(1)
 *   effects:    writes *out_tuple.
 */
int kira_dyld4_pac_tuple_digest(const uint8_t boot_nonce[16],
                                const kira_dyld4_decoded_ptr_t *dec,
                                uint64_t slot_va,
                                uint64_t resolved_target_va,
                                kira_dyld4_pac_tuple_t *out_tuple);
/*
 * Contract: kira_dyld4_pac_tuple_verify
 *   requires:   boot_nonce != NULL, tuple != NULL.
 *   ensures:    verifies PAC tuple digest in constant time.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_dyld4_pac_tuple_verify(const uint8_t boot_nonce[16],
                                const kira_dyld4_pac_tuple_t *tuple);

/*
 * Contract: kira_dyld4_read_uleb128
 *   requires:   buf != NULL when len > 0, io_off != NULL, out_val != NULL.
 *   ensures:    decodes <= 10-byte ULEB128 without 64-bit shift overflow and advances *io_off.
 *   terminates: O(1) bounded by KIRA_DYLD4_ULEB128_MAX_BYTES.
 *   effects:    writes *out_val and *io_off.
 */
int kira_dyld4_read_uleb128(const uint8_t *buf, size_t len,
                            size_t *io_off, uint64_t *out_val);

/*
 * Contract: kira_dyld4_exports_trie_lookup
 *   requires:   trie != NULL, trie_len > 0, symbol_name != NULL, out_info != NULL.
 *   ensures:    walks exports trie iteratively with cycle detection and bounded ULEB128 decoding.
 *   terminates: bounded by KIRA_DYLD4_MAX_TRIE_DEPTH and trie_len.
 *   effects:    writes *out_info.
 */
int kira_dyld4_exports_trie_lookup(const uint8_t *trie, size_t trie_len,
                                   const char *symbol_name,
                                   kira_dyld4_export_info_t *out_info);

/*
 * Contract: kira_dyld4_exports_trie_resolve_addr
 *   requires:   trie != NULL, trie_len > 0, symbol_name != NULL, out_addr != NULL.
 *   ensures:    resolves non-reexport symbol address with image bounds and overflow checks.
 *   terminates: bounded by KIRA_DYLD4_MAX_TRIE_DEPTH and trie_len.
 *   effects:    writes *out_addr and optional *out_info.
 */
int kira_dyld4_exports_trie_resolve_addr(const uint8_t *trie, size_t trie_len,
                                         const char *symbol_name,
                                         uint64_t image_base_vmaddr,
                                         uint64_t image_size,
                                         uint64_t slide,
                                         kira_dyld4_export_info_t *out_info,
                                         uint64_t *out_addr);

/*
 * Contract: kira_dyld4_exports_trie_table_build
 *   requires:   trie != NULL, trie_len > 0, out_table != NULL.
 *   ensures:    validates and materializes all exported symbols into a 2 MiB MADV_HUGEPAGE-capable arena.
 *   terminates: bounded by trie_len and min(max_exports, KIRA_DYLD4_MAX_EXPORTS).
 *   effects:    allocates out_table->arena and writes *out_table.
 */
int kira_dyld4_exports_trie_table_build(const uint8_t *trie, size_t trie_len,
                                        uint32_t max_exports,
                                        kira_dyld4_export_table_t *out_table);

/*
 * Contract: kira_dyld4_exports_trie_table_free
 *   requires:   none (NULL-safe).
 *   ensures:    frees export table arena and zeroes *table.
 *   terminates: O(1)
 *   effects:    releases table->arena.
 */
void kira_dyld4_exports_trie_table_free(kira_dyld4_export_table_t *table);

/*
 * Contract: kira_dyld4_fixups_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all dyld4 header, pointer, rpath, FairPlay, and fixup tests pass.
 *   terminates: O(1)
 *   effects:    allocates/frees temporary test arenas.
 */
int kira_dyld4_fixups_selftest(void);

/*
 * Contract: kira_dyld4_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff chunked window, RO_CONST seal, and PAC tuple tests pass.
 *   terminates: O(1)
 *   effects:    allocates/frees temporary test arenas.
 */
int kira_dyld4_layer3_selftest(void);

/* Compile-time stack-safety guards: ensure no public struct approaches 64 KiB */
_Static_assert(sizeof(kira_dyld4_fixups_hdr_t) < 65536U, "kira_dyld4_fixups_hdr_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_decoded_ptr_t) < 65536U, "kira_dyld4_decoded_ptr_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_fairplay_info_t) < 65536U, "kira_dyld4_fairplay_info_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_seg_starts_t) < 65536U, "kira_dyld4_seg_starts_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_import_t) < 65536U, "kira_dyld4_import_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_import_table_t) < 65536U, "kira_dyld4_import_table_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_ro_const_seal_t) < 65536U, "kira_dyld4_ro_const_seal_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_pac_tuple_t) < 65536U, "kira_dyld4_pac_tuple_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_mapped_segment_t) < 65536U, "kira_dyld4_mapped_segment_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_fixup_report_t) < 65536U, "kira_dyld4_fixup_report_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_prebuilt_loader_t) < 65536U, "kira_dyld4_prebuilt_loader_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_rpath_policy_t) < 65536U, "kira_dyld4_rpath_policy_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_export_info_t) < 65536U, "kira_dyld4_export_info_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_export_entry_t) < 65536U, "kira_dyld4_export_entry_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_export_table_t) < 65536U, "kira_dyld4_export_table_t >= 64 KiB");

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DYLD4_FIXUPS_H */
