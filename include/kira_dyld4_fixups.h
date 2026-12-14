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

/* Caller-provided symbol resolution callback for chained binds */
typedef int (*kira_dyld4_resolve_sym_fn)(void *ctx,
                                         int32_t lib_ordinal,
                                         const char *sym_name,
                                         bool weak_import,
                                         uint64_t *out_addr);

/* Return byte size of one import entry (4, 8, or 16), or 0 if invalid format. */
size_t kira_dyld4_import_entry_size(uint32_t imports_format);

/*
 * Parse and bounds-check a dyld4 chained fixups header from buf[0..len).
 * Enforces fixups_version == 0, valid imports_format (1..3), symbols_format == 0,
 * and overflow-checked bounds for starts_offset, imports_offset, and symbols_offset.
 */
int kira_dyld4_parse_fixups_header(const uint8_t *buf, size_t len,
                                   kira_dyld4_fixups_hdr_t *out_hdr);

/*
 * Decode a single 64-bit chained fixup pointer in DYLD_CHAINED_PTR_64,
 * DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_ARM64E,
 * DYLD_CHAINED_PTR_ARM64E_USERLAND, or DYLD_CHAINED_PTR_ARM64E_USERLAND24 format.
 * Validates reserved bits, optional ordinal upper bound (when max_imports > 0),
 * and strict forward next-delta bounds within [cur_offset, region_size).
 */
int kira_dyld4_decode_ptr64(uint64_t raw_ptr,
                            kira_dyld4_ptr_format_t fmt,
                            size_t cur_offset,
                            size_t region_size,
                            uint32_t max_imports,
                            kira_dyld4_decoded_ptr_t *out_ptr);

/*
 * Validate ARM64E PAC diversity policy on an authenticated decoded pointer.
 * Checks key membership in allowed_keys_mask, optional addr_div requirement,
 * and optional rejection of zero diversity when !addr_div.
 */
int kira_dyld4_validate_pac_diversity(const kira_dyld4_decoded_ptr_t *dec,
                                      uint8_t allowed_keys_mask,
                                      bool require_addr_div,
                                      bool reject_zero_diversity);

/*
 * Walk and validate a full chained pointer list starting at start_offset within
 * region[0..region_size), enforcing strict forward progression and max_steps.
 * Writes decoded node count to out_count if non-NULL.
 */
int kira_dyld4_validate_chain(const uint8_t *region,
                              size_t region_size,
                              size_t start_offset,
                              kira_dyld4_ptr_format_t fmt,
                              uint32_t max_imports,
                              uint32_t max_steps,
                              uint32_t *out_count);

/*
 * Parse dyld_chained_starts_in_image and validate seg_count and offset table bounds.
 */
int kira_dyld4_parse_starts_in_image(const uint8_t *fixups_buf, size_t fixups_len,
                                     const kira_dyld4_fixups_hdr_t *hdr,
                                     uint32_t *out_seg_count);

/*
 * Parse dyld_chained_starts_in_segment for seg_index.
 * When seg_info_offset[seg_index] == 0 (segment has no fixups), out_seg is zeroed
 * and KIRA_DYLD4_OK is returned.
 */
int kira_dyld4_parse_starts_in_segment(const uint8_t *fixups_buf, size_t fixups_len,
                                       const kira_dyld4_fixups_hdr_t *hdr,
                                       uint32_t seg_index,
                                       kira_dyld4_seg_starts_t *out_seg);

/*
 * Decode one import entry by ordinal and extract its NUL-terminated symbol name.
 */
int kira_dyld4_read_import(const uint8_t *fixups_buf, size_t fixups_len,
                           const kira_dyld4_fixups_hdr_t *hdr,
                           uint32_t ordinal,
                           kira_dyld4_import_t *out_imp,
                           char *out_name, size_t out_name_sz);

/*
 * Materialize an import table into a 2 MiB MADV_HUGEPAGE-capable arena via
 * kira_huge_alloc (without any 4 MiB cap) and validate all symbol offsets.
 */
int kira_dyld4_import_table_build(const uint8_t *fixups_buf, size_t fixups_len,
                                  const kira_dyld4_fixups_hdr_t *hdr,
                                  kira_dyld4_import_table_t *out_table);
void kira_dyld4_import_table_free(kira_dyld4_import_table_t *table);

/*
 * Allocate and release a fixup/segment arena backed by 2 MiB MADV_HUGEPAGE
 * when byte_len >= KIRA_HUGEPAGE_SIZE (with clean fallback below 2 MiB).
 */
int kira_dyld4_arena_alloc_fixups(size_t byte_len, kira_huge_buf_t *out_arena);
void kira_dyld4_arena_free(kira_huge_buf_t *arena);

/*
 * Apply a single real fixup slot at slot_offset in seg_mem[0..seg_len),
 * enforcing target/slide bounds, overflow checks, and optional PAC tuple digest.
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
 * Apply all chained fixups (NONE, single, and MULTI overflow chains) for one
 * mapped segment buffer seg_mem[0..seg_len).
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
 * Apply chained fixups across all mapped Mach-O segments in a loaded image,
 * using a 2 MiB MADV_HUGEPAGE import table when large and optionally sealing
 * immutable RO_CONST segments.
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
 * Build a SipHash-2-4 128-bit MAC authenticated prebuilt closure loader record.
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
 * Validate a prebuilt closure loader record in constant time.
 */
int kira_dyld4_prebuilt_validate(const kira_dyld4_prebuilt_loader_t *loader,
                                 const uint8_t image_uuid[16],
                                 const uint8_t cache_uuid[16],
                                 const uint8_t boot_nonce[16],
                                 uint32_t trust_domain_id,
                                 uint32_t policy_flags);

/*
 * Resolve @loader_path/, @executable_path/, or @rpath/ under DynLoad-Isolation
 * policy constraints.
 */
int kira_dyld4_resolve_rpath(const char *dylib_install_name,
                             const char *loader_dir,
                             const char *exec_dir,
                             const char (*rpaths)[256], uint32_t rpath_count,
                             const kira_dyld4_rpath_policy_t *policy,
                             uint32_t candidate_trust_domain,
                             char *out_path, size_t out_path_sz);

/*
 * Inspect a Mach-O 64-bit binary for LC_ENCRYPTION_INFO_64 (and 32-bit
 * LC_ENCRYPTION_INFO). Returns 0 ONLY when cryptid == 0 (unencrypted) across
 * all encryption load commands; returns KIRA_DYLD4_ERR_ENCRYPTED (-EACCES)
 * fail-closed whenever cryptid != 0, or a negative error code on malformed input.
 */
int kira_dyld4_check_fairplay_failclosed(const uint8_t *macho_buf,
                                         size_t macho_len,
                                         kira_dyld4_fairplay_info_t *out_info);

/*
 * Verify .app/.ipa bundle path confinement: requires KIRA_DYLD4_O_NOFOLLOW in
 * open_flags, validates bundle_root has a .app or .ipa bundle anchor without
 * traversal, and rejects absolute paths, drive prefixes, backslashes, or '..'
 * components in rel_path.
 */
int kira_dyld4_verify_bundle_confinement(const char *bundle_root,
                                         const char *rel_path,
                                         uint32_t open_flags);

/*
 * Fail-closed entitlement XML gate: rejects embedded NUL bytes, rejects
 * com.apple.private.skip-library-validation in all modes, and rejects
 * get-task-allow in KIRA_DYLD4_MODE_RELEASE.
 */
int kira_dyld4_verify_entitlements(const char *entitlements_xml,
                                   size_t entitlements_len,
                                   kira_dyld4_build_mode_t mode);

/* Validate dyld4 page alignment (4096/16384), slide+image bounds, and target invariants. */
int kira_dyld4_validate_fixup_bounds(const kira_dyld4_seg_starts_t *seg_starts,
                                     const kira_dyld4_decoded_ptr_t *dec,
                                     kira_dyld4_ptr_format_t fmt, uint64_t image_base_vmaddr,
                                     uint64_t image_size, uint64_t slide,
                                     uint32_t max_imports, uint64_t *out_resolved_target);
int kira_dyld4_fixups_bounds_selftest(void);

/* Apply chained fixups for one chunked page window [win_start_page, win_start_page + win_page_count). */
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

/* Compute and seal an immutable RO_CONST segment digest after fixups complete. */
int kira_dyld4_seal_ro_const(const uint8_t *seg_mem, size_t seg_len,
                             uint64_t segment_offset,
                             const uint8_t boot_nonce[16],
                             uint32_t fixups_applied,
                             uint32_t auth_slots_verified,
                             kira_dyld4_ro_const_seal_t *out_seal);

/* Constant-time verification of a sealed RO_CONST segment. */
int kira_dyld4_verify_ro_const_seal(const uint8_t *seg_mem, size_t seg_len,
                                    const uint8_t boot_nonce[16],
                                    const kira_dyld4_ro_const_seal_t *seal);

/* Compute and verify arm64e PAC tuple digest. */
int kira_dyld4_pac_tuple_digest(const uint8_t boot_nonce[16],
                                const kira_dyld4_decoded_ptr_t *dec,
                                uint64_t slot_va,
                                uint64_t resolved_target_va,
                                kira_dyld4_pac_tuple_t *out_tuple);
int kira_dyld4_pac_tuple_verify(const uint8_t boot_nonce[16],
                                const kira_dyld4_pac_tuple_t *tuple);

/* Built-in selftest suites; return 0 on PASS. */
int kira_dyld4_fixups_selftest(void);
int kira_dyld4_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DYLD4_FIXUPS_H */
