#ifndef KIRA_IPA_H
#define KIRA_IPA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

/*
 * KiraOS Clean-Room iOS .ipa & Mach-O FairPlay/ABI Bridge
 * Pure ISO C11, zero external libraries beyond libc, 2 MiB hugepage arenas.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_IPA_OK                       0
#define KIRA_IPA_ERR_ARGS                -1
#define KIRA_IPA_ERR_TRUNCATED           -2
#define KIRA_IPA_ERR_BAD_ZIP             -3
#define KIRA_IPA_ERR_ZIP_SLIP            -4
#define KIRA_IPA_ERR_NO_PAYLOAD          -5
#define KIRA_IPA_ERR_NO_INFO_PLIST       -6
#define KIRA_IPA_ERR_NO_EXECUTABLE       -7
#define KIRA_IPA_ERR_MACHO_INVALID       -8
#define KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED  -9
#define KIRA_IPA_ERR_UNSUPPORTED_ARCH   -10
#define KIRA_IPA_ERR_COMPRESSED         -11
#define KIRA_IPA_ERR_NO_ENTITLEMENTS    -12
#define KIRA_IPA_ERR_UNSUPPORTED_IOS    -13
#define KIRA_IPA_ERR_ZIP_BOMB           -14
#define KIRA_IPA_ERR_INVALID_PLIST      -15
#define KIRA_IPA_ERR_OOM                -16
#define KIRA_IPA_ERR_BAD_CODESIG        -17
#define KIRA_IPA_IOS_VER(maj, min, pat) ((((uint32_t)(maj) & 0xFFFFU) << 16) | (((uint32_t)(min) & 0xFFU) << 8) | ((uint32_t)(pat) & 0xFFU))

/* ZIP signatures (little-endian) */
#define KIRA_IPA_ZIP_SIG_LFH       0x04034B50U
#define KIRA_IPA_ZIP_SIG_CDFH      0x02014B50U
#define KIRA_IPA_ZIP_SIG_EOCD      0x06054B50U

/* Mach-O magics */
#define KIRA_IPA_MACHO_MAGIC_32    0xFEEDFACEU
#define KIRA_IPA_MACHO_CIGAM_32    0xCEFAEDFEU
#define KIRA_IPA_MACHO_MAGIC_64    0xFEEDFACFU
#define KIRA_IPA_MACHO_CIGAM_64    0xCFFAEDFEU
#define KIRA_IPA_FAT_MAGIC_32      0xCAFEBABEU
#define KIRA_IPA_FAT_CIGAM_32      0xBEBAFECAU
#define KIRA_IPA_FAT_MAGIC_64      0xCAFEBABFU
#define KIRA_IPA_FAT_CIGAM_64      0xBFBAFECAU

/* Mach-O load commands */
#define KIRA_IPA_LC_CODE_SIGNATURE      0x0000001DU
#define KIRA_IPA_LC_ENCRYPTION_INFO     0x00000021U
#define KIRA_IPA_LC_ENCRYPTION_INFO_64  0x0000002CU
#define KIRA_IPA_LC_BUILD_VERSION       0x00000032U
#define KIRA_IPA_LC_DYLD_CHAINED_FIXUPS 0x80000034U

/* Mach-O build platform identifiers (LC_BUILD_VERSION.platform) */
#define KIRA_IPA_PLATFORM_MACOS         1U
#define KIRA_IPA_PLATFORM_IOS           2U
#define KIRA_IPA_PLATFORM_IOSSIMULATOR  7U

/* Apple CodeSignature SuperBlob / Slot constants (big-endian) */
#define KIRA_IPA_CSMAGIC_REQUIREMENTS          0xFADE0C01U
#define KIRA_IPA_CSMAGIC_CODEDIRECTORY         0xFADE0C02U
#define KIRA_IPA_CSMAGIC_EMBEDDED_SIGNATURE    0xFADE0CC0U
#define KIRA_IPA_CSMAGIC_EMBEDDED_ENTITLEMENTS 0xFADE7171U
#define KIRA_IPA_CSMAGIC_BLOBWRAPPER           0xFADE0B01U
#define KIRA_IPA_CSSLOT_CODEDIRECTORY          0x00000000U
#define KIRA_IPA_CSSLOT_ENTITLEMENTS           0x00000005U
#define KIRA_IPA_CSSLOT_SIGNATURESLOT          0x00010000U

/* Mach-O CPU types */
#define KIRA_IPA_CPU_TYPE_X86      0x00000007U
#define KIRA_IPA_CPU_TYPE_X86_64   0x01000007U
#define KIRA_IPA_CPU_TYPE_ARM      0x0000000CU
#define KIRA_IPA_CPU_TYPE_ARM64    0x0100000CU

/* Architecture bitflags */
#define KIRA_IPA_ARCH_NONE         0U
#define KIRA_IPA_ARCH_ARM64        (1U << 0)
#define KIRA_IPA_ARCH_X86_64       (1U << 1)
#define KIRA_IPA_ARCH_ARM32        (1U << 2)
#define KIRA_IPA_ARCH_X86_32       (1U << 3)

/* Limits */
#define KIRA_IPA_PATH_MAX             256U
#define KIRA_IPA_APP_NAME_MAX         128U
#define KIRA_IPA_MAX_CD_ENTRIES       65534U
#define KIRA_IPA_MAX_LOAD_CMDS        8192U
#define KIRA_IPA_MAX_FAT_ARCHS        16U
#define KIRA_IPA_EXTRACT_MAX_BYTES    (512U * 1024U * 1024U)
#define KIRA_IPA_MAX_DEFLATE_RATIO    1024U

typedef enum {
    KIRA_IPA_HOST_X86_64 = 0,
    KIRA_IPA_HOST_ARM64  = 1
} kira_ipa_host_arch_t;

typedef enum {
    KIRA_IPA_TRANS_NONE        = 0,
    KIRA_IPA_TRANS_NATIVE      = 1,
    KIRA_IPA_TRANS_FEX         = 2,
    KIRA_IPA_TRANS_QEMU_USER   = 3,
    KIRA_IPA_TRANS_UNSUPPORTED = 4
} kira_ipa_translator_t;

/*
 * Optional caller-provided Deflate (ZIP method 8) decompressor callback.
 * Must inflate comp_len bytes from comp_data into out_buf (capacity out_cap),
 * writing the exact decompressed byte count to *out_written.
 * Returns KIRA_IPA_OK (0) on success or a negative KIRA_IPA_ERR_* code.
 */
typedef int (*kira_ipa_inflate_fn)(const uint8_t *comp_data, size_t comp_len,
                                   uint8_t *out_buf, size_t out_cap,
                                   size_t *out_written, void *user_ctx);

typedef struct {
    bool     valid_zip;
    bool     has_info_plist;
    bool     has_executable;
    uint16_t entry_count;
    uint32_t cd_offset;
    uint32_t cd_size;

    char     app_name[KIRA_IPA_APP_NAME_MAX];
    char     info_plist_path[KIRA_IPA_PATH_MAX];
    uint32_t info_plist_lfh_offset;
    uint32_t info_plist_comp_size;
    uint32_t info_plist_uncomp_size;
    uint16_t info_plist_method;

    char     exec_path[KIRA_IPA_PATH_MAX];
    uint32_t exec_lfh_offset;
    uint32_t exec_comp_size;
    uint32_t exec_uncomp_size;
    uint16_t exec_method;

    /* Optional embedded.mobileprovision metadata (appended for ABI compatibility) */
    bool     has_mobileprovision;
    char     mobileprovision_path[KIRA_IPA_PATH_MAX];
    uint32_t mobileprovision_lfh_offset;
    uint32_t mobileprovision_comp_size;
    uint32_t mobileprovision_uncomp_size;
    uint16_t mobileprovision_method;
} kira_ipa_info_t;

typedef struct {
    bool     valid_macho;
    bool     is_fat;
    bool     has_encryption_info;
    bool     fairplay_encrypted;
    uint32_t cryptid;
    uint32_t cryptoff;
    uint32_t cryptsize;
    uint32_t arch_flags;
    uint32_t primary_arch;
    uint32_t slice_count;

    /* Extended inspection flags & metadata (appended for ABI compatibility) */
    bool     has_build_version;
    bool     has_chained_fixups;
    bool     has_code_signature;
    uint32_t build_platform;
    uint32_t build_minos;
    uint32_t build_sdk;
    uint32_t codesig_dataoff;
    uint32_t codesig_datasize;
    uint32_t chained_fixups_dataoff;
    uint32_t chained_fixups_datasize;
} kira_ipa_macho_info_t;

typedef struct {
    kira_ipa_host_arch_t  host_arch;
    uint32_t              guest_arch;
    kira_ipa_translator_t translator;
    bool                  needs_translation;
    bool                  needs_darwin_abi_shim;
    bool                  fail_closed;
    char                  interpreter[48];
    char                  reason[96];
} kira_ipa_translation_plan_t;

/*
 * Central Directory entry record stored inside a 2 MiB MADV_HUGEPAGE arena.
 */
typedef struct {
    uint32_t lfh_offset;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint32_t name_offset; /* Byte offset of entry name inside source IPA buffer */
    uint16_t name_len;
    uint16_t method;
    uint16_t gp_flags;
    bool     is_dir;
} kira_ipa_cd_entry_t;

typedef struct {
    kira_huge_buf_t      arena;
    kira_ipa_cd_entry_t *entries;
    uint32_t             count;
    uint32_t             capacity;
} kira_ipa_cd_index_t;

/*
 * Staged iOS .ipa bundle ready for execution preparation, backed by 2 MiB
 * MADV_HUGEPAGE arenas for Info.plist and the validated Mach-O executable.
 */
typedef struct {
    kira_ipa_info_t       ipa_info;
    kira_ipa_macho_info_t macho_info;
    kira_huge_buf_t       plist_arena;
    size_t                plist_len;
    kira_huge_buf_t       exec_arena;
    size_t                exec_len;
    char                  cf_bundle_executable[KIRA_IPA_APP_NAME_MAX];
    char                  cf_bundle_identifier[KIRA_IPA_APP_NAME_MAX];
} kira_ipa_staged_bundle_t;

typedef struct {
    bool     has_superblob;
    bool     has_code_directory;
    bool     has_entitlements;
    bool     has_cms_signature;
    uint32_t superblob_len;
    uint32_t blob_count;
    uint32_t cd_version;
    uint32_t cd_flags;
    uint32_t cd_hash_type;
    uint32_t cd_hash_size;
    uint32_t cd_code_limit;
    uint32_t entitlements_offset;
    uint32_t entitlements_len;
    char     signing_id[KIRA_IPA_APP_NAME_MAX];
} kira_ipa_codesig_info_t;

/*
 * Optional CodeSignature / entitlements verification hook.
 * Returns KIRA_IPA_OK (0) to allow execution or negative KIRA_IPA_ERR_* to reject.
 */
typedef int (*kira_ipa_codesig_verify_fn)(const uint8_t *macho_buf, size_t macho_len,
                                           const kira_ipa_codesig_info_t *cs_info,
                                           const uint8_t *entitlements_plist,
                                           size_t entitlements_len,
                                           void *user_ctx);

/*
 * Contract: kira_ipa_is_safe_entry
 *   requires:   name may be NULL or non-NUL-terminated of length len.
 *   ensures:    returns 1 iff name is a safe relative path (< KIRA_IPA_PATH_MAX) free of traversal.
 *   terminates: O(len) bounded by KIRA_IPA_PATH_MAX.
 *   effects:    none (pure)
 */
int kira_ipa_is_safe_entry(const uint8_t *name, size_t len);

/*
 * Contract: kira_ipa_scan_buffer
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    validates EOCD/CDFH/LFH, Zip-Slip, zip-bomb limits, and single Payload/<App>.app/.
 *   terminates: bounded by len_eocd_scan + KIRA_IPA_MAX_CD_ENTRIES.
 *   effects:    writes *out (zeroed on error).
 */
int kira_ipa_scan_buffer(const uint8_t *buf, size_t len, kira_ipa_info_t *out);

/*
 * Contract: kira_ipa_scan_buffer_indexed
 *   requires:   buf != NULL, out != NULL, cd_index != NULL.
 *   ensures:    scans .ipa ZIP buffer and populates *out and 2 MiB MADV_HUGEPAGE *cd_index.
 *   terminates: bounded by len_eocd_scan + KIRA_IPA_MAX_CD_ENTRIES.
 *   effects:    writes *out and allocates cd_index->arena.
 */
int kira_ipa_scan_buffer_indexed(const uint8_t *buf, size_t len,
                                 kira_ipa_info_t *out,
                                 kira_ipa_cd_index_t *cd_index);

/*
 * Contract: kira_ipa_find_cd_entry
 *   requires:   ipa_buf != NULL, cd_index != NULL, rel_path != NULL, out_entry != NULL.
 *   ensures:    sets *out_entry to matching non-directory CD entry or NULL if not found.
 *   terminates: O(cd_index->count)
 *   effects:    writes *out_entry.
 */
int kira_ipa_find_cd_entry(const uint8_t *ipa_buf, size_t ipa_len,
                           const kira_ipa_cd_index_t *cd_index,
                           const char *rel_path,
                           const kira_ipa_cd_entry_t **out_entry);

/*
 * Contract: kira_ipa_cd_index_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases cd_index->arena and zeroes *cd_index.
 *   terminates: O(1)
 *   effects:    frees/unmaps cd_index->arena.
 */
void kira_ipa_cd_index_free(kira_ipa_cd_index_t *cd_index);

/*
 * Contract: kira_ipa_get_stored_payload
 *   requires:   buf != NULL, out_data != NULL, out_len != NULL.
 *   ensures:    validates LFH, Zip-Slip, KIRA_IPA_EXTRACT_MAX_BYTES, and bounds; returns zero-copy pointer to stored payload.
 *   terminates: O(fname_len)
 *   effects:    writes *out_data and *out_len.
 */
int kira_ipa_get_stored_payload(const uint8_t *buf, size_t len,
                                uint32_t lfh_offset, uint32_t expected_size,
                                const uint8_t **out_data, size_t *out_len);

/*
 * Contract: kira_ipa_extract_entry
 *   requires:   buf != NULL, out_buf != NULL, out_len != NULL, out_cap >= expected_uncomp_size.
 *   ensures:    validates LFH, Zip-Slip, zip-bomb ratio, and extracts/inflates into out_buf.
 *   terminates: bounded by expected_comp_size and inflate_cb.
 *   effects:    writes out_buf and *out_len.
 */
int kira_ipa_extract_entry(const uint8_t *buf, size_t len,
                           uint32_t lfh_offset,
                           uint32_t expected_comp_size,
                           uint32_t expected_uncomp_size,
                           uint8_t *out_buf, size_t out_cap,
                           size_t *out_len,
                           kira_ipa_inflate_fn inflate_cb,
                           void *user_ctx);

/*
 * Contract: kira_ipa_extract_info_plist
 *   requires:   ipa_buf != NULL, info != NULL, out_buf != NULL, out_len != NULL.
 *   ensures:    extracts Info.plist into out_buf[0..out_cap-1].
 *   terminates: bounded by info->info_plist_uncomp_size.
 *   effects:    writes out_buf and *out_len.
 */
int kira_ipa_extract_info_plist(const uint8_t *ipa_buf, size_t ipa_len,
                                const kira_ipa_info_t *info,
                                uint8_t *out_buf, size_t out_cap,
                                size_t *out_len,
                                kira_ipa_inflate_fn inflate_cb,
                                void *user_ctx);

/*
 * Contract: kira_ipa_parse_info_plist_executable
 *   requires:   plist_buf != NULL, exec_out != NULL, exec_cap > 0.
 *   ensures:    extracts & validates CFBundleExecutable (no '/', no '..') from XML or bplist00.
 *   terminates: O(plist_len)
 *   effects:    writes exec_out and optional bundle_id_out.
 */
int kira_ipa_parse_info_plist_executable(const uint8_t *plist_buf, size_t plist_len,
                                         char *exec_out, size_t exec_cap,
                                         char *bundle_id_out, size_t bundle_id_cap);

/*
 * Contract: kira_ipa_extract_executable
 *   requires:   ipa_buf != NULL, info != NULL, out_buf != NULL, out_len != NULL.
 *   ensures:    extracts executable and inspects Mach-O (failing closed on FairPlay cryptid != 0).
 *   terminates: bounded by info->exec_uncomp_size and KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    writes out_buf, *out_len, and *out_macho (if non-NULL).
 */
int kira_ipa_extract_executable(const uint8_t *ipa_buf, size_t ipa_len,
                                const kira_ipa_info_t *info,
                                uint8_t *out_buf, size_t out_cap,
                                size_t *out_len,
                                kira_ipa_inflate_fn inflate_cb,
                                void *user_ctx,
                                kira_ipa_macho_info_t *out_macho);

/*
 * Contract: kira_ipa_prepare_launch
 *   requires:   ipa_buf != NULL, out_bundle != NULL.
 *   ensures:    scans CD, stages Info.plist & Mach-O in 2 MiB MADV_HUGEPAGE arenas, fails closed on DRM.
 *   terminates: bounded by KIRA_IPA_MAX_CD_ENTRIES and KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    allocates hugepage arenas in *out_bundle (freed on error).
 */
int kira_ipa_prepare_launch(const uint8_t *ipa_buf, size_t ipa_len,
                            kira_ipa_inflate_fn inflate_cb, void *user_ctx,
                            kira_ipa_staged_bundle_t *out_bundle);

/*
 * Contract: kira_ipa_staged_bundle_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases plist_arena and exec_arena and zeroes *bundle.
 *   terminates: O(1)
 *   effects:    frees/unmaps arenas in *bundle.
 */
void kira_ipa_staged_bundle_free(kira_ipa_staged_bundle_t *bundle);

/*
 * Contract: kira_ipa_inspect_macho
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    inspects Thin/Fat Mach-O slices, rejects overlaps, and fails closed on FairPlay.
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    writes *out.
 */
int kira_ipa_inspect_macho(const uint8_t *buf, size_t len,
                           kira_ipa_macho_info_t *out);

/*
 * Contract: kira_ipa_extract_entitlements
 *   requires:   macho_buf != NULL, out_plist != NULL, out_len != NULL.
 *   ensures:    extracts zero-copy pointer to embedded entitlements plist in CS_SuperBlob.
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_CS_MAX_BLOBS.
 *   effects:    writes *out_plist and *out_len.
 */
int kira_ipa_extract_entitlements(const uint8_t *macho_buf, size_t macho_len,
                                  const uint8_t **out_plist, size_t *out_len);

/*
 * Contract: kira_ipa_build_translation_plan
 *   requires:   macho != NULL, out_plan != NULL.
 *   ensures:    selects Native/FEX/QEMU-user translation plan; fails closed on FairPlay DRM.
 *   terminates: O(1)
 *   effects:    writes *out_plan.
 */
int kira_ipa_build_translation_plan(const kira_ipa_macho_info_t *macho,
                                    kira_ipa_host_arch_t host_arch,
                                    bool prefer_fex,
                                    kira_ipa_translation_plan_t *out_plan);

/*
 * Contract: kira_ipa_extract_entry_huge
 *   requires:   buf != NULL, out_arena != NULL, out_len != NULL.
 *   ensures:    allocates a >= 2 MiB MADV_HUGEPAGE arena (no 4 MiB cap) and
 *               extracts/inflates the ZIP entry into it; frees arena on error.
 *   terminates: bounded by expected_comp_size / expected_uncomp_size and inflate_cb.
 *   effects:    allocates out_arena via kira_huge_alloc and writes *out_len.
 */
int kira_ipa_extract_entry_huge(const uint8_t *buf, size_t len,
                                uint32_t lfh_offset,
                                uint32_t expected_comp_size,
                                uint32_t expected_uncomp_size,
                                kira_huge_buf_t *out_arena,
                                size_t *out_len,
                                kira_ipa_inflate_fn inflate_cb,
                                void *user_ctx);

/*
 * Contract: kira_ipa_inspect_codesig
 *   requires:   macho_buf != NULL, out_cs != NULL.
 *   ensures:    parses LC_CODE_SIGNATURE SuperBlob, CodeDirectory, entitlements,
 *               and CMS wrapper bounds; zeroes *out_cs on error.
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_CS_MAX_BLOBS.
 *   effects:    writes *out_cs.
 */
int kira_ipa_inspect_codesig(const uint8_t *macho_buf, size_t macho_len,
                             kira_ipa_codesig_info_t *out_cs);

/*
 * Contract: kira_ipa_verify_codesig_with_hook
 *   requires:   macho_buf != NULL.
 *   ensures:    validates CodeSignature structure (if present) and invokes verify_cb
 *               with parsed metadata and optional entitlements plist.
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_CS_MAX_BLOBS and verify_cb.
 *   effects:    writes *out_cs if non-NULL; invokes verify_cb if non-NULL.
 */
int kira_ipa_verify_codesig_with_hook(const uint8_t *macho_buf, size_t macho_len,
                                      kira_ipa_codesig_verify_fn verify_cb,
                                      void *user_ctx,
                                      kira_ipa_codesig_info_t *out_cs);

/*
 * Contract: kira_ipa_setup_execution
 *   requires:   ipa_buf != NULL, out_bundle != NULL, out_plan != NULL.
 *   ensures:    stages bundle in 2 MiB MADV_HUGEPAGE arenas, validates Mach-O/FairPlay,
 *               runs optional CodeSignature/entitlements hook, and builds translation plan;
 *               frees arenas on failure.
 *   terminates: bounded by KIRA_IPA_MAX_CD_ENTRIES and KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    allocates arenas in *out_bundle; writes *out_cs (if non-NULL) and *out_plan.
 */
int kira_ipa_setup_execution(const uint8_t *ipa_buf, size_t ipa_len,
                             kira_ipa_host_arch_t host_arch,
                             bool prefer_fex,
                             kira_ipa_inflate_fn inflate_cb, void *inflate_ctx,
                             kira_ipa_codesig_verify_fn verify_cb, void *verify_ctx,
                             kira_ipa_staged_bundle_t *out_bundle,
                             kira_ipa_codesig_info_t *out_cs,
                             kira_ipa_translation_plan_t *out_plan);

/*
 * Contract: kira_ipa_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all IPA, Zip-Slip, bplist, Mach-O, and FairPlay tests pass.
 *   terminates: O(1)
 *   effects:    allocates/frees temporary test arenas.
 */
int kira_ipa_selftest(void);

/*
 * Contract: kira_ipa_validate_payload_entry
 *   requires:   name != NULL, app_out != NULL, app_cap > 0.
 *   ensures:    returns KIRA_IPA_OK iff name is a safe Payload/<App>.app/ entry.
 *   terminates: O(len)
 *   effects:    writes app_out.
 */
int kira_ipa_validate_payload_entry(const uint8_t *name, size_t len, char *app_out, size_t app_cap);
/*
 * Contract: kira_ipa_validate_arm64_ios_macho
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    validates ARM64 iOS Mach-O slice and build_minos within [min_ios, max_ios].
 *   terminates: bounded by KIRA_IPA_MAX_FAT_ARCHS * KIRA_IPA_MAX_LOAD_CMDS.
 *   effects:    writes *out if non-NULL (zeroed on error).
 */
int kira_ipa_validate_arm64_ios_macho(const uint8_t *buf, size_t len, uint32_t min_ios, uint32_t max_ios, kira_ipa_macho_info_t *out);
/*
 * Contract: kira_ipa_extract_mobileprovision_plist
 *   requires:   mp_buf != NULL, out_plist != NULL, out_len != NULL.
 *   ensures:    validates CMS/DER or XML wrapper bounds and locates embedded
 *               <plist>...</plist> payload without out-of-bounds reads.
 *   terminates: O(mp_len)
 *   effects:    writes *out_plist and *out_len (NULL/0 on error).
 */
int kira_ipa_extract_mobileprovision_plist(const uint8_t *mp_buf, size_t mp_len,
                                           const uint8_t **out_plist, size_t *out_len);

/*
 * Contract: kira_ipa_check_entitlement_bool
 *   requires:   ent_plist != NULL, key != NULL, out_val != NULL.
 *   ensures:    parses XML entitlements plist for <key>key</key> followed by
 *               <true/> or <false/> and writes *out_val.
 *   terminates: O(ent_len)
 *   effects:    writes *out_val (false on error).
 */
int kira_ipa_check_entitlement_bool(const uint8_t *ent_plist, size_t ent_len,
                                    const char *key, bool *out_val);

/*
 * Contract: kira_ipa_loader_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff payload entry and ARM64 iOS Mach-O validation tests pass.
 *   terminates: O(1)
 *   effects:    none (stack-only)
 */
int kira_ipa_loader_selftest(void);

#if !defined(__cplusplus)
_Static_assert(sizeof(kira_ipa_info_t) < 65536U, "kira_ipa_info_t must stay < 64 KiB");
_Static_assert(sizeof(kira_ipa_macho_info_t) < 65536U, "kira_ipa_macho_info_t must stay < 64 KiB");
_Static_assert(sizeof(kira_ipa_translation_plan_t) < 65536U, "kira_ipa_translation_plan_t must stay < 64 KiB");
_Static_assert(sizeof(kira_ipa_cd_entry_t) < 65536U, "kira_ipa_cd_entry_t must stay < 64 KiB");
_Static_assert(sizeof(kira_ipa_cd_index_t) < 65536U, "kira_ipa_cd_index_t must stay < 64 KiB");
_Static_assert(sizeof(kira_ipa_staged_bundle_t) < 65536U, "kira_ipa_staged_bundle_t must stay < 64 KiB");
_Static_assert(sizeof(kira_ipa_codesig_info_t) < 65536U, "kira_ipa_codesig_info_t must stay < 64 KiB");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IPA_H */
