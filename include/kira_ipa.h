#ifndef KIRA_IPA_H
#define KIRA_IPA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Clean-Room iOS .ipa & Mach-O FairPlay/ABI Bridge
 * Pure C11, zero external libraries beyond libc, zero heap allocations.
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
#define KIRA_IPA_CSMAGIC_EMBEDDED_SIGNATURE    0xFADE0CC0U
#define KIRA_IPA_CSMAGIC_EMBEDDED_ENTITLEMENTS 0xFADE7171U
#define KIRA_IPA_CSSLOT_ENTITLEMENTS           0x00000005U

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
#define KIRA_IPA_PATH_MAX          256U
#define KIRA_IPA_APP_NAME_MAX      128U
#define KIRA_IPA_MAX_CD_ENTRIES    4096U
#define KIRA_IPA_MAX_LOAD_CMDS     4096U
#define KIRA_IPA_MAX_FAT_ARCHS     8U
#define KIRA_IPA_EXTRACT_MAX_BYTES (64U * 1024U * 1024U)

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
 * Strict Zip-Slip validator for raw ZIP entry names (not necessarily NUL-terminated).
 * Rejects empty/oversized names, embedded NUL, leading '/' or '\', backslashes,
 * control characters, Windows drive prefixes, and any '..' path component.
 * Returns 1 if safe, 0 if unsafe.
 */
int kira_ipa_is_safe_entry(const uint8_t *name, size_t len);

/*
 * Scans an in-memory .ipa ZIP buffer via EOCD (0x06054b50) and CDFH (0x02014b50).
 * Rejects any archive containing a Zip-Slip path (KIRA_IPA_ERR_ZIP_SLIP).
 * Locates Payload/<App>.app/Info.plist and the bundle main executable.
 * Returns KIRA_IPA_OK on success or a negative KIRA_IPA_ERR_* code.
 */
int kira_ipa_scan_buffer(const uint8_t *buf, size_t len, kira_ipa_info_t *out);

/*
 * Extracts a pointer and length to a stored (uncompressed, method 0) entry's
 * payload inside an .ipa ZIP buffer using its Local File Header offset.
 * Returns KIRA_IPA_OK on success or a negative KIRA_IPA_ERR_* code.
 */
int kira_ipa_get_stored_payload(const uint8_t *buf, size_t len,
                                uint32_t lfh_offset, uint32_t expected_size,
                                const uint8_t **out_data, size_t *out_len);

/*
 * Extracts a ZIP entry (method-0 stored copy or method-8 Deflate via optional
 * caller-provided inflate_cb) into out_buf with strict Zip-Slip, size-cap,
 * and integer-overflow guards.
 * Returns KIRA_IPA_OK on success or a negative KIRA_IPA_ERR_* code.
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
 * Convenience helper to extract Payload/<App>.app/Info.plist from a scanned
 * .ipa buffer into out_buf (ready for kira_plist_parse_buf()).
 * Returns KIRA_IPA_OK on success or a negative KIRA_IPA_ERR_* code.
 */
int kira_ipa_extract_info_plist(const uint8_t *ipa_buf, size_t ipa_len,
                                const kira_ipa_info_t *info,
                                uint8_t *out_buf, size_t out_cap,
                                size_t *out_len,
                                kira_ipa_inflate_fn inflate_cb,
                                void *user_ctx);

/*
 * Inspects a Mach-O (32-bit, 64-bit, or Universal Fat) binary buffer.
 * Detects ARM64 / x86_64 architectures, LC_BUILD_VERSION (0x32),
 * LC_DYLD_CHAINED_FIXUPS (0x80000034), and LC_CODE_SIGNATURE (0x1D), and fails
 * closed with KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED if LC_ENCRYPTION_INFO (0x21) or
 * LC_ENCRYPTION_INFO_64 (0x2C) reports cryptid != 0 in any slice.
 */
int kira_ipa_inspect_macho(const uint8_t *buf, size_t len,
                           kira_ipa_macho_info_t *out);

/*
 * Extracts a zero-copy pointer and length to the embedded CS_SLOT_ENTITLEMENTS
 * (0x5 / 0xFADE7171) XML plist blob inside a Mach-O's LC_CODE_SIGNATURE
 * SuperBlob (0xFADE0CC0), ready for kira_plist_parse_entitlements().
 * Returns KIRA_IPA_OK on success, KIRA_IPA_ERR_NO_ENTITLEMENTS if absent,
 * or a negative KIRA_IPA_ERR_* code on malformed input.
 */
int kira_ipa_extract_entitlements(const uint8_t *macho_buf, size_t macho_len,
                                  const uint8_t **out_plist, size_t *out_len);

/*
 * Builds an execution & user-mode translation plan (Native, FEX, or QEMU-user)
 * for the inspected Mach-O binary on the given host architecture.
 * Fails closed with KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED if FairPlay DRM is active.
 */
int kira_ipa_build_translation_plan(const kira_ipa_macho_info_t *macho,
                                    kira_ipa_host_arch_t host_arch,
                                    bool prefer_fex,
                                    kira_ipa_translation_plan_t *out_plan);

/*
 * Built-in self-test covering EOCD/CDFH scanning, Zip-Slip rejection,
 * entry/plist/entitlements extraction, Mach-O load-command detection,
 * FairPlay fail-closed detection, and ARM64/x86_64 translation planning.
 * Returns 0 on pass, negative on failure.
 */
int kira_ipa_selftest(void);
/* Strict Payload/<App>.app/ path-traversal guard, ARM64 iOS Mach-O validator, and loader selftest. */
int kira_ipa_validate_payload_entry(const uint8_t *name, size_t len, char *app_out, size_t app_cap);
int kira_ipa_validate_arm64_ios_macho(const uint8_t *buf, size_t len, uint32_t min_ios, uint32_t max_ios, kira_ipa_macho_info_t *out);
int kira_ipa_loader_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IPA_H */
