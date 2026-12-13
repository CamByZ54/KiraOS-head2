#ifndef KIRA_EXEC_IPA_H
#define KIRA_EXEC_IPA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS IPA Bundle Inspector & Sandboxed Extractor
 *
 * Parses .ipa ZIP archives (central directory + local file headers),
 * enforces strict zip-slip and path-safety checks, extracts and parses
 * XML Info.plist metadata, validates Mach-O 64-bit executable headers,
 * and derives a default-deny KiraOS sandbox capability policy.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status and error codes */
typedef enum {
    KIRA_EXEC_IPA_OK                   =  0,
    KIRA_EXEC_IPA_ERR_INVALID_ARG      = -1,
    KIRA_EXEC_IPA_ERR_TRUNCATED        = -2,
    KIRA_EXEC_IPA_ERR_BAD_ZIP          = -3,
    KIRA_EXEC_IPA_ERR_ZIP_SLIP         = -4,
    KIRA_EXEC_IPA_ERR_PATH_OVERFLOW    = -5,
    KIRA_EXEC_IPA_ERR_NO_PAYLOAD       = -6,
    KIRA_EXEC_IPA_ERR_NO_INFO_PLIST    = -7,
    KIRA_EXEC_IPA_ERR_BAD_PLIST        = -8,
    KIRA_EXEC_IPA_ERR_NO_EXECUTABLE    = -9,
    KIRA_EXEC_IPA_ERR_BAD_MACHO        = -10,
    KIRA_EXEC_IPA_ERR_UNSUPPORTED_COMP = -11,
    KIRA_EXEC_IPA_ERR_BUFFER_TOO_SMALL = -12,
    KIRA_EXEC_IPA_ERR_HEADER_MISMATCH  = -13
} kira_exec_ipa_status_t;

/* Bounded limits */
#define KIRA_EXEC_IPA_MAX_PATH         256u
#define KIRA_EXEC_IPA_MAX_STR          128u
#define KIRA_EXEC_IPA_MAX_VER           64u
#define KIRA_EXEC_IPA_MAX_MIN_OS        32u
#define KIRA_EXEC_IPA_MAX_REQ_CAPS      16u
#define KIRA_EXEC_IPA_MAX_REQ_CAP_LEN   48u
#define KIRA_EXEC_IPA_MAX_ENTRIES     4096u
#define KIRA_EXEC_IPA_MAX_PLIST_BYTES (256u * 1024u)

/* ZIP format signatures (little-endian) */
#define KIRA_EXEC_IPA_ZIP_SIG_LFH  0x04034B50u
#define KIRA_EXEC_IPA_ZIP_SIG_CDFH 0x02014B50u
#define KIRA_EXEC_IPA_ZIP_SIG_EOCD 0x06054B50u

/* Mach-O magic constants */
#define KIRA_EXEC_IPA_MACHO_MH_MAGIC_64 0xFEEDFACFu
#define KIRA_EXEC_IPA_MACHO_MH_CIGAM_64 0xCFFAEDFEu
#define KIRA_EXEC_IPA_MACHO_FAT_MAGIC   0xCAFEBABEu
#define KIRA_EXEC_IPA_MACHO_FAT_CIGAM   0xBEBAFECAu

/* Default-deny KiraOS IPA sandbox capability flags */
#define KIRA_IPA_CAP_NONE        0x00000000u
#define KIRA_IPA_CAP_NETWORK     (1u << 0)
#define KIRA_IPA_CAP_FILES       (1u << 1)
#define KIRA_IPA_CAP_CAMERA      (1u << 2)
#define KIRA_IPA_CAP_MICROPHONE  (1u << 3)
#define KIRA_IPA_CAP_LOCATION    (1u << 4)
#define KIRA_IPA_CAP_BLUETOOTH   (1u << 5)
#define KIRA_IPA_CAP_KEYCHAIN    (1u << 6)
#define KIRA_IPA_CAP_ALL_KNOWN   (KIRA_IPA_CAP_NETWORK | KIRA_IPA_CAP_FILES | \
                                  KIRA_IPA_CAP_CAMERA | KIRA_IPA_CAP_MICROPHONE | \
                                  KIRA_IPA_CAP_LOCATION | KIRA_IPA_CAP_BLUETOOTH | \
                                  KIRA_IPA_CAP_KEYCHAIN)

/* Parsed XML Info.plist fields */
typedef struct {
    char     bundle_identifier[KIRA_EXEC_IPA_MAX_STR];
    char     bundle_executable[KIRA_EXEC_IPA_MAX_STR];
    char     short_version[KIRA_EXEC_IPA_MAX_VER];
    char     minimum_os_version[KIRA_EXEC_IPA_MAX_MIN_OS];
    char     required_device_caps[KIRA_EXEC_IPA_MAX_REQ_CAPS][KIRA_EXEC_IPA_MAX_REQ_CAP_LEN];
    uint32_t required_device_cap_count;
    bool     has_bundle_identifier;
    bool     has_bundle_executable;
    bool     has_short_version;
    bool     has_minimum_os_version;
    bool     has_required_device_caps;
} kira_ipa_info_plist_t;

/* Metadata for a validated ZIP entry inside an .ipa archive */
typedef struct {
    char     path[KIRA_EXEC_IPA_MAX_PATH];
    uint32_t local_header_offset;
    uint32_t data_offset;
    uint32_t compressed_size;
    uint32_t uncompressed_size;
    uint32_t crc32;
    uint16_t compression_method;
    bool     present;
} kira_ipa_entry_meta_t;

/* Inspection summary for an .ipa bundle */
typedef struct {
    char                  app_name[KIRA_EXEC_IPA_MAX_STR];
    char                  app_dir_prefix[KIRA_EXEC_IPA_MAX_PATH];
    uint32_t              total_entries;
    kira_ipa_entry_meta_t info_plist_entry;
    kira_ipa_entry_meta_t executable_entry;
    kira_ipa_entry_meta_t entitlements_entry;
    kira_ipa_info_plist_t info_plist;
    bool                  macho_valid;
    bool                  macho_is_64bit;
    uint32_t              macho_magic;
    uint32_t              macho_cputype;
    uint32_t              macho_cpusubtype;
    uint32_t              macho_filetype;
} kira_ipa_inspect_result_t;

/* Default-deny KiraOS sandbox policy derived from entitlements */
typedef struct {
    char     bundle_identifier[KIRA_EXEC_IPA_MAX_STR];
    uint32_t requested_caps;
    uint32_t audit_allow_mask;
    uint32_t effective_caps;
    uint32_t denied_caps;
    uint32_t granted_count;
    uint32_t denied_count;
    bool     default_deny;
    bool     read_only_bundle_root;
    bool     audited;
} kira_ipa_sandbox_policy_t;

/*
 * Validate an archive entry path against zip-slip and path injection attacks.
 * Rejects empty paths, leading '/', backslashes, embedded NUL bytes,
 * control characters, '..' traversal components, and path length overflow.
 */
kira_exec_ipa_status_t kira_ipa_validate_zip_path(const char *path, size_t path_len);

/*
 * Parse XML Info.plist bytes into out_plist.
 * Extracts CFBundleIdentifier, CFBundleExecutable, CFBundleShortVersionString,
 * MinimumOSVersion, and UIRequiredDeviceCapabilities.
 */
kira_exec_ipa_status_t kira_ipa_parse_info_plist(const uint8_t *xml_data,
                                                 size_t xml_len,
                                                 kira_ipa_info_plist_t *out_plist);

/*
 * Inspect an in-memory .ipa ZIP archive.
 * Verifies EOCD, Central Directory, and Local File Headers for every entry,
 * enforces strict zip-slip checks across the entire archive, locates and parses
 * Payload/<App>.app/Info.plist, locates Payload/<App>.app/<CFBundleExecutable>,
 * and validates its Mach-O 64-bit header.
 */
kira_exec_ipa_status_t kira_ipa_inspect_zip(const uint8_t *zip_data,
                                            size_t zip_len,
                                            kira_ipa_inspect_result_t *out_result);

/*
 * Safely extract a previously validated STORED entry from an in-memory .ipa
 * into a caller-provided bounded buffer.
 */
kira_exec_ipa_status_t kira_ipa_extract_entry(const uint8_t *zip_data,
                                              size_t zip_len,
                                              const kira_ipa_entry_meta_t *entry,
                                              uint8_t *out_buf,
                                              size_t out_buf_cap,
                                              size_t *out_bytes_written);

/*
 * Build a default-deny KiraOS sandbox policy from an optional XML entitlements
 * plist and an explicit audited allowlist mask.
 *
 * All capabilities (KIRA_IPA_CAP_NETWORK, KIRA_IPA_CAP_FILES, KIRA_IPA_CAP_CAMERA,
 * etc.) default to OFF. A capability is enabled in effective_caps only when it is
 * requested in the entitlements plist, explicitly included in audit_allow_mask,
 * and audited == true.
 */
kira_exec_ipa_status_t kira_ipa_build_sandbox_policy(const char *bundle_identifier,
                                                     const uint8_t *entitlements_xml,
                                                     size_t entitlements_len,
                                                     uint32_t audit_allow_mask,
                                                     bool audited,
                                                     kira_ipa_sandbox_policy_t *out_policy);

/* Return a human-readable string for a status code. */
const char *kira_exec_ipa_status_str(kira_exec_ipa_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EXEC_IPA_H */
