#ifndef KIRA_SECBOOT_PE_H
#define KIRA_SECBOOT_PE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.5.0 UEFI PE/COFF Authenticode Image Hash (PeImageHash SHA-256)
 * Calculator & Secure Boot db/dbx Policy Verifier.
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements Microsoft PE/COFF Authenticode SHA-256 hashing for PE32+ images
 * (UEFI x64/ARM64 applications & drivers) and UEFI Secure Boot db/dbx policy
 * evaluation where dbx revocations strictly override db allowlist entries.
 */

#define KIRA_SBPE_SHA256_LEN                32U
#define KIRA_SBPE_SHA256_HEX_LEN            65U

#define KIRA_SBPE_DOS_MAGIC                 0x5A4DU     /* "MZ" */
#define KIRA_SBPE_NT_SIGNATURE              0x00004550U /* "PE\0\0" */
#define KIRA_SBPE_OPT_MAGIC_PE32_PLUS       0x020BU     /* PE32+ (64-bit) */

#define KIRA_SBPE_DIR_ENTRY_SECURITY        4U
#define KIRA_SBPE_MAX_SECTIONS              96U

#define KIRA_SBPE_SUBSYS_EFI_APP            10U
#define KIRA_SBPE_SUBSYS_EFI_BOOT_DRIVER    11U
#define KIRA_SBPE_SUBSYS_EFI_RUNTIME_DRIVER 12U
#define KIRA_SBPE_SUBSYS_EFI_ROM            13U

typedef enum kira_sbpe_status {
    KIRA_SBPE_OK                    =  0,
    KIRA_SBPE_ERR_NULL_ARG          = -1,
    KIRA_SBPE_ERR_TRUNCATED         = -2,
    KIRA_SBPE_ERR_BAD_DOS_MAGIC     = -3,
    KIRA_SBPE_ERR_BAD_PE_SIG        = -4,
    KIRA_SBPE_ERR_UNSUPPORTED_MAGIC = -5,
    KIRA_SBPE_ERR_BAD_HEADERS       = -6,
    KIRA_SBPE_ERR_BAD_SECTION       = -7,
    KIRA_SBPE_ERR_BAD_SECURITY_DIR  = -8,
    KIRA_SBPE_ERR_TOO_MANY_SECTIONS = -9
} kira_sbpe_status_t;

typedef enum kira_sbpe_policy_result {
    KIRA_SBPE_POLICY_ALLOWED_DB        = 1,
    KIRA_SBPE_POLICY_DENIED_DBX        = 2,
    KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED = 3
} kira_sbpe_policy_result_t;

typedef struct kira_sbpe_hash {
    uint8_t bytes[KIRA_SBPE_SHA256_LEN];
} kira_sbpe_hash_t;

typedef struct kira_sbpe_image_info {
    uint16_t machine;
    uint16_t number_of_sections;
    uint16_t subsystem;
    uint32_t size_of_headers;
    uint32_t checksum;
    uint32_t cert_table_offset;
    uint32_t cert_table_size;
    size_t   total_hashed_bytes;
    size_t   trailing_hashed_bytes;
} kira_sbpe_image_info_t;

/*
 * Computes a standalone FIPS 180-4 SHA-256 digest over an arbitrary buffer.
 */
void kira_sbpe_sha256_compute(const uint8_t *data,
                              size_t len,
                              uint8_t out_hash[KIRA_SBPE_SHA256_LEN]);

/*
 * Formats a 32-byte SHA-256 digest as lowercase hexadecimal (NUL-terminated).
 */
void kira_sbpe_sha256_hex(const uint8_t hash[KIRA_SBPE_SHA256_LEN],
                          char out_hex[KIRA_SBPE_SHA256_HEX_LEN]);

/*
 * Calculates the Microsoft PE/COFF Authenticode SHA-256 image hash (PeImageHash)
 * for a PE32+ binary:
 *  1. Hashes [0, CheckSum) skipping the 4-byte CheckSum field.
 *  2. Hashes [CheckSum + 4, SecurityDataDir) skipping the 8-byte Certificate
 *     Table Data Directory entry (if present).
 *  3. Hashes [SecurityDataDir + 8, SizeOfHeaders).
 *  4. Sorts non-empty sections by PointerToRawData ascending and hashes each
 *     section's [PointerToRawData, PointerToRawData + SizeOfRawData).
 *  5. Hashes trailing non-signature bytes after the hashed regions, excluding
 *     the Certificate Table bytes at the end of the image.
 *
 * out_info is optional and may be NULL.
 */
kira_sbpe_status_t kira_sbpe_authenticode_sha256(
    const uint8_t *image,
    size_t image_len,
    uint8_t out_hash[KIRA_SBPE_SHA256_LEN],
    kira_sbpe_image_info_t *out_info);

/*
 * Evaluates UEFI Secure Boot db / dbx hash policy for a PeImageHash:
 *  - Returns KIRA_SBPE_POLICY_DENIED_DBX if hash is present in dbx (revocation
 *    strictly overrides db allowlist).
 *  - Returns KIRA_SBPE_POLICY_ALLOWED_DB if hash is present in db and not dbx.
 *  - Returns KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED otherwise.
 */
kira_sbpe_policy_result_t kira_sbpe_eval_policy(
    const uint8_t hash[KIRA_SBPE_SHA256_LEN],
    const kira_sbpe_hash_t *db_hashes,
    size_t db_count,
    const kira_sbpe_hash_t *dbx_hashes,
    size_t dbx_count);

/*
 * Convenience helper: computes the Authenticode SHA-256 hash of a PE32+ image
 * and evaluates it against Secure Boot db and dbx lists in a single call.
 */
kira_sbpe_status_t kira_sbpe_verify_image(
    const uint8_t *image,
    size_t image_len,
    const kira_sbpe_hash_t *db_hashes,
    size_t db_count,
    const kira_sbpe_hash_t *dbx_hashes,
    size_t dbx_count,
    uint8_t out_hash[KIRA_SBPE_SHA256_LEN],
    kira_sbpe_policy_result_t *out_policy,
    kira_sbpe_image_info_t *out_info);

const char *kira_sbpe_policy_str(kira_sbpe_policy_result_t result);
const char *kira_sbpe_status_str(kira_sbpe_status_t status);

#endif /* KIRA_SECBOOT_PE_H */
