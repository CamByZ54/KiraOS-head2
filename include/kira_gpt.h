#ifndef KIRA_GPT_H
#define KIRA_GPT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_GPT_OK                    0
#define KIRA_GPT_ERR_INVALID          -1
#define KIRA_GPT_ERR_BAD_SIGNATURE    -2
#define KIRA_GPT_ERR_BAD_REVISION     -3
#define KIRA_GPT_ERR_BAD_HEADER_SIZE  -4
#define KIRA_GPT_ERR_BAD_HEADER_CRC   -5
#define KIRA_GPT_ERR_BAD_ARRAY_CRC    -6
#define KIRA_GPT_ERR_BAD_ENTRY_SIZE   -7
#define KIRA_GPT_ERR_OUT_OF_RANGE     -8
#define KIRA_GPT_ERR_OVERLAP          -9
#define KIRA_GPT_ERR_TABLE_FULL      -10
#define KIRA_GPT_ERR_BUFFER_TOO_SMALL -11
#define KIRA_GPT_ERR_BAD_GUID        -12

/* UEFI GPT specification constants */
#define KIRA_GPT_SIGNATURE_STR        "EFI PART"
#define KIRA_GPT_SIGNATURE_U64        0x5452415020494645ULL
#define KIRA_GPT_REVISION_1_0         0x00010000U
#define KIRA_GPT_HEADER_SIZE          92U
#define KIRA_GPT_ENTRY_SIZE           128U
#define KIRA_GPT_DEFAULT_SECTOR_SIZE  512U
#define KIRA_GPT_MIN_SECTOR_SIZE      512U
#define KIRA_GPT_MAX_SECTOR_SIZE      4096U
#define KIRA_GPT_DEFAULT_NUM_ENTRIES  128U
#define KIRA_GPT_MAX_ENTRIES          128U
#define KIRA_GPT_NAME_UTF16_UNITS     36U
#define KIRA_GPT_NAME_MAX             37U   /* 36 ASCII/UTF-8 chars + NUL */
#define KIRA_GPT_GUID_STR_LEN         37U   /* "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX" + NUL */

/* Protective MBR constants */
#define KIRA_GPT_MBR_BOOT_SIG_0       0x55U
#define KIRA_GPT_MBR_BOOT_SIG_1       0xAAU
#define KIRA_GPT_MBR_TYPE_PROTECTIVE  0xEEU

/* Standard UEFI partition attribute bits */
#define KIRA_GPT_ATTR_PLATFORM_REQ    (1ULL << 0)
#define KIRA_GPT_ATTR_EFI_IGNORE      (1ULL << 1)
#define KIRA_GPT_ATTR_LEGACY_BOOT     (1ULL << 2)

/* KiraOS A/B OTA partition attribute bits (UEFI OS-specific range: bits 48..63) */
#define KIRA_GPT_ATTR_KIRA_ACTIVE     (1ULL << 48)
#define KIRA_GPT_ATTR_KIRA_SUCCESSFUL (1ULL << 49)
#define KIRA_GPT_ATTR_KIRA_UNBOOTABLE (1ULL << 50)
#define KIRA_GPT_ATTR_KIRA_READONLY   (1ULL << 60)

/* Canonical GUID strings for supported KiraOS partition roles */
#define KIRA_GPT_GUID_STR_UNUSED      "00000000-0000-0000-0000-000000000000"
#define KIRA_GPT_GUID_STR_EFI_SYSTEM  "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
#define KIRA_GPT_GUID_STR_KIRA_ROOT_A "4B495241-524F-4F54-4100-000000000001"
#define KIRA_GPT_GUID_STR_KIRA_ROOT_B "4B495241-524F-4F54-4200-000000000002"
#define KIRA_GPT_GUID_STR_KIRA_DATA   "4B495241-4441-5441-4400-000000000003"

/* 16-byte UEFI mixed-endian GUID */
typedef struct {
    uint8_t bytes[16];
} kira_gpt_guid_t;

/* Recognized KiraOS partition roles */
typedef enum {
    KIRA_GPT_ROLE_UNKNOWN    = 0,
    KIRA_GPT_ROLE_EFI_SYSTEM = 1,
    KIRA_GPT_ROLE_ROOT_A     = 2,
    KIRA_GPT_ROLE_ROOT_B     = 3,
    KIRA_GPT_ROLE_DATA       = 4
} kira_gpt_part_role_t;

/* Parsed/builder UEFI GPT Header (92 bytes on disk) */
typedef struct {
    uint64_t        signature;
    uint32_t        revision;
    uint32_t        header_size;
    uint32_t        header_crc32;
    uint32_t        reserved;
    uint64_t        my_lba;
    uint64_t        alternate_lba;
    uint64_t        first_usable_lba;
    uint64_t        last_usable_lba;
    kira_gpt_guid_t disk_guid;
    uint64_t        partition_entry_lba;
    uint32_t        num_partition_entries;
    uint32_t        sizeof_partition_entry;
    uint32_t        partition_entry_array_crc32;
} kira_gpt_header_t;

/* Parsed/builder 128-byte UEFI GPT Partition Entry */
typedef struct {
    kira_gpt_guid_t      type_guid;
    kira_gpt_guid_t      unique_guid;
    uint64_t             starting_lba;
    uint64_t             ending_lba;
    uint64_t             attributes;
    char                 name[KIRA_GPT_NAME_MAX];
    kira_gpt_part_role_t role;
} kira_gpt_entry_t;

/* In-memory GPT Partition Table representation */
typedef struct {
    uint32_t          sector_size;
    uint64_t          total_lbas;
    kira_gpt_header_t header;
    kira_gpt_entry_t  entries[KIRA_GPT_MAX_ENTRIES];
    size_t            entry_count;
} kira_gpt_table_t;

/* ---- CRC32 ---- */

/* Computes standard IEEE 802.3 CRC32 (poly 0xEDB88320, init 0xFFFFFFFF, xorout 0xFFFFFFFF). */
uint32_t kira_gpt_crc32(const uint8_t *data, size_t len);

/* ---- GUID helpers ---- */

/* Parses "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX" into UEFI mixed-endian bytes. */
int kira_gpt_guid_from_string(const char *str, kira_gpt_guid_t *out);

/* Formats a UEFI mixed-endian GUID as an uppercase canonical string. */
int kira_gpt_guid_to_string(const kira_gpt_guid_t *guid, char *out, size_t out_cap);

/* Returns true if all 16 bytes of guid are zero. */
bool kira_gpt_guid_is_zero(const kira_gpt_guid_t *guid);

/* Returns true if both GUIDs have identical bytes. */
bool kira_gpt_guid_equal(const kira_gpt_guid_t *a, const kira_gpt_guid_t *b);

/* Returns the well-known partition type GUID for a KiraOS role. */
kira_gpt_guid_t kira_gpt_role_type_guid(kira_gpt_part_role_t role);

/* Classifies a partition type GUID into a KiraOS role. */
kira_gpt_part_role_t kira_gpt_classify_type_guid(const kira_gpt_guid_t *type_guid);

/* Returns a human-readable label for a partition role. */
const char *kira_gpt_role_name(kira_gpt_part_role_t role);

/* Returns a human-readable message for a KIRA_GPT_* status code. */
const char *kira_gpt_strerror(int err);

/* ---- Table builder API ---- */

/* Validates that total_lbas can hold MBR + Primary Header + Primary Array +
 * at least 1 usable LBA + Backup Array + Backup Header (total_lbas >= 2 + 2 * array_sectors + 2)
 * using overflow-safe arithmetic. */
int kira_gpt_validate_layout_bounds(uint64_t total_lbas,
                                    uint32_t sector_size,
                                    uint32_t max_entries);

/* Initializes an empty GPT table for a disk of total_lbas sectors of sector_size bytes.
 * sector_size must be a power of two between 512 and 4096 (e.g., 512 or 4096). */
int kira_gpt_table_init(kira_gpt_table_t *table,
                        uint64_t total_lbas,
                        uint32_t sector_size,
                        const kira_gpt_guid_t *disk_guid);

/* Adds a partition entry to table, validating LBA bounds and checking for overlaps. */
int kira_gpt_table_add_partition(kira_gpt_table_t *table,
                                 const kira_gpt_guid_t *type_guid,
                                 const kira_gpt_guid_t *unique_guid,
                                 uint64_t starting_lba,
                                 uint64_t ending_lba,
                                 uint64_t attributes,
                                 const char *name);

/* Convenience helper that adds a partition by KiraOS role with a deterministic unique GUID
 * if unique_guid is NULL. */
int kira_gpt_table_add_role_partition(kira_gpt_table_t *table,
                                      kira_gpt_part_role_t role,
                                      const kira_gpt_guid_t *unique_guid,
                                      uint64_t starting_lba,
                                      uint64_t ending_lba,
                                      uint64_t attributes,
                                      const char *name);

/* Builds the standard KiraOS v1.0.0 4-partition A/B layout:
 *   1. EFI System     (esp_lbas sectors)
 *   2. KiraOS Root A  (root_a_lbas sectors, active)
 *   3. KiraOS Root B  (root_b_lbas sectors)
 *   4. KiraOS Data    (remaining usable sectors) */
int kira_gpt_table_build_kiraos_layout(kira_gpt_table_t *table,
                                       uint64_t total_lbas,
                                       uint32_t sector_size,
                                       const kira_gpt_guid_t *disk_guid,
                                       uint64_t esp_lbas,
                                       uint64_t root_a_lbas,
                                       uint64_t root_b_lbas);

/* Lookup helpers */
const kira_gpt_entry_t *kira_gpt_find_by_role(const kira_gpt_table_t *table,
                                              kira_gpt_part_role_t role);
const kira_gpt_entry_t *kira_gpt_find_by_name(const kira_gpt_table_t *table,
                                              const char *name);

/* ---- Low-level serialization & parsing ---- */

/* Writes a UEFI Protective MBR (partition type 0xEE, signature 0x55AA) into lba0_buf. */
int kira_gpt_write_protective_mbr(uint8_t *lba0_buf,
                                  size_t buf_len,
                                  uint64_t total_lbas);

/* Serializes a 92-byte GPT header into sector_buf (zero-padding the rest of the sector)
 * and computes and writes header_crc32. If crc_out is non-NULL, stores the computed CRC32. */
int kira_gpt_serialize_header(const kira_gpt_header_t *hdr,
                              uint8_t *sector_buf,
                              size_t sector_buf_len,
                              uint32_t *crc_out);

/* Parses and validates a GPT header from sector_buf, verifying "EFI PART" signature,
 * revision, header size, reserved field, entry size, and IEEE header CRC32. */
int kira_gpt_parse_header(const uint8_t *sector_buf,
                          size_t sector_buf_len,
                          kira_gpt_header_t *out);

/* Serializes the 128-byte partition entry array (hdr.num_partition_entries * 128 bytes)
 * and computes its IEEE CRC32 into crc_out if non-NULL. */
int kira_gpt_serialize_entries(const kira_gpt_table_t *table,
                               uint8_t *array_buf,
                               size_t array_buf_len,
                               uint32_t *crc_out);

/* Verifies the partition entry array IEEE CRC32 against hdr->partition_entry_array_crc32,
 * parses all active entries, and checks LBA bounds and non-overlap. */
int kira_gpt_parse_entries(const kira_gpt_header_t *hdr,
                           const uint8_t *array_buf,
                           size_t array_buf_len,
                           kira_gpt_table_t *out);

/* ---- Full disk image builder & parser ---- */

/* Builds a complete in-memory GPT disk image containing:
 *   - LBA 0: Protective MBR
 *   - LBA 1: Primary GPT Header
 *   - LBA 2..: Primary Partition Entry Array
 *   - Backup Partition Entry Array
 *   - Last LBA: Backup GPT Header
 * image_len must be at least table->total_lbas * table->sector_size bytes. */
int kira_gpt_build_image(const kira_gpt_table_t *table,
                         uint8_t *image_buf,
                         size_t image_len);

/* Parses and validates the Primary GPT (LBA 1 + primary entry array) from image_buf. */
int kira_gpt_parse_image(const uint8_t *image_buf,
                         size_t image_len,
                         uint32_t sector_size,
                         kira_gpt_table_t *out);

/* Parses and validates the Backup GPT (last LBA + backup entry array) from image_buf. */
int kira_gpt_parse_backup_image(const uint8_t *image_buf,
                                size_t image_len,
                                uint32_t sector_size,
                                kira_gpt_table_t *out);

/* Parses Primary GPT; if Primary fails validation (e.g. corrupted CRC), falls back
 * to Backup GPT and sets *used_backup = true. */
int kira_gpt_parse_image_with_fallback(const uint8_t *image_buf,
                                       size_t image_len,
                                       uint32_t sector_size,
                                       kira_gpt_table_t *out,
                                       bool *used_backup);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GPT_H */
