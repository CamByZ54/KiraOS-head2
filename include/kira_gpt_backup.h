#ifndef KIRA_GPT_BACKUP_H
#define KIRA_GPT_BACKUP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* UEFI 2.10 GPT Header constants */
#define KIRA_GPTB_SIGNATURE_BYTES    "EFI PART"
#define KIRA_GPTB_SIGNATURE_LEN      8U
#define KIRA_GPTB_REVISION_1_0       0x00010000U
#define KIRA_GPTB_HEADER_SIZE        92U
#define KIRA_GPTB_PART_ENTRY_SIZE    128U
#define KIRA_GPTB_PRIMARY_LBA        1ULL
#define KIRA_GPTB_PRIMARY_ARRAY_LBA  2ULL
#define KIRA_GPTB_DEFAULT_ENTRIES    128U
#define KIRA_GPTB_DEFAULT_SECTOR_SZ  512U

/* Verification & initialization status codes */
typedef enum {
    KIRA_GPTB_OK = 0,
    KIRA_GPTB_ERR_INVALID_ARG = -1,
    KIRA_GPTB_ERR_BAD_SIGNATURE = -2,
    KIRA_GPTB_ERR_BAD_REVISION = -3,
    KIRA_GPTB_ERR_BAD_HEADER_SIZE = -4,
    KIRA_GPTB_ERR_BAD_RESERVED = -5,
    KIRA_GPTB_ERR_BAD_ENTRY_SIZE = -6,
    KIRA_GPTB_ERR_BAD_GEOMETRY = -7,
    KIRA_GPTB_ERR_LBA_MISMATCH = -8,
    KIRA_GPTB_ERR_HEADER_CRC = -9,
    KIRA_GPTB_ERR_PART_ARRAY_CRC = -10
} kira_gptb_status_t;

/* Auto-repair outcome codes */
typedef enum {
    KIRA_GPTB_REPAIR_NONE = 0,             /* Both primary and backup are healthy and synced */
    KIRA_GPTB_REPAIR_PRIMARY_RESTORED = 1, /* Primary was corrupt; reconstructed from backup */
    KIRA_GPTB_REPAIR_BACKUP_RESTORED = 2,  /* Backup was corrupt; reconstructed from primary */
    KIRA_GPTB_REPAIR_BOTH_CORRUPT = -1,    /* Both headers are corrupt; repair aborted safely */
    KIRA_GPTB_REPAIR_MISMATCH = -2,        /* Both valid individually but inconsistent mirrors */
    KIRA_GPTB_REPAIR_INVALID_ARG = -3      /* Invalid pointers or parameters */
} kira_gptb_repair_result_t;

/* Decoded 92-byte UEFI GPT header */
typedef struct {
    uint8_t  signature[KIRA_GPTB_SIGNATURE_LEN]; /* "EFI PART" */
    uint32_t revision;                           /* 0x00010000 */
    uint32_t header_size;                        /* 92 */
    uint32_t header_crc32;                       /* IEEE 802.3 CRC32 (bytes 16..19 zeroed) */
    uint32_t reserved;                           /* Must be 0 */
    uint64_t my_lba;                             /* LBA of this header */
    uint64_t alternate_lba;                      /* LBA of mirror header */
    uint64_t first_usable_lba;                   /* First usable LBA for partitions */
    uint64_t last_usable_lba;                    /* Last usable LBA for partitions */
    uint8_t  disk_guid[16];                      /* Unique disk GUID */
    uint64_t part_entry_lba;                     /* Starting LBA of partition entry array */
    uint32_t num_part_entries;                   /* Number of partition entries (e.g. 128) */
    uint32_t part_entry_size;                    /* Size of each entry (128) */
    uint32_t part_array_crc32;                   /* IEEE 802.3 CRC32 of partition entry array */
} kira_gptb_header_t;

/* Detailed diagnostic report for auto-repair operations */
typedef struct {
    kira_gptb_status_t primary_status_before;
    kira_gptb_status_t backup_status_before;
    kira_gptb_status_t primary_status_after;
    kira_gptb_status_t backup_status_after;
    uint32_t           repaired_header_crc32;
} kira_gptb_repair_report_t;

/* Standard IEEE 802.3 CRC32 (reflected polynomial 0xEDB88320, init/final XOR 0xFFFFFFFF) */
uint32_t kira_gptb_crc32_update(uint32_t crc, const void *data, size_t len);
uint32_t kira_gptb_crc32(const void *data, size_t len);

/* Exact 92-byte little-endian UEFI wire serialization & deserialization */
kira_gptb_status_t kira_gptb_serialize_header(const kira_gptb_header_t *hdr,
                                              uint8_t out_buf[KIRA_GPTB_HEADER_SIZE]);
kira_gptb_status_t kira_gptb_deserialize_header(const uint8_t in_buf[KIRA_GPTB_HEADER_SIZE],
                                                kira_gptb_header_t *hdr);

/* Compute the UEFI header CRC32 over the 92-byte serialized header with header_crc32 zeroed */
uint32_t kira_gptb_compute_header_crc32(const kira_gptb_header_t *hdr);

/*
 * Initialize a synced Primary (LBA 1) + Backup (total_lbas - 1) UEFI GPT header pair
 * with exact recalculated header_crc32 and part_array_crc32.
 * If part_array is NULL, part_array_crc32 is computed over (num_part_entries * 128) zero bytes.
 */
kira_gptb_status_t kira_gptb_init_pair(kira_gptb_header_t *primary,
                                       kira_gptb_header_t *backup,
                                       uint64_t total_lbas,
                                       uint32_t sector_size,
                                       const uint8_t disk_guid[16],
                                       const uint8_t *part_array,
                                       uint32_t num_part_entries);

/*
 * Verify a single GPT header (signature, revision, header_size, reserved, geometry,
 * expected LBA if expected_lba != 0, header_crc32, and optionally part_array_crc32
 * when part_array != NULL).
 */
kira_gptb_status_t kira_gptb_verify_header(const kira_gptb_header_t *hdr,
                                           uint64_t expected_lba,
                                           const uint8_t *part_array,
                                           size_t part_array_len);

/*
 * Dual-CRC32 Auto-Repair Engine:
 * Verifies primary (LBA 1) and backup (last_lba) GPT headers (and optional partition arrays).
 * - If both are healthy and consistent mirrors: returns KIRA_GPTB_REPAIR_NONE.
 * - If primary is corrupt and backup is healthy: deterministically reconstructs primary from
 *   backup (swapping my_lba <-> alternate_lba, restoring part_entry_lba = 2, recomputing CRC32).
 * - If backup is corrupt and primary is healthy: deterministically reconstructs backup from
 *   primary (swapping my_lba <-> alternate_lba, restoring part_entry_lba = last_usable_lba + 1,
 *   recomputing CRC32).
 * - If both are corrupt: leaves both untouched and returns KIRA_GPTB_REPAIR_BOTH_CORRUPT.
 */
kira_gptb_repair_result_t kira_gptb_auto_repair(kira_gptb_header_t *primary,
                                                kira_gptb_header_t *backup,
                                                uint64_t last_lba,
                                                const uint8_t *primary_part_array,
                                                const uint8_t *backup_part_array,
                                                size_t part_array_len,
                                                kira_gptb_repair_report_t *report);

/*
 * Raw 92-byte wire-buffer auto-repair wrapper:
 * Deserializes raw primary and backup 92-byte buffers, runs kira_gptb_auto_repair(),
 * and re-serializes the repaired header back into its 92-byte buffer on repair.
 */
kira_gptb_repair_result_t kira_gptb_auto_repair_raw(uint8_t primary_raw[KIRA_GPTB_HEADER_SIZE],
                                                    uint8_t backup_raw[KIRA_GPTB_HEADER_SIZE],
                                                    uint64_t last_lba,
                                                    const uint8_t *primary_part_array,
                                                    const uint8_t *backup_part_array,
                                                    size_t part_array_len,
                                                    kira_gptb_repair_report_t *report);

/* Human-readable string helpers */
const char *kira_gptb_status_str(kira_gptb_status_t status);
const char *kira_gptb_repair_str(kira_gptb_repair_result_t result);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GPT_BACKUP_H */
