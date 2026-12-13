#ifndef KIRA_EFI_GPT_BOOT_H
#define KIRA_EFI_GPT_BOOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v2.7.0 — Zero-GRUB KiraBoot UEFI BootOrder & EFI_LOAD_OPTION Codec
 * Implements UEFI Specification Section 3.1.3 (EFI_LOAD_OPTION / Boot####),
 * Section 10.3 (EFI_DEVICE_PATH_PROTOCOL: HardDrive + FilePath + EndEntire),
 * Section 5.3 (GPT Header & Partition Table Overlap / LBA Bounds Hardening),
 * and BootOrder uint16_t array encoding/decoding/promotion.
 * ========================================================================= */

/* Status / error codes */
#define KIRA_EFIBOOT_OK             0
#define KIRA_EFIBOOT_ERR_INVALID   -1
#define KIRA_EFIBOOT_ERR_OVERFLOW  -2
#define KIRA_EFIBOOT_ERR_FORMAT    -3
#define KIRA_EFIBOOT_ERR_NOT_FOUND -4
#define KIRA_EFIBOOT_ERR_OVERLAP   -5
#define KIRA_EFIBOOT_ERR_BOUNDS    -6
#define KIRA_EFIBOOT_ERR_CRC       -7

/* GPT Partition Table constants (UEFI Spec Section 5.3) */
#define KIRA_EFIGPT_SIGNATURE            "EFI PART"
#define KIRA_EFIGPT_SIGNATURE_LEN        8u
#define KIRA_EFIGPT_HEADER_MIN_SIZE      92u
#define KIRA_EFIGPT_MIN_PART_ENTRY_SIZE  128u
#define KIRA_EFIGPT_MAX_PART_ENTRIES     128u

/* EFI_LOAD_OPTION Attributes (UEFI Spec Section 3.1.3) */
#define KIRA_EFIBOOT_LOAD_OPTION_ACTIVE          0x00000001u
#define KIRA_EFIBOOT_LOAD_OPTION_FORCE_RECONNECT 0x00000002u
#define KIRA_EFIBOOT_LOAD_OPTION_HIDDEN          0x00000008u
#define KIRA_EFIBOOT_LOAD_OPTION_CATEGORY_MASK   0x00001F00u
#define KIRA_EFIBOOT_LOAD_OPTION_CATEGORY_BOOT   0x00000000u
#define KIRA_EFIBOOT_LOAD_OPTION_CATEGORY_APP    0x00000100u

/* EFI_DEVICE_PATH_PROTOCOL Type / SubType constants (UEFI Spec Section 10.3) */
#define KIRA_EFIBOOT_DP_TYPE_MEDIA          0x04u
#define KIRA_EFIBOOT_DP_SUBTYPE_HARDDRIVE   0x01u
#define KIRA_EFIBOOT_DP_SUBTYPE_FILEPATH    0x04u

#define KIRA_EFIBOOT_DP_TYPE_END            0x7Fu
#define KIRA_EFIBOOT_DP_SUBTYPE_END_INST    0x01u
#define KIRA_EFIBOOT_DP_SUBTYPE_END_ENTIRE  0xFFu

/* Fixed sizes in UEFI binary wire format */
#define KIRA_EFIBOOT_DP_HEADER_SIZE         4u
#define KIRA_EFIBOOT_DP_HARDDRIVE_SIZE      42u
#define KIRA_EFIBOOT_DP_END_SIZE            4u
#define KIRA_EFIBOOT_LOAD_OPT_HEADER_SIZE   6u

/* HardDrive Device Path MBRType & SignatureType (UEFI Spec 10.3.5.1) */
#define KIRA_EFIBOOT_MBR_TYPE_PCAT          0x01u
#define KIRA_EFIBOOT_MBR_TYPE_GPT           0x02u

#define KIRA_EFIBOOT_SIG_TYPE_NONE          0x00u
#define KIRA_EFIBOOT_SIG_TYPE_MBR           0x01u
#define KIRA_EFIBOOT_SIG_TYPE_GUID          0x02u

/* Stack-friendly buffer capacities */
#define KIRA_EFIBOOT_MAX_DESC_BYTES         256u
#define KIRA_EFIBOOT_MAX_PATH_BYTES         512u
#define KIRA_EFIBOOT_MAX_OPT_DATA           1024u
#define KIRA_EFIBOOT_MAX_ORDER_ENTRIES      128u
#define KIRA_EFIBOOT_VARNAME_LEN            9u   /* "Boot####\0" */
#define KIRA_EFIBOOT_GUID_STR_LEN           37u  /* "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx\0" */

/* MEDIA_HARDDRIVE_DP (Type 4, SubType 1, Length 42) */
typedef struct kira_efiboot_hd_dp {
    bool     present;
    uint32_t partition_number;    /* 1-based GPT/MBR partition index */
    uint64_t partition_start_lba; /* Starting LBA on disk */
    uint64_t partition_size_lba;  /* Partition size in LBA blocks */
    uint8_t  signature[16];       /* 16-byte UEFI mixed-endian GPT GUID or MBR sig */
    uint8_t  mbr_type;            /* KIRA_EFIBOOT_MBR_TYPE_GPT (0x02) or PCAT (0x01) */
    uint8_t  signature_type;      /* KIRA_EFIBOOT_SIG_TYPE_GUID (0x02) */
} kira_efiboot_hd_dp_t;

/* Decoded/encodable EFI_LOAD_OPTION representation */
typedef struct kira_efiboot_load_option {
    uint32_t             attributes;
    char                 description[KIRA_EFIBOOT_MAX_DESC_BYTES];
    kira_efiboot_hd_dp_t hd;
    char                 file_path[KIRA_EFIBOOT_MAX_PATH_BYTES];
    uint8_t              optional_data[KIRA_EFIBOOT_MAX_OPT_DATA];
    size_t               optional_data_len;
    uint16_t             raw_file_path_list_len; /* Set during decode */
    size_t               unknown_dp_nodes;       /* Count of non-HD/FP nodes skipped on decode */
} kira_efiboot_load_option_t;

/* UEFI GPT Header (UEFI Spec Section 5.3.2) */
typedef struct kira_efigpt_header {
    uint8_t  signature[8];        /* "EFI PART" */
    uint32_t revision;            /* Typically 0x00010000 */
    uint32_t header_size;         /* >= 92 bytes */
    uint64_t my_lba;
    uint64_t alternate_lba;
    uint64_t first_usable_lba;    /* First LBA usable for partitions */
    uint64_t last_usable_lba;     /* Last LBA usable for partitions (inclusive) */
    uint8_t  disk_guid[16];
    uint64_t part_entry_lba;
    uint32_t num_part_entries;    /* Guarded: <= KIRA_EFIGPT_MAX_PART_ENTRIES (128) */
    uint32_t part_entry_size;     /* Guarded: >= KIRA_EFIGPT_MIN_PART_ENTRY_SIZE (128) */
} kira_efigpt_header_t;

/* UEFI GPT Partition Entry (UEFI Spec Section 5.3.3) */
typedef struct kira_efigpt_part_entry {
    uint8_t  type_guid[16];       /* All-zero => unused/empty entry */
    uint8_t  unique_guid[16];
    uint64_t first_lba;           /* Inclusive starting LBA */
    uint64_t last_lba;            /* Inclusive ending LBA */
    uint64_t attributes;
    uint16_t name_utf16[36];      /* 72-byte UTF-16LE partition name */
} kira_efigpt_part_entry_t;

/* -------------------------------------------------------------------------
 * Initialization & Formatting Helpers
 * ------------------------------------------------------------------------- */

/* Zero-initializes an EFI_LOAD_OPTION struct with sane defaults. */
void kira_efiboot_load_option_init(kira_efiboot_load_option_t *opt);

/* Formats a boot entry number into UEFI variable name "Boot####" (uppercase hex). */
int kira_efiboot_format_varname(uint16_t boot_num, char out_name[KIRA_EFIBOOT_VARNAME_LEN]);

/* Parses a UEFI "Boot####" variable name into its uint16_t boot number. */
int kira_efiboot_parse_varname(const char *name, uint16_t *out_boot_num);

/* Converts canonical UUID string "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
 * into 16-byte UEFI mixed-endian GUID binary layout. */
int kira_efiboot_guid_parse(const char *guid_str, uint8_t out_guid[16]);

/* Formats 16-byte UEFI mixed-endian GUID into lowercase canonical string. */
int kira_efiboot_guid_format(const uint8_t guid[16], char out_str[KIRA_EFIBOOT_GUID_STR_LEN]);

/* -------------------------------------------------------------------------
 * UTF-8 <-> UTF-16LE Helpers
 * ------------------------------------------------------------------------- */

/* Encodes NUL-terminated UTF-8 string into NUL-terminated UTF-16LE byte buffer.
 * Writes total encoded byte count (including 2-byte NUL) into *out_bytes. */
int kira_efiboot_utf8_to_utf16le(const char *utf8,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_bytes);

/* Decodes UTF-16LE byte buffer (stops at first 0x0000 or max_bytes) into
 * NUL-terminated UTF-8 string. If out_consumed_bytes is non-NULL, writes the
 * number of input bytes consumed (including the 2-byte NUL terminator if found). */
int kira_efiboot_utf16le_to_utf8(const uint8_t *in_buf,
                                 size_t in_len,
                                 bool require_nul,
                                 char *out_utf8,
                                 size_t out_cap,
                                 size_t *out_consumed_bytes);

/* Convenience helpers for UTF-16LE kernel command-line in optional_data */
int kira_efiboot_set_args_utf16(kira_efiboot_load_option_t *opt, const char *utf8_args);
int kira_efiboot_get_args_utf16(const kira_efiboot_load_option_t *opt,
                                char *out_utf8,
                                size_t out_cap);

/* -------------------------------------------------------------------------
 * EFI_LOAD_OPTION (Boot####) Binary Codec (UEFI Spec Section 3.1.3)
 * ------------------------------------------------------------------------- */

/* Encodes an EFI_LOAD_OPTION into UEFI binary wire format. */
int kira_efiboot_load_option_encode(const kira_efiboot_load_option_t *opt,
                                    uint8_t *out_buf,
                                    size_t out_cap,
                                    size_t *out_len);

/* Decodes a UEFI binary EFI_LOAD_OPTION payload into structured form. */
int kira_efiboot_load_option_decode(const uint8_t *buf,
                                    size_t buf_len,
                                    kira_efiboot_load_option_t *out_opt);

/* -------------------------------------------------------------------------
 * BootOrder (uint16_t[]) Binary Codec & Priority Manipulation
 * ------------------------------------------------------------------------- */

/* Encodes an array of uint16_t boot numbers into packed little-endian bytes. */
int kira_efiboot_order_encode(const uint16_t *entries,
                              size_t count,
                              uint8_t *out_buf,
                              size_t out_cap,
                              size_t *out_len);

/* Decodes packed little-endian BootOrder bytes into a uint16_t array. */
int kira_efiboot_order_decode(const uint8_t *buf,
                              size_t buf_len,
                              uint16_t *out_entries,
                              size_t max_entries,
                              size_t *out_count);

/* Promotes boot_num to index 0 (highest priority) in entries.
 * If boot_num already exists, moves it to index 0 (and removes any duplicates).
 * If absent, inserts it at index 0 and increments *io_count. */
int kira_efiboot_order_promote(uint16_t *entries,
                               size_t *io_count,
                               size_t max_entries,
                               uint16_t boot_num);

/* Removes all occurrences of boot_num from entries, preserving relative order.
 * Returns KIRA_EFIBOOT_OK if at least one entry was removed, or
 * KIRA_EFIBOOT_ERR_NOT_FOUND if boot_num was not present. */
int kira_efiboot_order_remove(uint16_t *entries,
                              size_t *io_count,
                              uint16_t boot_num);

/* Finds the index of boot_num in entries; returns -1 if not found. */
int kira_efiboot_order_find(const uint16_t *entries,
                            size_t count,
                            uint16_t boot_num);

/* -------------------------------------------------------------------------
 * GPT Partition Table Validation & LBA Bounds Hardening (UEFI Spec 5.3)
 * ------------------------------------------------------------------------- */

/* Returns true if the GPT partition entry has an all-zero Type GUID (unused). */
bool kira_efigpt_part_is_empty(const kira_efigpt_part_entry_t *entry);

/* Validates a GPT header: signature, header_size >= 92, part_entry_size >= 128,
 * num_part_entries <= 128, no entry-table size overflow, and usable LBA order. */
int kira_efigpt_validate_header(const kira_efigpt_header_t *hdr);

/* Validates that all non-empty GPT partition entries have non-inverted LBA
 * ranges (first_lba <= last_lba), lie within [first_usable_lba, last_usable_lba],
 * and have no pairwise overlapping LBA ranges (a.first_lba <= b.last_lba &&
 * b.first_lba <= a.last_lba). Also guards against num_entries > 128 overflow. */
int kira_efigpt_validate_no_overlaps(const kira_efigpt_part_entry_t *entries,
                                     size_t num_entries,
                                     uint64_t first_usable_lba,
                                     uint64_t last_usable_lba);

/* Validates a GPT header together with its decoded partition entry array,
 * invoking kira_efigpt_validate_header() and kira_efigpt_validate_no_overlaps(). */
int kira_efigpt_validate_table(const kira_efigpt_header_t *hdr,
                               const kira_efigpt_part_entry_t *entries,
                               size_t entries_count);

/* Parses raw little-endian GPT header + partition entry array buffers, enforces
 * part_entry_size >= 128 and num_part_entries <= 128 overflow guards, and runs
 * kira_efigpt_validate_no_overlaps() on the parsed entries. */
int kira_efigpt_parse_and_validate_table(const uint8_t *header_buf,
                                         size_t header_len,
                                         const uint8_t *entries_buf,
                                         size_t entries_len,
                                         kira_efigpt_header_t *out_hdr,
                                         kira_efigpt_part_entry_t *out_entries,
                                         size_t out_entries_cap,
                                         size_t *out_active_count);

/* Validates both the GPT header CRC32 (with HeaderCRC32 bytes 16..19 zeroed)
 * and the GPT partition entry array CRC32 using standard IEEE 802.3 CRC-32.
 * Returns KIRA_EFIBOOT_OK on success or KIRA_EFIBOOT_ERR_CRC on mismatch. */
int kira_efigpt_verify_table_crc32(const uint8_t *header_buf,
                                   size_t header_len,
                                   const uint8_t *entries_buf,
                                   size_t entries_len);

/* -------------------------------------------------------------------------
 * GPT A/B Boot-Try Counter Decrement & Peer-Slot Fallback (RFC-W23-T1 N24)
 * ------------------------------------------------------------------------- */

/* Decrements the remaining boot-try counter for active_slot (0 = A, 1 = B).
 * - Validates tries != NULL, next_slot_out != NULL, and active_slot <= 1.
 * - If tries[active_slot] > 0, decrements it; if still > 0, sets
 *   *next_slot_out = active_slot and returns 0.
 * - If tries[active_slot] == 0 and peer tries[active_slot ^ 1] > 0, switches
 *   *next_slot_out = active_slot ^ 1 and returns 0.
 * - If both slots have 0 tries remaining (or arguments are invalid), returns -1
 *   (rescue shell required). */
int kira_gpt_ab_decrement_try(uint8_t tries[2],
                              uint8_t active_slot,
                              uint8_t *next_slot_out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EFI_GPT_BOOT_H */
