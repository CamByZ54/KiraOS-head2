#include "kira_gpt_backup.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void test_ieee_crc32_vectors(void) {
    /* Standard IEEE 802.3 CRC32 check vector: "123456789" -> 0xCBF43926 */
    const char *vec = "123456789";
    uint32_t crc = kira_gptb_crc32(vec, 9U);
    assert(crc == 0xCBF43926U);

    /* Streaming update must match single-shot CRC32 */
    uint32_t s = 0U;
    s = kira_gptb_crc32_update(s, "1234", 4U);
    s = kira_gptb_crc32_update(s, "56789", 5U);
    assert(s == 0xCBF43926U);

    /* Empty buffer CRC32 is 0 */
    assert(kira_gptb_crc32("", 0U) == 0U);
}

static void test_init_and_verify_pair(void) {
    const uint64_t total_lbas = 20480ULL; /* 10 MiB @ 512B sectors */
    const uint64_t last_lba   = total_lbas - 1ULL;
    const uint8_t disk_guid[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01
    };

    uint8_t part_array[KIRA_GPTB_DEFAULT_ENTRIES * KIRA_GPTB_PART_ENTRY_SIZE];
    memset(part_array, 0, sizeof(part_array));
    /* Populate partition entry 0 with a realistic EFI System Partition GUID + LBA range */
    part_array[0] = 0x28;
    part_array[1] = 0x73;
    part_array[2] = 0x2A;
    part_array[3] = 0xC1;
    part_array[32] = 34; /* starting_lba = 34 */
    part_array[40] = 0xFF;

    kira_gptb_header_t primary;
    kira_gptb_header_t backup;
    kira_gptb_status_t st = kira_gptb_init_pair(
        &primary, &backup, total_lbas, KIRA_GPTB_DEFAULT_SECTOR_SZ,
        disk_guid, part_array, KIRA_GPTB_DEFAULT_ENTRIES);
    assert(st == KIRA_GPTB_OK);

    /* Verify exact UEFI geometry & header fields */
    assert(memcmp(primary.signature, "EFI PART", 8U) == 0);
    assert(primary.revision == 0x00010000U);
    assert(primary.header_size == 92U);
    assert(primary.reserved == 0U);
    assert(primary.my_lba == 1ULL);
    assert(primary.alternate_lba == last_lba);
    assert(primary.first_usable_lba == 34ULL);
    assert(primary.last_usable_lba == last_lba - 33ULL);
    assert(primary.part_entry_lba == 2ULL);
    assert(primary.num_part_entries == 128U);
    assert(primary.part_entry_size == 128U);

    assert(backup.my_lba == last_lba);
    assert(backup.alternate_lba == 1ULL);
    assert(backup.first_usable_lba == primary.first_usable_lba);
    assert(backup.last_usable_lba == primary.last_usable_lba);
    assert(backup.part_entry_lba == primary.last_usable_lba + 1ULL);
    assert(backup.part_array_crc32 == primary.part_array_crc32);
    assert(backup.header_crc32 != primary.header_crc32);

    /* Both headers must pass dual-CRC32 verification */
    assert(kira_gptb_verify_header(&primary, 1ULL, part_array, sizeof(part_array)) == KIRA_GPTB_OK);
    assert(kira_gptb_verify_header(&backup, last_lba, part_array, sizeof(part_array)) == KIRA_GPTB_OK);

    /* Auto-repair on healthy pair reports NONE */
    kira_gptb_repair_report_t rep;
    kira_gptb_repair_result_t r = kira_gptb_auto_repair(
        &primary, &backup, last_lba, part_array, part_array, sizeof(part_array), &rep);
    assert(r == KIRA_GPTB_REPAIR_NONE);
    assert(rep.primary_status_before == KIRA_GPTB_OK);
    assert(rep.backup_status_before == KIRA_GPTB_OK);

    /* Verify partition array corruption is detected */
    part_array[64] ^= 0x01U;
    assert(kira_gptb_verify_header(&primary, 1ULL, part_array, sizeof(part_array)) ==
           KIRA_GPTB_ERR_PART_ARRAY_CRC);
}

static void test_exhaustive_single_bit_repair(void) {
    const uint64_t total_lbas = 65536ULL;
    const uint64_t last_lba   = total_lbas - 1ULL;
    const uint8_t disk_guid[16] = {
        0xDE, 0xAD, 0xBE, 0xEF, 0x4B, 0x49, 0x52, 0x41,
        0x33, 0x2E, 0x32, 0x2E, 0x30, 0x47, 0x50, 0x54
    };

    kira_gptb_header_t orig_pri;
    kira_gptb_header_t orig_bak;
    assert(kira_gptb_init_pair(
        &orig_pri, &orig_bak, total_lbas, KIRA_GPTB_DEFAULT_SECTOR_SZ,
        disk_guid, NULL, KIRA_GPTB_DEFAULT_ENTRIES) == KIRA_GPTB_OK);

    uint8_t orig_pri_raw[KIRA_GPTB_HEADER_SIZE];
    uint8_t orig_bak_raw[KIRA_GPTB_HEADER_SIZE];
    assert(kira_gptb_serialize_header(&orig_pri, orig_pri_raw) == KIRA_GPTB_OK);
    assert(kira_gptb_serialize_header(&orig_bak, orig_bak_raw) == KIRA_GPTB_OK);

    /* Exhaustively flip every single bit (92 * 8 = 736 bits) in Primary and verify deterministic repair */
    for (size_t byte_idx = 0; byte_idx < KIRA_GPTB_HEADER_SIZE; ++byte_idx) {
        for (unsigned int bit = 0; bit < 8U; ++bit) {
            uint8_t pri_raw[KIRA_GPTB_HEADER_SIZE];
            uint8_t bak_raw[KIRA_GPTB_HEADER_SIZE];
            memcpy(pri_raw, orig_pri_raw, sizeof(pri_raw));
            memcpy(bak_raw, orig_bak_raw, sizeof(bak_raw));

            pri_raw[byte_idx] ^= (uint8_t)(1U << bit);

            kira_gptb_repair_report_t rep;
            kira_gptb_repair_result_t res = kira_gptb_auto_repair_raw(
                pri_raw, bak_raw, last_lba, NULL, NULL, 0U, &rep);
            assert(res == KIRA_GPTB_REPAIR_PRIMARY_RESTORED);
            assert(rep.primary_status_before != KIRA_GPTB_OK);
            assert(rep.backup_status_before == KIRA_GPTB_OK);
            assert(rep.primary_status_after == KIRA_GPTB_OK);
            assert(rep.repaired_header_crc32 == orig_pri.header_crc32);
            assert(memcmp(pri_raw, orig_pri_raw, KIRA_GPTB_HEADER_SIZE) == 0);
            assert(memcmp(bak_raw, orig_bak_raw, KIRA_GPTB_HEADER_SIZE) == 0);
        }
    }

    /* Exhaustively flip every single bit (92 * 8 = 736 bits) in Backup and verify deterministic repair */
    for (size_t byte_idx = 0; byte_idx < KIRA_GPTB_HEADER_SIZE; ++byte_idx) {
        for (unsigned int bit = 0; bit < 8U; ++bit) {
            uint8_t pri_raw[KIRA_GPTB_HEADER_SIZE];
            uint8_t bak_raw[KIRA_GPTB_HEADER_SIZE];
            memcpy(pri_raw, orig_pri_raw, sizeof(pri_raw));
            memcpy(bak_raw, orig_bak_raw, sizeof(bak_raw));

            bak_raw[byte_idx] ^= (uint8_t)(1U << bit);

            kira_gptb_repair_report_t rep;
            kira_gptb_repair_result_t res = kira_gptb_auto_repair_raw(
                pri_raw, bak_raw, last_lba, NULL, NULL, 0U, &rep);
            assert(res == KIRA_GPTB_REPAIR_BACKUP_RESTORED);
            assert(rep.primary_status_before == KIRA_GPTB_OK);
            assert(rep.backup_status_before != KIRA_GPTB_OK);
            assert(rep.backup_status_after == KIRA_GPTB_OK);
            assert(rep.repaired_header_crc32 == orig_bak.header_crc32);
            assert(memcmp(pri_raw, orig_pri_raw, KIRA_GPTB_HEADER_SIZE) == 0);
            assert(memcmp(bak_raw, orig_bak_raw, KIRA_GPTB_HEADER_SIZE) == 0);
        }
    }
}

static void test_both_corrupt_fails_safely(void) {
    const uint64_t total_lbas = 4096ULL;
    const uint64_t last_lba   = total_lbas - 1ULL;
    const uint8_t disk_guid[16] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10
    };

    kira_gptb_header_t primary;
    kira_gptb_header_t backup;
    assert(kira_gptb_init_pair(
        &primary, &backup, total_lbas, 4096U, disk_guid, NULL, 128U) == KIRA_GPTB_OK);

    /* Corrupt both primary and backup */
    primary.disk_guid[3] ^= 0x80U;
    backup.header_crc32  ^= 0x01U;

    kira_gptb_header_t pri_snapshot = primary;
    kira_gptb_header_t bak_snapshot = backup;

    kira_gptb_repair_report_t rep;
    kira_gptb_repair_result_t res = kira_gptb_auto_repair(
        &primary, &backup, last_lba, NULL, NULL, 0U, &rep);
    assert(res == KIRA_GPTB_REPAIR_BOTH_CORRUPT);
    assert(rep.primary_status_before == KIRA_GPTB_ERR_HEADER_CRC);
    assert(rep.backup_status_before == KIRA_GPTB_ERR_HEADER_CRC);

    /* Ensure neither header was mutated when both are corrupt */
    assert(memcmp(&primary, &pri_snapshot, sizeof(primary)) == 0);
    assert(memcmp(&backup, &bak_snapshot, sizeof(backup)) == 0);

    /* Also test split-brain mismatch (both valid CRCs individually, but different disk GUIDs) */
    const uint8_t other_guid[16] = {
        0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00
    };
    kira_gptb_header_t pri_a, bak_a, pri_b, bak_b;
    assert(kira_gptb_init_pair(&pri_a, &bak_a, total_lbas, 4096U, disk_guid, NULL, 128U) == KIRA_GPTB_OK);
    assert(kira_gptb_init_pair(&pri_b, &bak_b, total_lbas, 4096U, other_guid, NULL, 128U) == KIRA_GPTB_OK);
    assert(kira_gptb_auto_repair(&pri_a, &bak_b, last_lba, NULL, NULL, 0U, NULL) ==
           KIRA_GPTB_REPAIR_MISMATCH);
}

int main(void) {
    test_ieee_crc32_vectors();
    test_init_and_verify_pair();
    test_exhaustive_single_bit_repair();
    test_both_corrupt_fails_safely();

    printf("PASS: test_gpt_backup (CRC32=0xCBF43926, 92B UEFI GPT, 1472/1472 single-bit repairs, dual-corrupt safe-fail)\n");
    return 0;
}
