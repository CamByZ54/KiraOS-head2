#include "kira_efi_gpt_boot.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_guid_and_varname(void) {
    const char *esp_guid_str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    uint8_t guid[16];
    assert(kira_efiboot_guid_parse(esp_guid_str, guid) == KIRA_EFIBOOT_OK);

    /* Verify UEFI mixed-endian bytes for EFI System Partition GUID */
    const uint8_t expected[16] = {
        0x28, 0x73, 0x2A, 0xC1,
        0x1F, 0xF8,
        0xD2, 0x11,
        0xBA, 0x4B,
        0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
    };
    assert(memcmp(guid, expected, 16) == 0);

    char roundtrip[KIRA_EFIBOOT_GUID_STR_LEN];
    assert(kira_efiboot_guid_format(guid, roundtrip) == KIRA_EFIBOOT_OK);
    assert(strcmp(roundtrip, esp_guid_str) == 0);

    /* Malformed GUIDs rejected */
    assert(kira_efiboot_guid_parse("not-a-guid", guid) == KIRA_EFIBOOT_ERR_FORMAT);
    assert(kira_efiboot_guid_parse("c12a7328-f81f-11d2-ba4b-00a0c93ec93z", guid) == KIRA_EFIBOOT_ERR_FORMAT);

    /* Boot#### formatting & parsing */
    char vname[KIRA_EFIBOOT_VARNAME_LEN];
    assert(kira_efiboot_format_varname(0x0003u, vname) == KIRA_EFIBOOT_OK);
    assert(strcmp(vname, "Boot0003") == 0);

    uint16_t parsed_num = 0;
    assert(kira_efiboot_parse_varname("Boot00A4", &parsed_num) == KIRA_EFIBOOT_OK);
    assert(parsed_num == 0x00A4u);
    assert(kira_efiboot_parse_varname("Boot123", &parsed_num) == KIRA_EFIBOOT_ERR_FORMAT);
    assert(kira_efiboot_parse_varname("Load0001", &parsed_num) == KIRA_EFIBOOT_ERR_FORMAT);
}

static void test_utf8_utf16le_codec(void) {
    /* ASCII + 2-byte + 3-byte + 4-byte surrogate pair */
    const char *src = "KiraOS \xC3\xA9 \xE2\x9C\x93 \xF0\x9F\x9A\x80";
    uint8_t u16[128];
    size_t u16_len = 0;
    assert(kira_efiboot_utf8_to_utf16le(src, u16, sizeof(u16), &u16_len) == KIRA_EFIBOOT_OK);

    /* 7 ASCII + 1 (0x00E9) + 1 space + 1 (0x2713) + 1 space + 2 surrogates + 1 NUL = 14 units = 28 bytes */
    assert(u16_len == 28u);
    assert(u16[u16_len - 2] == 0x00u && u16[u16_len - 1] == 0x00u);

    char dst[128];
    size_t consumed = 0;
    assert(kira_efiboot_utf16le_to_utf8(u16, u16_len, true, dst, sizeof(dst), &consumed) == KIRA_EFIBOOT_OK);
    assert(consumed == u16_len);
    assert(strcmp(dst, src) == 0);

    /* Reject unpaired high surrogate */
    const uint8_t bad_surrogate[4] = { 0x00u, 0xD8u, 0x00u, 0x00u };
    assert(kira_efiboot_utf16le_to_utf8(bad_surrogate, sizeof(bad_surrogate), true, dst, sizeof(dst), NULL) == KIRA_EFIBOOT_ERR_FORMAT);

    /* Reject missing NUL when require_nul is true */
    const uint8_t no_nul[4] = { 'A', 0x00u, 'B', 0x00u };
    assert(kira_efiboot_utf16le_to_utf8(no_nul, sizeof(no_nul), true, dst, sizeof(dst), NULL) == KIRA_EFIBOOT_ERR_FORMAT);
}

static void test_load_option_full_roundtrip(void) {
    kira_efiboot_load_option_t opt;
    kira_efiboot_load_option_init(&opt);

    opt.attributes = KIRA_EFIBOOT_LOAD_OPTION_ACTIVE | KIRA_EFIBOOT_LOAD_OPTION_HIDDEN;
    snprintf(opt.description, sizeof(opt.description), "KiraOS Zero-GRUB Slot A");

    opt.hd.present = true;
    opt.hd.partition_number = 1u;
    opt.hd.partition_start_lba = 2048ull;
    opt.hd.partition_size_lba = 1048576ull;
    opt.hd.mbr_type = KIRA_EFIBOOT_MBR_TYPE_GPT;
    opt.hd.signature_type = KIRA_EFIBOOT_SIG_TYPE_GUID;
    assert(kira_efiboot_guid_parse("11223344-5566-7788-99aa-bbccddeeff00", opt.hd.signature) == KIRA_EFIBOOT_OK);

    snprintf(opt.file_path, sizeof(opt.file_path), "\\EFI\\KiraOS\\BOOTX64.EFI");
    assert(kira_efiboot_set_args_utf16(&opt, "root=PARTUUID=11223344-5566-7788-99aa-bbccddeeff00 ro quiet") == KIRA_EFIBOOT_OK);

    uint8_t wire[2048];
    size_t wire_len = 0;
    assert(kira_efiboot_load_option_encode(&opt, wire, sizeof(wire), &wire_len) == KIRA_EFIBOOT_OK);

    /* Verify wire-level binary header layout (UEFI Spec 3.1.3) */
    uint32_t raw_attrs = (uint32_t)wire[0]
                       | ((uint32_t)wire[1] << 8)
                       | ((uint32_t)wire[2] << 16)
                       | ((uint32_t)wire[3] << 24);
    assert(raw_attrs == (KIRA_EFIBOOT_LOAD_OPTION_ACTIVE | KIRA_EFIBOOT_LOAD_OPTION_HIDDEN));

    uint16_t raw_dp_len = (uint16_t)((uint16_t)wire[4] | ((uint16_t)wire[5] << 8));
    /* Expected FilePathList length:
     * HD DP (42) + FilePath DP (4 + (23 + 1)*2 = 52) + EndEntire DP (4) = 98 bytes */
    assert(raw_dp_len == 42u + 52u + 4u);

    /* Verify MEDIA_HARDDRIVE_DP header at offset 6 + (23 + 1)*2 = 54 */
    size_t dp_off = 6u + (strlen("KiraOS Zero-GRUB Slot A") + 1u) * 2u;
    assert(wire[dp_off + 0] == 0x04u);
    assert(wire[dp_off + 1] == 0x01u);
    assert(wire[dp_off + 2] == 42u && wire[dp_off + 3] == 0u);
    assert(wire[dp_off + 40] == 0x02u); /* GPT */
    assert(wire[dp_off + 41] == 0x02u); /* GUID */

    /* Verify MEDIA_FILEPATH_DP header at dp_off + 42 */
    assert(wire[dp_off + 42] == 0x04u);
    assert(wire[dp_off + 43] == 0x04u);
    assert(wire[dp_off + 44] == 52u && wire[dp_off + 45] == 0u);

    /* Verify END_ENTIRE_DP at dp_off + 42 + 52 */
    assert(wire[dp_off + 94] == 0x7Fu);
    assert(wire[dp_off + 95] == 0xFFu);
    assert(wire[dp_off + 96] == 0x04u);
    assert(wire[dp_off + 97] == 0x00u);

    /* Decode back and verify exact field equality */
    kira_efiboot_load_option_t dec;
    assert(kira_efiboot_load_option_decode(wire, wire_len, &dec) == KIRA_EFIBOOT_OK);
    assert(dec.attributes == opt.attributes);
    assert(strcmp(dec.description, "KiraOS Zero-GRUB Slot A") == 0);
    assert(dec.raw_file_path_list_len == raw_dp_len);
    assert(dec.hd.present == true);
    assert(dec.hd.partition_number == 1u);
    assert(dec.hd.partition_start_lba == 2048ull);
    assert(dec.hd.partition_size_lba == 1048576ull);
    assert(dec.hd.mbr_type == KIRA_EFIBOOT_MBR_TYPE_GPT);
    assert(dec.hd.signature_type == KIRA_EFIBOOT_SIG_TYPE_GUID);
    assert(memcmp(dec.hd.signature, opt.hd.signature, 16) == 0);
    assert(strcmp(dec.file_path, "\\EFI\\KiraOS\\BOOTX64.EFI") == 0);
    assert(dec.optional_data_len == opt.optional_data_len);
    assert(memcmp(dec.optional_data, opt.optional_data, opt.optional_data_len) == 0);
    assert(dec.unknown_dp_nodes == 0u);

    char decoded_args[256];
    assert(kira_efiboot_get_args_utf16(&dec, decoded_args, sizeof(decoded_args)) == KIRA_EFIBOOT_OK);
    assert(strcmp(decoded_args, "root=PARTUUID=11223344-5566-7788-99aa-bbccddeeff00 ro quiet") == 0);
}

static void test_load_option_unknown_dp_and_errors(void) {
    /* Build a payload with an unknown ACPI/PCI DP node before FilePath + EndEntire */
    uint8_t raw[256];
    size_t p = 0;

    /* Attributes = ACTIVE (0x1) */
    raw[p++] = 0x01u; raw[p++] = 0x00u; raw[p++] = 0x00u; raw[p++] = 0x00u;
    /* Placeholder for FilePathListLength */
    size_t len_off = p;
    raw[p++] = 0x00u; raw[p++] = 0x00u;

    /* Description = "OK\0" in UTF-16LE */
    raw[p++] = 'O'; raw[p++] = 0;
    raw[p++] = 'K'; raw[p++] = 0;
    raw[p++] = 0;   raw[p++] = 0;

    size_t dp_start = p;
    /* Unknown Hardware PCI node: Type 1, SubType 1, Length 6 */
    raw[p++] = 0x01u; raw[p++] = 0x01u; raw[p++] = 0x06u; raw[p++] = 0x00u;
    raw[p++] = 0x00u; raw[p++] = 0x1Fu;

    /* Two FilePath nodes to verify concatenation: "\\EFI\\KiraOS" + "BOOTX64.EFI" */
    const char *seg1 = "\\EFI\\KiraOS";
    size_t s1_u16 = (strlen(seg1) + 1u) * 2u;
    raw[p++] = 0x04u; raw[p++] = 0x04u;
    raw[p++] = (uint8_t)(4u + s1_u16); raw[p++] = 0x00u;
    for (size_t i = 0; i <= strlen(seg1); ++i) {
        raw[p++] = (uint8_t)seg1[i];
        raw[p++] = 0x00u;
    }

    const char *seg2 = "BOOTX64.EFI";
    size_t s2_u16 = (strlen(seg2) + 1u) * 2u;
    raw[p++] = 0x04u; raw[p++] = 0x04u;
    raw[p++] = (uint8_t)(4u + s2_u16); raw[p++] = 0x00u;
    for (size_t i = 0; i <= strlen(seg2); ++i) {
        raw[p++] = (uint8_t)seg2[i];
        raw[p++] = 0x00u;
    }

    /* EndEntire */
    raw[p++] = 0x7Fu; raw[p++] = 0xFFu; raw[p++] = 0x04u; raw[p++] = 0x00u;

    uint16_t dp_len = (uint16_t)(p - dp_start);
    raw[len_off + 0] = (uint8_t)(dp_len & 0xFFu);
    raw[len_off + 1] = (uint8_t)((dp_len >> 8) & 0xFFu);

    /* Raw binary trailing optional_data (4 bytes) */
    raw[p++] = 0xDEu; raw[p++] = 0xADu; raw[p++] = 0xBEu; raw[p++] = 0xEFu;

    kira_efiboot_load_option_t dec;
    assert(kira_efiboot_load_option_decode(raw, p, &dec) == KIRA_EFIBOOT_OK);
    assert(strcmp(dec.description, "OK") == 0);
    assert(dec.hd.present == false);
    assert(dec.unknown_dp_nodes == 1u);
    assert(strcmp(dec.file_path, "\\EFI\\KiraOS\\BOOTX64.EFI") == 0);
    assert(dec.optional_data_len == 4u);
    assert(dec.optional_data[0] == 0xDEu && dec.optional_data[3] == 0xEFu);

    /* Truncated buffer rejected */
    assert(kira_efiboot_load_option_decode(raw, 5u, &dec) == KIRA_EFIBOOT_ERR_FORMAT);
    assert(kira_efiboot_load_option_decode(raw, dp_start + 5u, &dec) == KIRA_EFIBOOT_ERR_FORMAT);

    /* Buffer overflow on encode rejected */
    uint8_t tiny[8];
    size_t tiny_len = 0;
    assert(kira_efiboot_load_option_encode(&dec, tiny, sizeof(tiny), &tiny_len) == KIRA_EFIBOOT_ERR_OVERFLOW);
}

static void test_boot_order_codec_and_promote(void) {
    uint16_t order[8] = { 0x0002u, 0x0001u, 0x0005u, 0x000Au };
    size_t count = 4u;

    /* Encode BootOrder */
    uint8_t wire[16];
    size_t wire_len = 0;
    assert(kira_efiboot_order_encode(order, count, wire, sizeof(wire), &wire_len) == KIRA_EFIBOOT_OK);
    assert(wire_len == 8u);
    assert(wire[0] == 0x02u && wire[1] == 0x00u);
    assert(wire[6] == 0x0Au && wire[7] == 0x00u);

    /* Decode BootOrder */
    uint16_t decoded[8];
    size_t dec_count = 0;
    assert(kira_efiboot_order_decode(wire, wire_len, decoded, 8u, &dec_count) == KIRA_EFIBOOT_OK);
    assert(dec_count == 4u);
    assert(memcmp(order, decoded, count * sizeof(uint16_t)) == 0);

    /* Odd byte length rejected */
    assert(kira_efiboot_order_decode(wire, 3u, decoded, 8u, &dec_count) == KIRA_EFIBOOT_ERR_FORMAT);

    /* Promote existing entry (0x0005 -> index 0) */
    assert(kira_efiboot_order_promote(decoded, &dec_count, 8u, 0x0005u) == KIRA_EFIBOOT_OK);
    assert(dec_count == 4u);
    assert(decoded[0] == 0x0005u);
    assert(decoded[1] == 0x0002u);
    assert(decoded[2] == 0x0001u);
    assert(decoded[3] == 0x000Au);

    /* Promote new entry (0x0009 -> inserted at index 0) */
    assert(kira_efiboot_order_promote(decoded, &dec_count, 8u, 0x0009u) == KIRA_EFIBOOT_OK);
    assert(dec_count == 5u);
    assert(decoded[0] == 0x0009u);
    assert(decoded[1] == 0x0005u);

    /* Find & remove */
    assert(kira_efiboot_order_find(decoded, dec_count, 0x0001u) == 3);
    assert(kira_efiboot_order_remove(decoded, &dec_count, 0x0001u) == KIRA_EFIBOOT_OK);
    assert(dec_count == 4u);
    assert(kira_efiboot_order_find(decoded, dec_count, 0x0001u) == -1);
    assert(kira_efiboot_order_remove(decoded, &dec_count, 0x0001u) == KIRA_EFIBOOT_ERR_NOT_FOUND);

    /* Overflow when promoting new entry into full array */
    uint16_t full[2] = { 0x0001u, 0x0002u };
    size_t full_count = 2u;
    assert(kira_efiboot_order_promote(full, &full_count, 2u, 0x0003u) == KIRA_EFIBOOT_ERR_OVERFLOW);
    /* Promoting existing entry in full array succeeds */
    assert(kira_efiboot_order_promote(full, &full_count, 2u, 0x0002u) == KIRA_EFIBOOT_OK);
    assert(full[0] == 0x0002u && full[1] == 0x0001u);
}

static void write_le32_test(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_le64_test(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
    }
}

static void test_gpt_overlap_and_lba_bounds_hardening(void) {
    kira_efigpt_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.signature, KIRA_EFIGPT_SIGNATURE, KIRA_EFIGPT_SIGNATURE_LEN);
    hdr.revision = 0x00010000u;
    hdr.header_size = KIRA_EFIGPT_HEADER_MIN_SIZE;
    hdr.my_lba = 1ull;
    hdr.alternate_lba = 204800ull;
    hdr.first_usable_lba = 34ull;
    hdr.last_usable_lba = 204766ull;
    hdr.part_entry_lba = 2ull;
    hdr.num_part_entries = 4u;
    hdr.part_entry_size = 128u;

    kira_efigpt_part_entry_t parts[4];
    memset(parts, 0, sizeof(parts));

    /* Partition 0: EFI System Partition [2048..65535] */
    assert(kira_efiboot_guid_parse("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", parts[0].type_guid) == KIRA_EFIBOOT_OK);
    parts[0].first_lba = 2048ull;
    parts[0].last_lba  = 65535ull;

    /* Partition 1: Root A [65536..131071] (adjacent, non-overlapping) */
    assert(kira_efiboot_guid_parse("0fc63daf-8483-4772-8e79-3d69d8477de4", parts[1].type_guid) == KIRA_EFIBOOT_OK);
    parts[1].first_lba = 65536ull;
    parts[1].last_lba  = 131071ull;

    /* Partition 2: Unused/empty slot (zero type_guid, even with arbitrary LBAs ignored) */
    parts[2].first_lba = 0ull;
    parts[2].last_lba  = 0ull;

    /* Partition 3: Root B [131072..204766] */
    assert(kira_efiboot_guid_parse("0fc63daf-8483-4772-8e79-3d69d8477de4", parts[3].type_guid) == KIRA_EFIBOOT_OK);
    parts[3].first_lba = 131072ull;
    parts[3].last_lba  = 204766ull;

    /* 1. Valid non-overlapping GPT passes */
    assert(kira_efigpt_validate_no_overlaps(parts, 4u, hdr.first_usable_lba, hdr.last_usable_lba) == KIRA_EFIBOOT_OK);
    assert(kira_efigpt_validate_table(&hdr, parts, 4u) == KIRA_EFIBOOT_OK);

    /* 2. Overlapping partitions rejected (single-LBA boundary overlap & nested overlap) */
    parts[1].first_lba = 65535ull; /* overlaps parts[0].last_lba == 65535 */
    assert(kira_efigpt_validate_no_overlaps(parts, 4u, hdr.first_usable_lba, hdr.last_usable_lba) == KIRA_EFIBOOT_ERR_OVERLAP);
    assert(kira_efigpt_validate_table(&hdr, parts, 4u) == KIRA_EFIBOOT_ERR_OVERLAP);

    parts[1].first_lba = 4096ull;
    parts[1].last_lba  = 8192ull; /* strictly nested inside parts[0] */
    assert(kira_efigpt_validate_no_overlaps(parts, 4u, hdr.first_usable_lba, hdr.last_usable_lba) == KIRA_EFIBOOT_ERR_OVERLAP);
    parts[1].first_lba = 65536ull;
    parts[1].last_lba  = 131071ull;

    /* 3. Inverted LBA range (first_lba > last_lba) rejected */
    parts[1].first_lba = 100000ull;
    parts[1].last_lba  = 90000ull;
    assert(kira_efigpt_validate_no_overlaps(parts, 4u, hdr.first_usable_lba, hdr.last_usable_lba) == KIRA_EFIBOOT_ERR_BOUNDS);
    assert(kira_efigpt_validate_table(&hdr, parts, 4u) == KIRA_EFIBOOT_ERR_BOUNDS);
    parts[1].first_lba = 65536ull;
    parts[1].last_lba  = 131071ull;

    /* 4. Out-of-usable-range LBAs rejected (below first_usable_lba & above last_usable_lba) */
    parts[0].first_lba = 33ull; /* < first_usable_lba (34) */
    assert(kira_efigpt_validate_no_overlaps(parts, 4u, hdr.first_usable_lba, hdr.last_usable_lba) == KIRA_EFIBOOT_ERR_BOUNDS);
    parts[0].first_lba = 2048ull;

    parts[3].last_lba = 204767ull; /* > last_usable_lba (204766) */
    assert(kira_efigpt_validate_no_overlaps(parts, 4u, hdr.first_usable_lba, hdr.last_usable_lba) == KIRA_EFIBOOT_ERR_BOUNDS);
    parts[3].last_lba = 204766ull;

    /* 5. Header guards: part_entry_size < 128 and num_part_entries > 128 rejected */
    kira_efigpt_header_t bad_hdr = hdr;
    bad_hdr.part_entry_size = 64u;
    assert(kira_efigpt_validate_header(&bad_hdr) == KIRA_EFIBOOT_ERR_FORMAT);
    assert(kira_efigpt_validate_table(&bad_hdr, parts, 4u) == KIRA_EFIBOOT_ERR_FORMAT);

    bad_hdr = hdr;
    bad_hdr.num_part_entries = 129u;
    assert(kira_efigpt_validate_header(&bad_hdr) == KIRA_EFIBOOT_ERR_OVERFLOW);
    assert(kira_efigpt_validate_no_overlaps(parts, 129u, hdr.first_usable_lba, hdr.last_usable_lba) == KIRA_EFIBOOT_ERR_OVERFLOW);

    /* 6. Raw binary GPT parse + validate end-to-end (valid & invalid) */
    uint8_t raw_hdr[92];
    memset(raw_hdr, 0, sizeof(raw_hdr));
    memcpy(raw_hdr + 0, KIRA_EFIGPT_SIGNATURE, KIRA_EFIGPT_SIGNATURE_LEN);
    write_le32_test(raw_hdr + 8, 0x00010000u);
    write_le32_test(raw_hdr + 12, 92u);
    write_le64_test(raw_hdr + 24, 1ull);
    write_le64_test(raw_hdr + 32, 204800ull);
    write_le64_test(raw_hdr + 40, 34ull);
    write_le64_test(raw_hdr + 48, 204766ull);
    write_le64_test(raw_hdr + 72, 2ull);
    write_le32_test(raw_hdr + 80, 2u);
    write_le32_test(raw_hdr + 84, 128u);

    uint8_t raw_entries[2 * 128];
    memset(raw_entries, 0, sizeof(raw_entries));
    memcpy(raw_entries + 0, parts[0].type_guid, 16u);
    write_le64_test(raw_entries + 32, 2048ull);
    write_le64_test(raw_entries + 40, 65535ull);

    memcpy(raw_entries + 128, parts[1].type_guid, 16u);
    write_le64_test(raw_entries + 128 + 32, 65536ull);
    write_le64_test(raw_entries + 128 + 40, 131071ull);

    kira_efigpt_header_t parsed_hdr;
    kira_efigpt_part_entry_t parsed_entries[4];
    size_t active_count = 0u;
    assert(kira_efigpt_parse_and_validate_table(raw_hdr, sizeof(raw_hdr),
                                                raw_entries, sizeof(raw_entries),
                                                &parsed_hdr, parsed_entries, 4u,
                                                &active_count) == KIRA_EFIBOOT_OK);
    assert(active_count == 2u);
    assert(parsed_entries[0].first_lba == 2048ull && parsed_entries[1].last_lba == 131071ull);

    /* Corrupt raw entry 1 to overlap entry 0 -> rejected by parse_and_validate_table */
    write_le64_test(raw_entries + 128 + 32, 60000ull);
    assert(kira_efigpt_parse_and_validate_table(raw_hdr, sizeof(raw_hdr),
                                                raw_entries, sizeof(raw_entries),
                                                &parsed_hdr, parsed_entries, 4u,
                                                &active_count) == KIRA_EFIBOOT_ERR_OVERLAP);

    /* Corrupt raw header part_entry_size = 120 (< 128) -> rejected */
    write_le32_test(raw_hdr + 84, 120u);
    assert(kira_efigpt_parse_and_validate_table(raw_hdr, sizeof(raw_hdr),
                                                raw_entries, sizeof(raw_entries),
                                                &parsed_hdr, parsed_entries, 4u,
                                                &active_count) == KIRA_EFIBOOT_ERR_FORMAT);
}

static uint32_t test_crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned int bit = 0; bit < 8u; ++bit) {
            if ((crc & 1u) != 0u) {
                crc = (crc >> 1) ^ 0xEDB88320u;
            } else {
                crc >>= 1;
            }
        }
    }
    return ~crc;
}

static void sign_gpt_header(uint8_t *raw_hdr, size_t hdr_size,
                            const uint8_t *raw_entries, size_t entries_bytes) {
    uint32_t arr_crc = test_crc32_ieee(raw_entries, entries_bytes);
    write_le32_test(raw_hdr + 88, arr_crc);
    write_le32_test(raw_hdr + 16, 0u);
    uint32_t hdr_crc = test_crc32_ieee(raw_hdr, hdr_size);
    write_le32_test(raw_hdr + 16, hdr_crc);
}

static void test_gpt_crc32_verification(void) {
    /* Sanity-check IEEE 802.3 CRC32 reference vector */
    assert(test_crc32_ieee((const uint8_t *)"123456789", 9u) == 0xCBF43926u);
    assert(KIRA_EFIBOOT_ERR_CRC == -7);

    uint8_t raw_hdr[128];
    memset(raw_hdr, 0, sizeof(raw_hdr));
    memcpy(raw_hdr + 0, KIRA_EFIGPT_SIGNATURE, KIRA_EFIGPT_SIGNATURE_LEN);
    write_le32_test(raw_hdr + 8, 0x00010000u);
    write_le32_test(raw_hdr + 12, 92u);
    write_le64_test(raw_hdr + 24, 1ull);
    write_le64_test(raw_hdr + 32, 204800ull);
    write_le64_test(raw_hdr + 40, 34ull);
    write_le64_test(raw_hdr + 48, 204766ull);
    write_le64_test(raw_hdr + 72, 2ull);
    write_le32_test(raw_hdr + 80, 2u);
    write_le32_test(raw_hdr + 84, 128u);

    uint8_t raw_entries[2 * 128];
    memset(raw_entries, 0, sizeof(raw_entries));
    assert(kira_efiboot_guid_parse("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", raw_entries) == KIRA_EFIBOOT_OK);
    write_le64_test(raw_entries + 32, 2048ull);
    write_le64_test(raw_entries + 40, 65535ull);
    assert(kira_efiboot_guid_parse("0fc63daf-8483-4772-8e79-3d69d8477de4", raw_entries + 128) == KIRA_EFIBOOT_OK);
    write_le64_test(raw_entries + 128 + 32, 65536ull);
    write_le64_test(raw_entries + 128 + 40, 131071ull);

    sign_gpt_header(raw_hdr, 92u, raw_entries, sizeof(raw_entries));

    /* 1. Valid header + entry array CRCs pass */
    assert(kira_efigpt_verify_table_crc32(raw_hdr, 92u, raw_entries, sizeof(raw_entries)) == KIRA_EFIBOOT_OK);

    /* 2. Corrupting a header byte (first_usable_lba) -> KIRA_EFIBOOT_ERR_CRC */
    uint8_t bad_hdr[128];
    memcpy(bad_hdr, raw_hdr, sizeof(bad_hdr));
    bad_hdr[40] ^= 0x01u;
    assert(kira_efigpt_verify_table_crc32(bad_hdr, 92u, raw_entries, sizeof(raw_entries)) == KIRA_EFIBOOT_ERR_CRC);

    /* 3. Corrupting stored HeaderCRC32 -> KIRA_EFIBOOT_ERR_CRC */
    memcpy(bad_hdr, raw_hdr, sizeof(bad_hdr));
    bad_hdr[16] ^= 0x80u;
    assert(kira_efigpt_verify_table_crc32(bad_hdr, 92u, raw_entries, sizeof(raw_entries)) == KIRA_EFIBOOT_ERR_CRC);

    /* 4. Corrupting a partition entry byte -> KIRA_EFIBOOT_ERR_CRC */
    uint8_t bad_entries[2 * 128];
    memcpy(bad_entries, raw_entries, sizeof(bad_entries));
    bad_entries[128 + 40] ^= 0x01u;
    assert(kira_efigpt_verify_table_crc32(raw_hdr, 92u, bad_entries, sizeof(bad_entries)) == KIRA_EFIBOOT_ERR_CRC);

    /* 5. Extended header_size (128 bytes) verified across full header_size */
    memcpy(bad_hdr, raw_hdr, sizeof(bad_hdr));
    write_le32_test(bad_hdr + 12, 128u);
    bad_hdr[100] = 0x5Au;
    sign_gpt_header(bad_hdr, 128u, raw_entries, sizeof(raw_entries));
    assert(kira_efigpt_verify_table_crc32(bad_hdr, 128u, raw_entries, sizeof(raw_entries)) == KIRA_EFIBOOT_OK);
    bad_hdr[100] ^= 0x01u;
    assert(kira_efigpt_verify_table_crc32(bad_hdr, 128u, raw_entries, sizeof(raw_entries)) == KIRA_EFIBOOT_ERR_CRC);

    /* 6. Invalid / truncated / overflow inputs */
    assert(kira_efigpt_verify_table_crc32(NULL, 92u, raw_entries, sizeof(raw_entries)) == KIRA_EFIBOOT_ERR_INVALID);
    assert(kira_efigpt_verify_table_crc32(raw_hdr, 64u, raw_entries, sizeof(raw_entries)) == KIRA_EFIBOOT_ERR_FORMAT);
    assert(kira_efigpt_verify_table_crc32(raw_hdr, 92u, raw_entries, 128u) == KIRA_EFIBOOT_ERR_FORMAT);

    memcpy(bad_hdr, raw_hdr, sizeof(bad_hdr));
    write_le32_test(bad_hdr + 80, 129u);
    assert(kira_efigpt_verify_table_crc32(bad_hdr, 92u, raw_entries, sizeof(raw_entries)) == KIRA_EFIBOOT_ERR_OVERFLOW);
}

static void test_gpt_ab_decrement_try_and_peer_fallback(void) {
    uint8_t next_slot = 0xFFu;

    /* 1. Invalid arguments rejected without mutating tries or next_slot */
    uint8_t guard[2] = { 3u, 2u };
    assert(kira_gpt_ab_decrement_try(NULL, 0u, &next_slot) == -1);
    assert(next_slot == 0xFFu);
    assert(kira_gpt_ab_decrement_try(guard, 0u, NULL) == -1);
    assert(guard[0] == 3u && guard[1] == 2u);
    assert(kira_gpt_ab_decrement_try(guard, 2u, &next_slot) == -1);
    assert(guard[0] == 3u && guard[1] == 2u && next_slot == 0xFFu);
    assert(kira_gpt_ab_decrement_try(guard, 255u, &next_slot) == -1);
    assert(guard[0] == 3u && guard[1] == 2u && next_slot == 0xFFu);

    /* 2. Active slot A stays active while remaining tries > 0, then falls back to B */
    uint8_t tries[2] = { 3u, 2u };
    assert(kira_gpt_ab_decrement_try(tries, 0u, &next_slot) == 0);
    assert(tries[0] == 2u && tries[1] == 2u && next_slot == 0u);

    assert(kira_gpt_ab_decrement_try(tries, 0u, &next_slot) == 0);
    assert(tries[0] == 1u && tries[1] == 2u && next_slot == 0u);

    /* Last try on slot A exhausted -> switches to peer slot B without decrementing B */
    assert(kira_gpt_ab_decrement_try(tries, 0u, &next_slot) == 0);
    assert(tries[0] == 0u && tries[1] == 2u && next_slot == 1u);

    /* 3. Now booting peer slot B until exhaustion -> rescue shell (-1) */
    assert(kira_gpt_ab_decrement_try(tries, 1u, &next_slot) == 0);
    assert(tries[0] == 0u && tries[1] == 1u && next_slot == 1u);

    next_slot = 0xEEu;
    assert(kira_gpt_ab_decrement_try(tries, 1u, &next_slot) == -1);
    assert(tries[0] == 0u && tries[1] == 0u && next_slot == 0xEEu);

    /* 4. Both slots already at 0 -> rescue shell (-1) for either active_slot */
    assert(kira_gpt_ab_decrement_try(tries, 0u, &next_slot) == -1);
    assert(kira_gpt_ab_decrement_try(tries, 1u, &next_slot) == -1);

    /* 5. Active slot already 0 while peer has tries -> immediate peer fallback */
    uint8_t pre_zero_a[2] = { 0u, 1u };
    assert(kira_gpt_ab_decrement_try(pre_zero_a, 0u, &next_slot) == 0);
    assert(pre_zero_a[0] == 0u && pre_zero_a[1] == 1u && next_slot == 1u);

    uint8_t pre_zero_b[2] = { 4u, 0u };
    assert(kira_gpt_ab_decrement_try(pre_zero_b, 1u, &next_slot) == 0);
    assert(pre_zero_b[0] == 4u && pre_zero_b[1] == 0u && next_slot == 0u);

    /* 6. Active slot B with 1 try and peer A with 2 tries -> switches to A */
    uint8_t b_to_a[2] = { 2u, 1u };
    assert(kira_gpt_ab_decrement_try(b_to_a, 1u, &next_slot) == 0);
    assert(b_to_a[0] == 2u && b_to_a[1] == 0u && next_slot == 0u);

    /* 7. Max uint8_t counter (255) decrements cleanly without wrap */
    uint8_t max_tries[2] = { 255u, 0u };
    assert(kira_gpt_ab_decrement_try(max_tries, 0u, &next_slot) == 0);
    assert(max_tries[0] == 254u && max_tries[1] == 0u && next_slot == 0u);
}

int main(void) {
    test_guid_and_varname();
    test_utf8_utf16le_codec();
    test_load_option_full_roundtrip();
    test_load_option_unknown_dp_and_errors();
    test_boot_order_codec_and_promote();
    test_gpt_overlap_and_lba_bounds_hardening();
    test_gpt_crc32_verification();
    test_gpt_ab_decrement_try_and_peer_fallback();

    printf("PASS: test_efi_gpt_boot (8/8 UEFI BootOrder, EFI_LOAD_OPTION, GPT hardening/CRC32 & A/B try-counter suites)\n");
    return 0;
}
