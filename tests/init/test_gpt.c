#include "kira_gpt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    long long _va = (long long)(a); \
    long long _vb = (long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U32(a, b) do { \
    unsigned long _va = (unsigned long)(a); \
    unsigned long _vb = (unsigned long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (0x%08lX) != %s (0x%08lX)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U64(a, b) do { \
    unsigned long long _va = (unsigned long long)(a); \
    unsigned long long _vb = (unsigned long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%llu) != %s (%llu)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_STR_EQ(a, b) do { \
    const char *_sa = (a); \
    const char *_sb = (b); \
    if (_sa == NULL || _sb == NULL || strcmp(_sa, _sb) != 0) { \
        fprintf(stderr, "FAIL %s:%d: \"%s\" != \"%s\"\n", \
                __FILE__, __LINE__, _sa ? _sa : "(null)", _sb ? _sb : "(null)"); \
        g_failed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = g_failed; \
    fn(); \
    if (g_failed == _before) { \
        g_passed++; \
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

static void test_ieee_crc32_vectors(void) {
    /* Standard IEEE 802.3 CRC32 check value for ASCII "123456789" */
    const uint8_t check[] = "123456789";
    ASSERT_EQ_U32(kira_gpt_crc32(check, 9U), 0xCBF43926U);

    /* Empty buffer CRC32 is 0x00000000 */
    ASSERT_EQ_U32(kira_gpt_crc32(check, 0U), 0x00000000U);

    /* Single zero byte */
    const uint8_t zero = 0U;
    ASSERT_EQ_U32(kira_gpt_crc32(&zero, 1U), 0xD202EF8DU);
}

static void test_guid_mixed_endian_roundtrip(void) {
    kira_gpt_guid_t esp;
    ASSERT_EQ_INT(kira_gpt_guid_from_string(KIRA_GPT_GUID_STR_EFI_SYSTEM, &esp), KIRA_GPT_OK);

    /* UEFI mixed-endian bytes for C12A7328-F81F-11D2-BA4B-00A0C93EC93B */
    const uint8_t expected[16] = {
        0x28, 0x73, 0x2A, 0xC1,
        0x1F, 0xF8,
        0xD2, 0x11,
        0xBA, 0x4B,
        0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
    };
    ASSERT_TRUE(memcmp(esp.bytes, expected, 16U) == 0);
    ASSERT_EQ_INT(kira_gpt_classify_type_guid(&esp), KIRA_GPT_ROLE_EFI_SYSTEM);

    char formatted[KIRA_GPT_GUID_STR_LEN];
    ASSERT_EQ_INT(kira_gpt_guid_to_string(&esp, formatted, sizeof(formatted)), KIRA_GPT_OK);
    ASSERT_STR_EQ(formatted, KIRA_GPT_GUID_STR_EFI_SYSTEM);

    /* Malformed GUID rejection */
    kira_gpt_guid_t bad;
    ASSERT_EQ_INT(kira_gpt_guid_from_string("not-a-guid", &bad), KIRA_GPT_ERR_BAD_GUID);
    ASSERT_EQ_INT(kira_gpt_guid_from_string("C12A7328-F81F-11D2-BA4B-00A0C93EC93Z", &bad),
                  KIRA_GPT_ERR_BAD_GUID);
}

static void test_build_and_parse_kiraos_layout(void) {
    const uint32_t sector_size = 512U;
    const uint64_t total_lbas = 2048ULL; /* 1 MiB virtual disk */
    const size_t img_size = (size_t)(total_lbas * sector_size);

    uint8_t *img = (uint8_t *)calloc(1U, img_size);
    ASSERT_TRUE(img != NULL);

    kira_gpt_guid_t disk_guid;
    ASSERT_EQ_INT(kira_gpt_guid_from_string("11223344-5566-4778-89AA-BBCCDDEEFF00", &disk_guid),
                  KIRA_GPT_OK);

    kira_gpt_table_t builder;
    int rc = kira_gpt_table_build_kiraos_layout(&builder,
                                                total_lbas,
                                                sector_size,
                                                &disk_guid,
                                                256ULL, /* EFI System */
                                                512ULL, /* KiraOS Root A */
                                                512ULL  /* KiraOS Root B */);
    ASSERT_EQ_INT(rc, KIRA_GPT_OK);
    ASSERT_EQ_INT(builder.entry_count, 4);

    ASSERT_EQ_INT(kira_gpt_build_image(&builder, img, img_size), KIRA_GPT_OK);

    /* Verify Protective MBR at LBA 0 */
    ASSERT_EQ_INT(img[446 + 4], KIRA_GPT_MBR_TYPE_PROTECTIVE);
    ASSERT_EQ_INT(img[510], KIRA_GPT_MBR_BOOT_SIG_0);
    ASSERT_EQ_INT(img[511], KIRA_GPT_MBR_BOOT_SIG_1);

    /* Verify "EFI PART" signature at LBA 1 and last LBA */
    ASSERT_TRUE(memcmp(&img[sector_size], "EFI PART", 8U) == 0);
    ASSERT_TRUE(memcmp(&img[(total_lbas - 1ULL) * sector_size], "EFI PART", 8U) == 0);

    /* Parse Primary GPT */
    kira_gpt_table_t parsed;
    ASSERT_EQ_INT(kira_gpt_parse_image(img, img_size, sector_size, &parsed), KIRA_GPT_OK);
    ASSERT_EQ_U64(parsed.header.signature, KIRA_GPT_SIGNATURE_U64);
    ASSERT_EQ_U32(parsed.header.revision, KIRA_GPT_REVISION_1_0);
    ASSERT_EQ_U32(parsed.header.header_size, KIRA_GPT_HEADER_SIZE);
    ASSERT_EQ_U64(parsed.header.my_lba, 1ULL);
    ASSERT_EQ_U64(parsed.header.alternate_lba, total_lbas - 1ULL);
    ASSERT_EQ_U64(parsed.header.first_usable_lba, 34ULL);
    ASSERT_EQ_U64(parsed.header.last_usable_lba, total_lbas - 34ULL);
    ASSERT_TRUE(kira_gpt_guid_equal(&parsed.header.disk_guid, &disk_guid));
    ASSERT_EQ_INT(parsed.entry_count, 4);

    /* Verify all 4 KiraOS partitions */
    const kira_gpt_entry_t *esp = kira_gpt_find_by_role(&parsed, KIRA_GPT_ROLE_EFI_SYSTEM);
    const kira_gpt_entry_t *ra  = kira_gpt_find_by_role(&parsed, KIRA_GPT_ROLE_ROOT_A);
    const kira_gpt_entry_t *rb  = kira_gpt_find_by_role(&parsed, KIRA_GPT_ROLE_ROOT_B);
    const kira_gpt_entry_t *dat = kira_gpt_find_by_role(&parsed, KIRA_GPT_ROLE_DATA);

    ASSERT_TRUE(esp != NULL);
    ASSERT_TRUE(ra != NULL);
    ASSERT_TRUE(rb != NULL);
    ASSERT_TRUE(dat != NULL);

    ASSERT_STR_EQ(esp->name, "EFI System");
    ASSERT_EQ_U64(esp->starting_lba, 34ULL);
    ASSERT_EQ_U64(esp->ending_lba, 34ULL + 256ULL - 1ULL);
    ASSERT_EQ_U64(esp->attributes, KIRA_GPT_ATTR_PLATFORM_REQ);

    ASSERT_STR_EQ(ra->name, "KiraOS Root A");
    ASSERT_EQ_U64(ra->starting_lba, esp->ending_lba + 1ULL);
    ASSERT_EQ_U64(ra->ending_lba, ra->starting_lba + 512ULL - 1ULL);
    ASSERT_TRUE((ra->attributes & KIRA_GPT_ATTR_KIRA_ACTIVE) != 0ULL);
    ASSERT_TRUE((ra->attributes & KIRA_GPT_ATTR_KIRA_SUCCESSFUL) != 0ULL);

    ASSERT_STR_EQ(rb->name, "KiraOS Root B");
    ASSERT_EQ_U64(rb->starting_lba, ra->ending_lba + 1ULL);
    ASSERT_EQ_U64(rb->ending_lba, rb->starting_lba + 512ULL - 1ULL);
    ASSERT_TRUE((rb->attributes & KIRA_GPT_ATTR_KIRA_ACTIVE) == 0ULL);

    ASSERT_STR_EQ(dat->name, "KiraOS Data");
    ASSERT_EQ_U64(dat->starting_lba, rb->ending_lba + 1ULL);
    ASSERT_EQ_U64(dat->ending_lba, total_lbas - 34ULL);

    /* Verify lookup by name */
    ASSERT_TRUE(kira_gpt_find_by_name(&parsed, "KiraOS Root B") == rb);
    ASSERT_TRUE(kira_gpt_find_by_name(&parsed, "Nonexistent") == NULL);

    /* Verify Backup GPT parses identically */
    kira_gpt_table_t backup;
    ASSERT_EQ_INT(kira_gpt_parse_backup_image(img, img_size, sector_size, &backup), KIRA_GPT_OK);
    ASSERT_EQ_U64(backup.header.my_lba, total_lbas - 1ULL);
    ASSERT_EQ_U64(backup.header.alternate_lba, 1ULL);
    ASSERT_EQ_INT(backup.entry_count, 4);
    ASSERT_STR_EQ(backup.entries[3].name, "KiraOS Data");

    free(img);
}

static void test_corrupted_header_crc_rejected_and_backup_fallback(void) {
    const uint32_t sector_size = 512U;
    const uint64_t total_lbas = 1024ULL;
    const size_t img_size = (size_t)(total_lbas * sector_size);

    uint8_t *img = (uint8_t *)calloc(1U, img_size);
    ASSERT_TRUE(img != NULL);

    kira_gpt_table_t builder;
    ASSERT_EQ_INT(kira_gpt_table_build_kiraos_layout(&builder, total_lbas, sector_size,
                                                     NULL, 128ULL, 256ULL, 256ULL),
                  KIRA_GPT_OK);
    ASSERT_EQ_INT(kira_gpt_build_image(&builder, img, img_size), KIRA_GPT_OK);

    /* Corrupt 1 bit in Primary GPT Header (disk_guid byte at offset 56 of LBA 1) */
    img[sector_size + 56U] ^= 0x01U;

    kira_gpt_table_t parsed;
    ASSERT_EQ_INT(kira_gpt_parse_image(img, img_size, sector_size, &parsed),
                  KIRA_GPT_ERR_BAD_HEADER_CRC);

    /* Fallback to Backup GPT should succeed */
    bool used_backup = false;
    ASSERT_EQ_INT(kira_gpt_parse_image_with_fallback(img, img_size, sector_size,
                                                     &parsed, &used_backup),
                  KIRA_GPT_OK);
    ASSERT_TRUE(used_backup);
    ASSERT_EQ_INT(parsed.entry_count, 4);

    /* Corrupt Backup GPT Header CRC as well -> both must fail */
    img[(total_lbas - 1ULL) * sector_size + 56U] ^= 0x80U;
    ASSERT_EQ_INT(kira_gpt_parse_backup_image(img, img_size, sector_size, &parsed),
                  KIRA_GPT_ERR_BAD_HEADER_CRC);
    ASSERT_EQ_INT(kira_gpt_parse_image_with_fallback(img, img_size, sector_size,
                                                     &parsed, &used_backup),
                  KIRA_GPT_ERR_BAD_HEADER_CRC);

    free(img);
}

static void test_corrupted_entry_array_crc_rejected(void) {
    const uint32_t sector_size = 512U;
    const uint64_t total_lbas = 1024ULL;
    const size_t img_size = (size_t)(total_lbas * sector_size);

    uint8_t *img = (uint8_t *)calloc(1U, img_size);
    ASSERT_TRUE(img != NULL);

    kira_gpt_table_t builder;
    ASSERT_EQ_INT(kira_gpt_table_build_kiraos_layout(&builder, total_lbas, sector_size,
                                                     NULL, 128ULL, 256ULL, 256ULL),
                  KIRA_GPT_OK);
    ASSERT_EQ_INT(kira_gpt_build_image(&builder, img, img_size), KIRA_GPT_OK);

    /* Corrupt 1 byte inside Primary Partition Entry Array (LBA 2, entry 0 name field) */
    img[2U * sector_size + 56U] ^= 0xFFU;

    kira_gpt_table_t parsed;
    ASSERT_EQ_INT(kira_gpt_parse_image(img, img_size, sector_size, &parsed),
                  KIRA_GPT_ERR_BAD_ARRAY_CRC);

    /* Header itself still has valid CRC, so parse_header succeeds while parse_entries rejects */
    kira_gpt_header_t hdr;
    ASSERT_EQ_INT(kira_gpt_parse_header(&img[sector_size], sector_size, &hdr), KIRA_GPT_OK);
    ASSERT_EQ_INT(kira_gpt_parse_entries(&hdr, &img[2U * sector_size],
                                         128U * KIRA_GPT_ENTRY_SIZE, &parsed),
                  KIRA_GPT_ERR_BAD_ARRAY_CRC);

    free(img);
}

static void test_corrupted_signature_and_header_validation(void) {
    uint8_t sector[512];
    memset(sector, 0, sizeof(sector));

    kira_gpt_header_t hdr;
    ASSERT_EQ_INT(kira_gpt_parse_header(sector, sizeof(sector), &hdr),
                  KIRA_GPT_ERR_BAD_SIGNATURE);

    /* Build a valid header then flip signature byte */
    kira_gpt_table_t table;
    ASSERT_EQ_INT(kira_gpt_table_init(&table, 1024ULL, 512U, NULL), KIRA_GPT_OK);
    ASSERT_EQ_INT(kira_gpt_serialize_header(&table.header, sector, sizeof(sector), NULL),
                  KIRA_GPT_OK);
    ASSERT_EQ_INT(kira_gpt_parse_header(sector, sizeof(sector), &hdr), KIRA_GPT_OK);

    sector[0] = 'X';
    ASSERT_EQ_INT(kira_gpt_parse_header(sector, sizeof(sector), &hdr),
                  KIRA_GPT_ERR_BAD_SIGNATURE);
}

static void test_overlap_and_bounds_rejection(void) {
    kira_gpt_table_t table;
    ASSERT_EQ_INT(kira_gpt_table_init(&table, 1024ULL, 512U, NULL), KIRA_GPT_OK);

    /* Before first_usable_lba (34) */
    ASSERT_EQ_INT(kira_gpt_table_add_role_partition(&table, KIRA_GPT_ROLE_EFI_SYSTEM, NULL,
                                                    10ULL, 100ULL, 0ULL, "BadStart"),
                  KIRA_GPT_ERR_OUT_OF_RANGE);

    /* Past last_usable_lba (990) */
    ASSERT_EQ_INT(kira_gpt_table_add_role_partition(&table, KIRA_GPT_ROLE_EFI_SYSTEM, NULL,
                                                    500ULL, 1000ULL, 0ULL, "BadEnd"),
                  KIRA_GPT_ERR_OUT_OF_RANGE);

    /* Reversed range */
    ASSERT_EQ_INT(kira_gpt_table_add_role_partition(&table, KIRA_GPT_ROLE_EFI_SYSTEM, NULL,
                                                    200ULL, 100ULL, 0ULL, "Reversed"),
                  KIRA_GPT_ERR_OUT_OF_RANGE);

    /* Valid first partition */
    ASSERT_EQ_INT(kira_gpt_table_add_role_partition(&table, KIRA_GPT_ROLE_EFI_SYSTEM, NULL,
                                                    34ULL, 200ULL, 0ULL, "EFI System"),
                  KIRA_GPT_OK);

    /* Overlapping second partition */
    ASSERT_EQ_INT(kira_gpt_table_add_role_partition(&table, KIRA_GPT_ROLE_ROOT_A, NULL,
                                                    200ULL, 400ULL, 0ULL, "Overlap"),
                  KIRA_GPT_ERR_OVERLAP);

    /* Non-overlapping adjacent partition succeeds */
    ASSERT_EQ_INT(kira_gpt_table_add_role_partition(&table, KIRA_GPT_ROLE_ROOT_A, NULL,
                                                    201ULL, 400ULL, 0ULL, "KiraOS Root A"),
                  KIRA_GPT_OK);
}

static void test_4k_sector_layout(void) {
    const uint32_t sector_size = 4096U;
    const uint64_t total_lbas = 256ULL; /* 1 MiB with 4 KiB sectors */
    const size_t img_size = (size_t)(total_lbas * sector_size);

    uint8_t *img = (uint8_t *)calloc(1U, img_size);
    ASSERT_TRUE(img != NULL);

    kira_gpt_table_t builder;
    ASSERT_EQ_INT(kira_gpt_table_build_kiraos_layout(&builder, total_lbas, sector_size,
                                                     NULL, 32ULL, 64ULL, 64ULL),
                  KIRA_GPT_OK);
    /* 128 * 128 bytes = 16384 bytes = 4 sectors of 4096 bytes -> first_usable_lba = 2 + 4 = 6 */
    ASSERT_EQ_U64(builder.header.first_usable_lba, 6ULL);
    ASSERT_EQ_U64(builder.header.last_usable_lba, total_lbas - 6ULL);

    ASSERT_EQ_INT(kira_gpt_build_image(&builder, img, img_size), KIRA_GPT_OK);

    kira_gpt_table_t parsed;
    ASSERT_EQ_INT(kira_gpt_parse_image(img, img_size, sector_size, &parsed), KIRA_GPT_OK);
    ASSERT_EQ_INT(parsed.entry_count, 4);
    ASSERT_STR_EQ(parsed.entries[0].name, "EFI System");
    ASSERT_STR_EQ(parsed.entries[1].name, "KiraOS Root A");
    ASSERT_STR_EQ(parsed.entries[2].name, "KiraOS Root B");
    ASSERT_STR_EQ(parsed.entries[3].name, "KiraOS Data");

    free(img);
}

static void test_small_disk_underflow_rejection(void) {
    /* Direct layout bounds validator checks:
     * 512B sector, 128 entries -> array_sectors = 32 -> min_lbas = 2 + 2*32 + 2 = 68 */
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(0ULL, 512U, 128U), KIRA_GPT_ERR_OUT_OF_RANGE);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(1ULL, 512U, 128U), KIRA_GPT_ERR_OUT_OF_RANGE);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(10ULL, 512U, 128U), KIRA_GPT_ERR_OUT_OF_RANGE);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(67ULL, 512U, 128U), KIRA_GPT_ERR_OUT_OF_RANGE);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(68ULL, 512U, 128U), KIRA_GPT_OK);

    /* 4096B sector, 128 entries -> array_sectors = 4 -> min_lbas = 2 + 2*4 + 2 = 12 */
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(11ULL, 4096U, 128U), KIRA_GPT_ERR_OUT_OF_RANGE);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(12ULL, 4096U, 128U), KIRA_GPT_OK);

    /* Invalid sector_size / max_entries */
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(1024ULL, 0U, 128U), KIRA_GPT_ERR_INVALID);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(1024ULL, 513U, 128U), KIRA_GPT_ERR_INVALID);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(1024ULL, 512U, 0U), KIRA_GPT_ERR_INVALID);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(1024ULL, 512U, KIRA_GPT_MAX_ENTRIES + 1U),
                  KIRA_GPT_ERR_INVALID);
    ASSERT_EQ_INT(kira_gpt_validate_layout_bounds(1024ULL, 512U, UINT32_MAX),
                  KIRA_GPT_ERR_INVALID);

    /* Manually crafted tiny-disk table bypassing kira_gpt_table_init must be rejected
     * cleanly by kira_gpt_build_image() without underflowing backup_array_lba or writing OOB. */
    kira_gpt_table_t tiny;
    memset(&tiny, 0, sizeof(tiny));
    tiny.sector_size = 512U;
    tiny.total_lbas = 10ULL;
    tiny.header.signature = KIRA_GPT_SIGNATURE_U64;
    tiny.header.revision = KIRA_GPT_REVISION_1_0;
    tiny.header.header_size = KIRA_GPT_HEADER_SIZE;
    tiny.header.num_partition_entries = KIRA_GPT_DEFAULT_NUM_ENTRIES;
    tiny.header.sizeof_partition_entry = KIRA_GPT_ENTRY_SIZE;

    uint8_t small_buf[68U * 512U];
    memset(small_buf, 0, sizeof(small_buf));
    ASSERT_EQ_INT(kira_gpt_build_image(&tiny, small_buf, sizeof(small_buf)),
                  KIRA_GPT_ERR_OUT_OF_RANGE);

    /* One LBA short of minimum (67 LBAs) must also fail */
    tiny.total_lbas = 67ULL;
    ASSERT_EQ_INT(kira_gpt_build_image(&tiny, small_buf, sizeof(small_buf)),
                  KIRA_GPT_ERR_OUT_OF_RANGE);

    /* Exact minimum disk size (68 LBAs) initialized cleanly must succeed */
    kira_gpt_table_t min_tbl;
    ASSERT_EQ_INT(kira_gpt_table_init(&min_tbl, 68ULL, 512U, NULL), KIRA_GPT_OK);
    ASSERT_EQ_U64(min_tbl.header.first_usable_lba, 34ULL);
    ASSERT_EQ_U64(min_tbl.header.last_usable_lba, 34ULL);
    ASSERT_EQ_INT(kira_gpt_build_image(&min_tbl, small_buf, sizeof(small_buf)), KIRA_GPT_OK);
}

static void test_uint64_max_last_usable_lba_rejection(void) {
    const uint32_t sector_size = 512U;
    const uint64_t total_lbas = 1024ULL;
    const size_t img_size = (size_t)(total_lbas * sector_size);

    uint8_t *img = (uint8_t *)calloc(1U, img_size);
    ASSERT_TRUE(img != NULL);

    kira_gpt_table_t builder;
    ASSERT_EQ_INT(kira_gpt_table_build_kiraos_layout(&builder, total_lbas, sector_size,
                                                     NULL, 128ULL, 256ULL, 256ULL),
                  KIRA_GPT_OK);
    ASSERT_EQ_INT(kira_gpt_build_image(&builder, img, img_size), KIRA_GPT_OK);

    /* Tamper Primary GPT header: set last_usable_lba = UINT64_MAX with valid CRC32 */
    kira_gpt_header_t hdr;
    ASSERT_EQ_INT(kira_gpt_parse_header(&img[sector_size], sector_size, &hdr), KIRA_GPT_OK);
    hdr.last_usable_lba = UINT64_MAX;
    ASSERT_EQ_INT(kira_gpt_serialize_header(&hdr, &img[sector_size], sector_size, NULL),
                  KIRA_GPT_OK);

    kira_gpt_table_t parsed;
    ASSERT_EQ_INT(kira_gpt_parse_image(img, img_size, sector_size, &parsed),
                  KIRA_GPT_ERR_OUT_OF_RANGE);

    /* Off-by-one: last_usable_lba == total_lbas must also be rejected */
    hdr.last_usable_lba = total_lbas;
    ASSERT_EQ_INT(kira_gpt_serialize_header(&hdr, &img[sector_size], sector_size, NULL),
                  KIRA_GPT_OK);
    ASSERT_EQ_INT(kira_gpt_parse_image(img, img_size, sector_size, &parsed),
                  KIRA_GPT_ERR_OUT_OF_RANGE);

    /* Backup GPT header with last_usable_lba = UINT64_MAX must also be rejected */
    size_t backup_off = (size_t)((total_lbas - 1ULL) * sector_size);
    kira_gpt_header_t bhdr;
    ASSERT_EQ_INT(kira_gpt_parse_header(&img[backup_off], sector_size, &bhdr), KIRA_GPT_OK);
    bhdr.last_usable_lba = UINT64_MAX;
    ASSERT_EQ_INT(kira_gpt_serialize_header(&bhdr, &img[backup_off], sector_size, NULL),
                  KIRA_GPT_OK);
    ASSERT_EQ_INT(kira_gpt_parse_backup_image(img, img_size, sector_size, &parsed),
                  KIRA_GPT_ERR_OUT_OF_RANGE);

    free(img);
}

int main(void) {
    RUN_TEST(test_ieee_crc32_vectors);
    RUN_TEST(test_guid_mixed_endian_roundtrip);
    RUN_TEST(test_build_and_parse_kiraos_layout);
    RUN_TEST(test_corrupted_header_crc_rejected_and_backup_fallback);
    RUN_TEST(test_corrupted_entry_array_crc_rejected);
    RUN_TEST(test_corrupted_signature_and_header_validation);
    RUN_TEST(test_overlap_and_bounds_rejection);
    RUN_TEST(test_4k_sector_layout);
    RUN_TEST(test_small_disk_underflow_rejection);
    RUN_TEST(test_uint64_max_last_usable_lba_rejection);

    printf("\nGPT tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
