#include "kira_gpt.h"

#include <stdio.h>
#include <string.h>

/* ---- Little-endian serialization helpers ---- */

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void write_le64(uint8_t *p, uint64_t v) {
    write_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    write_le32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static bool is_valid_sector_size(uint32_t sector_size) {
    if (sector_size < KIRA_GPT_MIN_SECTOR_SIZE || sector_size > KIRA_GPT_MAX_SECTOR_SIZE) {
        return false;
    }
    return (sector_size & (sector_size - 1U)) == 0U;
}

static uint64_t compute_array_sectors(uint32_t num_entries,
                                      uint32_t entry_size,
                                      uint32_t sector_size) {
    uint64_t array_bytes = (uint64_t)num_entries * (uint64_t)entry_size;
    return (array_bytes + (uint64_t)sector_size - 1ULL) / (uint64_t)sector_size;
}

/* ---- IEEE 802.3 CRC32 ---- */

uint32_t kira_gpt_crc32(const uint8_t *data, size_t len) {
    if (data == NULL && len > 0) {
        return 0U;
    }
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int bit = 0; bit < 8; bit++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

/* ---- GUID helpers ---- */

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static int parse_hex_byte(const char *s, uint8_t *out) {
    int hi = hex_nibble(s[0]);
    int lo = hex_nibble(s[1]);
    if (hi < 0 || lo < 0) {
        return KIRA_GPT_ERR_BAD_GUID;
    }
    *out = (uint8_t)((hi << 4) | lo);
    return KIRA_GPT_OK;
}

int kira_gpt_guid_from_string(const char *str, kira_gpt_guid_t *out) {
    if (str == NULL || out == NULL) {
        return KIRA_GPT_ERR_INVALID;
    }
    if (strlen(str) != 36U ||
        str[8] != '-' || str[13] != '-' || str[18] != '-' || str[23] != '-') {
        return KIRA_GPT_ERR_BAD_GUID;
    }

    uint8_t raw[16];
    /* Positions of the 16 hex byte pairs in canonical UUID format */
    static const size_t pos[16] = {
        0, 2, 4, 6,
        9, 11,
        14, 16,
        19, 21,
        24, 26, 28, 30, 32, 34
    };
    for (size_t i = 0; i < 16; i++) {
        if (parse_hex_byte(&str[pos[i]], &raw[i]) != KIRA_GPT_OK) {
            return KIRA_GPT_ERR_BAD_GUID;
        }
    }

    /* UEFI mixed-endian layout:
     * Data1 (4 bytes LE), Data2 (2 bytes LE), Data3 (2 bytes LE), Data4 (8 bytes BE) */
    out->bytes[0] = raw[3];
    out->bytes[1] = raw[2];
    out->bytes[2] = raw[1];
    out->bytes[3] = raw[0];

    out->bytes[4] = raw[5];
    out->bytes[5] = raw[4];

    out->bytes[6] = raw[7];
    out->bytes[7] = raw[6];

    memcpy(&out->bytes[8], &raw[8], 8U);
    return KIRA_GPT_OK;
}

int kira_gpt_guid_to_string(const kira_gpt_guid_t *guid, char *out, size_t out_cap) {
    if (guid == NULL || out == NULL || out_cap < KIRA_GPT_GUID_STR_LEN) {
        return KIRA_GPT_ERR_INVALID;
    }
    uint32_t d1 = read_le32(&guid->bytes[0]);
    uint16_t d2 = read_le16(&guid->bytes[4]);
    uint16_t d3 = read_le16(&guid->bytes[6]);

    int n = snprintf(out, out_cap,
                     "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                     d1,
                     (unsigned)d2,
                     (unsigned)d3,
                     (unsigned)guid->bytes[8],
                     (unsigned)guid->bytes[9],
                     (unsigned)guid->bytes[10],
                     (unsigned)guid->bytes[11],
                     (unsigned)guid->bytes[12],
                     (unsigned)guid->bytes[13],
                     (unsigned)guid->bytes[14],
                     (unsigned)guid->bytes[15]);
    if (n != 36) {
        return KIRA_GPT_ERR_INVALID;
    }
    return KIRA_GPT_OK;
}

bool kira_gpt_guid_is_zero(const kira_gpt_guid_t *guid) {
    if (guid == NULL) {
        return true;
    }
    for (size_t i = 0; i < 16; i++) {
        if (guid->bytes[i] != 0U) {
            return false;
        }
    }
    return true;
}

bool kira_gpt_guid_equal(const kira_gpt_guid_t *a, const kira_gpt_guid_t *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    return memcmp(a->bytes, b->bytes, 16U) == 0;
}

kira_gpt_guid_t kira_gpt_role_type_guid(kira_gpt_part_role_t role) {
    kira_gpt_guid_t g;
    memset(&g, 0, sizeof(g));
    switch (role) {
        case KIRA_GPT_ROLE_EFI_SYSTEM:
            (void)kira_gpt_guid_from_string(KIRA_GPT_GUID_STR_EFI_SYSTEM, &g);
            break;
        case KIRA_GPT_ROLE_ROOT_A:
            (void)kira_gpt_guid_from_string(KIRA_GPT_GUID_STR_KIRA_ROOT_A, &g);
            break;
        case KIRA_GPT_ROLE_ROOT_B:
            (void)kira_gpt_guid_from_string(KIRA_GPT_GUID_STR_KIRA_ROOT_B, &g);
            break;
        case KIRA_GPT_ROLE_DATA:
            (void)kira_gpt_guid_from_string(KIRA_GPT_GUID_STR_KIRA_DATA, &g);
            break;
        case KIRA_GPT_ROLE_UNKNOWN:
        default:
            break;
    }
    return g;
}

kira_gpt_part_role_t kira_gpt_classify_type_guid(const kira_gpt_guid_t *type_guid) {
    if (type_guid == NULL || kira_gpt_guid_is_zero(type_guid)) {
        return KIRA_GPT_ROLE_UNKNOWN;
    }
    kira_gpt_guid_t esp = kira_gpt_role_type_guid(KIRA_GPT_ROLE_EFI_SYSTEM);
    if (kira_gpt_guid_equal(type_guid, &esp)) {
        return KIRA_GPT_ROLE_EFI_SYSTEM;
    }
    kira_gpt_guid_t root_a = kira_gpt_role_type_guid(KIRA_GPT_ROLE_ROOT_A);
    if (kira_gpt_guid_equal(type_guid, &root_a)) {
        return KIRA_GPT_ROLE_ROOT_A;
    }
    kira_gpt_guid_t root_b = kira_gpt_role_type_guid(KIRA_GPT_ROLE_ROOT_B);
    if (kira_gpt_guid_equal(type_guid, &root_b)) {
        return KIRA_GPT_ROLE_ROOT_B;
    }
    kira_gpt_guid_t data = kira_gpt_role_type_guid(KIRA_GPT_ROLE_DATA);
    if (kira_gpt_guid_equal(type_guid, &data)) {
        return KIRA_GPT_ROLE_DATA;
    }
    return KIRA_GPT_ROLE_UNKNOWN;
}

const char *kira_gpt_role_name(kira_gpt_part_role_t role) {
    switch (role) {
        case KIRA_GPT_ROLE_EFI_SYSTEM: return "EFI System";
        case KIRA_GPT_ROLE_ROOT_A:     return "KiraOS Root A";
        case KIRA_GPT_ROLE_ROOT_B:     return "KiraOS Root B";
        case KIRA_GPT_ROLE_DATA:       return "KiraOS Data";
        case KIRA_GPT_ROLE_UNKNOWN:
        default:                       return "Unknown";
    }
}

const char *kira_gpt_strerror(int err) {
    switch (err) {
        case KIRA_GPT_OK:                   return "OK";
        case KIRA_GPT_ERR_INVALID:          return "Invalid argument";
        case KIRA_GPT_ERR_BAD_SIGNATURE:    return "Invalid GPT signature (expected 'EFI PART')";
        case KIRA_GPT_ERR_BAD_REVISION:     return "Unsupported GPT revision";
        case KIRA_GPT_ERR_BAD_HEADER_SIZE:  return "Invalid GPT header size";
        case KIRA_GPT_ERR_BAD_HEADER_CRC:   return "Corrupted GPT header CRC32";
        case KIRA_GPT_ERR_BAD_ARRAY_CRC:    return "Corrupted GPT partition entry array CRC32";
        case KIRA_GPT_ERR_BAD_ENTRY_SIZE:   return "Invalid GPT partition entry size";
        case KIRA_GPT_ERR_OUT_OF_RANGE:     return "Partition LBA out of usable range";
        case KIRA_GPT_ERR_OVERLAP:          return "Partition LBA range overlaps existing partition";
        case KIRA_GPT_ERR_TABLE_FULL:       return "GPT partition entry array is full";
        case KIRA_GPT_ERR_BUFFER_TOO_SMALL: return "Output or input buffer too small";
        case KIRA_GPT_ERR_BAD_GUID:         return "Malformed GUID string";
        default:                            return "Unknown GPT error";
    }
}

/* ---- Table builder API ---- */

static kira_gpt_guid_t make_deterministic_guid(const kira_gpt_guid_t *disk_guid,
                                               uint32_t salt) {
    kira_gpt_guid_t g;
    if (disk_guid != NULL) {
        memcpy(g.bytes, disk_guid->bytes, 16U);
    } else {
        memset(g.bytes, 0, 16U);
    }
    /* Mix salt into bytes deterministically and set RFC 4122 v4/variant bits */
    uint8_t seed[20];
    memcpy(seed, g.bytes, 16U);
    write_le32(&seed[16], salt);

    uint32_t h0 = kira_gpt_crc32(seed, sizeof(seed));
    seed[16] ^= 0x5AU;
    uint32_t h1 = kira_gpt_crc32(seed, sizeof(seed));
    seed[17] ^= 0xA5U;
    uint32_t h2 = kira_gpt_crc32(seed, sizeof(seed));
    seed[18] ^= 0x3CU;
    uint32_t h3 = kira_gpt_crc32(seed, sizeof(seed));

    write_le32(&g.bytes[0], h0);
    write_le32(&g.bytes[4], h1);
    write_le32(&g.bytes[8], h2);
    write_le32(&g.bytes[12], h3);

    /* Version 4 (byte 7 high nibble in LE Data3) and RFC 4122 variant (byte 8) */
    g.bytes[7] = (uint8_t)((g.bytes[7] & 0x0FU) | 0x40U);
    g.bytes[8] = (uint8_t)((g.bytes[8] & 0x3FU) | 0x80U);
    return g;
}

int kira_gpt_validate_layout_bounds(uint64_t total_lbas,
                                    uint32_t sector_size,
                                    uint32_t max_entries) {
    if (!is_valid_sector_size(sector_size) ||
        max_entries == 0U ||
        max_entries > KIRA_GPT_MAX_ENTRIES) {
        return KIRA_GPT_ERR_INVALID;
    }

    uint64_t entry_size = (uint64_t)KIRA_GPT_ENTRY_SIZE;
    if ((uint64_t)max_entries > UINT64_MAX / entry_size) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }
    uint64_t array_bytes = (uint64_t)max_entries * entry_size;
    uint64_t ss = (uint64_t)sector_size;
    if (array_bytes > UINT64_MAX - (ss - 1ULL)) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }
    uint64_t array_sectors = (array_bytes + (ss - 1ULL)) / ss;
    if (array_sectors > (UINT64_MAX - 4ULL) / 2ULL) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }

    /* Disk needs: LBA 0 (MBR) + LBA 1 (Primary Hdr) + primary array
     * + >=1 usable LBA + backup array + backup hdr = 2 + 2 * array_sectors + 2. */
    uint64_t min_lbas = 2ULL + 2ULL * array_sectors + 2ULL;
    if (total_lbas < min_lbas) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }
    return KIRA_GPT_OK;
}

int kira_gpt_table_init(kira_gpt_table_t *table,
                        uint64_t total_lbas,
                        uint32_t sector_size,
                        const kira_gpt_guid_t *disk_guid) {
    if (table == NULL) {
        return KIRA_GPT_ERR_INVALID;
    }

    int rc = kira_gpt_validate_layout_bounds(total_lbas,
                                             sector_size,
                                             KIRA_GPT_DEFAULT_NUM_ENTRIES);
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    uint64_t array_sectors = compute_array_sectors(KIRA_GPT_DEFAULT_NUM_ENTRIES,
                                                   KIRA_GPT_ENTRY_SIZE,
                                                   sector_size);

    memset(table, 0, sizeof(*table));
    table->sector_size = sector_size;
    table->total_lbas = total_lbas;

    table->header.signature = KIRA_GPT_SIGNATURE_U64;
    table->header.revision = KIRA_GPT_REVISION_1_0;
    table->header.header_size = KIRA_GPT_HEADER_SIZE;
    table->header.reserved = 0U;
    table->header.my_lba = 1ULL;
    table->header.alternate_lba = total_lbas - 1ULL;
    table->header.first_usable_lba = 2ULL + array_sectors;
    table->header.last_usable_lba = (total_lbas - 1ULL) - array_sectors - 1ULL;
    if (disk_guid != NULL && !kira_gpt_guid_is_zero(disk_guid)) {
        table->header.disk_guid = *disk_guid;
    } else {
        table->header.disk_guid = make_deterministic_guid(NULL, 0x4B495241U);
    }
    table->header.partition_entry_lba = 2ULL;
    table->header.num_partition_entries = KIRA_GPT_DEFAULT_NUM_ENTRIES;
    table->header.sizeof_partition_entry = KIRA_GPT_ENTRY_SIZE;
    table->entry_count = 0;

    return KIRA_GPT_OK;
}

static bool ranges_overlap(uint64_t s1, uint64_t e1, uint64_t s2, uint64_t e2) {
    return (s1 <= e2) && (s2 <= e1);
}

int kira_gpt_table_add_partition(kira_gpt_table_t *table,
                                 const kira_gpt_guid_t *type_guid,
                                 const kira_gpt_guid_t *unique_guid,
                                 uint64_t starting_lba,
                                 uint64_t ending_lba,
                                 uint64_t attributes,
                                 const char *name) {
    if (table == NULL || type_guid == NULL || kira_gpt_guid_is_zero(type_guid)) {
        return KIRA_GPT_ERR_INVALID;
    }
    if (table->entry_count >= table->header.num_partition_entries ||
        table->entry_count >= KIRA_GPT_MAX_ENTRIES) {
        return KIRA_GPT_ERR_TABLE_FULL;
    }
    if (starting_lba > ending_lba ||
        starting_lba < table->header.first_usable_lba ||
        ending_lba > table->header.last_usable_lba) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }

    for (size_t i = 0; i < table->entry_count; i++) {
        if (ranges_overlap(starting_lba, ending_lba,
                           table->entries[i].starting_lba,
                           table->entries[i].ending_lba)) {
            return KIRA_GPT_ERR_OVERLAP;
        }
    }

    kira_gpt_entry_t *e = &table->entries[table->entry_count];
    memset(e, 0, sizeof(*e));
    e->type_guid = *type_guid;
    if (unique_guid != NULL && !kira_gpt_guid_is_zero(unique_guid)) {
        e->unique_guid = *unique_guid;
    } else {
        e->unique_guid = make_deterministic_guid(&table->header.disk_guid,
                                                 (uint32_t)(table->entry_count + 1U));
    }
    e->starting_lba = starting_lba;
    e->ending_lba = ending_lba;
    e->attributes = attributes;
    e->role = kira_gpt_classify_type_guid(type_guid);

    if (name != NULL) {
        size_t len = strlen(name);
        if (len >= KIRA_GPT_NAME_MAX) {
            len = KIRA_GPT_NAME_MAX - 1U;
        }
        memcpy(e->name, name, len);
        e->name[len] = '\0';
    }

    table->entry_count++;
    return KIRA_GPT_OK;
}

int kira_gpt_table_add_role_partition(kira_gpt_table_t *table,
                                      kira_gpt_part_role_t role,
                                      const kira_gpt_guid_t *unique_guid,
                                      uint64_t starting_lba,
                                      uint64_t ending_lba,
                                      uint64_t attributes,
                                      const char *name) {
    kira_gpt_guid_t type_guid = kira_gpt_role_type_guid(role);
    if (kira_gpt_guid_is_zero(&type_guid)) {
        return KIRA_GPT_ERR_INVALID;
    }
    const char *label = (name != NULL && name[0] != '\0') ? name : kira_gpt_role_name(role);
    return kira_gpt_table_add_partition(table, &type_guid, unique_guid,
                                        starting_lba, ending_lba, attributes, label);
}

int kira_gpt_table_build_kiraos_layout(kira_gpt_table_t *table,
                                       uint64_t total_lbas,
                                       uint32_t sector_size,
                                       const kira_gpt_guid_t *disk_guid,
                                       uint64_t esp_lbas,
                                       uint64_t root_a_lbas,
                                       uint64_t root_b_lbas) {
    if (esp_lbas == 0ULL || root_a_lbas == 0ULL || root_b_lbas == 0ULL) {
        return KIRA_GPT_ERR_INVALID;
    }

    int rc = kira_gpt_table_init(table, total_lbas, sector_size, disk_guid);
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    uint64_t cur = table->header.first_usable_lba;
    uint64_t last = table->header.last_usable_lba;

    /* Check overflow & remaining space for Data partition (at least 1 LBA) */
    if (esp_lbas > last - cur + 1ULL) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }
    uint64_t esp_start = cur;
    uint64_t esp_end = esp_start + esp_lbas - 1ULL;
    cur = esp_end + 1ULL;

    if (cur > last || root_a_lbas > last - cur + 1ULL) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }
    uint64_t ra_start = cur;
    uint64_t ra_end = ra_start + root_a_lbas - 1ULL;
    cur = ra_end + 1ULL;

    if (cur > last || root_b_lbas > last - cur + 1ULL) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }
    uint64_t rb_start = cur;
    uint64_t rb_end = rb_start + root_b_lbas - 1ULL;
    cur = rb_end + 1ULL;

    if (cur > last) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }
    uint64_t data_start = cur;
    uint64_t data_end = last;

    rc = kira_gpt_table_add_role_partition(
        table, KIRA_GPT_ROLE_EFI_SYSTEM, NULL,
        esp_start, esp_end,
        KIRA_GPT_ATTR_PLATFORM_REQ, "EFI System");
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    rc = kira_gpt_table_add_role_partition(
        table, KIRA_GPT_ROLE_ROOT_A, NULL,
        ra_start, ra_end,
        KIRA_GPT_ATTR_KIRA_ACTIVE | KIRA_GPT_ATTR_KIRA_SUCCESSFUL | KIRA_GPT_ATTR_KIRA_READONLY,
        "KiraOS Root A");
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    rc = kira_gpt_table_add_role_partition(
        table, KIRA_GPT_ROLE_ROOT_B, NULL,
        rb_start, rb_end,
        KIRA_GPT_ATTR_KIRA_READONLY,
        "KiraOS Root B");
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    rc = kira_gpt_table_add_role_partition(
        table, KIRA_GPT_ROLE_DATA, NULL,
        data_start, data_end,
        0ULL,
        "KiraOS Data");
    return rc;
}

const kira_gpt_entry_t *kira_gpt_find_by_role(const kira_gpt_table_t *table,
                                              kira_gpt_part_role_t role) {
    if (table == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < table->entry_count; i++) {
        if (table->entries[i].role == role) {
            return &table->entries[i];
        }
    }
    return NULL;
}

const kira_gpt_entry_t *kira_gpt_find_by_name(const kira_gpt_table_t *table,
                                              const char *name) {
    if (table == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < table->entry_count; i++) {
        if (strcmp(table->entries[i].name, name) == 0) {
            return &table->entries[i];
        }
    }
    return NULL;
}

/* ---- Low-level serialization & parsing ---- */

int kira_gpt_write_protective_mbr(uint8_t *lba0_buf,
                                  size_t buf_len,
                                  uint64_t total_lbas) {
    if (lba0_buf == NULL || buf_len < 512U || total_lbas < 2ULL) {
        return KIRA_GPT_ERR_INVALID;
    }
    memset(lba0_buf, 0, buf_len);

    /* First MBR partition record at offset 446 (16 bytes) */
    uint8_t *p = &lba0_buf[446];
    p[0] = 0x00U;                       /* Boot indicator: non-bootable */
    p[1] = 0x00U;                       /* Starting CHS: head 0 */
    p[2] = 0x02U;                       /* Starting CHS: sector 2 */
    p[3] = 0x00U;                       /* Starting CHS: cylinder 0 */
    p[4] = KIRA_GPT_MBR_TYPE_PROTECTIVE;/* OS Type: 0xEE GPT Protective */
    p[5] = 0xFFU;                       /* Ending CHS: saturated */
    p[6] = 0xFFU;
    p[7] = 0xFFU;
    write_le32(&p[8], 1U);              /* Starting LBA = 1 */
    uint64_t size_minus_1 = total_lbas - 1ULL;
    uint32_t mbr_size = (size_minus_1 > 0xFFFFFFFFULL)
                        ? 0xFFFFFFFFU
                        : (uint32_t)size_minus_1;
    write_le32(&p[12], mbr_size);       /* Size in LBA */

    /* Boot signature at 510..511 */
    lba0_buf[510] = KIRA_GPT_MBR_BOOT_SIG_0;
    lba0_buf[511] = KIRA_GPT_MBR_BOOT_SIG_1;
    return KIRA_GPT_OK;
}

int kira_gpt_serialize_header(const kira_gpt_header_t *hdr,
                              uint8_t *sector_buf,
                              size_t sector_buf_len,
                              uint32_t *crc_out) {
    if (hdr == NULL || sector_buf == NULL) {
        return KIRA_GPT_ERR_INVALID;
    }
    if (sector_buf_len < KIRA_GPT_HEADER_SIZE) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }
    uint32_t hsize = (hdr->header_size >= KIRA_GPT_HEADER_SIZE)
                     ? hdr->header_size
                     : KIRA_GPT_HEADER_SIZE;
    if (hsize > sector_buf_len) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }

    memset(sector_buf, 0, sector_buf_len);

    write_le64(&sector_buf[0], hdr->signature);
    write_le32(&sector_buf[8], hdr->revision);
    write_le32(&sector_buf[12], hsize);
    write_le32(&sector_buf[16], 0U); /* HeaderCRC32 zeroed during CRC calculation */
    write_le32(&sector_buf[20], 0U); /* Reserved must be 0 */
    write_le64(&sector_buf[24], hdr->my_lba);
    write_le64(&sector_buf[32], hdr->alternate_lba);
    write_le64(&sector_buf[40], hdr->first_usable_lba);
    write_le64(&sector_buf[48], hdr->last_usable_lba);
    memcpy(&sector_buf[56], hdr->disk_guid.bytes, 16U);
    write_le64(&sector_buf[72], hdr->partition_entry_lba);
    write_le32(&sector_buf[80], hdr->num_partition_entries);
    write_le32(&sector_buf[84], hdr->sizeof_partition_entry);
    write_le32(&sector_buf[88], hdr->partition_entry_array_crc32);

    uint32_t crc = kira_gpt_crc32(sector_buf, hsize);
    write_le32(&sector_buf[16], crc);
    if (crc_out != NULL) {
        *crc_out = crc;
    }
    return KIRA_GPT_OK;
}

int kira_gpt_parse_header(const uint8_t *sector_buf,
                          size_t sector_buf_len,
                          kira_gpt_header_t *out) {
    if (sector_buf == NULL || out == NULL) {
        return KIRA_GPT_ERR_INVALID;
    }
    if (sector_buf_len < KIRA_GPT_HEADER_SIZE) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }

    uint64_t sig = read_le64(&sector_buf[0]);
    if (sig != KIRA_GPT_SIGNATURE_U64) {
        return KIRA_GPT_ERR_BAD_SIGNATURE;
    }

    uint32_t rev = read_le32(&sector_buf[8]);
    if (rev != KIRA_GPT_REVISION_1_0) {
        return KIRA_GPT_ERR_BAD_REVISION;
    }

    uint32_t hsize = read_le32(&sector_buf[12]);
    if (hsize < KIRA_GPT_HEADER_SIZE || hsize > sector_buf_len || hsize > KIRA_GPT_MAX_SECTOR_SIZE) {
        return KIRA_GPT_ERR_BAD_HEADER_SIZE;
    }

    uint32_t stored_crc = read_le32(&sector_buf[16]);
    uint32_t reserved = read_le32(&sector_buf[20]);
    if (reserved != 0U) {
        return KIRA_GPT_ERR_INVALID;
    }

    /* Compute CRC32 with bytes 16..19 zeroed */
    uint8_t tmp[KIRA_GPT_MAX_SECTOR_SIZE];
    memcpy(tmp, sector_buf, hsize);
    tmp[16] = 0U;
    tmp[17] = 0U;
    tmp[18] = 0U;
    tmp[19] = 0U;
    uint32_t calc_crc = kira_gpt_crc32(tmp, hsize);
    if (calc_crc != stored_crc) {
        return KIRA_GPT_ERR_BAD_HEADER_CRC;
    }

    uint32_t entry_size = read_le32(&sector_buf[84]);
    if (entry_size != KIRA_GPT_ENTRY_SIZE) {
        return KIRA_GPT_ERR_BAD_ENTRY_SIZE;
    }

    uint32_t num_entries = read_le32(&sector_buf[80]);
    if (num_entries == 0U || num_entries > KIRA_GPT_MAX_ENTRIES) {
        return KIRA_GPT_ERR_INVALID;
    }

    uint64_t first_usable = read_le64(&sector_buf[40]);
    uint64_t last_usable = read_le64(&sector_buf[48]);
    if (first_usable > last_usable) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }

    memset(out, 0, sizeof(*out));
    out->signature = sig;
    out->revision = rev;
    out->header_size = hsize;
    out->header_crc32 = stored_crc;
    out->reserved = reserved;
    out->my_lba = read_le64(&sector_buf[24]);
    out->alternate_lba = read_le64(&sector_buf[32]);
    out->first_usable_lba = first_usable;
    out->last_usable_lba = last_usable;
    memcpy(out->disk_guid.bytes, &sector_buf[56], 16U);
    out->partition_entry_lba = read_le64(&sector_buf[72]);
    out->num_partition_entries = num_entries;
    out->sizeof_partition_entry = entry_size;
    out->partition_entry_array_crc32 = read_le32(&sector_buf[88]);

    return KIRA_GPT_OK;
}

int kira_gpt_serialize_entries(const kira_gpt_table_t *table,
                               uint8_t *array_buf,
                               size_t array_buf_len,
                               uint32_t *crc_out) {
    if (table == NULL || array_buf == NULL) {
        return KIRA_GPT_ERR_INVALID;
    }
    if (table->header.sizeof_partition_entry != KIRA_GPT_ENTRY_SIZE ||
        table->header.num_partition_entries == 0U ||
        table->header.num_partition_entries > KIRA_GPT_MAX_ENTRIES) {
        return KIRA_GPT_ERR_INVALID;
    }

    size_t required = (size_t)table->header.num_partition_entries * KIRA_GPT_ENTRY_SIZE;
    if (array_buf_len < required) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }

    memset(array_buf, 0, required);

    for (size_t i = 0; i < table->entry_count; i++) {
        const kira_gpt_entry_t *e = &table->entries[i];
        uint8_t *dst = &array_buf[i * KIRA_GPT_ENTRY_SIZE];

        memcpy(&dst[0], e->type_guid.bytes, 16U);
        memcpy(&dst[16], e->unique_guid.bytes, 16U);
        write_le64(&dst[32], e->starting_lba);
        write_le64(&dst[40], e->ending_lba);
        write_le64(&dst[48], e->attributes);

        /* Encode partition name as 36 UTF-16LE code units (72 bytes) */
        for (size_t c = 0; c < KIRA_GPT_NAME_UTF16_UNITS; c++) {
            uint8_t ch = (uint8_t)e->name[c];
            if (ch == 0U) {
                break;
            }
            write_le16(&dst[56U + c * 2U], (uint16_t)ch);
        }
    }

    uint32_t crc = kira_gpt_crc32(array_buf, required);
    if (crc_out != NULL) {
        *crc_out = crc;
    }
    return KIRA_GPT_OK;
}

int kira_gpt_parse_entries(const kira_gpt_header_t *hdr,
                           const uint8_t *array_buf,
                           size_t array_buf_len,
                           kira_gpt_table_t *out) {
    if (hdr == NULL || array_buf == NULL || out == NULL) {
        return KIRA_GPT_ERR_INVALID;
    }
    if (hdr->sizeof_partition_entry != KIRA_GPT_ENTRY_SIZE) {
        return KIRA_GPT_ERR_BAD_ENTRY_SIZE;
    }
    if (hdr->num_partition_entries == 0U || hdr->num_partition_entries > KIRA_GPT_MAX_ENTRIES) {
        return KIRA_GPT_ERR_INVALID;
    }

    size_t required = (size_t)hdr->num_partition_entries * KIRA_GPT_ENTRY_SIZE;
    if (array_buf_len < required) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }

    uint32_t calc_crc = kira_gpt_crc32(array_buf, required);
    if (calc_crc != hdr->partition_entry_array_crc32) {
        return KIRA_GPT_ERR_BAD_ARRAY_CRC;
    }

    out->header = *hdr;
    out->entry_count = 0;

    for (uint32_t i = 0; i < hdr->num_partition_entries; i++) {
        const uint8_t *src = &array_buf[(size_t)i * KIRA_GPT_ENTRY_SIZE];
        kira_gpt_guid_t type_guid;
        memcpy(type_guid.bytes, &src[0], 16U);

        /* Unused partition entry has all-zero TypeGUID */
        if (kira_gpt_guid_is_zero(&type_guid)) {
            continue;
        }

        uint64_t start_lba = read_le64(&src[32]);
        uint64_t end_lba = read_le64(&src[40]);
        if (start_lba > end_lba ||
            start_lba < hdr->first_usable_lba ||
            end_lba > hdr->last_usable_lba) {
            return KIRA_GPT_ERR_OUT_OF_RANGE;
        }

        for (size_t j = 0; j < out->entry_count; j++) {
            if (ranges_overlap(start_lba, end_lba,
                               out->entries[j].starting_lba,
                               out->entries[j].ending_lba)) {
                return KIRA_GPT_ERR_OVERLAP;
            }
        }

        kira_gpt_entry_t *e = &out->entries[out->entry_count];
        memset(e, 0, sizeof(*e));
        e->type_guid = type_guid;
        memcpy(e->unique_guid.bytes, &src[16], 16U);
        e->starting_lba = start_lba;
        e->ending_lba = end_lba;
        e->attributes = read_le64(&src[48]);
        e->role = kira_gpt_classify_type_guid(&type_guid);

        /* Decode UTF-16LE name (ASCII subset, non-ASCII mapped to '?') */
        size_t pos = 0;
        for (size_t c = 0; c < KIRA_GPT_NAME_UTF16_UNITS; c++) {
            uint16_t code = read_le16(&src[56U + c * 2U]);
            if (code == 0U) {
                break;
            }
            e->name[pos++] = (code < 0x80U) ? (char)code : '?';
        }
        e->name[pos] = '\0';
        out->entry_count++;
    }

    return KIRA_GPT_OK;
}

/* ---- Full disk image builder & parser ---- */

int kira_gpt_build_image(const kira_gpt_table_t *table,
                         uint8_t *image_buf,
                         size_t image_len) {
    if (table == NULL || image_buf == NULL || !is_valid_sector_size(table->sector_size)) {
        return KIRA_GPT_ERR_INVALID;
    }
    if (table->header.sizeof_partition_entry != KIRA_GPT_ENTRY_SIZE) {
        return KIRA_GPT_ERR_BAD_ENTRY_SIZE;
    }
    int bounds_rc = kira_gpt_validate_layout_bounds(table->total_lbas,
                                                    table->sector_size,
                                                    table->header.num_partition_entries);
    if (bounds_rc != KIRA_GPT_OK) {
        return bounds_rc;
    }
    if (table->total_lbas > (uint64_t)(SIZE_MAX / table->sector_size)) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }
    size_t required_bytes = (size_t)(table->total_lbas * (uint64_t)table->sector_size);
    if (image_len < required_bytes) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }

    uint32_t ss = table->sector_size;
    uint64_t array_sectors = compute_array_sectors(table->header.num_partition_entries,
                                                   table->header.sizeof_partition_entry,
                                                   ss);
    size_t array_bytes = (size_t)(array_sectors * (uint64_t)ss);

    /* LBA 0: Protective MBR */
    int rc = kira_gpt_write_protective_mbr(image_buf, ss, table->total_lbas);
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    /* Primary Partition Entry Array at LBA 2 */
    size_t primary_array_off = (size_t)(2ULL * (uint64_t)ss);
    memset(&image_buf[primary_array_off], 0, array_bytes);
    uint32_t array_crc = 0U;
    rc = kira_gpt_serialize_entries(table,
                                    &image_buf[primary_array_off],
                                    array_bytes,
                                    &array_crc);
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    /* Primary GPT Header at LBA 1 */
    kira_gpt_header_t primary_hdr = table->header;
    primary_hdr.my_lba = 1ULL;
    primary_hdr.alternate_lba = table->total_lbas - 1ULL;
    primary_hdr.partition_entry_lba = 2ULL;
    primary_hdr.partition_entry_array_crc32 = array_crc;

    rc = kira_gpt_serialize_header(&primary_hdr,
                                   &image_buf[ss],
                                   ss,
                                   NULL);
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    /* Backup Partition Entry Array immediately before last LBA */
    uint64_t backup_hdr_lba = table->total_lbas - 1ULL;
    uint64_t backup_array_lba = backup_hdr_lba - array_sectors;
    size_t backup_array_off = (size_t)(backup_array_lba * (uint64_t)ss);
    memcpy(&image_buf[backup_array_off], &image_buf[primary_array_off], array_bytes);

    /* Backup GPT Header at last LBA */
    kira_gpt_header_t backup_hdr = primary_hdr;
    backup_hdr.my_lba = backup_hdr_lba;
    backup_hdr.alternate_lba = 1ULL;
    backup_hdr.partition_entry_lba = backup_array_lba;

    size_t backup_hdr_off = (size_t)(backup_hdr_lba * (uint64_t)ss);
    rc = kira_gpt_serialize_header(&backup_hdr,
                                   &image_buf[backup_hdr_off],
                                   ss,
                                   NULL);
    return rc;
}

static int parse_gpt_at_lba(const uint8_t *image_buf,
                            size_t image_len,
                            uint32_t sector_size,
                            uint64_t expected_hdr_lba,
                            kira_gpt_table_t *out) {
    if (image_buf == NULL || out == NULL || !is_valid_sector_size(sector_size)) {
        return KIRA_GPT_ERR_INVALID;
    }
    uint64_t total_lbas = (uint64_t)image_len / (uint64_t)sector_size;
    if (expected_hdr_lba >= total_lbas) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }

    size_t hdr_off = (size_t)(expected_hdr_lba * (uint64_t)sector_size);
    kira_gpt_header_t hdr;
    int rc = kira_gpt_parse_header(&image_buf[hdr_off], sector_size, &hdr);
    if (rc != KIRA_GPT_OK) {
        return rc;
    }

    if (hdr.my_lba != expected_hdr_lba) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }

    if (hdr.first_usable_lba > hdr.last_usable_lba ||
        hdr.last_usable_lba >= total_lbas) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }

    uint64_t array_bytes = (uint64_t)hdr.num_partition_entries * (uint64_t)hdr.sizeof_partition_entry;
    if (hdr.partition_entry_lba >= total_lbas) {
        return KIRA_GPT_ERR_OUT_OF_RANGE;
    }
    uint64_t array_off = hdr.partition_entry_lba * (uint64_t)sector_size;
    if (array_off > (uint64_t)image_len || array_bytes > (uint64_t)image_len - array_off) {
        return KIRA_GPT_ERR_BUFFER_TOO_SMALL;
    }

    memset(out, 0, sizeof(*out));
    out->sector_size = sector_size;
    out->total_lbas = total_lbas;

    return kira_gpt_parse_entries(&hdr,
                                  &image_buf[(size_t)array_off],
                                  (size_t)array_bytes,
                                  out);
}

int kira_gpt_parse_image(const uint8_t *image_buf,
                         size_t image_len,
                         uint32_t sector_size,
                         kira_gpt_table_t *out) {
    return parse_gpt_at_lba(image_buf, image_len, sector_size, 1ULL, out);
}

int kira_gpt_parse_backup_image(const uint8_t *image_buf,
                                size_t image_len,
                                uint32_t sector_size,
                                kira_gpt_table_t *out) {
    if (!is_valid_sector_size(sector_size) || image_len < (size_t)sector_size * 2U) {
        return KIRA_GPT_ERR_INVALID;
    }
    uint64_t total_lbas = (uint64_t)image_len / (uint64_t)sector_size;
    return parse_gpt_at_lba(image_buf, image_len, sector_size, total_lbas - 1ULL, out);
}

int kira_gpt_parse_image_with_fallback(const uint8_t *image_buf,
                                       size_t image_len,
                                       uint32_t sector_size,
                                       kira_gpt_table_t *out,
                                       bool *used_backup) {
    if (used_backup != NULL) {
        *used_backup = false;
    }
    int rc = kira_gpt_parse_image(image_buf, image_len, sector_size, out);
    if (rc == KIRA_GPT_OK) {
        return KIRA_GPT_OK;
    }
    int brc = kira_gpt_parse_backup_image(image_buf, image_len, sector_size, out);
    if (brc == KIRA_GPT_OK) {
        if (used_backup != NULL) {
            *used_backup = true;
        }
        return KIRA_GPT_OK;
    }
    return rc;
}
