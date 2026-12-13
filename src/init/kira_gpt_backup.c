#include "kira_gpt_backup.h"

#include <string.h>

/* IEEE 802.3 reflected CRC32 polynomial */
#define KIRA_GPTB_CRC32_POLY 0xEDB88320U

static void kira_gptb_put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void kira_gptb_put_le64(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v & 0xFFULL);
    dst[1] = (uint8_t)((v >> 8) & 0xFFULL);
    dst[2] = (uint8_t)((v >> 16) & 0xFFULL);
    dst[3] = (uint8_t)((v >> 24) & 0xFFULL);
    dst[4] = (uint8_t)((v >> 32) & 0xFFULL);
    dst[5] = (uint8_t)((v >> 40) & 0xFFULL);
    dst[6] = (uint8_t)((v >> 48) & 0xFFULL);
    dst[7] = (uint8_t)((v >> 56) & 0xFFULL);
}

static uint32_t kira_gptb_get_le32(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static uint64_t kira_gptb_get_le64(const uint8_t *src) {
    return ((uint64_t)src[0]) |
           ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

static int kira_gptb_is_power_of_two(uint32_t v) {
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

uint32_t kira_gptb_crc32_update(uint32_t crc, const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t c = ~crc;

    if (bytes == NULL && len > 0U) {
        return crc;
    }

    for (size_t i = 0; i < len; ++i) {
        c ^= (uint32_t)bytes[i];
        for (unsigned int bit = 0; bit < 8U; ++bit) {
            uint32_t mask = (uint32_t)(-(int32_t)(c & 1U));
            c = (c >> 1) ^ (KIRA_GPTB_CRC32_POLY & mask);
        }
    }

    return ~c;
}

uint32_t kira_gptb_crc32(const void *data, size_t len) {
    return kira_gptb_crc32_update(0U, data, len);
}

static uint32_t kira_gptb_crc32_zeros(size_t len) {
    uint8_t zero_chunk[256];
    memset(zero_chunk, 0, sizeof(zero_chunk));

    uint32_t crc = 0U;
    size_t remaining = len;
    while (remaining > 0U) {
        size_t chunk = (remaining < sizeof(zero_chunk)) ? remaining : sizeof(zero_chunk);
        crc = kira_gptb_crc32_update(crc, zero_chunk, chunk);
        remaining -= chunk;
    }
    return crc;
}

kira_gptb_status_t kira_gptb_serialize_header(const kira_gptb_header_t *hdr,
                                              uint8_t out_buf[KIRA_GPTB_HEADER_SIZE]) {
    if (hdr == NULL || out_buf == NULL) {
        return KIRA_GPTB_ERR_INVALID_ARG;
    }

    memcpy(out_buf + 0, hdr->signature, KIRA_GPTB_SIGNATURE_LEN);
    kira_gptb_put_le32(out_buf + 8, hdr->revision);
    kira_gptb_put_le32(out_buf + 12, hdr->header_size);
    kira_gptb_put_le32(out_buf + 16, hdr->header_crc32);
    kira_gptb_put_le32(out_buf + 20, hdr->reserved);
    kira_gptb_put_le64(out_buf + 24, hdr->my_lba);
    kira_gptb_put_le64(out_buf + 32, hdr->alternate_lba);
    kira_gptb_put_le64(out_buf + 40, hdr->first_usable_lba);
    kira_gptb_put_le64(out_buf + 48, hdr->last_usable_lba);
    memcpy(out_buf + 56, hdr->disk_guid, 16U);
    kira_gptb_put_le64(out_buf + 72, hdr->part_entry_lba);
    kira_gptb_put_le32(out_buf + 80, hdr->num_part_entries);
    kira_gptb_put_le32(out_buf + 84, hdr->part_entry_size);
    kira_gptb_put_le32(out_buf + 88, hdr->part_array_crc32);

    return KIRA_GPTB_OK;
}

kira_gptb_status_t kira_gptb_deserialize_header(const uint8_t in_buf[KIRA_GPTB_HEADER_SIZE],
                                                kira_gptb_header_t *hdr) {
    if (in_buf == NULL || hdr == NULL) {
        return KIRA_GPTB_ERR_INVALID_ARG;
    }

    memcpy(hdr->signature, in_buf + 0, KIRA_GPTB_SIGNATURE_LEN);
    hdr->revision         = kira_gptb_get_le32(in_buf + 8);
    hdr->header_size      = kira_gptb_get_le32(in_buf + 12);
    hdr->header_crc32     = kira_gptb_get_le32(in_buf + 16);
    hdr->reserved         = kira_gptb_get_le32(in_buf + 20);
    hdr->my_lba           = kira_gptb_get_le64(in_buf + 24);
    hdr->alternate_lba    = kira_gptb_get_le64(in_buf + 32);
    hdr->first_usable_lba = kira_gptb_get_le64(in_buf + 40);
    hdr->last_usable_lba  = kira_gptb_get_le64(in_buf + 48);
    memcpy(hdr->disk_guid, in_buf + 56, 16U);
    hdr->part_entry_lba   = kira_gptb_get_le64(in_buf + 72);
    hdr->num_part_entries = kira_gptb_get_le32(in_buf + 80);
    hdr->part_entry_size  = kira_gptb_get_le32(in_buf + 84);
    hdr->part_array_crc32 = kira_gptb_get_le32(in_buf + 88);

    return KIRA_GPTB_OK;
}

uint32_t kira_gptb_compute_header_crc32(const kira_gptb_header_t *hdr) {
    if (hdr == NULL) {
        return 0U;
    }

    uint8_t raw[KIRA_GPTB_HEADER_SIZE];
    kira_gptb_header_t tmp = *hdr;
    tmp.header_crc32 = 0U;

    (void)kira_gptb_serialize_header(&tmp, raw);
    return kira_gptb_crc32(raw, KIRA_GPTB_HEADER_SIZE);
}

kira_gptb_status_t kira_gptb_init_pair(kira_gptb_header_t *primary,
                                       kira_gptb_header_t *backup,
                                       uint64_t total_lbas,
                                       uint32_t sector_size,
                                       const uint8_t disk_guid[16],
                                       const uint8_t *part_array,
                                       uint32_t num_part_entries) {
    if (primary == NULL || backup == NULL || disk_guid == NULL) {
        return KIRA_GPTB_ERR_INVALID_ARG;
    }
    if (sector_size < 512U || !kira_gptb_is_power_of_two(sector_size)) {
        return KIRA_GPTB_ERR_INVALID_ARG;
    }
    if (num_part_entries == 0U || num_part_entries > 65536U) {
        return KIRA_GPTB_ERR_INVALID_ARG;
    }

    uint64_t array_bytes = (uint64_t)num_part_entries * (uint64_t)KIRA_GPTB_PART_ENTRY_SIZE;
    uint64_t array_lbas = (array_bytes + (uint64_t)sector_size - 1ULL) / (uint64_t)sector_size;

    /* Need at least: LBA 0 (PMBR) + LBA 1 (Primary) + array_lbas + >=1 usable + array_lbas + 1 (Backup) */
    uint64_t min_lbas = 3ULL + (2ULL * array_lbas) + 1ULL;
    if (total_lbas < min_lbas) {
        return KIRA_GPTB_ERR_BAD_GEOMETRY;
    }

    uint64_t last_lba = total_lbas - 1ULL;
    uint64_t first_usable = KIRA_GPTB_PRIMARY_ARRAY_LBA + array_lbas;
    uint64_t last_usable = last_lba - 1ULL - array_lbas;

    uint32_t array_crc = (part_array != NULL)
                             ? kira_gptb_crc32(part_array, (size_t)array_bytes)
                             : kira_gptb_crc32_zeros((size_t)array_bytes);

    memset(primary, 0, sizeof(*primary));
    memcpy(primary->signature, KIRA_GPTB_SIGNATURE_BYTES, KIRA_GPTB_SIGNATURE_LEN);
    primary->revision         = KIRA_GPTB_REVISION_1_0;
    primary->header_size      = KIRA_GPTB_HEADER_SIZE;
    primary->header_crc32     = 0U;
    primary->reserved         = 0U;
    primary->my_lba           = KIRA_GPTB_PRIMARY_LBA;
    primary->alternate_lba    = last_lba;
    primary->first_usable_lba = first_usable;
    primary->last_usable_lba  = last_usable;
    memcpy(primary->disk_guid, disk_guid, 16U);
    primary->part_entry_lba   = KIRA_GPTB_PRIMARY_ARRAY_LBA;
    primary->num_part_entries = num_part_entries;
    primary->part_entry_size  = KIRA_GPTB_PART_ENTRY_SIZE;
    primary->part_array_crc32 = array_crc;
    primary->header_crc32     = kira_gptb_compute_header_crc32(primary);

    *backup = *primary;
    backup->my_lba         = last_lba;
    backup->alternate_lba  = KIRA_GPTB_PRIMARY_LBA;
    backup->part_entry_lba = last_usable + 1ULL;
    backup->header_crc32   = 0U;
    backup->header_crc32   = kira_gptb_compute_header_crc32(backup);

    return KIRA_GPTB_OK;
}

kira_gptb_status_t kira_gptb_verify_header(const kira_gptb_header_t *hdr,
                                           uint64_t expected_lba,
                                           const uint8_t *part_array,
                                           size_t part_array_len) {
    if (hdr == NULL) {
        return KIRA_GPTB_ERR_INVALID_ARG;
    }

    if (memcmp(hdr->signature, KIRA_GPTB_SIGNATURE_BYTES, KIRA_GPTB_SIGNATURE_LEN) != 0) {
        return KIRA_GPTB_ERR_BAD_SIGNATURE;
    }

    if (hdr->revision != KIRA_GPTB_REVISION_1_0) {
        return KIRA_GPTB_ERR_BAD_REVISION;
    }

    if (hdr->header_size != KIRA_GPTB_HEADER_SIZE) {
        return KIRA_GPTB_ERR_BAD_HEADER_SIZE;
    }

    if (hdr->reserved != 0U) {
        return KIRA_GPTB_ERR_BAD_RESERVED;
    }

    if (hdr->part_entry_size != KIRA_GPTB_PART_ENTRY_SIZE) {
        return KIRA_GPTB_ERR_BAD_ENTRY_SIZE;
    }

    if (hdr->num_part_entries == 0U) {
        return KIRA_GPTB_ERR_BAD_GEOMETRY;
    }

    if (expected_lba != 0ULL && hdr->my_lba != expected_lba) {
        return KIRA_GPTB_ERR_LBA_MISMATCH;
    }

    if (hdr->my_lba == 0ULL || hdr->alternate_lba == 0ULL || hdr->my_lba == hdr->alternate_lba) {
        return KIRA_GPTB_ERR_BAD_GEOMETRY;
    }

    if (hdr->first_usable_lba > hdr->last_usable_lba) {
        return KIRA_GPTB_ERR_BAD_GEOMETRY;
    }

    /* Validate header placement relative to usable LBA range */
    if (hdr->my_lba < hdr->alternate_lba) {
        /* Primary header layout */
        if (hdr->my_lba != KIRA_GPTB_PRIMARY_LBA ||
            hdr->part_entry_lba < KIRA_GPTB_PRIMARY_ARRAY_LBA ||
            hdr->first_usable_lba <= hdr->part_entry_lba ||
            hdr->last_usable_lba >= hdr->alternate_lba) {
            return KIRA_GPTB_ERR_BAD_GEOMETRY;
        }
    } else {
        /* Backup header layout */
        if (hdr->alternate_lba != KIRA_GPTB_PRIMARY_LBA ||
            hdr->part_entry_lba <= hdr->last_usable_lba ||
            hdr->part_entry_lba >= hdr->my_lba) {
            return KIRA_GPTB_ERR_BAD_GEOMETRY;
        }
    }

    uint32_t expected_hdr_crc = kira_gptb_compute_header_crc32(hdr);
    if (expected_hdr_crc != hdr->header_crc32) {
        return KIRA_GPTB_ERR_HEADER_CRC;
    }

    if (part_array != NULL) {
        uint64_t expected_array_bytes =
            (uint64_t)hdr->num_part_entries * (uint64_t)hdr->part_entry_size;
        if ((uint64_t)part_array_len != expected_array_bytes) {
            return KIRA_GPTB_ERR_PART_ARRAY_CRC;
        }
        uint32_t actual_array_crc = kira_gptb_crc32(part_array, part_array_len);
        if (actual_array_crc != hdr->part_array_crc32) {
            return KIRA_GPTB_ERR_PART_ARRAY_CRC;
        }
    }

    return KIRA_GPTB_OK;
}

static int kira_gptb_mirrors_consistent(const kira_gptb_header_t *primary,
                                        const kira_gptb_header_t *backup) {
    if (primary->my_lba != backup->alternate_lba) {
        return 0;
    }
    if (primary->alternate_lba != backup->my_lba) {
        return 0;
    }
    if (primary->first_usable_lba != backup->first_usable_lba ||
        primary->last_usable_lba != backup->last_usable_lba) {
        return 0;
    }
    if (memcmp(primary->disk_guid, backup->disk_guid, 16U) != 0) {
        return 0;
    }
    if (primary->num_part_entries != backup->num_part_entries ||
        primary->part_entry_size != backup->part_entry_size ||
        primary->part_array_crc32 != backup->part_array_crc32) {
        return 0;
    }
    return 1;
}

static void kira_gptb_reconstruct_mirror(const kira_gptb_header_t *healthy,
                                         kira_gptb_header_t *damaged,
                                         int target_is_primary) {
    *damaged = *healthy;
    damaged->my_lba        = healthy->alternate_lba;
    damaged->alternate_lba = healthy->my_lba;
    damaged->part_entry_lba =
        target_is_primary ? KIRA_GPTB_PRIMARY_ARRAY_LBA : (healthy->last_usable_lba + 1ULL);
    damaged->header_crc32 = 0U;
    damaged->header_crc32 = kira_gptb_compute_header_crc32(damaged);
}

kira_gptb_repair_result_t kira_gptb_auto_repair(kira_gptb_header_t *primary,
                                                kira_gptb_header_t *backup,
                                                uint64_t last_lba,
                                                const uint8_t *primary_part_array,
                                                const uint8_t *backup_part_array,
                                                size_t part_array_len,
                                                kira_gptb_repair_report_t *report) {
    if (primary == NULL || backup == NULL || last_lba <= KIRA_GPTB_PRIMARY_ARRAY_LBA) {
        return KIRA_GPTB_REPAIR_INVALID_ARG;
    }

    kira_gptb_status_t pri_st = kira_gptb_verify_header(
        primary, KIRA_GPTB_PRIMARY_LBA, primary_part_array, part_array_len);
    kira_gptb_status_t bak_st = kira_gptb_verify_header(
        backup, last_lba, backup_part_array, part_array_len);

    /* Also enforce expected alternate_lba against known disk last_lba */
    if (pri_st == KIRA_GPTB_OK && primary->alternate_lba != last_lba) {
        pri_st = KIRA_GPTB_ERR_LBA_MISMATCH;
    }
    if (bak_st == KIRA_GPTB_OK && backup->alternate_lba != KIRA_GPTB_PRIMARY_LBA) {
        bak_st = KIRA_GPTB_ERR_LBA_MISMATCH;
    }

    if (report != NULL) {
        report->primary_status_before = pri_st;
        report->backup_status_before  = bak_st;
        report->primary_status_after  = pri_st;
        report->backup_status_after   = bak_st;
        report->repaired_header_crc32 = 0U;
    }

    if (pri_st == KIRA_GPTB_OK && bak_st == KIRA_GPTB_OK) {
        if (!kira_gptb_mirrors_consistent(primary, backup)) {
            return KIRA_GPTB_REPAIR_MISMATCH;
        }
        return KIRA_GPTB_REPAIR_NONE;
    }

    if (pri_st != KIRA_GPTB_OK && bak_st != KIRA_GPTB_OK) {
        return KIRA_GPTB_REPAIR_BOTH_CORRUPT;
    }

    if (pri_st != KIRA_GPTB_OK && bak_st == KIRA_GPTB_OK) {
        kira_gptb_reconstruct_mirror(backup, primary, 1);
        kira_gptb_status_t post_pri = kira_gptb_verify_header(
            primary, KIRA_GPTB_PRIMARY_LBA, backup_part_array, part_array_len);
        if (report != NULL) {
            report->primary_status_after  = post_pri;
            report->backup_status_after   = bak_st;
            report->repaired_header_crc32 = primary->header_crc32;
        }
        return (post_pri == KIRA_GPTB_OK) ? KIRA_GPTB_REPAIR_PRIMARY_RESTORED
                                          : KIRA_GPTB_REPAIR_BOTH_CORRUPT;
    }

    /* pri_st == KIRA_GPTB_OK && bak_st != KIRA_GPTB_OK */
    kira_gptb_reconstruct_mirror(primary, backup, 0);
    kira_gptb_status_t post_bak = kira_gptb_verify_header(
        backup, last_lba, primary_part_array, part_array_len);
    if (report != NULL) {
        report->primary_status_after  = pri_st;
        report->backup_status_after   = post_bak;
        report->repaired_header_crc32 = backup->header_crc32;
    }
    return (post_bak == KIRA_GPTB_OK) ? KIRA_GPTB_REPAIR_BACKUP_RESTORED
                                      : KIRA_GPTB_REPAIR_BOTH_CORRUPT;
}

kira_gptb_repair_result_t kira_gptb_auto_repair_raw(uint8_t primary_raw[KIRA_GPTB_HEADER_SIZE],
                                                    uint8_t backup_raw[KIRA_GPTB_HEADER_SIZE],
                                                    uint64_t last_lba,
                                                    const uint8_t *primary_part_array,
                                                    const uint8_t *backup_part_array,
                                                    size_t part_array_len,
                                                    kira_gptb_repair_report_t *report) {
    if (primary_raw == NULL || backup_raw == NULL) {
        return KIRA_GPTB_REPAIR_INVALID_ARG;
    }

    kira_gptb_header_t primary;
    kira_gptb_header_t backup;
    (void)kira_gptb_deserialize_header(primary_raw, &primary);
    (void)kira_gptb_deserialize_header(backup_raw, &backup);

    kira_gptb_repair_result_t res = kira_gptb_auto_repair(
        &primary, &backup, last_lba, primary_part_array, backup_part_array, part_array_len, report);

    if (res == KIRA_GPTB_REPAIR_PRIMARY_RESTORED) {
        (void)kira_gptb_serialize_header(&primary, primary_raw);
    } else if (res == KIRA_GPTB_REPAIR_BACKUP_RESTORED) {
        (void)kira_gptb_serialize_header(&backup, backup_raw);
    }

    return res;
}

const char *kira_gptb_status_str(kira_gptb_status_t status) {
    switch (status) {
        case KIRA_GPTB_OK:                 return "OK";
        case KIRA_GPTB_ERR_INVALID_ARG:    return "INVALID_ARG";
        case KIRA_GPTB_ERR_BAD_SIGNATURE:  return "BAD_SIGNATURE";
        case KIRA_GPTB_ERR_BAD_REVISION:   return "BAD_REVISION";
        case KIRA_GPTB_ERR_BAD_HEADER_SIZE:return "BAD_HEADER_SIZE";
        case KIRA_GPTB_ERR_BAD_RESERVED:   return "BAD_RESERVED";
        case KIRA_GPTB_ERR_BAD_ENTRY_SIZE: return "BAD_ENTRY_SIZE";
        case KIRA_GPTB_ERR_BAD_GEOMETRY:   return "BAD_GEOMETRY";
        case KIRA_GPTB_ERR_LBA_MISMATCH:   return "LBA_MISMATCH";
        case KIRA_GPTB_ERR_HEADER_CRC:     return "HEADER_CRC_MISMATCH";
        case KIRA_GPTB_ERR_PART_ARRAY_CRC: return "PART_ARRAY_CRC_MISMATCH";
        default:                           return "UNKNOWN";
    }
}

const char *kira_gptb_repair_str(kira_gptb_repair_result_t result) {
    switch (result) {
        case KIRA_GPTB_REPAIR_NONE:             return "HEALTHY_NO_REPAIR";
        case KIRA_GPTB_REPAIR_PRIMARY_RESTORED: return "PRIMARY_RESTORED_FROM_BACKUP";
        case KIRA_GPTB_REPAIR_BACKUP_RESTORED:  return "BACKUP_RESTORED_FROM_PRIMARY";
        case KIRA_GPTB_REPAIR_BOTH_CORRUPT:     return "BOTH_CORRUPT_ABORTED";
        case KIRA_GPTB_REPAIR_MISMATCH:         return "MIRROR_MISMATCH";
        case KIRA_GPTB_REPAIR_INVALID_ARG:      return "INVALID_ARG";
        default:                                return "UNKNOWN";
    }
}
