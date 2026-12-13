/*
 * KiraOS v2.1.0 Btrfs Superblock Inspector & Immutable A/B Rootfs Rollback Planner
 * Pure C11 implementation with zero external dependencies.
 */

#include "kira_btrfs.h"

#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------- */
/* Internal Little-Endian Helpers & Validation                                */
/* -------------------------------------------------------------------------- */

static uint16_t kira_btrfs_read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kira_btrfs_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t kira_btrfs_read_le64(const uint8_t *p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static void kira_btrfs_write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void kira_btrfs_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void kira_btrfs_write_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
    p[4] = (uint8_t)((v >> 32) & 0xFFU);
    p[5] = (uint8_t)((v >> 40) & 0xFFU);
    p[6] = (uint8_t)((v >> 48) & 0xFFU);
    p[7] = (uint8_t)((v >> 56) & 0xFFU);
}

static bool kira_btrfs_is_pow2_u32(uint32_t v) {
    return v != 0U && (v & (v - 1U)) == 0U;
}

static bool kira_btrfs_is_valid_bytenr(uint64_t bytenr) {
    return bytenr == KIRA_BTRFS_PRIMARY_OFFSET ||
           bytenr == KIRA_BTRFS_SECONDARY_OFFSET ||
           bytenr == KIRA_BTRFS_TERTIARY_OFFSET;
}

static int kira_btrfs_validate_geometry(uint32_t sectorsize,
                                        uint32_t nodesize,
                                        uint64_t total_bytes,
                                        uint64_t bytes_used,
                                        uint64_t num_devices,
                                        uint64_t root,
                                        uint64_t bytenr) {
    if (!kira_btrfs_is_pow2_u32(sectorsize) ||
        sectorsize < KIRA_BTRFS_MIN_SECTORSIZE ||
        sectorsize > KIRA_BTRFS_MAX_SECTORSIZE) {
        return KIRA_BTRFS_ERR_GEOMETRY;
    }
    if (!kira_btrfs_is_pow2_u32(nodesize) ||
        nodesize < KIRA_BTRFS_MIN_NODESIZE ||
        nodesize > KIRA_BTRFS_MAX_NODESIZE ||
        nodesize < sectorsize) {
        return KIRA_BTRFS_ERR_GEOMETRY;
    }
    if (total_bytes == 0ULL || (total_bytes % (uint64_t)sectorsize) != 0ULL) {
        return KIRA_BTRFS_ERR_GEOMETRY;
    }
    if (bytes_used > total_bytes) {
        return KIRA_BTRFS_ERR_GEOMETRY;
    }
    if (num_devices == 0ULL) {
        return KIRA_BTRFS_ERR_GEOMETRY;
    }
    if (root == 0ULL) {
        return KIRA_BTRFS_ERR_GEOMETRY;
    }
    if (!kira_btrfs_is_valid_bytenr(bytenr)) {
        return KIRA_BTRFS_ERR_GEOMETRY;
    }
    return KIRA_BTRFS_OK;
}

static void kira_btrfs_copy_str(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* -------------------------------------------------------------------------- */
/* Pure-C11 Castagnoli CRC32C (Polynomial 0x82F63B78)                         */
/* -------------------------------------------------------------------------- */

uint32_t kira_btrfs_crc32c(const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;

    if (bytes == NULL && len > 0U) {
        return 0U;
    }

    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)bytes[i];
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0x82F63B78U & mask);
        }
    }

    return ~crc;
}

/* -------------------------------------------------------------------------- */
/* Btrfs 4096-Byte Superblock Builder & Parser                                */
/* -------------------------------------------------------------------------- */

int kira_btrfs_build_superblock(const kira_btrfs_superblock_t *sb,
                                uint8_t out_buf[KIRA_BTRFS_SUPERBLOCK_SIZE]) {
    if (sb == NULL || out_buf == NULL) {
        return KIRA_BTRFS_ERR_ARGS;
    }
    if (sb->csum_type != KIRA_BTRFS_CSUM_TYPE_CRC32C) {
        return KIRA_BTRFS_ERR_CSUM_TYPE;
    }

    uint64_t effective_bytenr =
        (sb->bytenr != 0ULL) ? sb->bytenr : KIRA_BTRFS_PRIMARY_OFFSET;
    uint64_t effective_num_devices =
        (sb->num_devices != 0ULL) ? sb->num_devices : 1ULL;

    int geo = kira_btrfs_validate_geometry(sb->sectorsize,
                                           sb->nodesize,
                                           sb->total_bytes,
                                           sb->bytes_used,
                                           effective_num_devices,
                                           sb->root,
                                           effective_bytenr);
    if (geo != KIRA_BTRFS_OK) {
        return geo;
    }

    memset(out_buf, 0, KIRA_BTRFS_SUPERBLOCK_SIZE);

    memcpy(out_buf + KIRA_BTRFS_OFF_FSID, sb->fsid, KIRA_BTRFS_FSID_SIZE);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_BYTENR, effective_bytenr);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_FLAGS, sb->flags);
    memcpy(out_buf + KIRA_BTRFS_OFF_MAGIC, KIRA_BTRFS_MAGIC, KIRA_BTRFS_MAGIC_LEN);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_GENERATION, sb->generation);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_ROOT, sb->root);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_CHUNK_ROOT, sb->chunk_root);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_LOG_ROOT, sb->log_root);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_TOTAL_BYTES, sb->total_bytes);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_BYTES_USED, sb->bytes_used);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_ROOT_DIR_OBJID,
                          sb->root_dir_objectid != 0ULL ? sb->root_dir_objectid : 6ULL);
    kira_btrfs_write_le64(out_buf + KIRA_BTRFS_OFF_NUM_DEVICES, effective_num_devices);
    kira_btrfs_write_le32(out_buf + KIRA_BTRFS_OFF_SECTORSIZE, sb->sectorsize);
    kira_btrfs_write_le32(out_buf + KIRA_BTRFS_OFF_NODESIZE, sb->nodesize);
    kira_btrfs_write_le32(out_buf + KIRA_BTRFS_OFF_LEAFSIZE, sb->nodesize);
    kira_btrfs_write_le32(out_buf + KIRA_BTRFS_OFF_STRIPESIZE,
                          sb->stripesize != 0U ? sb->stripesize : sb->sectorsize);
    kira_btrfs_write_le16(out_buf + KIRA_BTRFS_OFF_CSUM_TYPE, sb->csum_type);

    size_t label_len = 0U;
    while (label_len < (KIRA_BTRFS_LABEL_SIZE - 1U) && sb->label[label_len] != '\0') {
        out_buf[KIRA_BTRFS_OFF_LABEL + label_len] = (uint8_t)sb->label[label_len];
        label_len++;
    }
    out_buf[KIRA_BTRFS_OFF_LABEL + label_len] = 0U;

    uint32_t crc = kira_btrfs_crc32c(out_buf + KIRA_BTRFS_OFF_FSID,
                                     KIRA_BTRFS_SUPERBLOCK_SIZE - KIRA_BTRFS_OFF_FSID);
    kira_btrfs_write_le32(out_buf + KIRA_BTRFS_OFF_CSUM, crc);

    return KIRA_BTRFS_OK;
}

int kira_btrfs_parse_superblock(const uint8_t raw_buf[KIRA_BTRFS_SUPERBLOCK_SIZE],
                                kira_btrfs_superblock_t *out_sb) {
    if (raw_buf == NULL || out_sb == NULL) {
        return KIRA_BTRFS_ERR_ARGS;
    }

    if (memcmp(raw_buf + KIRA_BTRFS_OFF_MAGIC,
               KIRA_BTRFS_MAGIC,
               KIRA_BTRFS_MAGIC_LEN) != 0) {
        return KIRA_BTRFS_ERR_MAGIC;
    }

    uint16_t csum_type = kira_btrfs_read_le16(raw_buf + KIRA_BTRFS_OFF_CSUM_TYPE);
    if (csum_type != KIRA_BTRFS_CSUM_TYPE_CRC32C) {
        return KIRA_BTRFS_ERR_CSUM_TYPE;
    }

    uint32_t stored_crc = kira_btrfs_read_le32(raw_buf + KIRA_BTRFS_OFF_CSUM);
    uint32_t calc_crc = kira_btrfs_crc32c(raw_buf + KIRA_BTRFS_OFF_FSID,
                                          KIRA_BTRFS_SUPERBLOCK_SIZE - KIRA_BTRFS_OFF_FSID);
    if (stored_crc != calc_crc) {
        return KIRA_BTRFS_ERR_CSUM;
    }

    /* Remaining 28 bytes of csum[32] must be zero for 4-byte CRC32C */
    for (size_t i = 4U; i < KIRA_BTRFS_CSUM_SIZE; ++i) {
        if (raw_buf[KIRA_BTRFS_OFF_CSUM + i] != 0U) {
            return KIRA_BTRFS_ERR_CSUM;
        }
    }

    uint32_t sectorsize  = kira_btrfs_read_le32(raw_buf + KIRA_BTRFS_OFF_SECTORSIZE);
    uint32_t nodesize    = kira_btrfs_read_le32(raw_buf + KIRA_BTRFS_OFF_NODESIZE);
    uint64_t total_bytes = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_TOTAL_BYTES);
    uint64_t bytes_used  = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_BYTES_USED);
    uint64_t num_devices = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_NUM_DEVICES);
    uint64_t root        = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_ROOT);
    uint64_t bytenr      = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_BYTENR);

    int geo = kira_btrfs_validate_geometry(sectorsize,
                                           nodesize,
                                           total_bytes,
                                           bytes_used,
                                           num_devices,
                                           root,
                                           bytenr);
    if (geo != KIRA_BTRFS_OK) {
        return geo;
    }

    memset(out_sb, 0, sizeof(*out_sb));
    memcpy(out_sb->csum, raw_buf + KIRA_BTRFS_OFF_CSUM, KIRA_BTRFS_CSUM_SIZE);
    memcpy(out_sb->fsid, raw_buf + KIRA_BTRFS_OFF_FSID, KIRA_BTRFS_FSID_SIZE);
    out_sb->bytenr            = bytenr;
    out_sb->flags             = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_FLAGS);
    out_sb->generation        = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_GENERATION);
    out_sb->root              = root;
    out_sb->chunk_root        = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_CHUNK_ROOT);
    out_sb->log_root          = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_LOG_ROOT);
    out_sb->total_bytes       = total_bytes;
    out_sb->bytes_used        = bytes_used;
    out_sb->root_dir_objectid = kira_btrfs_read_le64(raw_buf + KIRA_BTRFS_OFF_ROOT_DIR_OBJID);
    out_sb->num_devices       = num_devices;
    out_sb->sectorsize        = sectorsize;
    out_sb->nodesize          = nodesize;
    out_sb->stripesize        = kira_btrfs_read_le32(raw_buf + KIRA_BTRFS_OFF_STRIPESIZE);
    out_sb->csum_type         = csum_type;
    out_sb->computed_crc32c   = calc_crc;

    memcpy(out_sb->label, raw_buf + KIRA_BTRFS_OFF_LABEL, KIRA_BTRFS_LABEL_SIZE - 1U);
    out_sb->label[KIRA_BTRFS_LABEL_SIZE - 1U] = '\0';

    return KIRA_BTRFS_OK;
}

int kira_btrfs_format_uuid(const uint8_t fsid[KIRA_BTRFS_FSID_SIZE],
                           char out_str[37]) {
    if (fsid == NULL || out_str == NULL) {
        return KIRA_BTRFS_ERR_ARGS;
    }
    int n = snprintf(out_str, 37,
                     "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
                     "%02x%02x%02x%02x%02x%02x",
                     fsid[0], fsid[1], fsid[2], fsid[3],
                     fsid[4], fsid[5], fsid[6], fsid[7],
                     fsid[8], fsid[9], fsid[10], fsid[11],
                     fsid[12], fsid[13], fsid[14], fsid[15]);
    return (n == 36) ? KIRA_BTRFS_OK : KIRA_BTRFS_ERR_ARGS;
}

/* -------------------------------------------------------------------------- */
/* Immutable A/B Rootfs Slot State Machine                                    */
/* -------------------------------------------------------------------------- */

static bool kira_btrfs_valid_slot(kira_btrfs_slot_id_t slot) {
    return slot == KIRA_BTRFS_SLOT_A || slot == KIRA_BTRFS_SLOT_B;
}

static kira_btrfs_slot_id_t kira_btrfs_other_slot(kira_btrfs_slot_id_t slot) {
    return (slot == KIRA_BTRFS_SLOT_A) ? KIRA_BTRFS_SLOT_B : KIRA_BTRFS_SLOT_A;
}

int kira_btrfs_ab_init(kira_btrfs_ab_planner_t *planner,
                       kira_btrfs_slot_id_t initial_slot,
                       const kira_btrfs_superblock_t *sb,
                       const char *version,
                       uint32_t max_boot_attempts) {
    if (planner == NULL || sb == NULL || version == NULL || version[0] == '\0' ||
        !kira_btrfs_valid_slot(initial_slot)) {
        return KIRA_BTRFS_ERR_ARGS;
    }

    memset(planner, 0, sizeof(*planner));

    planner->slots[KIRA_BTRFS_SLOT_A].id    = KIRA_BTRFS_SLOT_A;
    planner->slots[KIRA_BTRFS_SLOT_A].state = KIRA_BTRFS_SLOT_EMPTY;
    kira_btrfs_copy_str(planner->slots[KIRA_BTRFS_SLOT_A].subvol,
                        KIRA_BTRFS_SUBVOL_NAME_MAX, "@rootfs_a");

    planner->slots[KIRA_BTRFS_SLOT_B].id    = KIRA_BTRFS_SLOT_B;
    planner->slots[KIRA_BTRFS_SLOT_B].state = KIRA_BTRFS_SLOT_EMPTY;
    kira_btrfs_copy_str(planner->slots[KIRA_BTRFS_SLOT_B].subvol,
                        KIRA_BTRFS_SUBVOL_NAME_MAX, "@rootfs_b");

    kira_btrfs_slot_t *active = &planner->slots[initial_slot];
    active->state       = KIRA_BTRFS_SLOT_HEALTHY;
    active->generation  = sb->generation;
    active->root_bytenr = sb->root;
    active->read_only   = true;
    memcpy(active->fsid, sb->fsid, KIRA_BTRFS_FSID_SIZE);
    kira_btrfs_copy_str(active->version, KIRA_BTRFS_VERSION_MAX, version);

    planner->active_slot       = initial_slot;
    planner->pending_slot      = initial_slot;
    planner->upgrade_pending   = false;
    planner->boot_attempts     = 0U;
    planner->max_boot_attempts = (max_boot_attempts != 0U)
                                     ? max_boot_attempts
                                     : KIRA_BTRFS_DEFAULT_MAX_ATTEMPTS;
    planner->rollback_count    = 0U;

    return KIRA_BTRFS_OK;
}

int kira_btrfs_ab_plan_upgrade(kira_btrfs_ab_planner_t *planner,
                               const kira_btrfs_superblock_t *target_sb,
                               const char *target_version,
                               kira_btrfs_slot_id_t *out_target_slot) {
    if (planner == NULL || target_sb == NULL || target_version == NULL ||
        target_version[0] == '\0' || !kira_btrfs_valid_slot(planner->active_slot)) {
        return KIRA_BTRFS_ERR_ARGS;
    }
    if (planner->upgrade_pending) {
        return KIRA_BTRFS_ERR_STATE;
    }
    if (planner->slots[planner->active_slot].state != KIRA_BTRFS_SLOT_HEALTHY) {
        return KIRA_BTRFS_ERR_STATE;
    }

    kira_btrfs_slot_id_t target_id = kira_btrfs_other_slot(planner->active_slot);
    kira_btrfs_slot_t *target = &planner->slots[target_id];

    target->id          = target_id;
    target->state       = KIRA_BTRFS_SLOT_PENDING;
    target->generation  = target_sb->generation;
    target->root_bytenr = target_sb->root;
    target->read_only   = true;
    memcpy(target->fsid, target_sb->fsid, KIRA_BTRFS_FSID_SIZE);
    kira_btrfs_copy_str(target->version, KIRA_BTRFS_VERSION_MAX, target_version);

    planner->pending_slot    = target_id;
    planner->upgrade_pending = true;
    planner->boot_attempts   = 0U;

    if (out_target_slot != NULL) {
        *out_target_slot = target_id;
    }

    return KIRA_BTRFS_OK;
}

int kira_btrfs_ab_mark_boot_ok(kira_btrfs_ab_planner_t *planner) {
    if (planner == NULL || !kira_btrfs_valid_slot(planner->active_slot)) {
        return KIRA_BTRFS_ERR_ARGS;
    }

    if (planner->upgrade_pending) {
        if (!kira_btrfs_valid_slot(planner->pending_slot)) {
            return KIRA_BTRFS_ERR_STATE;
        }
        planner->active_slot = planner->pending_slot;
        planner->slots[planner->active_slot].state = KIRA_BTRFS_SLOT_HEALTHY;
        planner->slots[planner->active_slot].read_only = true;
        planner->upgrade_pending = false;
        planner->boot_attempts   = 0U;
        return KIRA_BTRFS_OK;
    }

    planner->slots[planner->active_slot].state = KIRA_BTRFS_SLOT_HEALTHY;
    planner->boot_attempts = 0U;
    return KIRA_BTRFS_OK;
}

int kira_btrfs_ab_auto_rollback(kira_btrfs_ab_planner_t *planner,
                                bool *out_rolled_back) {
    if (out_rolled_back != NULL) {
        *out_rolled_back = false;
    }
    if (planner == NULL || !kira_btrfs_valid_slot(planner->active_slot)) {
        return KIRA_BTRFS_ERR_ARGS;
    }
    if (!planner->upgrade_pending || !kira_btrfs_valid_slot(planner->pending_slot)) {
        return KIRA_BTRFS_ERR_NO_ROLLBACK;
    }

    uint32_t limit = (planner->max_boot_attempts != 0U)
                         ? planner->max_boot_attempts
                         : KIRA_BTRFS_DEFAULT_MAX_ATTEMPTS;

    planner->boot_attempts++;
    if (planner->boot_attempts >= limit) {
        planner->slots[planner->pending_slot].state = KIRA_BTRFS_SLOT_FAILED;
        planner->upgrade_pending = false;
        planner->pending_slot    = planner->active_slot;
        planner->boot_attempts   = 0U;
        planner->rollback_count++;
        if (out_rolled_back != NULL) {
            *out_rolled_back = true;
        }
    }

    return KIRA_BTRFS_OK;
}

kira_btrfs_slot_id_t kira_btrfs_ab_next_boot_slot(const kira_btrfs_ab_planner_t *planner) {
    if (planner == NULL) {
        return KIRA_BTRFS_SLOT_A;
    }
    if (planner->upgrade_pending && kira_btrfs_valid_slot(planner->pending_slot)) {
        return planner->pending_slot;
    }
    return planner->active_slot;
}
