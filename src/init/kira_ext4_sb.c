#include "kira_ext4_sb.h"

#include <string.h>

/* Castagnoli CRC32C reflected polynomial */
#define KIRA_EXT4_CRC32C_POLY          0x82F63B78U
/* Cap s_log_block_size at 6 (64 KiB) to prevent UB shift overflow on 1024U << s_log_block_size */
#define KIRA_EXT4_MAX_LOG_BLOCK_SIZE   6U
/* Minimum valid ext4 inode size (EXT4_GOOD_OLD_INODE_SIZE) */
#define KIRA_EXT4_MIN_INODE_SIZE       128U

static uint16_t kira_ext4_read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kira_ext4_read_le32(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void kira_ext4_write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void kira_ext4_write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static bool kira_ext4_valid_inode_size(uint16_t inode_size, uint32_t block_size)
{
    if (inode_size < KIRA_EXT4_MIN_INODE_SIZE) {
        return false;
    }
    if ((inode_size & (uint16_t)(inode_size - 1U)) != 0U) {
        return false;
    }
    if ((uint32_t)inode_size > block_size) {
        return false;
    }
    return true;
}

uint32_t kira_ext4_crc32c(uint32_t init_crc, const uint8_t *data, size_t len)
{
    uint32_t crc = init_crc;

    if (data == NULL && len > 0U) {
        return crc;
    }

    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned int bit = 0; bit < 8U; ++bit) {
            if ((crc & 1U) != 0U) {
                crc = (crc >> 1) ^ KIRA_EXT4_CRC32C_POLY;
            } else {
                crc >>= 1;
            }
        }
    }

    return crc;
}

uint32_t kira_ext4_crc32c_rfc3720(const uint8_t *data, size_t len)
{
    return ~kira_ext4_crc32c(0xFFFFFFFFU, data, len);
}

uint32_t kira_ext4_sb_checksum(const uint8_t *sb_buf)
{
    if (sb_buf == NULL) {
        return 0U;
    }
    /* Per Linux kernel ext4_superblock_csum: ~crc32c_raw(buf, 0x3FC) */
    return ~kira_ext4_crc32c_rfc3720(sb_buf, KIRA_EXT4_OFF_CHECKSUM);
}

bool kira_ext4_valid_block_size_log(uint32_t log_block_size)
{
    if (log_block_size > KIRA_EXT4_MAX_LOG_BLOCK_SIZE) {
        return false;
    }
    /* Valid ext4 block sizes: 1K (0), 2K (1), 4K (2), 64K (6) */
    return (log_block_size == 0U)
        || (log_block_size == 1U)
        || (log_block_size == 2U)
        || (log_block_size == 6U);
}

kira_ext4_status_t kira_ext4_build_sb(const kira_ext4_sb_config_t *cfg,
                                      uint8_t *out_buf,
                                      size_t out_len)
{
    if (cfg == NULL || out_buf == NULL || out_len < KIRA_EXT4_SB_SIZE) {
        return KIRA_EXT4_ERR_ARGS;
    }

    if (cfg->log_block_size > KIRA_EXT4_MAX_LOG_BLOCK_SIZE
        || !kira_ext4_valid_block_size_log(cfg->log_block_size)) {
        return KIRA_EXT4_ERR_BLOCK_SIZE;
    }

    const uint32_t block_size = 1024U << cfg->log_block_size;

    if (cfg->blocks_count == 0ULL
        || cfg->inodes_count == 0U
        || cfg->free_blocks_count > cfg->blocks_count
        || cfg->free_inodes_count > cfg->inodes_count
        || cfg->blocks_count > (UINT64_MAX / (uint64_t)block_size)) {
        return KIRA_EXT4_ERR_GEOMETRY;
    }

    const bool is_64bit =
        (cfg->feature_incompat & KIRA_EXT4_FEATURE_INCOMPAT_64BIT) != 0U;
    if (!is_64bit && cfg->blocks_count > 0xFFFFFFFFULL) {
        return KIRA_EXT4_ERR_GEOMETRY;
    }

    const uint16_t inode_size =
        (cfg->inode_size != 0U) ? cfg->inode_size
                                : (uint16_t)KIRA_EXT4_DEFAULT_INODE_SIZE;
    if (!kira_ext4_valid_inode_size(inode_size, block_size)) {
        return KIRA_EXT4_ERR_GEOMETRY;
    }

    const uint32_t first_data_block = (cfg->log_block_size == 0U) ? 1U : 0U;
    const uint32_t blocks_per_group = block_size * 8U;
    const uint32_t inodes_per_group =
        (cfg->inodes_count < 8192U) ? cfg->inodes_count : 8192U;
    if (blocks_per_group == 0U || inodes_per_group == 0U) {
        return KIRA_EXT4_ERR_GEOMETRY;
    }

    const uint16_t state =
        (cfg->state != 0U) ? cfg->state : (uint16_t)KIRA_EXT4_STATE_CLEAN;
    const uint16_t desc_size = is_64bit ? 64U : 32U;

    memset(out_buf, 0, KIRA_EXT4_SB_SIZE);

    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_INODES_COUNT, cfg->inodes_count);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_BLOCKS_COUNT_LO,
                         (uint32_t)(cfg->blocks_count & 0xFFFFFFFFULL));
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_FREE_BLOCKS_COUNT_LO,
                         (uint32_t)(cfg->free_blocks_count & 0xFFFFFFFFULL));
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_FREE_INODES_COUNT,
                         cfg->free_inodes_count);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_FIRST_DATA_BLOCK,
                         first_data_block);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_LOG_BLOCK_SIZE,
                         cfg->log_block_size);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_BLOCKS_PER_GROUP,
                         blocks_per_group);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_INODES_PER_GROUP,
                         inodes_per_group);
    kira_ext4_write_le16(out_buf + KIRA_EXT4_OFF_MAGIC,
                         (uint16_t)KIRA_EXT4_MAGIC);
    kira_ext4_write_le16(out_buf + KIRA_EXT4_OFF_STATE, state);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_REV_LEVEL, 1U);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_FIRST_INO, 11U);
    kira_ext4_write_le16(out_buf + KIRA_EXT4_OFF_INODE_SIZE, inode_size);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_FEATURE_COMPAT,
                         cfg->feature_compat);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_FEATURE_INCOMPAT,
                         cfg->feature_incompat);
    kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_FEATURE_RO_COMPAT,
                         cfg->feature_ro_compat);

    memcpy(out_buf + KIRA_EXT4_OFF_UUID, cfg->uuid, KIRA_EXT4_UUID_LEN);

    size_t name_len = 0U;
    while (name_len < KIRA_EXT4_VOLUME_NAME_LEN
           && cfg->volume_name[name_len] != '\0') {
        out_buf[KIRA_EXT4_OFF_VOLUME_NAME + name_len] =
            (uint8_t)cfg->volume_name[name_len];
        ++name_len;
    }

    kira_ext4_write_le16(out_buf + KIRA_EXT4_OFF_DESC_SIZE, desc_size);

    if (is_64bit) {
        kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_BLOCKS_COUNT_HI,
                             (uint32_t)(cfg->blocks_count >> 32));
        kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_FREE_BLOCKS_COUNT_HI,
                             (uint32_t)(cfg->free_blocks_count >> 32));
    }

    if ((cfg->feature_ro_compat & KIRA_EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) != 0U) {
        out_buf[KIRA_EXT4_OFF_CHECKSUM_TYPE] = (uint8_t)KIRA_EXT4_CRC32C_CHKSUM;
        const uint32_t csum = kira_ext4_sb_checksum(out_buf);
        kira_ext4_write_le32(out_buf + KIRA_EXT4_OFF_CHECKSUM, csum);
    }

    return KIRA_EXT4_OK;
}

kira_ext4_status_t kira_ext4_parse_sb(const uint8_t *buf,
                                      size_t len,
                                      kira_ext4_sb_info_t *out_info)
{
    if (buf == NULL || out_info == NULL || len < KIRA_EXT4_SB_SIZE) {
        return KIRA_EXT4_ERR_ARGS;
    }

    memset(out_info, 0, sizeof(*out_info));

    const uint16_t magic = kira_ext4_read_le16(buf + KIRA_EXT4_OFF_MAGIC);
    out_info->magic = magic;
    if (magic != (uint16_t)KIRA_EXT4_MAGIC) {
        return KIRA_EXT4_ERR_MAGIC;
    }

    const uint32_t log_block_size =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_LOG_BLOCK_SIZE);
    out_info->log_block_size = log_block_size;
    if (log_block_size > KIRA_EXT4_MAX_LOG_BLOCK_SIZE
        || !kira_ext4_valid_block_size_log(log_block_size)) {
        return KIRA_EXT4_ERR_BLOCK_SIZE;
    }

    out_info->block_size = 1024U << log_block_size;
    out_info->inodes_count =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_INODES_COUNT);
    out_info->blocks_count_lo =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_BLOCKS_COUNT_LO);
    out_info->free_blocks_count_lo =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_FREE_BLOCKS_COUNT_LO);
    out_info->free_inodes_count =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_FREE_INODES_COUNT);
    out_info->first_data_block =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_FIRST_DATA_BLOCK);
    const uint32_t blocks_per_group =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_BLOCKS_PER_GROUP);
    const uint32_t inodes_per_group =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_INODES_PER_GROUP);
    out_info->state = kira_ext4_read_le16(buf + KIRA_EXT4_OFF_STATE);
    out_info->rev_level = kira_ext4_read_le32(buf + KIRA_EXT4_OFF_REV_LEVEL);
    out_info->inode_size = kira_ext4_read_le16(buf + KIRA_EXT4_OFF_INODE_SIZE);
    out_info->feature_compat =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_FEATURE_COMPAT);
    out_info->feature_incompat =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_FEATURE_INCOMPAT);
    out_info->feature_ro_compat =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_FEATURE_RO_COMPAT);

    out_info->is_64bit =
        (out_info->feature_incompat & KIRA_EXT4_FEATURE_INCOMPAT_64BIT) != 0U;
    if (out_info->is_64bit) {
        out_info->blocks_count_hi =
            kira_ext4_read_le32(buf + KIRA_EXT4_OFF_BLOCKS_COUNT_HI);
        out_info->free_blocks_count_hi =
            kira_ext4_read_le32(buf + KIRA_EXT4_OFF_FREE_BLOCKS_COUNT_HI);
    } else {
        out_info->blocks_count_hi = 0U;
        out_info->free_blocks_count_hi = 0U;
    }

    out_info->blocks_count =
        ((uint64_t)out_info->blocks_count_hi << 32)
        | (uint64_t)out_info->blocks_count_lo;
    out_info->free_blocks_count =
        ((uint64_t)out_info->free_blocks_count_hi << 32)
        | (uint64_t)out_info->free_blocks_count_lo;

    const uint32_t expected_first_data_block =
        (out_info->block_size == 1024U) ? 1U : 0U;

    if (out_info->blocks_count == 0ULL
        || out_info->inodes_count == 0U
        || out_info->first_data_block != expected_first_data_block
        || out_info->free_blocks_count > out_info->blocks_count
        || out_info->free_inodes_count > out_info->inodes_count
        || blocks_per_group == 0U
        || inodes_per_group == 0U
        || !kira_ext4_valid_inode_size(out_info->inode_size, out_info->block_size)
        || out_info->blocks_count > (UINT64_MAX / (uint64_t)out_info->block_size)) {
        return KIRA_EXT4_ERR_GEOMETRY;
    }

    out_info->total_bytes = out_info->blocks_count * (uint64_t)out_info->block_size;
    out_info->free_bytes =
        out_info->free_blocks_count * (uint64_t)out_info->block_size;

    memcpy(out_info->uuid, buf + KIRA_EXT4_OFF_UUID, KIRA_EXT4_UUID_LEN);
    memcpy(out_info->volume_name,
           buf + KIRA_EXT4_OFF_VOLUME_NAME,
           KIRA_EXT4_VOLUME_NAME_LEN);
    out_info->volume_name[KIRA_EXT4_VOLUME_NAME_LEN] = '\0';

    out_info->checksum_type = buf[KIRA_EXT4_OFF_CHECKSUM_TYPE];
    out_info->stored_checksum =
        kira_ext4_read_le32(buf + KIRA_EXT4_OFF_CHECKSUM);
    out_info->computed_checksum = kira_ext4_sb_checksum(buf);
    out_info->has_metadata_csum =
        (out_info->feature_ro_compat & KIRA_EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) != 0U;

    if (out_info->has_metadata_csum) {
        if (out_info->checksum_type != (uint8_t)KIRA_EXT4_CRC32C_CHKSUM) {
            out_info->checksum_valid = false;
            return KIRA_EXT4_ERR_CSUM_TYPE;
        }
        if (out_info->stored_checksum != out_info->computed_checksum) {
            out_info->checksum_valid = false;
            return KIRA_EXT4_ERR_CHECKSUM;
        }
        out_info->checksum_valid = true;
    } else {
        out_info->checksum_valid = false;
    }

    return KIRA_EXT4_OK;
}

const char *kira_ext4_strerror(kira_ext4_status_t status)
{
    switch (status) {
    case KIRA_EXT4_OK:             return "ok";
    case KIRA_EXT4_ERR_ARGS:       return "invalid arguments or buffer too small";
    case KIRA_EXT4_ERR_MAGIC:      return "invalid ext4 superblock magic";
    case KIRA_EXT4_ERR_BLOCK_SIZE: return "invalid ext4 block size";
    case KIRA_EXT4_ERR_GEOMETRY:   return "invalid ext4 block/inode geometry";
    case KIRA_EXT4_ERR_CHECKSUM:   return "ext4 CRC32C metadata checksum mismatch";
    case KIRA_EXT4_ERR_CSUM_TYPE:  return "unsupported ext4 checksum algorithm";
    default:                       return "unknown ext4 error";
    }
}
