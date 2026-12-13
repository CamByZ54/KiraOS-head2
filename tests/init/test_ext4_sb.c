#include "kira_ext4_sb.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void resign_sb(uint8_t *sb)
{
    uint32_t csum = kira_ext4_sb_checksum(sb);
    put_le32(sb + KIRA_EXT4_OFF_CHECKSUM, csum);
}

static void make_base_config(kira_ext4_sb_config_t *cfg)
{
    static const uint8_t sample_uuid[KIRA_EXT4_UUID_LEN] = {
        0x4B, 0x49, 0x52, 0x41, 0x33, 0x31, 0x4F, 0x53,
        0x9A, 0xBC, 0xDE, 0xF0, 0x12, 0x34, 0x56, 0x78
    };

    memset(cfg, 0, sizeof(*cfg));
    cfg->inodes_count = 65536U;
    cfg->blocks_count = 262144ULL;       /* 1 GiB at 4K blocks */
    cfg->free_blocks_count = 200000ULL;
    cfg->free_inodes_count = 65500U;
    cfg->log_block_size = 2U;            /* 4096 bytes */
    cfg->feature_compat = KIRA_EXT4_FEATURE_COMPAT_HAS_JOURNAL
                        | KIRA_EXT4_FEATURE_COMPAT_EXT_ATTR
                        | KIRA_EXT4_FEATURE_COMPAT_DIR_INDEX;
    cfg->feature_incompat = KIRA_EXT4_FEATURE_INCOMPAT_FILETYPE
                          | KIRA_EXT4_FEATURE_INCOMPAT_EXTENTS
                          | KIRA_EXT4_FEATURE_INCOMPAT_64BIT
                          | KIRA_EXT4_FEATURE_INCOMPAT_FLEX_BG;
    cfg->feature_ro_compat = KIRA_EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER
                           | KIRA_EXT4_FEATURE_RO_COMPAT_LARGE_FILE
                           | KIRA_EXT4_FEATURE_RO_COMPAT_HUGE_FILE
                           | KIRA_EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE
                           | KIRA_EXT4_FEATURE_RO_COMPAT_METADATA_CSUM;
    memcpy(cfg->uuid, sample_uuid, KIRA_EXT4_UUID_LEN);
    memcpy(cfg->volume_name, "KIRAOS_ROOT", 12U);
}

static void test_crc32c_vectors(void)
{
    const uint8_t vec[] = "123456789";
    uint32_t rfc = kira_ext4_crc32c_rfc3720(vec, 9U);
    assert(rfc == 0xE3069283U);

    /* Linux kernel ext4_chksum(~0, "123456789", 9) == ~0xE3069283U */
    uint32_t ext4_raw = kira_ext4_crc32c(0xFFFFFFFFU, vec, 9U);
    assert(ext4_raw == ~0xE3069283U);
    assert(ext4_raw == 0x1CF96D7CU);
}

static void test_build_and_parse_roundtrip(void)
{
    kira_ext4_sb_config_t cfg;
    make_base_config(&cfg);

    uint8_t sb[KIRA_EXT4_SB_SIZE];
    assert(kira_ext4_build_sb(&cfg, sb, sizeof(sb)) == KIRA_EXT4_OK);

    /* Verify little-endian magic 0xEF53 at exact offset 0x38 */
    assert(sb[0x38] == 0x53U);
    assert(sb[0x39] == 0xEFU);
    /* Verify checksum algorithm byte at 0x175 */
    assert(sb[0x175] == KIRA_EXT4_CRC32C_CHKSUM);

    kira_ext4_sb_info_t info;
    assert(kira_ext4_parse_sb(sb, sizeof(sb), &info) == KIRA_EXT4_OK);
    assert(info.magic == KIRA_EXT4_MAGIC);
    assert(info.inodes_count == 65536U);
    assert(info.blocks_count == 262144ULL);
    assert(info.free_blocks_count == 200000ULL);
    assert(info.free_inodes_count == 65500U);
    assert(info.log_block_size == 2U);
    assert(info.block_size == 4096U);
    assert(info.first_data_block == 0U);
    assert(info.total_bytes == 262144ULL * 4096ULL);
    assert(info.free_bytes == 200000ULL * 4096ULL);
    assert(info.feature_compat == cfg.feature_compat);
    assert(info.feature_incompat == cfg.feature_incompat);
    assert(info.feature_ro_compat == cfg.feature_ro_compat);
    assert(memcmp(info.uuid, cfg.uuid, KIRA_EXT4_UUID_LEN) == 0);
    assert(strcmp(info.volume_name, "KIRAOS_ROOT") == 0);
    assert(info.has_metadata_csum);
    assert(info.is_64bit);
    assert(info.checksum_valid);
    assert(info.stored_checksum == info.computed_checksum);
}

static void test_64bit_block_counts(void)
{
    kira_ext4_sb_config_t cfg;
    make_base_config(&cfg);
    cfg.blocks_count = 0x0000000512345678ULL;
    cfg.free_blocks_count = 0x00000002ABCDEF01ULL;

    uint8_t sb[KIRA_EXT4_SB_SIZE];
    assert(kira_ext4_build_sb(&cfg, sb, sizeof(sb)) == KIRA_EXT4_OK);

    kira_ext4_sb_info_t info;
    assert(kira_ext4_parse_sb(sb, sizeof(sb), &info) == KIRA_EXT4_OK);
    assert(info.blocks_count_lo == 0x12345678U);
    assert(info.blocks_count_hi == 0x00000005U);
    assert(info.blocks_count == 0x0000000512345678ULL);
    assert(info.free_blocks_count_lo == 0xABCDEF01U);
    assert(info.free_blocks_count_hi == 0x00000002U);
    assert(info.free_blocks_count == 0x00000002ABCDEF01ULL);
    assert(info.checksum_valid);

    /* Reject >32-bit block count if 64BIT incompat flag is cleared */
    cfg.feature_incompat &= ~KIRA_EXT4_FEATURE_INCOMPAT_64BIT;
    assert(kira_ext4_build_sb(&cfg, sb, sizeof(sb)) == KIRA_EXT4_ERR_GEOMETRY);
}

static void test_block_sizes(void)
{
    const uint32_t valid_logs[] = { 0U, 1U, 2U, 6U };
    const uint32_t expected_bs[] = { 1024U, 2048U, 4096U, 65536U };

    for (size_t i = 0; i < sizeof(valid_logs) / sizeof(valid_logs[0]); ++i) {
        kira_ext4_sb_config_t cfg;
        make_base_config(&cfg);
        cfg.log_block_size = valid_logs[i];

        uint8_t sb[KIRA_EXT4_SB_SIZE];
        assert(kira_ext4_build_sb(&cfg, sb, sizeof(sb)) == KIRA_EXT4_OK);

        kira_ext4_sb_info_t info;
        assert(kira_ext4_parse_sb(sb, sizeof(sb), &info) == KIRA_EXT4_OK);
        assert(info.block_size == expected_bs[i]);
        assert(info.first_data_block == ((valid_logs[i] == 0U) ? 1U : 0U));
    }

    /* Invalid block sizes (8K, 16K, 32K, 128K, overflow) must be rejected */
    const uint32_t invalid_logs[] = { 3U, 4U, 5U, 7U, 31U, 0xFFFFFFFFU };
    for (size_t i = 0; i < sizeof(invalid_logs) / sizeof(invalid_logs[0]); ++i) {
        kira_ext4_sb_config_t cfg;
        make_base_config(&cfg);
        cfg.log_block_size = invalid_logs[i];

        uint8_t sb[KIRA_EXT4_SB_SIZE];
        assert(kira_ext4_build_sb(&cfg, sb, sizeof(sb)) == KIRA_EXT4_ERR_BLOCK_SIZE);
    }
}

static void test_single_bit_corruption_rejected(void)
{
    kira_ext4_sb_config_t cfg;
    make_base_config(&cfg);

    uint8_t sb[KIRA_EXT4_SB_SIZE];
    assert(kira_ext4_build_sb(&cfg, sb, sizeof(sb)) == KIRA_EXT4_OK);

    /* Flip a single bit at representative offsets across the entire 1024B superblock */
    const size_t offsets[] = {
        0x000U, /* s_inodes_count */
        0x004U, /* s_blocks_count_lo */
        0x068U, /* s_uuid */
        0x078U, /* s_volume_name */
        0x150U, /* s_blocks_count_hi */
        0x200U, /* reserved/middle payload */
        0x3FBU, /* last byte before s_checksum */
        0x3FCU, /* s_checksum LSB */
        0x3FFU  /* s_checksum MSB */
    };

    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        uint8_t corrupted[KIRA_EXT4_SB_SIZE];
        memcpy(corrupted, sb, sizeof(corrupted));
        corrupted[offsets[i]] ^= 0x01U;

        kira_ext4_sb_info_t info;
        kira_ext4_status_t st = kira_ext4_parse_sb(corrupted, sizeof(corrupted), &info);
        assert(st == KIRA_EXT4_ERR_CHECKSUM || st == KIRA_EXT4_ERR_GEOMETRY);
        assert(!info.checksum_valid);
    }
}

static void test_magic_and_no_csum_mode(void)
{
    kira_ext4_sb_config_t cfg;
    make_base_config(&cfg);
    cfg.feature_ro_compat &= ~KIRA_EXT4_FEATURE_RO_COMPAT_METADATA_CSUM;

    uint8_t sb[KIRA_EXT4_SB_SIZE];
    assert(kira_ext4_build_sb(&cfg, sb, sizeof(sb)) == KIRA_EXT4_OK);

    kira_ext4_sb_info_t info;
    assert(kira_ext4_parse_sb(sb, sizeof(sb), &info) == KIRA_EXT4_OK);
    assert(!info.has_metadata_csum);
    assert(!info.checksum_valid);

    /* Corrupt magic -> must fail with KIRA_EXT4_ERR_MAGIC */
    sb[KIRA_EXT4_OFF_MAGIC] ^= 0x01U;
    assert(kira_ext4_parse_sb(sb, sizeof(sb), &info) == KIRA_EXT4_ERR_MAGIC);

    /* Buffer too small / NULL args */
    assert(kira_ext4_parse_sb(sb, 512U, &info) == KIRA_EXT4_ERR_ARGS);
    assert(kira_ext4_parse_sb(NULL, sizeof(sb), &info) == KIRA_EXT4_ERR_ARGS);
    assert(kira_ext4_strerror(KIRA_EXT4_OK) != NULL);
}

static void test_hardening_shift_overflow_and_geometry(void)
{
    kira_ext4_sb_config_t cfg;
    make_base_config(&cfg);

    uint8_t base_sb[KIRA_EXT4_SB_SIZE];
    assert(kira_ext4_build_sb(&cfg, base_sb, sizeof(base_sb)) == KIRA_EXT4_OK);

    uint8_t mutated[KIRA_EXT4_SB_SIZE];
    kira_ext4_sb_info_t info;

    /* 1. s_log_block_size = 31 (shift overflow UB guard; max allowed is 6) */
    memcpy(mutated, base_sb, sizeof(mutated));
    put_le32(mutated + KIRA_EXT4_OFF_LOG_BLOCK_SIZE, 31U);
    resign_sb(mutated);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_BLOCK_SIZE);

    /* Also reject s_log_block_size = 7 and 0xFFFFFFFFU on parse */
    memcpy(mutated, base_sb, sizeof(mutated));
    put_le32(mutated + KIRA_EXT4_OFF_LOG_BLOCK_SIZE, 7U);
    resign_sb(mutated);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_BLOCK_SIZE);

    /* 2. s_blocks_per_group = 0 (div-by-zero guard) */
    memcpy(mutated, base_sb, sizeof(mutated));
    put_le32(mutated + KIRA_EXT4_OFF_BLOCKS_PER_GROUP, 0U);
    resign_sb(mutated);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);

    /* 3. s_inodes_per_group = 0 (div-by-zero guard) */
    memcpy(mutated, base_sb, sizeof(mutated));
    put_le32(mutated + KIRA_EXT4_OFF_INODES_PER_GROUP, 0U);
    resign_sb(mutated);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);

    /* 4. s_inode_size = 100 (< 128 and non-power-of-two) */
    memcpy(mutated, base_sb, sizeof(mutated));
    put_le16(mutated + KIRA_EXT4_OFF_INODE_SIZE, 100U);
    resign_sb(mutated);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);

    /* Additional inode_size edge cases: 0, 64 (<128), 192 (non-pow2 >=128), 8192 (>block_size) */
    const uint16_t bad_inode_sizes[] = { 0U, 64U, 192U, 255U, 8192U };
    for (size_t i = 0; i < sizeof(bad_inode_sizes) / sizeof(bad_inode_sizes[0]); ++i) {
        memcpy(mutated, base_sb, sizeof(mutated));
        put_le16(mutated + KIRA_EXT4_OFF_INODE_SIZE, bad_inode_sizes[i]);
        resign_sb(mutated);
        assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);
    }

    /* Builder also rejects invalid non-zero inode_size and zero inodes_count */
    kira_ext4_sb_config_t bad_cfg;
    make_base_config(&bad_cfg);
    bad_cfg.inode_size = 100U;
    assert(kira_ext4_build_sb(&bad_cfg, mutated, sizeof(mutated)) == KIRA_EXT4_ERR_GEOMETRY);

    make_base_config(&bad_cfg);
    bad_cfg.inode_size = 192U;
    assert(kira_ext4_build_sb(&bad_cfg, mutated, sizeof(mutated)) == KIRA_EXT4_ERR_GEOMETRY);

    make_base_config(&bad_cfg);
    bad_cfg.inodes_count = 0U;
    bad_cfg.free_inodes_count = 0U;
    assert(kira_ext4_build_sb(&bad_cfg, mutated, sizeof(mutated)) == KIRA_EXT4_ERR_GEOMETRY);

    /* 5. s_inodes_count == 0 on parse (with free_inodes_count == 0) MUST be rejected */
    memcpy(mutated, base_sb, sizeof(mutated));
    put_le32(mutated + KIRA_EXT4_OFF_INODES_COUNT, 0U);
    put_le32(mutated + KIRA_EXT4_OFF_FREE_INODES_COUNT, 0U);
    resign_sb(mutated);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);

    /* 6. s_first_data_block invariant: must be 1 for 1024B blocks, 0 for >= 2048B blocks */
    kira_ext4_sb_config_t cfg_1k;
    make_base_config(&cfg_1k);
    cfg_1k.log_block_size = 0U; /* 1024-byte blocks */
    uint8_t sb_1k[KIRA_EXT4_SB_SIZE];
    assert(kira_ext4_build_sb(&cfg_1k, sb_1k, sizeof(sb_1k)) == KIRA_EXT4_OK);
    assert(kira_ext4_parse_sb(sb_1k, sizeof(sb_1k), &info) == KIRA_EXT4_OK);
    assert(info.first_data_block == 1U);

    /* 1024B block with s_first_data_block = 0 or 2 MUST fail */
    memcpy(mutated, sb_1k, sizeof(mutated));
    put_le32(mutated + KIRA_EXT4_OFF_FIRST_DATA_BLOCK, 0U);
    resign_sb(mutated);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);

    memcpy(mutated, sb_1k, sizeof(mutated));
    put_le32(mutated + KIRA_EXT4_OFF_FIRST_DATA_BLOCK, 2U);
    resign_sb(mutated);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);

    /* >= 2048B blocks (2K, 4K, 64K) with s_first_data_block != 0 MUST fail */
    const uint32_t large_logs[] = { 1U, 2U, 6U };
    for (size_t i = 0; i < sizeof(large_logs) / sizeof(large_logs[0]); ++i) {
        kira_ext4_sb_config_t cfg_lg;
        make_base_config(&cfg_lg);
        cfg_lg.log_block_size = large_logs[i];
        assert(kira_ext4_build_sb(&cfg_lg, mutated, sizeof(mutated)) == KIRA_EXT4_OK);

        put_le32(mutated + KIRA_EXT4_OFF_FIRST_DATA_BLOCK, 1U);
        resign_sb(mutated);
        assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);

        put_le32(mutated + KIRA_EXT4_OFF_FIRST_DATA_BLOCK, 2U);
        resign_sb(mutated);
        assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_ERR_GEOMETRY);
    }

    /* Valid power-of-two inode sizes >= 128 (e.g. 128, 512) still succeed */
    make_base_config(&cfg);
    cfg.inode_size = 128U;
    assert(kira_ext4_build_sb(&cfg, mutated, sizeof(mutated)) == KIRA_EXT4_OK);
    assert(kira_ext4_parse_sb(mutated, sizeof(mutated), &info) == KIRA_EXT4_OK);
    assert(info.inode_size == 128U);
}

int main(void)
{
    test_crc32c_vectors();
    test_build_and_parse_roundtrip();
    test_64bit_block_counts();
    test_block_sizes();
    test_single_bit_corruption_rejected();
    test_magic_and_no_csum_mode();
    test_hardening_shift_overflow_and_geometry();

    printf("PASS: test_ext4_sb (7 suites: CRC32C, 1024B layout, 64-bit counts, 1K/2K/4K/64K, single-bit corruption, magic, hardening)\n");
    return 0;
}
