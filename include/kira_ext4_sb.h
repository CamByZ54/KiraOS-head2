#ifndef KIRA_EXT4_SB_H
#define KIRA_EXT4_SB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.1.0 Linux ext4 1024-Byte Superblock Inspector,
 * Synthetic Builder & Castagnoli CRC32C Metadata Checksum Verifier.
 * Pure C11, self-contained, zero external dependencies.
 *
 * Implements:
 *   - Standard 1024-byte little-endian ext4 on-disk superblock layout
 *     (s_magic 0xEF53 at 0x38, 64-bit block counts, block size 1K/2K/4K/64K,
 *      compat/incompat/ro_compat feature masks, UUID, volume name, s_checksum at 0x3FC)
 *   - Castagnoli CRC32C (~crc32c_raw(buf, 0x3FC) per Linux kernel ext4_superblock_csum)
 *     when EXT4_FEATURE_RO_COMPAT_METADATA_CSUM (0x0400) is set
 *   - Strict builder and parser/validator rejecting bad magic, invalid block size,
 *     invalid geometry, unsupported checksum type, and single-bit corruption
 */

#ifdef __cplusplus
extern "C" {
#endif

/* On-disk ext4 superblock constants */
#define KIRA_EXT4_SB_SIZE                         1024U
#define KIRA_EXT4_SB_DISK_OFFSET                  1024U
#define KIRA_EXT4_MAGIC                           0xEF53U
#define KIRA_EXT4_UUID_LEN                        16U
#define KIRA_EXT4_VOLUME_NAME_LEN                 16U
#define KIRA_EXT4_CRC32C_CHKSUM                   1U
#define KIRA_EXT4_STATE_CLEAN                     0x0001U
#define KIRA_EXT4_STATE_ERRORS                    0x0002U
#define KIRA_EXT4_DEFAULT_INODE_SIZE              256U

/* Compatible feature flags (s_feature_compat) */
#define KIRA_EXT4_FEATURE_COMPAT_HAS_JOURNAL      0x0004U
#define KIRA_EXT4_FEATURE_COMPAT_EXT_ATTR         0x0008U
#define KIRA_EXT4_FEATURE_COMPAT_DIR_INDEX        0x0020U

/* Incompatible feature flags (s_feature_incompat) */
#define KIRA_EXT4_FEATURE_INCOMPAT_FILETYPE       0x0002U
#define KIRA_EXT4_FEATURE_INCOMPAT_EXTENTS        0x0040U
#define KIRA_EXT4_FEATURE_INCOMPAT_64BIT          0x0080U
#define KIRA_EXT4_FEATURE_INCOMPAT_FLEX_BG        0x0200U
#define KIRA_EXT4_FEATURE_INCOMPAT_CSUM_SEED      0x2000U

/* Read-only compatible feature flags (s_feature_ro_compat) */
#define KIRA_EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER  0x0001U
#define KIRA_EXT4_FEATURE_RO_COMPAT_LARGE_FILE    0x0002U
#define KIRA_EXT4_FEATURE_RO_COMPAT_HUGE_FILE     0x0008U
#define KIRA_EXT4_FEATURE_RO_COMPAT_GDT_CSUM      0x0010U
#define KIRA_EXT4_FEATURE_RO_COMPAT_DIR_NLINK     0x0020U
#define KIRA_EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE   0x0040U
#define KIRA_EXT4_FEATURE_RO_COMPAT_METADATA_CSUM 0x0400U

/* Exact on-disk ext4 superblock field offsets (little-endian) */
#define KIRA_EXT4_OFF_INODES_COUNT                0x000U
#define KIRA_EXT4_OFF_BLOCKS_COUNT_LO             0x004U
#define KIRA_EXT4_OFF_R_BLOCKS_COUNT_LO           0x008U
#define KIRA_EXT4_OFF_FREE_BLOCKS_COUNT_LO        0x00CU
#define KIRA_EXT4_OFF_FREE_INODES_COUNT           0x010U
#define KIRA_EXT4_OFF_FIRST_DATA_BLOCK            0x014U
#define KIRA_EXT4_OFF_LOG_BLOCK_SIZE              0x018U
#define KIRA_EXT4_OFF_BLOCKS_PER_GROUP            0x020U
#define KIRA_EXT4_OFF_INODES_PER_GROUP            0x028U
#define KIRA_EXT4_OFF_MAGIC                       0x038U
#define KIRA_EXT4_OFF_STATE                       0x03AU
#define KIRA_EXT4_OFF_REV_LEVEL                   0x04CU
#define KIRA_EXT4_OFF_FIRST_INO                   0x054U
#define KIRA_EXT4_OFF_INODE_SIZE                  0x058U
#define KIRA_EXT4_OFF_FEATURE_COMPAT              0x05CU
#define KIRA_EXT4_OFF_FEATURE_INCOMPAT            0x060U
#define KIRA_EXT4_OFF_FEATURE_RO_COMPAT           0x064U
#define KIRA_EXT4_OFF_UUID                        0x068U
#define KIRA_EXT4_OFF_VOLUME_NAME                 0x078U
#define KIRA_EXT4_OFF_DESC_SIZE                   0x0FEU
#define KIRA_EXT4_OFF_BLOCKS_COUNT_HI             0x150U
#define KIRA_EXT4_OFF_R_BLOCKS_COUNT_HI           0x154U
#define KIRA_EXT4_OFF_FREE_BLOCKS_COUNT_HI        0x158U
#define KIRA_EXT4_OFF_CHECKSUM_TYPE               0x175U
#define KIRA_EXT4_OFF_CHECKSUM                    0x3FCU

/* Status / error codes */
typedef enum {
    KIRA_EXT4_OK             =  0,
    KIRA_EXT4_ERR_ARGS       = -1,
    KIRA_EXT4_ERR_MAGIC      = -2,
    KIRA_EXT4_ERR_BLOCK_SIZE = -3,
    KIRA_EXT4_ERR_GEOMETRY   = -4,
    KIRA_EXT4_ERR_CHECKSUM   = -5,
    KIRA_EXT4_ERR_CSUM_TYPE  = -6
} kira_ext4_status_t;

/* Configuration used to synthesize a 1024-byte ext4 superblock */
typedef struct {
    uint32_t inodes_count;
    uint64_t blocks_count;
    uint64_t free_blocks_count;
    uint32_t free_inodes_count;
    uint32_t log_block_size;     /* 0=1K, 1=2K, 2=4K, 6=64K */
    uint32_t feature_compat;
    uint32_t feature_incompat;
    uint32_t feature_ro_compat;
    uint16_t state;              /* 0 defaults to KIRA_EXT4_STATE_CLEAN */
    uint16_t inode_size;         /* 0 defaults to KIRA_EXT4_DEFAULT_INODE_SIZE */
    uint8_t  uuid[KIRA_EXT4_UUID_LEN];
    char     volume_name[KIRA_EXT4_VOLUME_NAME_LEN + 1];
} kira_ext4_sb_config_t;

/* Parsed representation of a 1024-byte ext4 superblock */
typedef struct {
    uint32_t inodes_count;
    uint32_t blocks_count_lo;
    uint32_t blocks_count_hi;
    uint64_t blocks_count;
    uint32_t free_blocks_count_lo;
    uint32_t free_blocks_count_hi;
    uint64_t free_blocks_count;
    uint32_t free_inodes_count;
    uint32_t first_data_block;
    uint32_t log_block_size;
    uint32_t block_size;
    uint64_t total_bytes;
    uint64_t free_bytes;
    uint16_t magic;
    uint16_t state;
    uint32_t rev_level;
    uint16_t inode_size;
    uint32_t feature_compat;
    uint32_t feature_incompat;
    uint32_t feature_ro_compat;
    uint8_t  uuid[KIRA_EXT4_UUID_LEN];
    char     volume_name[KIRA_EXT4_VOLUME_NAME_LEN + 1];
    uint8_t  checksum_type;
    uint32_t stored_checksum;
    uint32_t computed_checksum;
    bool     has_metadata_csum;
    bool     is_64bit;
    bool     checksum_valid;
} kira_ext4_sb_info_t;

/*
 * Uninverted Castagnoli CRC32C (reflected polynomial 0x82F63B78).
 * Passing init_crc = 0xFFFFFFFFU over [0x000..0x3FC) yields the exact
 * Linux kernel ext4_superblock_csum value (~crc32c_raw).
 */
uint32_t kira_ext4_crc32c(uint32_t init_crc, const uint8_t *data, size_t len);

/* Standard RFC 3720 CRC32C (init 0xFFFFFFFFU, final XOR 0xFFFFFFFFU). */
uint32_t kira_ext4_crc32c_rfc3720(const uint8_t *data, size_t len);

/*
 * Computes the ext4 superblock checksum over the first 0x3FC (1020) bytes:
 * ~kira_ext4_crc32c_rfc3720(sb_buf, 0x3FCU) == kira_ext4_crc32c(~0U, sb_buf, 0x3FCU).
 */
uint32_t kira_ext4_sb_checksum(const uint8_t *sb_buf);

/* Returns true iff log_block_size selects a valid ext4 block size (1K/2K/4K/64K). */
bool kira_ext4_valid_block_size_log(uint32_t log_block_size);

/* Synthesizes a 1024-byte little-endian ext4 superblock into out_buf. */
kira_ext4_status_t kira_ext4_build_sb(const kira_ext4_sb_config_t *cfg,
                                      uint8_t *out_buf,
                                      size_t out_len);

/* Parses and validates a 1024-byte little-endian ext4 superblock. */
kira_ext4_status_t kira_ext4_parse_sb(const uint8_t *buf,
                                      size_t len,
                                      kira_ext4_sb_info_t *out_info);

/* Returns a human-readable description of a kira_ext4_status_t code. */
const char *kira_ext4_strerror(kira_ext4_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EXT4_SB_H */
