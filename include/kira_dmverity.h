#ifndef KIRA_DMVERITY_H
#define KIRA_DMVERITY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_DMV_SUPERBLOCK_SIZE 512U
#define KIRA_DMV_DIGEST_SIZE     32U
#define KIRA_DMV_ROOTHASH_HEX_LEN 64U
#define KIRA_DMV_UUID_SIZE       16U
#define KIRA_DMV_ALGO_SIZE       32U
#define KIRA_DMV_MAX_SALT_SIZE   256U
#define KIRA_DMV_MIN_BLOCK_SIZE  512U
#define KIRA_DMV_MAX_BLOCK_SIZE  65536U
#define KIRA_DMV_VERSION_1       1U
#define KIRA_DMV_HASH_TYPE_NORMAL 1U
#define KIRA_DMV_MAX_LEVELS      16U

typedef enum {
    KIRA_DMV_OK = 0,
    KIRA_DMV_ERR_INVALID_ARG = -1,
    KIRA_DMV_ERR_BAD_MAGIC = -2,
    KIRA_DMV_ERR_BAD_VERSION = -3,
    KIRA_DMV_ERR_BAD_HASH_TYPE = -4,
    KIRA_DMV_ERR_BAD_ALGO = -5,
    KIRA_DMV_ERR_BAD_BLOCK_SIZE = -6,
    KIRA_DMV_ERR_BAD_DATA_BLOCKS = -7,
    KIRA_DMV_ERR_BAD_SALT = -8,
    KIRA_DMV_ERR_OUT_OF_RANGE = -9,
    KIRA_DMV_ERR_VERIFY_FAILED = -10,
    KIRA_DMV_ERR_NOMEM = -11
} kira_dmv_status_t;

typedef struct {
    uint8_t  signature[8];
    uint32_t version;
    uint32_t hash_type;
    uint8_t  uuid[KIRA_DMV_UUID_SIZE];
    char     algorithm[KIRA_DMV_ALGO_SIZE];
    uint32_t data_block_size;
    uint32_t hash_block_size;
    uint64_t data_blocks;
    uint16_t salt_size;
    uint8_t  salt[KIRA_DMV_MAX_SALT_SIZE];
} kira_dmv_superblock_t;

typedef struct {
    uint32_t num_levels;
    uint32_t hashes_per_block;
    uint32_t hash_block_size;
    uint64_t level_blocks[KIRA_DMV_MAX_LEVELS];
    size_t   level_offsets[KIRA_DMV_MAX_LEVELS];
    uint8_t *hash_area;
    size_t   hash_area_size;
    uint8_t  root_digest[KIRA_DMV_DIGEST_SIZE];
} kira_dmv_tree_t;

/* Initialize a standard dm-verity v1 (hash_type=1, sha256) superblock. */
kira_dmv_status_t kira_dmv_superblock_init(
    kira_dmv_superblock_t *sb,
    const uint8_t uuid[KIRA_DMV_UUID_SIZE],
    uint32_t data_block_size,
    uint32_t hash_block_size,
    uint64_t data_blocks,
    const uint8_t *salt,
    uint16_t salt_size);

/* Validate all fields of a parsed or constructed dm-verity superblock. */
kira_dmv_status_t kira_dmv_superblock_validate(const kira_dmv_superblock_t *sb);

/* Serialize a validated superblock into the standard 512-byte little-endian format. */
kira_dmv_status_t kira_dmv_superblock_build(
    const kira_dmv_superblock_t *sb,
    uint8_t out_buf[KIRA_DMV_SUPERBLOCK_SIZE]);

/* Parse and validate a 512-byte little-endian dm-verity superblock buffer. */
kira_dmv_status_t kira_dmv_superblock_parse(
    const uint8_t in_buf[KIRA_DMV_SUPERBLOCK_SIZE],
    kira_dmv_superblock_t *out_sb);

/* Compute salted SHA-256 digest: SHA256(salt || block_data). */
kira_dmv_status_t kira_dmv_hash_block(
    const kira_dmv_superblock_t *sb,
    const uint8_t *block_data,
    size_t block_len,
    uint8_t out_digest[KIRA_DMV_DIGEST_SIZE]);

/* Build full multi-level Merkle hash tree and compute root digest. */
kira_dmv_status_t kira_dmv_tree_build(
    const kira_dmv_superblock_t *sb,
    const uint8_t *data_buf,
    size_t data_len,
    kira_dmv_tree_t *out_tree);

/* Release memory owned by a built Merkle hash tree. */
void kira_dmv_tree_free(kira_dmv_tree_t *tree);

/* Compute only the Merkle tree root digest over a multi-block data buffer. */
kira_dmv_status_t kira_dmv_compute_root(
    const kira_dmv_superblock_t *sb,
    const uint8_t *data_buf,
    size_t data_len,
    uint8_t out_root[KIRA_DMV_DIGEST_SIZE]);

/* Verify a single data block against the Merkle hash tree and expected root digest. */
kira_dmv_status_t kira_dmv_verify_block(
    const kira_dmv_superblock_t *sb,
    const kira_dmv_tree_t *tree,
    const uint8_t expected_root[KIRA_DMV_DIGEST_SIZE],
    uint64_t block_index,
    const uint8_t *block_data,
    size_t block_len);

/* Parse a strictly 64-character NUL-terminated hex roothash (matching kira_initramfs roothash=). */
int kira_dmverity_parse_roothash_hex(const char *hex64, uint8_t out32[32]);

/* Format a 32-byte SHA-256 root digest as a lowercase 64-char NUL-terminated hex string. */
int kira_dmverity_format_roothash_hex(const uint8_t hash32[32], char out65[65]);

/* Return human-readable string for a kira_dmv_status_t code. */
const char *kira_dmv_status_str(kira_dmv_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DMVERITY_H */
