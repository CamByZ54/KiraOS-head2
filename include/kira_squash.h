#ifndef KIRA_SQUASH_H
#define KIRA_SQUASH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.4.0 SquashFS 4.0 Immutable Rootfs Superblock Verifier
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses, validates, and synthesizes standard 96-byte little-endian
 * SquashFS 4.0 superblocks:
 *   - Magic verification: 0x73717368 ("hsqs")
 *   - Version verification: s_major == 4, s_minor == 0
 *   - Compression IDs: GZIP (1), LZMA (2), LZO (3), XZ (4), LZ4 (5), ZSTD (6)
 *   - Block geometry: power-of-two block_size (4 KiB..1 MiB) matching 1 << block_log
 *   - Structural integrity: inode count, bytes_used, table offsets, and flag consistency
 *   - Synthetic superblock builder for rootfs testing and verification harnesses
 */

#ifdef __cplusplus
extern "C" {
#endif

/* SquashFS 4.0 format constants */
#define KIRA_SQUASH_SUPERBLOCK_SIZE  96U
#define KIRA_SQUASH_MAGIC            0x73717368U /* "hsqs" little-endian */
#define KIRA_SQUASH_MAJOR            4U
#define KIRA_SQUASH_MINOR            0U

#define KIRA_SQUASH_BLOCK_LOG_MIN    12U         /* 4 KiB */
#define KIRA_SQUASH_BLOCK_LOG_MAX    20U         /* 1 MiB */
#define KIRA_SQUASH_BLOCK_SIZE_MIN   (1U << KIRA_SQUASH_BLOCK_LOG_MIN)
#define KIRA_SQUASH_BLOCK_SIZE_MAX   (1U << KIRA_SQUASH_BLOCK_LOG_MAX)

#define KIRA_SQUASH_TABLE_NONE       0xFFFFFFFFFFFFFFFFULL

/* SquashFS 4.0 compression algorithm IDs */
typedef enum {
    KIRA_SQUASH_COMP_GZIP = 1,
    KIRA_SQUASH_COMP_LZMA = 2,
    KIRA_SQUASH_COMP_LZO  = 3,
    KIRA_SQUASH_COMP_XZ   = 4,
    KIRA_SQUASH_COMP_LZ4  = 5,
    KIRA_SQUASH_COMP_ZSTD = 6
} kira_squash_comp_t;

/* SquashFS 4.0 superblock flags */
#define KIRA_SQUASH_FLAG_UNCOMPRESSED_INODES     0x0001U
#define KIRA_SQUASH_FLAG_UNCOMPRESSED_DATA       0x0002U
#define KIRA_SQUASH_FLAG_CHECK                   0x0004U
#define KIRA_SQUASH_FLAG_UNCOMPRESSED_FRAGMENTS  0x0008U
#define KIRA_SQUASH_FLAG_NO_FRAGMENTS            0x0010U
#define KIRA_SQUASH_FLAG_ALWAYS_FRAGMENTS        0x0020U
#define KIRA_SQUASH_FLAG_DUPLICATES              0x0040U
#define KIRA_SQUASH_FLAG_EXPORTABLE              0x0080U
#define KIRA_SQUASH_FLAG_UNCOMPRESSED_XATTRS     0x0100U
#define KIRA_SQUASH_FLAG_NO_XATTRS               0x0200U
#define KIRA_SQUASH_FLAG_COMPRESSOR_OPTIONS      0x0400U
#define KIRA_SQUASH_FLAG_UNCOMPRESSED_IDS        0x0800U
#define KIRA_SQUASH_FLAG_KNOWN_MASK              0x0FFFU

/* Status / error codes */
#define KIRA_SQUASH_OK                0
#define KIRA_SQUASH_ERR_ARGS         -1
#define KIRA_SQUASH_ERR_TRUNCATED    -2
#define KIRA_SQUASH_ERR_MAGIC        -3
#define KIRA_SQUASH_ERR_VERSION      -4
#define KIRA_SQUASH_ERR_COMPRESSION  -5
#define KIRA_SQUASH_ERR_BLOCK_SIZE   -6
#define KIRA_SQUASH_ERR_INODES       -7
#define KIRA_SQUASH_ERR_BYTES_USED   -8
#define KIRA_SQUASH_ERR_TABLE_OFFSET -9
#define KIRA_SQUASH_ERR_FLAGS        -10
#define KIRA_SQUASH_ERR_IO           -11
#define KIRA_SQUASH_ERR_BUF_SMALL    -12

/* Decoded SquashFS 4.0 superblock (maps 1:1 to the 96-byte on-disk layout) */
typedef struct {
    uint32_t s_magic;               /* Offset 0:  0x73717368 ("hsqs") */
    uint32_t inodes;                /* Offset 4:  Number of inodes */
    uint32_t mkfs_time;             /* Offset 8:  Creation timestamp (Unix epoch) */
    uint32_t block_size;            /* Offset 12: Data block size (4 KiB..1 MiB) */
    uint32_t fragments;             /* Offset 16: Number of fragment table entries */
    uint16_t compression;           /* Offset 20: Compression ID (1..6) */
    uint16_t block_log;             /* Offset 22: log2(block_size) (12..20) */
    uint16_t flags;                 /* Offset 24: Superblock feature flags */
    uint16_t no_ids;                /* Offset 26: Number of UID/GID table entries */
    uint16_t s_major;               /* Offset 28: Major version (4) */
    uint16_t s_minor;               /* Offset 30: Minor version (0) */
    uint64_t root_inode;            /* Offset 32: Root inode reference */
    uint64_t bytes_used;            /* Offset 40: Total archive size in bytes */
    uint64_t id_table_start;        /* Offset 48: ID lookup table byte offset */
    uint64_t xattr_id_table_start;  /* Offset 56: Xattr ID table offset or TABLE_NONE */
    uint64_t inode_table_start;     /* Offset 64: Inode table byte offset */
    uint64_t directory_table_start; /* Offset 72: Directory table byte offset */
    uint64_t fragment_table_start;  /* Offset 80: Fragment table offset or TABLE_NONE */
    uint64_t lookup_table_start;    /* Offset 88: Export lookup table offset or TABLE_NONE */
} kira_squash_sb_t;

/*
 * Parse a raw 96-byte little-endian SquashFS superblock buffer into `out`
 * without performing semantic validation.
 * Returns KIRA_SQUASH_OK, KIRA_SQUASH_ERR_ARGS, or KIRA_SQUASH_ERR_TRUNCATED.
 */
int kira_squash_parse(const uint8_t *buf, size_t len, kira_squash_sb_t *out);

/*
 * Validate all fields of a parsed SquashFS 4.0 superblock.
 * Returns KIRA_SQUASH_OK if valid, or a negative KIRA_SQUASH_ERR_* code.
 */
int kira_squash_validate(const kira_squash_sb_t *sb);

/*
 * Parse and validate a SquashFS 4.0 superblock header from a byte buffer
 * (requires len >= KIRA_SQUASH_SUPERBLOCK_SIZE).
 * If `out` is non-NULL, it is populated with the parsed superblock.
 */
int kira_squash_verify_header(const uint8_t *buf, size_t len, kira_squash_sb_t *out);

/*
 * Parse and validate a full SquashFS 4.0 image buffer, additionally verifying
 * that `image_len >= sb.bytes_used`.
 * If `out` is non-NULL, it is populated with the parsed superblock.
 */
int kira_squash_verify_image(const uint8_t *buf, size_t image_len, kira_squash_sb_t *out);

/*
 * Open a SquashFS 4.0 image file on disk, parse and validate its 96-byte
 * superblock, and verify that the file size is at least `sb.bytes_used`.
 * If `out` is non-NULL, it is populated with the parsed superblock.
 */
int kira_squash_verify_file(const char *path, kira_squash_sb_t *out);

/*
 * Initialize a valid default synthetic SquashFS 4.0 superblock suitable for
 * KiraOS immutable rootfs testing (ZSTD, 128 KiB blocks, valid table layout).
 */
int kira_squash_sb_init_default(kira_squash_sb_t *sb);

/*
 * Serialize a `kira_squash_sb_t` into a 96-byte little-endian on-disk
 * SquashFS 4.0 superblock buffer. Does not reject invalid fields so tests
 * can construct malformed superblocks deliberately.
 */
int kira_squash_build_superblock(const kira_squash_sb_t *sb,
                                 uint8_t out[KIRA_SQUASH_SUPERBLOCK_SIZE]);

/* Return true if `comp_id` is a valid SquashFS 4.0 compression ID (1..6). */
bool kira_squash_is_valid_comp(uint16_t comp_id);

/* Return a human-readable compression algorithm name (e.g. "zstd", "gzip"). */
const char *kira_squash_comp_name(uint16_t comp_id);

/* Return a human-readable description for a KIRA_SQUASH_* status code. */
const char *kira_squash_strerror(int err);

/*
 * Format a concise single-line summary of a superblock into `buf`.
 * Returns KIRA_SQUASH_OK, KIRA_SQUASH_ERR_ARGS, or KIRA_SQUASH_ERR_BUF_SMALL.
 */
int kira_squash_format_summary(const kira_squash_sb_t *sb, char *buf, size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SQUASH_H */
