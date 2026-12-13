#include "kira_squash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define EXPECT_TRUE(cond) do {                                                \
    ++g_tests_run;                                                            \
    if (!(cond)) {                                                            \
        ++g_tests_failed;                                                     \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
    }                                                                         \
} while (0)

#define EXPECT_EQ(a, b) do {                                                  \
    ++g_tests_run;                                                            \
    if ((a) != (b)) {                                                         \
        ++g_tests_failed;                                                     \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n",               \
                __FILE__, __LINE__, #a, (long long)(a), #b, (long long)(b));  \
    }                                                                         \
} while (0)

#define EXPECT_STR_EQ(a, b) do {                                              \
    ++g_tests_run;                                                            \
    if (strcmp((a), (b)) != 0) {                                              \
        ++g_tests_failed;                                                     \
        fprintf(stderr, "FAIL %s:%d: \"%s\" != \"%s\"\n",                     \
                __FILE__, __LINE__, (a), (b));                                \
    }                                                                         \
} while (0)

static void test_default_roundtrip_and_endianness(void) {
    kira_squash_sb_t src;
    EXPECT_EQ(kira_squash_sb_init_default(&src), KIRA_SQUASH_OK);
    EXPECT_EQ(kira_squash_validate(&src), KIRA_SQUASH_OK);

    uint8_t raw[KIRA_SQUASH_SUPERBLOCK_SIZE];
    EXPECT_EQ(kira_squash_build_superblock(&src, raw), KIRA_SQUASH_OK);

    /* Verify exact little-endian magic bytes "hsqs" (0x73717368) */
    EXPECT_EQ(raw[0], (uint8_t)'h');
    EXPECT_EQ(raw[1], (uint8_t)'s');
    EXPECT_EQ(raw[2], (uint8_t)'q');
    EXPECT_EQ(raw[3], (uint8_t)'s');

    /* Verify exact s_major=4, s_minor=0 at offsets 28..31 */
    EXPECT_EQ(raw[28], 4U);
    EXPECT_EQ(raw[29], 0U);
    EXPECT_EQ(raw[30], 0U);
    EXPECT_EQ(raw[31], 0U);

    kira_squash_sb_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    EXPECT_EQ(kira_squash_verify_header(raw, sizeof(raw), &parsed), KIRA_SQUASH_OK);

    EXPECT_EQ(parsed.s_magic, src.s_magic);
    EXPECT_EQ(parsed.inodes, src.inodes);
    EXPECT_EQ(parsed.mkfs_time, src.mkfs_time);
    EXPECT_EQ(parsed.block_size, src.block_size);
    EXPECT_EQ(parsed.fragments, src.fragments);
    EXPECT_EQ(parsed.compression, src.compression);
    EXPECT_EQ(parsed.block_log, src.block_log);
    EXPECT_EQ(parsed.flags, src.flags);
    EXPECT_EQ(parsed.no_ids, src.no_ids);
    EXPECT_EQ(parsed.s_major, src.s_major);
    EXPECT_EQ(parsed.s_minor, src.s_minor);
    EXPECT_EQ(parsed.root_inode, src.root_inode);
    EXPECT_EQ(parsed.bytes_used, src.bytes_used);
    EXPECT_EQ(parsed.id_table_start, src.id_table_start);
    EXPECT_EQ(parsed.xattr_id_table_start, src.xattr_id_table_start);
    EXPECT_EQ(parsed.inode_table_start, src.inode_table_start);
    EXPECT_EQ(parsed.directory_table_start, src.directory_table_start);
    EXPECT_EQ(parsed.fragment_table_start, src.fragment_table_start);
    EXPECT_EQ(parsed.lookup_table_start, src.lookup_table_start);
}

static void test_compression_ids(void) {
    const struct {
        uint16_t    id;
        const char *name;
    } comps[] = {
        { KIRA_SQUASH_COMP_GZIP, "gzip" },
        { KIRA_SQUASH_COMP_LZMA, "lzma" },
        { KIRA_SQUASH_COMP_LZO,  "lzo"  },
        { KIRA_SQUASH_COMP_XZ,   "xz"   },
        { KIRA_SQUASH_COMP_LZ4,  "lz4"  },
        { KIRA_SQUASH_COMP_ZSTD, "zstd" }
    };

    kira_squash_sb_t sb;
    uint8_t raw[KIRA_SQUASH_SUPERBLOCK_SIZE];

    for (size_t i = 0; i < sizeof(comps) / sizeof(comps[0]); ++i) {
        EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
        sb.compression = comps[i].id;
        EXPECT_TRUE(kira_squash_is_valid_comp(sb.compression));
        EXPECT_STR_EQ(kira_squash_comp_name(sb.compression), comps[i].name);
        EXPECT_EQ(kira_squash_build_superblock(&sb, raw), KIRA_SQUASH_OK);
        EXPECT_EQ(kira_squash_verify_header(raw, sizeof(raw), NULL), KIRA_SQUASH_OK);
    }

    /* Reject invalid compression IDs */
    const uint16_t bad_comps[] = { 0U, 7U, 99U, 0xFFFFU };
    for (size_t i = 0; i < sizeof(bad_comps) / sizeof(bad_comps[0]); ++i) {
        EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
        sb.compression = bad_comps[i];
        EXPECT_TRUE(!kira_squash_is_valid_comp(sb.compression));
        EXPECT_STR_EQ(kira_squash_comp_name(sb.compression), "unknown");
        EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_COMPRESSION);
    }
}

static void test_block_size_and_block_log(void) {
    kira_squash_sb_t sb;

    /* Valid power-of-two block sizes: 4 KiB (2^12) through 1 MiB (2^20) */
    for (uint16_t log = KIRA_SQUASH_BLOCK_LOG_MIN; log <= KIRA_SQUASH_BLOCK_LOG_MAX; ++log) {
        EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
        sb.block_log  = log;
        sb.block_size = 1U << log;
        EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_OK);
    }

    /* Out-of-range block_log */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.block_log  = 11U;
    sb.block_size = 2048U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_BLOCK_SIZE);

    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.block_log  = 21U;
    sb.block_size = 2097152U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_BLOCK_SIZE);

    /* Non-power-of-two block_size */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.block_log  = 17U;
    sb.block_size = 100000U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_BLOCK_SIZE);

    /* Power-of-two block_size that mismatches block_log */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.block_log  = 17U;
    sb.block_size = 65536U; /* 2^16 != 2^17 */
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_BLOCK_SIZE);

    /* Zero block_size */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.block_log  = 12U;
    sb.block_size = 0U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_BLOCK_SIZE);
}

static void test_magic_version_inodes_bytes_used(void) {
    kira_squash_sb_t sb;
    uint8_t raw[KIRA_SQUASH_SUPERBLOCK_SIZE];

    /* Bad magic (big-endian "sqsh" 0x68737173 instead of "hsqs" 0x73717368) */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.s_magic = 0x68737173U;
    EXPECT_EQ(kira_squash_build_superblock(&sb, raw), KIRA_SQUASH_OK);
    EXPECT_EQ(kira_squash_verify_header(raw, sizeof(raw), NULL), KIRA_SQUASH_ERR_MAGIC);

    /* Bad major version */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.s_major = 3U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_VERSION);

    /* Bad minor version */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.s_minor = 1U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_VERSION);

    /* Zero inodes */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.inodes = 0U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_INODES);

    /* bytes_used smaller than 96-byte superblock */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.bytes_used = 95ULL;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_BYTES_USED);

    /* Truncated input buffer */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    EXPECT_EQ(kira_squash_build_superblock(&sb, raw), KIRA_SQUASH_OK);
    EXPECT_EQ(kira_squash_verify_header(raw, 95U, NULL), KIRA_SQUASH_ERR_TRUNCATED);
    EXPECT_EQ(kira_squash_verify_header(NULL, 96U, NULL), KIRA_SQUASH_ERR_ARGS);
}

static void test_tables_and_flags(void) {
    kira_squash_sb_t sb;

    /* Valid full-featured superblock with fragments, xattrs, and export table */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.flags                 = (uint16_t)(KIRA_SQUASH_FLAG_DUPLICATES |
                                          KIRA_SQUASH_FLAG_EXPORTABLE |
                                          KIRA_SQUASH_FLAG_ALWAYS_FRAGMENTS);
    sb.fragments             = 12U;
    sb.bytes_used            = 8192ULL;
    sb.inode_table_start     = 1024ULL;
    sb.directory_table_start = 2048ULL;
    sb.fragment_table_start  = 3072ULL;
    sb.lookup_table_start    = 4096ULL;
    sb.id_table_start        = 5120ULL;
    sb.xattr_id_table_start  = 6144ULL;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_OK);

    /* Unknown reserved flag bit */
    sb.flags |= 0x8000U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_FLAGS);

    /* Contradictory NO_FRAGMENTS with fragments > 0 */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.flags     = KIRA_SQUASH_FLAG_NO_FRAGMENTS;
    sb.fragments = 3U;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_FLAGS);

    /* Contradictory NO_XATTRS with present xattr table */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.flags                = KIRA_SQUASH_FLAG_NO_XATTRS;
    sb.xattr_id_table_start = 3500ULL;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_FLAGS);

    /* EXPORTABLE set but lookup_table_start == TABLE_NONE */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.flags              = KIRA_SQUASH_FLAG_EXPORTABLE;
    sb.lookup_table_start = KIRA_SQUASH_TABLE_NONE;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_FLAGS);

    /* Inode table inside superblock (< 96) */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.inode_table_start = 64ULL;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_TABLE_OFFSET);

    /* Directory table before inode table */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.inode_table_start     = 2048ULL;
    sb.directory_table_start = 1024ULL;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_TABLE_OFFSET);

    /* Table offset >= bytes_used */
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.id_table_start = sb.bytes_used;
    EXPECT_EQ(kira_squash_validate(&sb), KIRA_SQUASH_ERR_TABLE_OFFSET);
}

static void test_image_and_file_verification(void) {
    kira_squash_sb_t sb;
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);
    sb.bytes_used = 4096ULL;

    uint8_t img[4096];
    memset(img, 0, sizeof(img));
    EXPECT_EQ(kira_squash_build_superblock(&sb, img), KIRA_SQUASH_OK);

    /* Full image buffer succeeds */
    kira_squash_sb_t parsed;
    EXPECT_EQ(kira_squash_verify_image(img, sizeof(img), &parsed), KIRA_SQUASH_OK);
    EXPECT_EQ(parsed.bytes_used, 4096ULL);

    /* Truncated image buffer fails */
    EXPECT_EQ(kira_squash_verify_image(img, 2048U, NULL), KIRA_SQUASH_ERR_TRUNCATED);

    /* File-backed verification (valid 4096-byte synthetic rootfs image) */
    const char *tmp_path = "/tmp/kira_test_rootfs.sqsh";
    FILE *fp = fopen(tmp_path, "wb");
    EXPECT_TRUE(fp != NULL);
    if (fp != NULL) {
        EXPECT_EQ(fwrite(img, 1U, sizeof(img), fp), sizeof(img));
        fclose(fp);

        kira_squash_sb_t from_file;
        EXPECT_EQ(kira_squash_verify_file(tmp_path, &from_file), KIRA_SQUASH_OK);
        EXPECT_EQ(from_file.s_magic, KIRA_SQUASH_MAGIC);
        EXPECT_EQ(from_file.inodes, sb.inodes);

        /* Truncated file fails */
        fp = fopen(tmp_path, "wb");
        EXPECT_TRUE(fp != NULL);
        if (fp != NULL) {
            EXPECT_EQ(fwrite(img, 1U, 1024U, fp), 1024U);
            fclose(fp);
            EXPECT_EQ(kira_squash_verify_file(tmp_path, NULL), KIRA_SQUASH_ERR_TRUNCATED);
        }
        remove(tmp_path);
    }

    /* Nonexistent file returns I/O error */
    EXPECT_EQ(kira_squash_verify_file("/tmp/kira_nonexistent_rootfs_999.sqsh", NULL),
              KIRA_SQUASH_ERR_IO);
    EXPECT_EQ(kira_squash_verify_file(NULL, NULL), KIRA_SQUASH_ERR_ARGS);
}

static void test_summary_and_strerror(void) {
    kira_squash_sb_t sb;
    EXPECT_EQ(kira_squash_sb_init_default(&sb), KIRA_SQUASH_OK);

    char summary[160];
    EXPECT_EQ(kira_squash_format_summary(&sb, summary, sizeof(summary)), KIRA_SQUASH_OK);
    EXPECT_TRUE(strstr(summary, "SquashFS 4.0") != NULL);
    EXPECT_TRUE(strstr(summary, "comp=zstd") != NULL);
    EXPECT_TRUE(strstr(summary, "block=131072(2^17)") != NULL);
    EXPECT_TRUE(strstr(summary, "inodes=64") != NULL);
    EXPECT_TRUE(strstr(summary, "bytes=4096") != NULL);

    /* Buffer too small */
    char tiny[8];
    EXPECT_EQ(kira_squash_format_summary(&sb, tiny, sizeof(tiny)), KIRA_SQUASH_ERR_BUF_SMALL);
    EXPECT_EQ(kira_squash_format_summary(NULL, summary, sizeof(summary)), KIRA_SQUASH_ERR_ARGS);

    /* Error strings are non-empty */
    EXPECT_STR_EQ(kira_squash_strerror(KIRA_SQUASH_OK), "ok");
    EXPECT_TRUE(strlen(kira_squash_strerror(KIRA_SQUASH_ERR_MAGIC)) > 0U);
    EXPECT_TRUE(strlen(kira_squash_strerror(-999)) > 0U);
}

int main(void) {
    test_default_roundtrip_and_endianness();
    test_compression_ids();
    test_block_size_and_block_log();
    test_magic_version_inodes_bytes_used();
    test_tables_and_flags();
    test_image_and_file_verification();
    test_summary_and_strerror();

    printf("test_squash: %d/%d assertions passed\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
