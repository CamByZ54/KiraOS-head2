#include "kira_dmverity.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_superblock_build_parse(void) {
    const uint8_t uuid[KIRA_DMV_UUID_SIZE] = {
        0x4b, 0x69, 0x72, 0x61, 0x4f, 0x53, 0x2d, 0x76,
        0x32, 0x2e, 0x34, 0x2e, 0x30, 0x00, 0xde, 0xad
    };
    const uint8_t salt[16] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f
    };

    kira_dmv_superblock_t sb;
    kira_dmv_status_t st = kira_dmv_superblock_init(
        &sb, uuid, 4096U, 4096U, 8U, salt, sizeof(salt));
    assert(st == KIRA_DMV_OK);

    uint8_t raw[KIRA_DMV_SUPERBLOCK_SIZE];
    st = kira_dmv_superblock_build(&sb, raw);
    assert(st == KIRA_DMV_OK);

    /* Verify exact little-endian wire layout */
    assert(memcmp(raw, "verity\0\0", 8) == 0);
    assert(raw[8] == 1 && raw[9] == 0 && raw[10] == 0 && raw[11] == 0);
    assert(raw[12] == 1 && raw[13] == 0 && raw[14] == 0 && raw[15] == 0);
    assert(memcmp(raw + 16, uuid, 16) == 0);
    assert(strcmp((const char *)(raw + 32), "sha256") == 0);
    assert(raw[64] == 0x00 && raw[65] == 0x10 && raw[66] == 0x00 && raw[67] == 0x00);
    assert(raw[68] == 0x00 && raw[69] == 0x10 && raw[70] == 0x00 && raw[71] == 0x00);
    assert(raw[72] == 8 && raw[73] == 0 && raw[79] == 0);
    assert(raw[80] == 16 && raw[81] == 0);
    assert(memcmp(raw + 88, salt, 16) == 0);
    /* Verify zero padding in pad1 and pad2 */
    for (size_t i = 82; i < 88; ++i) {
        assert(raw[i] == 0);
    }
    for (size_t i = 344; i < KIRA_DMV_SUPERBLOCK_SIZE; ++i) {
        assert(raw[i] == 0);
    }

    kira_dmv_superblock_t parsed;
    st = kira_dmv_superblock_parse(raw, &parsed);
    assert(st == KIRA_DMV_OK);
    assert(memcmp(parsed.signature, "verity\0\0", 8) == 0);
    assert(parsed.version == 1U);
    assert(parsed.hash_type == 1U);
    assert(memcmp(parsed.uuid, uuid, 16) == 0);
    assert(strcmp(parsed.algorithm, "sha256") == 0);
    assert(parsed.data_block_size == 4096U);
    assert(parsed.hash_block_size == 4096U);
    assert(parsed.data_blocks == 8U);
    assert(parsed.salt_size == 16U);
    assert(memcmp(parsed.salt, salt, 16) == 0);
}

static void test_superblock_rejections(void) {
    const uint8_t uuid[KIRA_DMV_UUID_SIZE] = {1};
    const uint8_t salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    kira_dmv_superblock_t sb;
    assert(kira_dmv_superblock_init(&sb, uuid, 4096U, 4096U, 8U, salt, sizeof(salt)) == KIRA_DMV_OK);

    uint8_t raw[KIRA_DMV_SUPERBLOCK_SIZE];
    assert(kira_dmv_superblock_build(&sb, raw) == KIRA_DMV_OK);

    /* Invalid magic rejection */
    uint8_t bad_magic[KIRA_DMV_SUPERBLOCK_SIZE];
    memcpy(bad_magic, raw, sizeof(raw));
    bad_magic[0] = 'X';
    kira_dmv_superblock_t out;
    assert(kira_dmv_superblock_parse(bad_magic, &out) == KIRA_DMV_ERR_BAD_MAGIC);

    /* Non-power-of-2 data_block_size rejection (3000 = 0x0BB8) */
    uint8_t bad_bs[KIRA_DMV_SUPERBLOCK_SIZE];
    memcpy(bad_bs, raw, sizeof(raw));
    bad_bs[64] = 0xB8;
    bad_bs[65] = 0x0B;
    bad_bs[66] = 0x00;
    bad_bs[67] = 0x00;
    assert(kira_dmv_superblock_parse(bad_bs, &out) == KIRA_DMV_ERR_BAD_BLOCK_SIZE);

    /* Non-power-of-2 hash_block_size rejection via init */
    kira_dmv_superblock_t bad_sb;
    assert(kira_dmv_superblock_init(&bad_sb, uuid, 4096U, 3072U, 8U, salt, sizeof(salt)) ==
           KIRA_DMV_ERR_BAD_BLOCK_SIZE);

    /* Too-small block size (< 512) rejection */
    assert(kira_dmv_superblock_init(&bad_sb, uuid, 256U, 4096U, 8U, salt, sizeof(salt)) ==
           KIRA_DMV_ERR_BAD_BLOCK_SIZE);

    /* Unsupported version & hash_type & algorithm */
    uint8_t bad_ver[KIRA_DMV_SUPERBLOCK_SIZE];
    memcpy(bad_ver, raw, sizeof(raw));
    bad_ver[8] = 2;
    assert(kira_dmv_superblock_parse(bad_ver, &out) == KIRA_DMV_ERR_BAD_VERSION);

    uint8_t bad_ht[KIRA_DMV_SUPERBLOCK_SIZE];
    memcpy(bad_ht, raw, sizeof(raw));
    bad_ht[12] = 0;
    assert(kira_dmv_superblock_parse(bad_ht, &out) == KIRA_DMV_ERR_BAD_HASH_TYPE);

    uint8_t bad_algo[KIRA_DMV_SUPERBLOCK_SIZE];
    memcpy(bad_algo, raw, sizeof(raw));
    memcpy(bad_algo + 32, "sha512\0", 7);
    assert(kira_dmv_superblock_parse(bad_algo, &out) == KIRA_DMV_ERR_BAD_ALGO);
}

static void test_sha256_vector_and_merkle_8_blocks(void) {
    /* Verify internal SHA-256 against NIST "abc" vector via unsalted hash_block */
    kira_dmv_superblock_t unsalted_sb;
    const uint8_t zero_uuid[KIRA_DMV_UUID_SIZE] = {0};
    assert(kira_dmv_superblock_init(&unsalted_sb, zero_uuid, 4096U, 4096U, 1U, NULL, 0) == KIRA_DMV_OK);

    const uint8_t abc[3] = {'a', 'b', 'c'};
    const uint8_t expected_abc[KIRA_DMV_DIGEST_SIZE] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t abc_digest[KIRA_DMV_DIGEST_SIZE];
    assert(kira_dmv_hash_block(&unsalted_sb, abc, sizeof(abc), abc_digest) == KIRA_DMV_OK);
    assert(memcmp(abc_digest, expected_abc, KIRA_DMV_DIGEST_SIZE) == 0);

    /* Merkle root & per-block verification over 8 x 4096-byte data blocks */
    const uint32_t block_size = 4096U;
    const uint64_t num_blocks = 8U;
    const size_t total_len = (size_t)block_size * (size_t)num_blocks;
    const uint8_t salt[32] = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x23,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20,
        0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
        0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x11, 0x22, 0x33
    };

    kira_dmv_superblock_t sb;
    assert(kira_dmv_superblock_init(&sb, zero_uuid, block_size, block_size, num_blocks, salt, sizeof(salt)) == KIRA_DMV_OK);

    uint8_t *data = (uint8_t *)malloc(total_len);
    assert(data != NULL);
    for (size_t i = 0; i < total_len; ++i) {
        data[i] = (uint8_t)((i * 131U + 17U) & 0xffU);
    }

    uint8_t root_direct[KIRA_DMV_DIGEST_SIZE];
    assert(kira_dmv_compute_root(&sb, data, total_len, root_direct) == KIRA_DMV_OK);

    kira_dmv_tree_t tree;
    assert(kira_dmv_tree_build(&sb, data, total_len, &tree) == KIRA_DMV_OK);
    assert(tree.num_levels == 1U);
    assert(memcmp(root_direct, tree.root_digest, KIRA_DMV_DIGEST_SIZE) == 0);

    /* Verify all 8 data blocks pass */
    for (uint64_t b = 0; b < num_blocks; ++b) {
        kira_dmv_status_t vst = kira_dmv_verify_block(
            &sb, &tree, root_direct, b, data + (size_t)b * block_size, block_size);
        assert(vst == KIRA_DMV_OK);
    }

    /* Single-bit tamper detection on block 5 */
    uint8_t tampered_block[4096];
    memcpy(tampered_block, data + 5U * block_size, block_size);
    tampered_block[2047] ^= 0x01U; /* Flip 1 bit */
    assert(kira_dmv_verify_block(&sb, &tree, root_direct, 5U, tampered_block, block_size) ==
           KIRA_DMV_ERR_VERIFY_FAILED);

    /* Single-bit tamper detection on the Merkle tree hash area itself */
    tree.hash_area[3U * KIRA_DMV_DIGEST_SIZE + 7U] ^= 0x80U;
    assert(kira_dmv_verify_block(&sb, &tree, root_direct, 3U, data + 3U * block_size, block_size) ==
           KIRA_DMV_ERR_VERIFY_FAILED);
    /* Restore bit and confirm block 3 passes again */
    tree.hash_area[3U * KIRA_DMV_DIGEST_SIZE + 7U] ^= 0x80U;
    assert(kira_dmv_verify_block(&sb, &tree, root_direct, 3U, data + 3U * block_size, block_size) ==
           KIRA_DMV_OK);

    /* Wrong expected root must fail */
    uint8_t wrong_root[KIRA_DMV_DIGEST_SIZE];
    memcpy(wrong_root, root_direct, KIRA_DMV_DIGEST_SIZE);
    wrong_root[0] ^= 0x01U;
    assert(kira_dmv_verify_block(&sb, &tree, wrong_root, 0U, data, block_size) ==
           KIRA_DMV_ERR_VERIFY_FAILED);

    kira_dmv_tree_free(&tree);
    free(data);
}

static void test_multilevel_merkle_tree(void) {
    /* 20 data blocks with 512-byte hash blocks (16 hashes/block) -> 2 levels */
    const uint32_t data_bs = 512U;
    const uint32_t hash_bs = 512U;
    const uint64_t num_blocks = 20U;
    const size_t total_len = (size_t)data_bs * (size_t)num_blocks;
    const uint8_t uuid[KIRA_DMV_UUID_SIZE] = {0x42};
    const uint8_t salt[12] = {
        'K', 'i', 'r', 'a', 'O', 'S', 'v', '2', '.', '4', '.', '0'
    };

    kira_dmv_superblock_t sb;
    assert(kira_dmv_superblock_init(&sb, uuid, data_bs, hash_bs, num_blocks, salt, sizeof(salt)) == KIRA_DMV_OK);

    uint8_t *data = (uint8_t *)malloc(total_len);
    assert(data != NULL);
    for (size_t i = 0; i < total_len; ++i) {
        data[i] = (uint8_t)((i ^ (i >> 3)) & 0xffU);
    }

    kira_dmv_tree_t tree;
    assert(kira_dmv_tree_build(&sb, data, total_len, &tree) == KIRA_DMV_OK);
    assert(tree.num_levels == 2U);
    assert(tree.level_blocks[0] == 2U);
    assert(tree.level_blocks[1] == 1U);

    for (uint64_t b = 0; b < num_blocks; ++b) {
        assert(kira_dmv_verify_block(&sb, &tree, tree.root_digest, b, data + (size_t)b * data_bs, data_bs) ==
               KIRA_DMV_OK);
    }

    /* Single-bit tamper on block 19 (second leaf hash block) */
    uint8_t tampered[512];
    memcpy(tampered, data + 19U * data_bs, data_bs);
    tampered[511] ^= 0x04U;
    assert(kira_dmv_verify_block(&sb, &tree, tree.root_digest, 19U, tampered, data_bs) ==
           KIRA_DMV_ERR_VERIFY_FAILED);

    kira_dmv_tree_free(&tree);
    free(data);
}

static void test_roothash_hex_codec(void) {
    /* Valid 64-char hex round-trip (NIST SHA-256("abc") vector) */
    const char *abc_hex_lower =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const char *abc_hex_mixed =
        "BA7816bf8F01cfea414140DE5dae2223B00361A396177a9cb410FF61F20015AD";
    const uint8_t expected_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };

    uint8_t parsed[32];
    char formatted[65];

    assert(kira_dmverity_parse_roothash_hex(abc_hex_lower, parsed) == KIRA_DMV_OK);
    assert(memcmp(parsed, expected_abc, 32) == 0);

    assert(kira_dmverity_format_roothash_hex(parsed, formatted) == KIRA_DMV_OK);
    assert(strlen(formatted) == 64U);
    assert(formatted[64] == '\0');
    assert(strcmp(formatted, abc_hex_lower) == 0);

    /* Mixed/uppercase 64-hex parses identically and formats to canonical lowercase */
    memset(parsed, 0, sizeof(parsed));
    assert(kira_dmverity_parse_roothash_hex(abc_hex_mixed, parsed) == KIRA_DMV_OK);
    assert(memcmp(parsed, expected_abc, 32) == 0);
    assert(kira_dmverity_format_roothash_hex(parsed, formatted) == KIRA_DMV_OK);
    assert(strcmp(formatted, abc_hex_lower) == 0);

    /* Ensure out32 is not clobbered on rejection */
    uint8_t sentinel[32];
    memset(sentinel, 0x5A, sizeof(sentinel));
    memcpy(parsed, sentinel, sizeof(parsed));

    /* 63-char hex rejection */
    const char *hex63 =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a";
    assert(strlen(hex63) == 63U);
    assert(kira_dmverity_parse_roothash_hex(hex63, parsed) == KIRA_DMV_ERR_INVALID_ARG);
    assert(memcmp(parsed, sentinel, sizeof(parsed)) == 0);

    /* 65-char hex rejection (trailing hex char, trailing space, trailing newline) */
    const char *hex65_hex =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad0";
    const char *hex65_space =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ";
    const char *hex65_nl =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
    assert(strlen(hex65_hex) == 65U);
    assert(kira_dmverity_parse_roothash_hex(hex65_hex, parsed) == KIRA_DMV_ERR_INVALID_ARG);
    assert(kira_dmverity_parse_roothash_hex(hex65_space, parsed) == KIRA_DMV_ERR_INVALID_ARG);
    assert(kira_dmverity_parse_roothash_hex(hex65_nl, parsed) == KIRA_DMV_ERR_INVALID_ARG);
    assert(memcmp(parsed, sentinel, sizeof(parsed)) == 0);

    /* Empty string & non-hex character rejections */
    assert(kira_dmverity_parse_roothash_hex("", parsed) == KIRA_DMV_ERR_INVALID_ARG);

    const char *non_hex_cases[] = {
        "ga7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015az",
        "0x7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "ba7816bf8f01cfea414140de5dae2223 00361a396177a9cb410ff61f20015ad",
        "ba7816bf8f01cfea414140de5dae2223:00361a396177a9cb410ff61f20015ad",
        "ba7816bf8f01cfea414140de5dae2223@00361a396177a9cb410ff61f20015ad",
        "ba7816bf8f01cfea414140de5dae2223`00361a396177a9cb410ff61f20015ad",
        "ba7816bf8f01cfea414140de5dae2223/00361a396177a9cb410ff61f20015ad"
    };
    for (size_t i = 0; i < sizeof(non_hex_cases) / sizeof(non_hex_cases[0]); ++i) {
        assert(kira_dmverity_parse_roothash_hex(non_hex_cases[i], parsed) ==
               KIRA_DMV_ERR_INVALID_ARG);
    }

    /* NULL argument rejections */
    assert(kira_dmverity_parse_roothash_hex(NULL, parsed) == KIRA_DMV_ERR_INVALID_ARG);
    assert(kira_dmverity_parse_roothash_hex(abc_hex_lower, NULL) == KIRA_DMV_ERR_INVALID_ARG);
    assert(kira_dmverity_format_roothash_hex(NULL, formatted) == KIRA_DMV_ERR_INVALID_ARG);
    assert(kira_dmverity_format_roothash_hex(expected_abc, NULL) == KIRA_DMV_ERR_INVALID_ARG);
}

static void test_block_size_and_overflow_hardening(void) {
    const uint8_t uuid[KIRA_DMV_UUID_SIZE] = {0x11};
    const uint8_t salt[4] = {0xaa, 0xbb, 0xcc, 0xdd};
    kira_dmv_superblock_t sb;

    /* Valid boundary block sizes: 512 and 65536 */
    assert(kira_dmv_superblock_init(&sb, uuid, 512U, 512U, 1U, salt, sizeof(salt)) == KIRA_DMV_OK);
    assert(kira_dmv_superblock_init(&sb, uuid, 65536U, 65536U, 1U, salt, sizeof(salt)) == KIRA_DMV_OK);

    /* Invalid block sizes: 0, <512, non-power-of-two, >65536 */
    const uint32_t bad_sizes[] = {
        0U, 1U, 32U, 256U, 511U, 513U, 1000U, 3072U, 65535U, 65537U, 131072U
    };
    for (size_t i = 0; i < sizeof(bad_sizes) / sizeof(bad_sizes[0]); ++i) {
        assert(kira_dmv_superblock_init(&sb, uuid, bad_sizes[i], 4096U, 4U, salt, sizeof(salt)) ==
               KIRA_DMV_ERR_BAD_BLOCK_SIZE);
        assert(kira_dmv_superblock_init(&sb, uuid, 4096U, bad_sizes[i], 4U, salt, sizeof(salt)) ==
               KIRA_DMV_ERR_BAD_BLOCK_SIZE);
    }

    /* data_blocks == 0 rejection */
    assert(kira_dmv_superblock_init(&sb, uuid, 4096U, 4096U, 0U, salt, sizeof(salt)) ==
           KIRA_DMV_ERR_BAD_DATA_BLOCKS);

    /* data_blocks * data_block_size uint64 overflow rejection */
    assert(kira_dmv_superblock_init(&sb, uuid, 4096U, 4096U, UINT64_MAX, salt, sizeof(salt)) ==
           KIRA_DMV_ERR_BAD_DATA_BLOCKS);
    assert(kira_dmv_superblock_init(&sb, uuid, 4096U, 4096U, (UINT64_MAX / 4096U) + 1U, salt, sizeof(salt)) ==
           KIRA_DMV_ERR_BAD_DATA_BLOCKS);

    /* Crafted tree offset overflow rejection in kira_dmv_verify_block */
    assert(kira_dmv_superblock_init(&sb, uuid, 512U, 512U, 1U, salt, sizeof(salt)) == KIRA_DMV_OK);
    uint8_t block[512];
    memset(block, 0x33, sizeof(block));
    kira_dmv_tree_t tree;
    assert(kira_dmv_tree_build(&sb, block, sizeof(block), &tree) == KIRA_DMV_OK);

    kira_dmv_tree_t bad_tree = tree;
    bad_tree.level_offsets[0] = SIZE_MAX - 16U;
    assert(kira_dmv_verify_block(&sb, &bad_tree, tree.root_digest, 0U, block, sizeof(block)) ==
           KIRA_DMV_ERR_OUT_OF_RANGE);

    bad_tree = tree;
    bad_tree.level_blocks[0] = 2U; /* Top level must have exactly 1 block */
    assert(kira_dmv_verify_block(&sb, &bad_tree, tree.root_digest, 0U, block, sizeof(block)) ==
           KIRA_DMV_ERR_INVALID_ARG);

    kira_dmv_tree_free(&tree);
}

static void test_single_block_merkle_root_parity(void) {
    /* Cross-module 1-block dm-verity root KATs (must match test_ota_verity_bundle.c identically) */
    static const uint8_t expected_1blk_4096_salted[32] = {
        0x18, 0xe8, 0x76, 0x1d, 0x74, 0x0d, 0x2e, 0x13,
        0x30, 0x27, 0xd6, 0xb9, 0xae, 0x76, 0xeb, 0xd3,
        0x86, 0xb0, 0x37, 0x43, 0xf4, 0xb9, 0x49, 0x61,
        0xaf, 0x69, 0x55, 0x95, 0xc5, 0x34, 0x23, 0x4f
    };
    static const uint8_t expected_1blk_512_unsalted[32] = {
        0xf0, 0xdd, 0x82, 0x2b, 0x3c, 0xe1, 0x74, 0x73,
        0x81, 0xad, 0xbd, 0x6c, 0x7f, 0x81, 0x56, 0x4b,
        0x08, 0x46, 0x29, 0x4b, 0x4f, 0x3a, 0xef, 0xaa,
        0x84, 0xa6, 0xb8, 0x8d, 0xbc, 0x89, 0x8e, 0x06
    };

    const uint8_t zero_uuid[KIRA_DMV_UUID_SIZE] = {0};
    const uint8_t salt16[16] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f
    };

    /* 1-block 4096B salted */
    uint8_t blk4096[4096];
    for (size_t i = 0; i < sizeof(blk4096); ++i) {
        blk4096[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }
    kira_dmv_superblock_t sb4096;
    assert(kira_dmv_superblock_init(&sb4096, zero_uuid, 4096U, 4096U, 1U, salt16, sizeof(salt16)) == KIRA_DMV_OK);

    uint8_t root4096[KIRA_DMV_DIGEST_SIZE];
    assert(kira_dmv_compute_root(&sb4096, blk4096, sizeof(blk4096), root4096) == KIRA_DMV_OK);
    assert(memcmp(root4096, expected_1blk_4096_salted, KIRA_DMV_DIGEST_SIZE) == 0);

    kira_dmv_tree_t tree4096;
    assert(kira_dmv_tree_build(&sb4096, blk4096, sizeof(blk4096), &tree4096) == KIRA_DMV_OK);
    assert(tree4096.num_levels == 1U);
    assert(memcmp(tree4096.root_digest, expected_1blk_4096_salted, KIRA_DMV_DIGEST_SIZE) == 0);
    assert(kira_dmv_verify_block(&sb4096, &tree4096, root4096, 0U, blk4096, sizeof(blk4096)) == KIRA_DMV_OK);

    blk4096[0] ^= 0x01U;
    assert(kira_dmv_verify_block(&sb4096, &tree4096, root4096, 0U, blk4096, sizeof(blk4096)) ==
           KIRA_DMV_ERR_VERIFY_FAILED);
    kira_dmv_tree_free(&tree4096);

    /* 1-block 512B unsalted */
    uint8_t blk512[512];
    for (size_t i = 0; i < sizeof(blk512); ++i) {
        blk512[i] = (uint8_t)((i * 53U + 7U) & 0xFFU);
    }
    kira_dmv_superblock_t sb512;
    assert(kira_dmv_superblock_init(&sb512, zero_uuid, 512U, 512U, 1U, NULL, 0U) == KIRA_DMV_OK);

    uint8_t root512[KIRA_DMV_DIGEST_SIZE];
    assert(kira_dmv_compute_root(&sb512, blk512, sizeof(blk512), root512) == KIRA_DMV_OK);
    assert(memcmp(root512, expected_1blk_512_unsalted, KIRA_DMV_DIGEST_SIZE) == 0);
}

static void test_overlapping_data_hash_and_level_rejection(void) {
    const uint8_t uuid[KIRA_DMV_UUID_SIZE] = {0x55};
    const uint8_t salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    /* 20 x 512B blocks -> 2 Merkle levels: level 0 [0, 1024), level 1 [1024, 1536) */
    const uint32_t bs = 512U;
    const uint64_t nblocks = 20U;
    const size_t total_len = (size_t)bs * (size_t)nblocks;
    uint8_t *data = (uint8_t *)malloc(total_len);
    assert(data != NULL);
    for (size_t i = 0; i < total_len; ++i) {
        data[i] = (uint8_t)((i * 29U + 3U) & 0xFFU);
    }

    kira_dmv_superblock_t sb;
    assert(kira_dmv_superblock_init(&sb, uuid, bs, bs, nblocks, salt, sizeof(salt)) == KIRA_DMV_OK);

    kira_dmv_tree_t tree;
    assert(kira_dmv_tree_build(&sb, data, total_len, &tree) == KIRA_DMV_OK);
    assert(tree.num_levels == 2U);

    /* Reject block_data overlapping tree.hash_area */
    assert(kira_dmv_verify_block(&sb, &tree, tree.root_digest, 0U, tree.hash_area, bs) ==
           KIRA_DMV_ERR_OUT_OF_RANGE);
    assert(kira_dmv_verify_block(&sb, &tree, tree.root_digest, 0U, tree.hash_area + 256U, bs) ==
           KIRA_DMV_ERR_OUT_OF_RANGE);

    /* Reject overlapping Merkle levels in hash_area */
    kira_dmv_tree_t bad_tree = tree;
    bad_tree.level_offsets[1] = 0U; /* overlaps level 0 [0, 1024) */
    assert(kira_dmv_verify_block(&sb, &bad_tree, tree.root_digest, 0U, data, bs) ==
           KIRA_DMV_ERR_OUT_OF_RANGE);

    bad_tree = tree;
    bad_tree.level_offsets[1] = 512U; /* overlaps second block of level 0 [0, 1024) */
    assert(kira_dmv_verify_block(&sb, &bad_tree, tree.root_digest, 0U, data, bs) ==
           KIRA_DMV_ERR_OUT_OF_RANGE);

    /* Clean tree still passes */
    assert(kira_dmv_verify_block(&sb, &tree, tree.root_digest, 0U, data, bs) == KIRA_DMV_OK);

    kira_dmv_tree_free(&tree);
    free(data);
}

int main(void) {
    test_superblock_build_parse();
    test_superblock_rejections();
    test_sha256_vector_and_merkle_8_blocks();
    test_multilevel_merkle_tree();
    test_roothash_hex_codec();
    test_block_size_and_overflow_hardening();
    test_single_block_merkle_root_parity();
    test_overlapping_data_hash_and_level_rejection();

    printf("PASS: test_dmverity (superblock codec, rejections, 1-block parity, 8-block & multi-level Merkle verification, overlap rejection, 1-bit tamper detection, roothash hex codec, overflow hardening)\n");
    return 0;
}
