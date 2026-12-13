#include "kira_zstd_hdr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks_passed = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                              \
        }                                                                         \
        g_checks_passed++;                                                        \
    } while (0)

static void test_magic_helpers(void) {
    CHECK(kira_zstd_is_standard_magic(0xFD2FB528U) == 1);
    CHECK(kira_zstd_is_standard_magic(0x184D2A50U) == 0);
    CHECK(kira_zstd_is_standard_magic(0x00000000U) == 0);

    for (uint32_t v = 0U; v <= 15U; v++) {
        CHECK(kira_zstd_is_skippable_magic(0x184D2A50U + v) == 1);
    }
    CHECK(kira_zstd_is_skippable_magic(0x184D2A4FU) == 0);
    CHECK(kira_zstd_is_skippable_magic(0x184D2A60U) == 0);
    CHECK(kira_zstd_is_skippable_magic(0xFD2FB528U) == 0);
}

static void test_window_descriptor_rfc8878(void) {
    uint64_t prev = 0ULL;

    /* Exact RFC 8878 formula checks */
    /* wd = 0x00 => exp=0, mant=0 => 1024 */
    CHECK(kira_zstd_decode_window_descriptor(0x00U) == 1024ULL);
    /* wd = 0x01 => exp=0, mant=1 => 1024 + 128 = 1152 */
    CHECK(kira_zstd_decode_window_descriptor(0x01U) == 1152ULL);
    /* wd = 0x07 => exp=0, mant=7 => 1024 + 896 = 1920 */
    CHECK(kira_zstd_decode_window_descriptor(0x07U) == 1920ULL);
    /* wd = 0x08 => exp=1, mant=0 => 2048 */
    CHECK(kira_zstd_decode_window_descriptor(0x08U) == 2048ULL);
    /* wd = 0x38 => exp=7, mant=0 => 128 KiB */
    CHECK(kira_zstd_decode_window_descriptor(0x38U) == 131072ULL);
    /* wd = 0x50 => exp=10, mant=0 => 1 MiB */
    CHECK(kira_zstd_decode_window_descriptor(0x50U) == 1048576ULL);
    /* wd = 0x6A => exp=13, mant=2 => 8 MiB + 2 MiB = 10 MiB */
    CHECK(kira_zstd_decode_window_descriptor(0x6AU) == (8ULL * 1024ULL * 1024ULL) + (2ULL * 1024ULL * 1024ULL));
    /* wd = 0xFF => exp=31, mant=7 => (1ULL<<41) + 7*(1ULL<<38) = 4123168604160 */
    CHECK(kira_zstd_decode_window_descriptor(0xFFU) == ((1ULL << 41) + (7ULL * (1ULL << 38))));

    /* Verify strict monotonicity and round-trip encoding for all 256 descriptors */
    for (unsigned int wd = 0U; wd < 256U; wd++) {
        uint64_t ws = kira_zstd_decode_window_descriptor((uint8_t)wd);
        CHECK(ws > prev);
        CHECK(kira_zstd_encode_window_descriptor(ws) == (uint8_t)wd);
        prev = ws;
    }

    /* Non-exact target rounds up to next representable window size */
    CHECK(kira_zstd_encode_window_descriptor(1025ULL) == 0x01U);
    CHECK(kira_zstd_encode_window_descriptor(0ULL) == 0x00U);
    CHECK(kira_zstd_encode_window_descriptor(UINT64_MAX) == 0xFFU);
}

static void test_fcs_and_dict_id_variants(void) {
    kira_zstd_build_opts_t opts;
    kira_zstd_header_t hdr;
    uint8_t buf[KIRA_ZSTD_MAX_HEADER_SIZE];
    size_t len = 0U;

    /* 1. Single-segment, 1-byte FCS (0..255), no dict, checksum=1 */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 1U;
    opts.content_checksum = 1U;
    opts.content_size     = 42ULL;
    CHECK(kira_zstd_build_header(&opts, buf, sizeof(buf), &len) == KIRA_ZSTD_OK);
    CHECK(len == 6U); /* 4 magic + 1 fhd + 1 fcs */
    CHECK(kira_zstd_parse_header(buf, len, &hdr) == KIRA_ZSTD_OK);
    CHECK(hdr.fcs_flag == 0U);
    CHECK(hdr.single_segment == 1U);
    CHECK(hdr.content_checksum == 1U);
    CHECK(hdr.has_window_descriptor == 0U);
    CHECK(hdr.has_content_size == 1U);
    CHECK(hdr.fcs_field_size == 1U);
    CHECK(hdr.content_size == 42ULL);
    CHECK(hdr.window_size == 42ULL);
    CHECK(hdr.dict_id_size == 0U);
    CHECK(hdr.header_size == 6U);

    /* 2. 2-byte FCS (+256 offset boundary: 256 and 65791), 1-byte Dict_ID */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 1U;
    opts.content_size     = 256ULL;
    opts.window_size      = 1048576ULL;
    opts.dict_id          = 0xABU;
    CHECK(kira_zstd_build_header(&opts, buf, sizeof(buf), &len) == KIRA_ZSTD_OK);
    CHECK(len == 9U); /* 4 magic + 1 fhd + 1 wd + 1 did + 2 fcs */
    /* Raw 2-byte FCS on wire must be 0x0000 for content_size == 256 */
    CHECK(buf[7] == 0x00U && buf[8] == 0x00U);
    CHECK(kira_zstd_parse_header(buf, len, &hdr) == KIRA_ZSTD_OK);
    CHECK(hdr.fcs_flag == 1U);
    CHECK(hdr.fcs_field_size == 2U);
    CHECK(hdr.content_size == 256ULL);
    CHECK(hdr.dict_id_size == 1U);
    CHECK(hdr.dict_id == 0xABU);
    CHECK(hdr.window_size == 1048576ULL);

    /* Upper boundary of 2-byte FCS: 65535 + 256 = 65791 */
    opts.content_size = 65791ULL;
    opts.dict_id      = 0xBEEFU;
    CHECK(kira_zstd_build_header(&opts, buf, sizeof(buf), &len) == KIRA_ZSTD_OK);
    CHECK(len == 10U); /* 4 magic + 1 fhd + 1 wd + 2 did + 2 fcs */
    CHECK(buf[8] == 0xFFU && buf[9] == 0xFFU);
    CHECK(kira_zstd_parse_header(buf, len, &hdr) == KIRA_ZSTD_OK);
    CHECK(hdr.fcs_flag == 1U);
    CHECK(hdr.content_size == 65791ULL);
    CHECK(hdr.dict_id_size == 2U);
    CHECK(hdr.dict_id == 0xBEEFU);

    /* 3. 4-byte FCS (including small value < 256 when single_segment == 0), 4-byte Dict_ID */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 1U;
    opts.content_size     = 100ULL; /* Cannot use 1-byte or 2-byte when single_segment == 0 */
    opts.window_size      = 65536ULL;
    opts.dict_id          = 0x12345678U;
    CHECK(kira_zstd_build_header(&opts, buf, sizeof(buf), &len) == KIRA_ZSTD_OK);
    CHECK(len == 14U); /* 4 magic + 1 fhd + 1 wd + 4 did + 4 fcs */
    CHECK(kira_zstd_parse_header(buf, len, &hdr) == KIRA_ZSTD_OK);
    CHECK(hdr.fcs_flag == 2U);
    CHECK(hdr.fcs_field_size == 4U);
    CHECK(hdr.content_size == 100ULL);
    CHECK(hdr.dict_id_size == 4U);
    CHECK(hdr.dict_id == 0x12345678U);

    /* 4. 8-byte FCS (> 4 GiB OTA image), explicit Window_Descriptor, max 18-byte header */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment           = 0U;
    opts.content_checksum         = 1U;
    opts.has_content_size         = 1U;
    opts.content_size             = 0x0000000512345678ULL; /* ~21.78 GiB */
    opts.use_explicit_window_desc = 1U;
    opts.window_descriptor        = 0x78U; /* exp=15, mant=0 => 32 MiB */
    opts.dict_id_size             = 4U;
    opts.dict_id                  = 0xCAFEBABEU;
    CHECK(kira_zstd_build_header(&opts, buf, sizeof(buf), &len) == KIRA_ZSTD_OK);
    CHECK(len == KIRA_ZSTD_MAX_HEADER_SIZE); /* 18 bytes */
    CHECK(kira_zstd_parse_header(buf, len, &hdr) == KIRA_ZSTD_OK);
    CHECK(hdr.fcs_flag == 3U);
    CHECK(hdr.fcs_field_size == 8U);
    CHECK(hdr.content_size == 0x0000000512345678ULL);
    CHECK(hdr.window_exponent == 15U);
    CHECK(hdr.window_mantissa == 0U);
    CHECK(hdr.window_size == (32ULL * 1024ULL * 1024ULL));
    CHECK(hdr.dict_id == 0xCAFEBABEU);
    CHECK(hdr.content_checksum == 1U);

    /* 5. Streaming frame with unknown content size (single_segment=0, has_content_size=0) */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 0U;
    opts.window_size      = 262144ULL;
    CHECK(kira_zstd_build_header(&opts, buf, sizeof(buf), &len) == KIRA_ZSTD_OK);
    CHECK(len == 6U); /* 4 magic + 1 fhd + 1 wd */
    CHECK(kira_zstd_parse_header(buf, len, &hdr) == KIRA_ZSTD_OK);
    CHECK(hdr.fcs_flag == 0U);
    CHECK(hdr.has_content_size == 0U);
    CHECK(hdr.fcs_field_size == 0U);
    CHECK(hdr.content_size == 0ULL);
    CHECK(hdr.window_size == 262144ULL);
}

static void test_concatenated_ota_stream(void) {
    uint8_t stream[4096];
    size_t pos = 0U;
    size_t written = 0U;
    kira_zstd_build_opts_t opts;
    kira_zstd_stream_summary_t summary;
    kira_zstd_frame_info_t frames[8];

    const char *meta_manifest = "KIRAOS_OTA_V2.3.0;ARCH=X86_64;SIGNED=ED25519";
    const char *meta_seektbl  = "SEEKTBL_V1";
    const uint8_t part1[]     = "KiraOS kernel image segment alpha";
    uint8_t part2[500];
    memset(part2, 0x5A, sizeof(part2));

    /* Frame 0: Skippable metadata frame (variant 0x0) */
    CHECK(kira_zstd_build_skippable_frame(0x0U, (const uint8_t *)meta_manifest,
                                          (uint32_t)strlen(meta_manifest),
                                          stream + pos, sizeof(stream) - pos,
                                          &written) == KIRA_ZSTD_OK);
    pos += written;

    /* Frame 1: Standard Zstd frame (single-segment, 1-byte FCS, checksum=1, raw block) */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 1U;
    opts.content_checksum = 1U;
    opts.checksum_value   = 0xA1B2C3D4U;
    CHECK(kira_zstd_build_raw_frame(&opts, part1, sizeof(part1) - 1U,
                                    stream + pos, sizeof(stream) - pos,
                                    &written) == KIRA_ZSTD_OK);
    pos += written;

    /* Frame 2: Standard Zstd frame (2-byte FCS +256, 1-byte dict ID, 4 MiB window) */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 1U;
    opts.content_size     = sizeof(part2); /* 500 bytes -> 2-byte FCS */
    opts.window_size      = 4ULL * 1024ULL * 1024ULL;
    opts.dict_id          = 77U;
    CHECK(kira_zstd_build_raw_frame(&opts, part2, sizeof(part2),
                                    stream + pos, sizeof(stream) - pos,
                                    &written) == KIRA_ZSTD_OK);
    pos += written;

    /* Frame 3: Standard Zstd RLE frame (200,000 zero bytes -> splits into 2 RLE blocks!) */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 1U;
    opts.content_size     = 200000ULL;
    opts.window_size      = 8ULL * 1024ULL * 1024ULL;
    opts.content_checksum = 1U;
    opts.checksum_value   = 0xDEADBEEFU;
    CHECK(kira_zstd_build_rle_frame(&opts, 0x00U, 200000U,
                                    stream + pos, sizeof(stream) - pos,
                                    &written) == KIRA_ZSTD_OK);
    pos += written;

    /* Frame 4: Trailing skippable seek-table frame (variant 0xE, zstd seekable convention) */
    CHECK(kira_zstd_build_skippable_frame(0xEU, (const uint8_t *)meta_seektbl,
                                          (uint32_t)strlen(meta_seektbl),
                                          stream + pos, sizeof(stream) - pos,
                                          &written) == KIRA_ZSTD_OK);
    pos += written;

    /* Scan entire concatenated stream */
    CHECK(kira_zstd_scan_stream(stream, pos, &summary, frames, 8U) == KIRA_ZSTD_OK);
    CHECK(summary.total_frames == 5U);
    CHECK(summary.zstd_frames == 3U);
    CHECK(summary.skippable_frames == 2U);
    CHECK(summary.total_blocks == 4U); /* 1 + 1 + 2 */
    CHECK(summary.checksummed_frames == 2U);
    CHECK(summary.dict_frames == 1U);
    CHECK(summary.total_compressed_bytes == pos);
    CHECK(summary.total_skippable_payload_bytes ==
          (uint64_t)(strlen(meta_manifest) + strlen(meta_seektbl)));
    CHECK(summary.all_content_sizes_known == 1U);
    CHECK(summary.total_content_size ==
          (uint64_t)(sizeof(part1) - 1U) + (uint64_t)sizeof(part2) + 200000ULL);
    CHECK(summary.max_window_size == 8ULL * 1024ULL * 1024ULL);

    /* Verify per-frame metadata records */
    CHECK(frames[0].kind == KIRA_ZSTD_FRAME_SKIPPABLE);
    CHECK(frames[0].offset == 0U);
    CHECK(frames[0].skippable.variant == 0x0U);
    CHECK(frames[1].kind == KIRA_ZSTD_FRAME_STANDARD);
    CHECK(frames[1].header.content_size == sizeof(part1) - 1U);
    CHECK(frames[2].kind == KIRA_ZSTD_FRAME_STANDARD);
    CHECK(frames[2].header.fcs_flag == 1U);
    CHECK(frames[2].header.content_size == 500ULL);
    CHECK(frames[2].header.dict_id == 77U);
    CHECK(frames[3].kind == KIRA_ZSTD_FRAME_STANDARD);
    CHECK(frames[3].block_count == 2U);
    CHECK(frames[3].header.content_size == 200000ULL);
    CHECK(frames[4].kind == KIRA_ZSTD_FRAME_SKIPPABLE);
    CHECK(frames[4].skippable.variant == 0xEU);

    /* Append a streaming frame with unknown FCS and verify all_content_sizes_known flips to 0 */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 0U;
    opts.window_size      = 131072ULL;
    CHECK(kira_zstd_build_raw_frame(&opts, NULL, 0U,
                                    stream + pos, sizeof(stream) - pos,
                                    &written) == KIRA_ZSTD_OK);
    pos += written;

    CHECK(kira_zstd_scan_stream(stream, pos, &summary, NULL, 0U) == KIRA_ZSTD_OK);
    CHECK(summary.total_frames == 6U);
    CHECK(summary.zstd_frames == 4U);
    CHECK(summary.all_content_sizes_known == 0U);
}

static void test_error_handling(void) {
    kira_zstd_header_t hdr;
    kira_zstd_skippable_t skip;
    kira_zstd_block_header_t bh;
    kira_zstd_frame_info_t info;
    kira_zstd_stream_summary_t summary;

    /* NULL / invalid arguments */
    CHECK(kira_zstd_parse_header(NULL, 10U, &hdr) == KIRA_ZSTD_ERR_ARGS);
    CHECK(kira_zstd_parse_skippable(NULL, 10U, &skip) == KIRA_ZSTD_ERR_ARGS);
    CHECK(kira_zstd_parse_block_header(NULL, 3U, &bh) == KIRA_ZSTD_ERR_ARGS);
    CHECK(kira_zstd_scan_stream(NULL, 4U, &summary, NULL, 0U) == KIRA_ZSTD_ERR_ARGS);

    /* Empty stream is valid (0 frames) */
    CHECK(kira_zstd_scan_stream(NULL, 0U, &summary, NULL, 0U) == KIRA_ZSTD_OK);
    CHECK(summary.total_frames == 0U);
    CHECK(summary.all_content_sizes_known == 1U);

    /* Bad magic */
    const uint8_t bad_magic[8] = { 0x04U, 0x22U, 0x4DU, 0x18U, 0x00U, 0x00U, 0x00U, 0x00U };
    CHECK(kira_zstd_parse_header(bad_magic, sizeof(bad_magic), &hdr) == KIRA_ZSTD_ERR_BAD_MAGIC);
    CHECK(kira_zstd_scan_frame(bad_magic, sizeof(bad_magic), &info) == KIRA_ZSTD_ERR_BAD_MAGIC);

    /* Reserved bit (bit 3) set in Frame_Header_Descriptor */
    const uint8_t reserved_fhd[8] = { 0x28U, 0xB5U, 0x2FU, 0xFDU, 0x08U, 0x00U, 0x00U, 0x00U };
    CHECK(kira_zstd_parse_header(reserved_fhd, sizeof(reserved_fhd), &hdr) == KIRA_ZSTD_ERR_RESERVED);

    /* Truncated header */
    const uint8_t trunc_hdr[5] = { 0x28U, 0xB5U, 0x2FU, 0xFDU, 0x00U };
    CHECK(kira_zstd_parse_header(trunc_hdr, sizeof(trunc_hdr), &hdr) == KIRA_ZSTD_ERR_TRUNCATED);

    /* Reserved block type (block_type == 3) */
    const uint8_t bad_blk[3] = { 0x07U, 0x00U, 0x00U }; /* last=1, type=3 (reserved), size=0 */
    CHECK(kira_zstd_parse_block_header(bad_blk, sizeof(bad_blk), &bh) == KIRA_ZSTD_ERR_CORRUPT_BLK);

    /* Oversized block (> 128 KiB) */
    const uint32_t over_raw = 1U | ((uint32_t)KIRA_ZSTD_BLOCK_RAW << 1) | ((131073U) << 3);
    const uint8_t over_blk[3] = {
        (uint8_t)(over_raw & 0xFFU),
        (uint8_t)((over_raw >> 8) & 0xFFU),
        (uint8_t)((over_raw >> 16) & 0xFFU)
    };
    CHECK(kira_zstd_parse_block_header(over_blk, sizeof(over_blk), &bh) == KIRA_ZSTD_ERR_CORRUPT_BLK);

    /* Truncated skippable payload */
    const uint8_t trunc_skip[10] = {
        0x50U, 0x2AU, 0x4DU, 0x18U, /* magic 0x184D2A50 */
        0x10U, 0x00U, 0x00U, 0x00U, /* payload_size = 16 */
        0xAAU, 0xBBU                /* only 2 bytes present */
    };
    CHECK(kira_zstd_scan_frame(trunc_skip, sizeof(trunc_skip), &info) == KIRA_ZSTD_ERR_TRUNCATED);

    /* Error strings non-empty */
    CHECK(strlen(kira_zstd_strerror(KIRA_ZSTD_OK)) > 0U);
    CHECK(strlen(kira_zstd_strerror(KIRA_ZSTD_ERR_RESERVED)) > 0U);
    CHECK(strlen(kira_zstd_strerror(KIRA_ZSTD_ERR_WINDOW_LIMIT)) > 0U);
    CHECK(strlen(kira_zstd_strerror(KIRA_ZSTD_ERR_BLOCK_LIMIT)) > 0U);
    CHECK(strlen(kira_zstd_strerror(KIRA_ZSTD_ERR_RLE_BOMB)) > 0U);
    CHECK(strcmp(kira_zstd_strerror(KIRA_ZSTD_ERR_RLE_BOMB),
                 kira_zstd_strerror(-999)) != 0);
    CHECK(strlen(kira_zstd_strerror(-999)) > 0U);
}

static void test_bounded_stream_bomb_hardening(void) {
    uint8_t buf[8192];
    size_t written = 0U;
    kira_zstd_build_opts_t opts;
    kira_zstd_scan_limits_t limits;
    kira_zstd_stream_summary_t summary;

    /* 1. Window size > 128 MiB rejected by default AND even if caller requests > 128 MiB */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 1U;
    opts.content_size     = 16ULL;
    opts.window_size      = 256ULL * 1024ULL * 1024ULL; /* 256 MiB */
    CHECK(kira_zstd_build_raw_frame(&opts, (const uint8_t *)"0123456789ABCDEF", 16U,
                                    buf, sizeof(buf), &written) == KIRA_ZSTD_OK);
    CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, &summary, NULL, 0U) ==
          KIRA_ZSTD_ERR_WINDOW_LIMIT);

    memset(&limits, 0, sizeof(limits));
    limits.max_window_size = 512ULL * 1024ULL * 1024ULL; /* Caller tries to raise past 128 MiB */
    CHECK(kira_zstd_scan_stream_bounded(buf, written, &limits, &summary, NULL, 0U) ==
          KIRA_ZSTD_ERR_WINDOW_LIMIT);

    /* 2. Exact 128 MiB window accepted by default, rejected when caller sets 64 MiB cap */
    opts.window_size = KIRA_ZSTD_DEFAULT_MAX_WINDOW_SIZE; /* 128 MiB */
    CHECK(kira_zstd_build_raw_frame(&opts, (const uint8_t *)"0123456789ABCDEF", 16U,
                                    buf, sizeof(buf), &written) == KIRA_ZSTD_OK);
    CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, &summary, NULL, 0U) ==
          KIRA_ZSTD_OK);
    CHECK(summary.max_window_size == KIRA_ZSTD_DEFAULT_MAX_WINDOW_SIZE);

    memset(&limits, 0, sizeof(limits));
    limits.max_window_size = 64ULL * 1024ULL * 1024ULL;
    CHECK(kira_zstd_scan_stream_bounded(buf, written, &limits, &summary, NULL, 0U) ==
          KIRA_ZSTD_ERR_WINDOW_LIMIT);

    /* 3. Single-segment frame claiming > 128 MiB content_size (window_size == FCS) */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment = 1U;
    opts.content_size   = 200ULL * 1024ULL * 1024ULL;
    CHECK(kira_zstd_build_header(&opts, buf, sizeof(buf), &written) == KIRA_ZSTD_OK);
    /* Append a minimal last raw block of 0 bytes */
    buf[written++] = 0x01U;
    buf[written++] = 0x00U;
    buf[written++] = 0x00U;
    CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, &summary, NULL, 0U) ==
          KIRA_ZSTD_ERR_WINDOW_LIMIT);

    /* 4. Block size > min(window_size, 128 KiB) rejected with KIRA_ZSTD_ERR_BLOCK_LIMIT */
    {
        uint8_t payload[2048];
        memset(payload, 0x41, sizeof(payload));

        memset(&opts, 0, sizeof(opts));
        opts.single_segment           = 0U;
        opts.has_content_size         = 0U;
        opts.use_explicit_window_desc = 1U;
        opts.window_descriptor        = 0x00U; /* window_size = 1024 */
        CHECK(kira_zstd_build_raw_frame(&opts, payload, sizeof(payload),
                                        buf, sizeof(buf), &written) == KIRA_ZSTD_OK);
        /* Unbounded scanner accepts (2048 <= 128 KiB), bounded rejects (2048 > window 1024) */
        CHECK(kira_zstd_scan_stream(buf, written, &summary, NULL, 0U) == KIRA_ZSTD_OK);
        CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, &summary, NULL, 0U) ==
              KIRA_ZSTD_ERR_BLOCK_LIMIT);

        /* Exact window_size (1024) block is accepted */
        CHECK(kira_zstd_build_raw_frame(&opts, payload, 1024U,
                                        buf, sizeof(buf), &written) == KIRA_ZSTD_OK);
        CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, &summary, NULL, 0U) ==
              KIRA_ZSTD_OK);
    }

    /* 5. Single-segment frame with window_size=64 and RLE block_size=128 rejected */
    {
        memset(&opts, 0, sizeof(opts));
        opts.single_segment = 1U;
        opts.content_size   = 64ULL;
        CHECK(kira_zstd_build_rle_frame(&opts, 0x00U, 128U,
                                        buf, sizeof(buf), &written) == KIRA_ZSTD_OK);
        CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, &summary, NULL, 0U) ==
              KIRA_ZSTD_ERR_BLOCK_LIMIT);

        /* Empty single-segment frame (window_size=0) with 0-byte raw block accepted */
        opts.content_size = 0ULL;
        CHECK(kira_zstd_build_raw_frame(&opts, NULL, 0U,
                                        buf, sizeof(buf), &written) == KIRA_ZSTD_OK);
        CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, &summary, NULL, 0U) ==
              KIRA_ZSTD_OK);
    }

    /* 6. RLE block bomb (512 KiB zeros in ~22 bytes wire, ratio > 20,000:1) rejected */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 1U;
    opts.content_size     = 524288ULL;
    opts.window_size      = 1024ULL * 1024ULL;
    CHECK(kira_zstd_build_rle_frame(&opts, 0x00U, 524288U,
                                    buf, sizeof(buf), &written) == KIRA_ZSTD_OK);
    CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, &summary, NULL, 0U) ==
          KIRA_ZSTD_ERR_RLE_BOMB);

    /* 7. Skippable-frame-padded RLE bomb still caught against non-skippable Zstd wire bytes */
    {
        uint8_t pad[2048];
        memset(pad, 0xEE, sizeof(pad));
        size_t pos = 0U;
        CHECK(kira_zstd_build_skippable_frame(0x1U, pad, (uint32_t)sizeof(pad),
                                              buf + pos, sizeof(buf) - pos,
                                              &written) == KIRA_ZSTD_OK);
        pos += written;

        memset(&opts, 0, sizeof(opts));
        opts.single_segment   = 0U;
        opts.has_content_size = 1U;
        opts.content_size     = 262144ULL; /* 256 KiB in ~18 bytes Zstd wire -> >14,000:1 */
        opts.window_size      = 1024ULL * 1024ULL;
        CHECK(kira_zstd_build_rle_frame(&opts, 0x00U, 262144U,
                                        buf + pos, sizeof(buf) - pos,
                                        &written) == KIRA_ZSTD_OK);
        pos += written;

        CHECK(kira_zstd_scan_stream_bounded(buf, pos, NULL, &summary, NULL, 0U) ==
              KIRA_ZSTD_ERR_RLE_BOMB);
    }

    /* 8. Configurable max_rle_ratio and max_rle_bytes on small RLE frame (1024 bytes) */
    memset(&opts, 0, sizeof(opts));
    opts.single_segment   = 0U;
    opts.has_content_size = 1U;
    opts.content_size     = 1024ULL;
    opts.window_size      = 131072ULL;
    CHECK(kira_zstd_build_rle_frame(&opts, 0x5AU, 1024U,
                                    buf, sizeof(buf), &written) == KIRA_ZSTD_OK);

    memset(&limits, 0, sizeof(limits));
    limits.max_rle_ratio = 200U;
    CHECK(kira_zstd_scan_stream_bounded(buf, written, &limits, &summary, NULL, 0U) ==
          KIRA_ZSTD_OK);

    limits.max_rle_ratio = 50U;
    CHECK(kira_zstd_scan_stream_bounded(buf, written, &limits, &summary, NULL, 0U) ==
          KIRA_ZSTD_ERR_RLE_BOMB);

    memset(&limits, 0, sizeof(limits));
    limits.max_rle_ratio = 1024U;
    limits.max_rle_bytes = 512ULL;
    CHECK(kira_zstd_scan_stream_bounded(buf, written, &limits, &summary, NULL, 0U) ==
          KIRA_ZSTD_ERR_RLE_BOMB);

    limits.max_rle_bytes = 1024ULL;
    CHECK(kira_zstd_scan_stream_bounded(buf, written, &limits, &summary, NULL, 0U) ==
          KIRA_ZSTD_OK);

    /* 9. Empty stream and NULL args on bounded scanner */
    CHECK(kira_zstd_scan_stream_bounded(NULL, 0U, NULL, &summary, NULL, 0U) == KIRA_ZSTD_OK);
    CHECK(kira_zstd_scan_stream_bounded(NULL, 4U, NULL, &summary, NULL, 0U) == KIRA_ZSTD_ERR_ARGS);
    CHECK(kira_zstd_scan_stream_bounded(buf, written, NULL, NULL, NULL, 0U) == KIRA_ZSTD_ERR_ARGS);
}

int main(void) {
    test_magic_helpers();
    test_window_descriptor_rfc8878();
    test_fcs_and_dict_id_variants();
    test_concatenated_ota_stream();
    test_error_handling();
    test_bounded_stream_bomb_hardening();

    printf("PASS: test_zstd_hdr (%d checks, RFC 8878 header/window/FCS/dict/skippable/stream/bomb OK)\n",
           g_checks_passed);
    return 0;
}
