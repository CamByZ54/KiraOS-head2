#include "kira_flac_hdr.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_magic_and_block_hdr(void) {
    const uint8_t good_magic[4] = { 'f', 'L', 'a', 'C' };
    const uint8_t bad_magic[4]  = { 'O', 'g', 'g', 'S' };
    assert(kira_flac_check_magic(good_magic, sizeof(good_magic)));
    assert(!kira_flac_check_magic(bad_magic, sizeof(bad_magic)));
    assert(!kira_flac_check_magic(good_magic, 3u));
    assert(!kira_flac_check_magic(NULL, 4u));

    /* Encode & decode 4-byte block header: last=true, type=VORBIS_COMMENT(4), len=0x123456 */
    kira_flac_block_hdr_t in_hdr = {
        .last_block = true,
        .block_type = KIRA_FLAC_BLOCK_VORBIS_COMMENT,
        .length     = 0x123456u
    };
    uint8_t raw[KIRA_FLAC_BLOCK_HDR_SIZE];
    assert(kira_flac_encode_block_hdr(&in_hdr, raw) == KIRA_FLAC_OK);
    assert(raw[0] == 0x84u);
    assert(raw[1] == 0x12u);
    assert(raw[2] == 0x34u);
    assert(raw[3] == 0x56u);

    kira_flac_block_hdr_t out_hdr;
    assert(kira_flac_parse_block_hdr(raw, sizeof(raw), &out_hdr) == KIRA_FLAC_OK);
    assert(out_hdr.last_block == true);
    assert(out_hdr.block_type == KIRA_FLAC_BLOCK_VORBIS_COMMENT);
    assert(out_hdr.length == 0x123456u);

    /* Invalid block type 127 (0x7F / 0xFF) must be rejected */
    const uint8_t bad_type[4] = { 0xFFu, 0x00u, 0x00u, 0x10u };
    assert(kira_flac_parse_block_hdr(bad_type, sizeof(bad_type), &out_hdr) ==
           KIRA_FLAC_ERR_BAD_BLOCK_TYPE);
    in_hdr.block_type = KIRA_FLAC_BLOCK_INVALID;
    assert(kira_flac_encode_block_hdr(&in_hdr, raw) == KIRA_FLAC_ERR_BAD_BLOCK_TYPE);
    in_hdr.block_type = KIRA_FLAC_BLOCK_PADDING;
    in_hdr.length = 0x01000000u;
    assert(kira_flac_encode_block_hdr(&in_hdr, raw) == KIRA_FLAC_ERR_TOO_LARGE);
}

static void test_streaminfo_bitpacking_and_duration(void) {
    /* Hand-crafted 34-byte STREAMINFO:
     *   min_blocksize = 4096 (0x1000)
     *   max_blocksize = 4096 (0x1000)
     *   min_framesize = 1234 (0x0004D2)
     *   max_framesize = 16384 (0x004000)
     *   sample_rate   = 96000 (0x17700, 20-bit)
     *   channels      = 6 (stored as 5 = 0b101, 3-bit)
     *   bits_per_samp = 24 (stored as 23 = 0b10111, 5-bit)
     *   total_samples = 0x0000000512345678ULL (36-bit -> > 32-bit!)
     */
    const uint64_t total_samples = 0x0512345678ULL; /* 21,780,158,072 samples */
    kira_flac_streaminfo_t src;
    memset(&src, 0, sizeof(src));
    src.min_blocksize   = 4096u;
    src.max_blocksize   = 4096u;
    src.min_framesize   = 1234u;
    src.max_framesize   = 16384u;
    src.sample_rate     = 96000u;
    src.channels        = 6u;
    src.bits_per_sample = 24u;
    src.total_samples   = total_samples;
    for (size_t i = 0; i < KIRA_FLAC_MD5_SIZE; ++i) {
        src.md5[i] = (uint8_t)(0xA0u + i);
    }

    uint8_t raw[KIRA_FLAC_STREAMINFO_SIZE];
    assert(kira_flac_encode_streaminfo(&src, raw) == KIRA_FLAC_OK);

    /* Verify exact wire byte layout of bytes 10..17:
     * sample_rate = 0x17700 -> [19:12]=0x17, [11:4]=0x70, [3:0]=0x0
     * channels-1 = 5 (101b), bps-1 = 23 (10111b)
     * byte 12 = (0x0 << 4) | (5 << 1) | (23 >> 4) = 0x0B
     * byte 13 = ((23 & 0xF) << 4) | ((total_samples >> 32) & 0xF) = 0x75
     * bytes 14..17 = 0x12, 0x34, 0x56, 0x78
     */
    assert(raw[0] == 0x10u && raw[1] == 0x00u);
    assert(raw[2] == 0x10u && raw[3] == 0x00u);
    assert(raw[4] == 0x00u && raw[5] == 0x04u && raw[6] == 0xD2u);
    assert(raw[7] == 0x00u && raw[8] == 0x40u && raw[9] == 0x00u);
    assert(raw[10] == 0x17u);
    assert(raw[11] == 0x70u);
    assert(raw[12] == 0x0Bu);
    assert(raw[13] == 0x75u);
    assert(raw[14] == 0x12u && raw[15] == 0x34u && raw[16] == 0x56u && raw[17] == 0x78u);

    kira_flac_streaminfo_t dst;
    assert(kira_flac_decode_streaminfo(raw, sizeof(raw), &dst) == KIRA_FLAC_OK);
    assert(dst.min_blocksize == 4096u);
    assert(dst.max_blocksize == 4096u);
    assert(dst.min_framesize == 1234u);
    assert(dst.max_framesize == 16384u);
    assert(dst.sample_rate == 96000u);
    assert(dst.channels == 6u);
    assert(dst.bits_per_sample == 24u);
    assert(dst.total_samples == total_samples);
    assert(memcmp(dst.md5, src.md5, KIRA_FLAC_MD5_SIZE) == 0);

    uint64_t expected_ms = (total_samples * 1000ULL) / 96000ULL;
    assert(dst.duration_ms == expected_ms);

    /* Exact CD-quality check: 44.1 kHz, 3 min 30.5 sec = 210,500 ms */
    uint64_t cd_samples = 44100ULL * 210ULL + 22050ULL;
    assert(kira_flac_compute_duration_ms(cd_samples, 44100u) == 210500ULL);
    assert(kira_flac_compute_duration_ms(0ULL, 44100u) == 0ULL);

    /* Reject malformed lengths or out-of-range fields */
    assert(kira_flac_decode_streaminfo(raw, 33u, &dst) == KIRA_FLAC_ERR_BAD_STREAMINFO);
    kira_flac_streaminfo_t bad = src;
    bad.channels = 9u;
    assert(kira_flac_encode_streaminfo(&bad, raw) == KIRA_FLAC_ERR_BAD_STREAMINFO);
    bad = src;
    bad.bits_per_sample = 3u;
    assert(kira_flac_encode_streaminfo(&bad, raw) == KIRA_FLAC_ERR_BAD_STREAMINFO);
    bad = src;
    bad.total_samples = 1ULL << 36;
    assert(kira_flac_encode_streaminfo(&bad, raw) == KIRA_FLAC_ERR_BAD_STREAMINFO);
}

static void test_vorbis_comment_codec(void) {
    const kira_flac_tag_kv_t tags[] = {
        { "title",  "Neon Horizon (Lossless Master)" },
        { "ArTiSt", "KiraOS Sound Lab" },
        { "ALBUM",  "KiraOS v2.8.0 Reference" },
        { "TRACKNUMBER", "07" },
        { "DATE", "2026" }
    };

    uint8_t vc_buf[512];
    size_t vc_len = 0u;
    const char *vendor = "reference libFLAC 1.4.3 KiraOS";
    assert(kira_flac_encode_vorbis_comment(
               vendor, tags, sizeof(tags) / sizeof(tags[0]),
               vc_buf, sizeof(vc_buf), &vc_len) == KIRA_FLAC_OK);

    /* Verify little-endian vendor_length at byte 0..3 */
    uint32_t expected_vlen = (uint32_t)strlen(vendor);
    uint32_t wire_vlen = (uint32_t)vc_buf[0] | ((uint32_t)vc_buf[1] << 8) |
                         ((uint32_t)vc_buf[2] << 16) | ((uint32_t)vc_buf[3] << 24);
    assert(wire_vlen == expected_vlen);

    kira_flac_vorbis_comment_t vc;
    assert(kira_flac_decode_vorbis_comment(vc_buf, vc_len, &vc) == KIRA_FLAC_OK);
    assert(strcmp(vc.vendor, vendor) == 0);
    assert(vc.vendor_len == expected_vlen);
    assert(vc.comment_count == 5u);
    assert(vc.has_title && strcmp(vc.title, "Neon Horizon (Lossless Master)") == 0);
    assert(vc.has_artist && strcmp(vc.artist, "KiraOS Sound Lab") == 0);
    assert(vc.has_album && strcmp(vc.album, "KiraOS v2.8.0 Reference") == 0);

    /* Case-insensitive arbitrary tag lookup */
    char val[64];
    size_t val_len = 0u;
    assert(kira_flac_vorbis_find_tag(vc_buf, vc_len, "tracknumber",
                                     val, sizeof(val), &val_len) == KIRA_FLAC_OK);
    assert(strcmp(val, "07") == 0 && val_len == 2u);
    assert(kira_flac_vorbis_find_tag(vc_buf, vc_len, "GENRE",
                                     val, sizeof(val), &val_len) == KIRA_FLAC_ERR_NOT_FOUND);

    /* Truncated VORBIS_COMMENT must fail cleanly */
    assert(kira_flac_decode_vorbis_comment(vc_buf, vc_len - 1u, &vc) == KIRA_FLAC_ERR_TRUNCATED);

    /* Missing '=' in comment entry must fail with BAD_VORBIS_COMMENT */
    const uint8_t bad_vc[] = {
        0x03, 0x00, 0x00, 0x00, 'f', 'o', 'o',
        0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00, 'N', 'O', '_', 'E', 'Q'
    };
    assert(kira_flac_decode_vorbis_comment(bad_vc, sizeof(bad_vc), &vc) ==
           KIRA_FLAC_ERR_BAD_VORBIS_COMMENT);
}

static void test_full_stream_build_walk_and_inspect(void) {
    kira_flac_streaminfo_t info;
    memset(&info, 0, sizeof(info));
    info.min_blocksize   = 4096u;
    info.max_blocksize   = 4096u;
    info.min_framesize   = 512u;
    info.max_framesize   = 8192u;
    info.sample_rate     = 48000u;
    info.channels        = 2u;
    info.bits_per_sample = 16u;
    info.total_samples   = 48000ULL * 125ULL + 24000ULL; /* 125,500 ms */
    const uint8_t md5[KIRA_FLAC_MD5_SIZE] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    memcpy(info.md5, md5, KIRA_FLAC_MD5_SIZE);

    const kira_flac_tag_kv_t tags[] = {
        { "TITLE",  "Pulse of Kira" },
        { "ARTIST", "Kira Audio Engine" },
        { "ALBUM",  "Lossless Telemetry" }
    };

    uint8_t stream[1024];
    size_t hdr_len = 0u;
    assert(kira_flac_build_header(&info, "KiraOS-FLAC-2.8.0",
                                  tags, 3u, 64u,
                                  stream, sizeof(stream) - 4u, &hdr_len) == KIRA_FLAC_OK);

    /* Append a mock FLAC frame sync header (0xFF 0xF8) right after metadata */
    stream[hdr_len + 0u] = 0xFFu;
    stream[hdr_len + 1u] = 0xF8u;
    stream[hdr_len + 2u] = 0x69u;
    stream[hdr_len + 3u] = 0x18u;
    size_t total_len = hdr_len + 4u;

    /* Walk blocks explicitly */
    kira_flac_walker_t walker;
    assert(kira_flac_walker_init(&walker, stream, total_len) == KIRA_FLAC_OK);

    kira_flac_block_t blk;
    assert(kira_flac_walker_next(&walker, &blk) == KIRA_FLAC_OK);
    assert(blk.hdr.block_type == KIRA_FLAC_BLOCK_STREAMINFO);
    assert(!blk.hdr.last_block);
    assert(blk.hdr.length == KIRA_FLAC_STREAMINFO_SIZE);

    assert(kira_flac_walker_next(&walker, &blk) == KIRA_FLAC_OK);
    assert(blk.hdr.block_type == KIRA_FLAC_BLOCK_VORBIS_COMMENT);
    assert(!blk.hdr.last_block);

    assert(kira_flac_walker_next(&walker, &blk) == KIRA_FLAC_OK);
    assert(blk.hdr.block_type == KIRA_FLAC_BLOCK_PADDING);
    assert(blk.hdr.last_block);
    assert(blk.hdr.length == 64u);

    assert(kira_flac_walker_next(&walker, &blk) == KIRA_FLAC_ERR_NOT_FOUND);
    assert(walker.pos == hdr_len);

    /* High-level stream inspection */
    kira_flac_metadata_t meta;
    assert(kira_flac_inspect_stream(stream, total_len, &meta) == KIRA_FLAC_OK);
    assert(meta.has_streaminfo);
    assert(meta.has_vorbis_comment);
    assert(meta.block_count == 3u);
    assert(meta.audio_frames_offset == hdr_len);
    assert(meta.streaminfo.sample_rate == 48000u);
    assert(meta.streaminfo.channels == 2u);
    assert(meta.streaminfo.bits_per_sample == 16u);
    assert(meta.streaminfo.duration_ms == 125500ULL);
    assert(memcmp(meta.streaminfo.md5, md5, KIRA_FLAC_MD5_SIZE) == 0);
    assert(strcmp(meta.vorbis_comment.vendor, "KiraOS-FLAC-2.8.0") == 0);
    assert(strcmp(meta.vorbis_comment.title, "Pulse of Kira") == 0);
    assert(strcmp(meta.vorbis_comment.artist, "Kira Audio Engine") == 0);
    assert(strcmp(meta.vorbis_comment.album, "Lossless Telemetry") == 0);

    /* Verify diagnostic strings are non-empty */
    assert(strcmp(kira_flac_status_str(KIRA_FLAC_OK), "OK") == 0);
    assert(strcmp(kira_flac_block_type_str(KIRA_FLAC_BLOCK_STREAMINFO), "STREAMINFO") == 0);
    assert(strcmp(kira_flac_block_type_str(KIRA_FLAC_BLOCK_VORBIS_COMMENT), "VORBIS_COMMENT") == 0);

    /* Reject stream whose first block is not STREAMINFO */
    uint8_t no_si[] = { 'f', 'L', 'a', 'C', 0x81u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u };
    assert(kira_flac_inspect_stream(no_si, sizeof(no_si), &meta) == KIRA_FLAC_ERR_NO_STREAMINFO);
}

int main(void) {
    test_magic_and_block_hdr();
    test_streaminfo_bitpacking_and_duration();
    test_vorbis_comment_codec();
    test_full_stream_build_walk_and_inspect();

    printf("PASS: test_flac_hdr (magic/block-walker, 34B STREAMINFO bit-pack+MD5+duration_ms, LE VORBIS_COMMENT TITLE/ARTIST/ALBUM, full-stream round-trip)\n");
    return 0;
}
