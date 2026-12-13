#include "kira_aac_adts.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond) do {                                                \
    if (!(cond)) {                                                      \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
        exit(1);                                                        \
    }                                                                   \
    ++g_checks;                                                         \
} while (0)

static void test_lookup_tables(void) {
    static const uint32_t expected_rates[13] = {
        96000u, 88200u, 64000u, 48000u, 44100u, 32000u,
        24000u, 22050u, 16000u, 12000u, 11025u,  8000u, 7350u
    };
    for (uint8_t i = 0u; i < 13u; ++i) {
        CHECK(kira_adts_sample_rate_from_idx(i) == expected_rates[i]);
        CHECK(kira_adts_idx_from_sample_rate(expected_rates[i]) == (int)i);
    }
    CHECK(kira_adts_sample_rate_from_idx(13u) == 0u);
    CHECK(kira_adts_sample_rate_from_idx(14u) == 0u);
    CHECK(kira_adts_sample_rate_from_idx(15u) == 0u);
    CHECK(kira_adts_idx_from_sample_rate(192000u) == -1);

    CHECK(kira_adts_channels_from_config(0u) == 0u);
    CHECK(kira_adts_channels_from_config(1u) == 1u);
    CHECK(kira_adts_channels_from_config(2u) == 2u);
    CHECK(kira_adts_channels_from_config(3u) == 3u);
    CHECK(kira_adts_channels_from_config(4u) == 4u);
    CHECK(kira_adts_channels_from_config(5u) == 5u);
    CHECK(kira_adts_channels_from_config(6u) == 6u);
    CHECK(kira_adts_channels_from_config(7u) == 8u);
    CHECK(kira_adts_channels_from_config(8u) == 0u);

    CHECK(strcmp(kira_adts_profile_name(KIRA_ADTS_PROFILE_MAIN), "Main") == 0);
    CHECK(strcmp(kira_adts_profile_name(KIRA_ADTS_PROFILE_LC), "LC") == 0);
    CHECK(strcmp(kira_adts_profile_name(KIRA_ADTS_PROFILE_SSR), "SSR") == 0);
    CHECK(strcmp(kira_adts_profile_name(KIRA_ADTS_PROFILE_LTP), "LTP") == 0);
    CHECK(strcmp(kira_adts_profile_name(99u), "Unknown") == 0);

    CHECK(kira_adts_header_size(true) == 7u);
    CHECK(kira_adts_header_size(false) == 9u);
    CHECK(kira_adts_duration_ms(100u, 48000u) == 2133u); /* 102400*1000/48000 */
    CHECK(kira_adts_duration_ms(43u, 44100u) == 998u);   /* 44032*1000/44100  */
    CHECK(kira_adts_duration_ms(10u, 0u) == 0u);
}

static void test_7byte_no_crc_roundtrip(void) {
    /* Known standard ADTS vector:
     * MPEG-4, no CRC (7B), AAC-LC, 44100 Hz (idx 4), stereo (ch 2),
     * frame_length = 16, buffer_fullness = 0x7FF (VBR), num_raw_blocks = 0.
     * Expected wire bytes: FF F1 50 80 02 1F FC */
    kira_adts_header_t in;
    memset(&in, 0, sizeof(in));
    in.mpeg_id            = KIRA_ADTS_MPEG4;
    in.protection_absent  = true;
    in.profile            = KIRA_ADTS_PROFILE_LC;
    in.sampling_freq_idx  = 4u; /* 44100 Hz */
    in.private_bit        = false;
    in.channel_config     = 2u; /* Stereo */
    in.original_copy      = false;
    in.home               = false;
    in.copyright_id_bit   = false;
    in.copyright_id_start = false;
    in.frame_length       = 16u;
    in.buffer_fullness    = KIRA_ADTS_VBR_FULLNESS;
    in.num_raw_blocks     = 0u;

    uint8_t wire[16];
    size_t written = 0u;
    CHECK(kira_adts_build_header(&in, wire, sizeof(wire), &written) == KIRA_ADTS_OK);
    CHECK(written == 7u);

    static const uint8_t expected[7] = {
        0xFFu, 0xF1u, 0x50u, 0x80u, 0x02u, 0x1Fu, 0xFCu
    };
    CHECK(memcmp(wire, expected, 7u) == 0);

    kira_adts_header_t out;
    memset(&out, 0, sizeof(out));
    CHECK(kira_adts_parse_header(wire, 7u, &out) == KIRA_ADTS_OK);
    CHECK(out.mpeg_id == KIRA_ADTS_MPEG4);
    CHECK(out.protection_absent == true);
    CHECK(out.profile == KIRA_ADTS_PROFILE_LC);
    CHECK(out.sampling_freq_idx == 4u);
    CHECK(out.sample_rate == 44100u);
    CHECK(out.channel_config == 2u);
    CHECK(out.channels == 2u);
    CHECK(out.frame_length == 16u);
    CHECK(out.header_size == 7u);
    CHECK(out.payload_size == 9u);
    CHECK(out.buffer_fullness == 0x7FFu);
    CHECK(out.num_raw_blocks == 0u);
    CHECK(out.crc_check == 0u);
}

static void test_9byte_crc_roundtrip_all_flags(void) {
    /* Exercise MPEG-2, CRC present (9B), LTP profile, 96000 Hz, 7.1 (cfg=7),
     * all bit flags set, max 13-bit frame_length = 8191, fullness = 0x5A3,
     * num_raw_blocks = 3, crc_check = 0xBEEF. */
    kira_adts_header_t in;
    memset(&in, 0, sizeof(in));
    in.mpeg_id            = KIRA_ADTS_MPEG2;
    in.protection_absent  = false;
    in.profile            = KIRA_ADTS_PROFILE_LTP;
    in.sampling_freq_idx  = 0u; /* 96000 Hz */
    in.private_bit        = true;
    in.channel_config     = 7u; /* 7.1 => 8 channels */
    in.original_copy      = true;
    in.home               = true;
    in.copyright_id_bit   = true;
    in.copyright_id_start = true;
    in.frame_length       = 8191u;
    in.buffer_fullness    = 0x5A3u;
    in.num_raw_blocks     = 3u;
    in.crc_check          = 0xBEEFu;

    uint8_t wire[16];
    size_t written = 0u;
    CHECK(kira_adts_build_header(&in, wire, sizeof(wire), &written) == KIRA_ADTS_OK);
    CHECK(written == 9u);
    CHECK(wire[0] == 0xFFu);
    CHECK(wire[1] == 0xF8u); /* 1111 1(MPEG-2) 00(layer) 0(CRC present) */
    CHECK(wire[7] == 0xBEu);
    CHECK(wire[8] == 0xEFu);

    /* Truncated 8-byte buffer must fail for 9-byte CRC header */
    kira_adts_header_t out;
    CHECK(kira_adts_parse_header(wire, 8u, &out) == KIRA_ADTS_ERR_TRUNCATED);

    CHECK(kira_adts_parse_header(wire, 9u, &out) == KIRA_ADTS_OK);
    CHECK(out.mpeg_id == KIRA_ADTS_MPEG2);
    CHECK(out.protection_absent == false);
    CHECK(out.profile == KIRA_ADTS_PROFILE_LTP);
    CHECK(out.sampling_freq_idx == 0u);
    CHECK(out.sample_rate == 96000u);
    CHECK(out.private_bit == true);
    CHECK(out.channel_config == 7u);
    CHECK(out.channels == 8u);
    CHECK(out.original_copy == true);
    CHECK(out.home == true);
    CHECK(out.copyright_id_bit == true);
    CHECK(out.copyright_id_start == true);
    CHECK(out.frame_length == 8191u);
    CHECK(out.header_size == 9u);
    CHECK(out.payload_size == 8182u);
    CHECK(out.buffer_fullness == 0x5A3u);
    CHECK(out.num_raw_blocks == 3u);
    CHECK(out.crc_check == 0xBEEFu);
}

static void test_validation_errors(void) {
    kira_adts_header_t hdr;
    uint8_t buf[16];
    size_t written = 0u;

    /* Valid baseline */
    memset(&hdr, 0, sizeof(hdr));
    hdr.mpeg_id           = KIRA_ADTS_MPEG4;
    hdr.protection_absent = true;
    hdr.profile           = KIRA_ADTS_PROFILE_MAIN;
    hdr.sampling_freq_idx = 3u; /* 48000 Hz */
    hdr.channel_config    = 1u;
    hdr.frame_length      = 7u;
    CHECK(kira_adts_build_header(&hdr, buf, sizeof(buf), &written) == KIRA_ADTS_OK);
    CHECK(written == 7u);

    /* Corrupt syncword */
    uint8_t bad[9];
    memcpy(bad, buf, 7u);
    bad[0] = 0xFEu;
    CHECK(kira_adts_parse_header(bad, 7u, &hdr) == KIRA_ADTS_ERR_BAD_SYNC);

    /* Non-zero layer */
    memcpy(bad, buf, 7u);
    bad[1] |= 0x02u;
    CHECK(kira_adts_parse_header(bad, 7u, &hdr) == KIRA_ADTS_ERR_BAD_LAYER);

    /* Invalid sampling_freq_idx = 15 */
    memcpy(bad, buf, 7u);
    bad[2] = (uint8_t)((bad[2] & ~0x3Cu) | (15u << 2));
    CHECK(kira_adts_parse_header(bad, 7u, &hdr) == KIRA_ADTS_ERR_BAD_SAMPLE_RATE);

    /* Invalid channel_config = 0 */
    memcpy(bad, buf, 7u);
    bad[2] &= ~0x01u;
    bad[3] &= ~0xC0u;
    CHECK(kira_adts_parse_header(bad, 7u, &hdr) == KIRA_ADTS_ERR_BAD_CHANNEL_CFG);

    /* frame_length < 7 (set to 6) */
    memcpy(bad, buf, 7u);
    bad[3] &= ~0x03u;
    bad[4] = 0x00u;
    bad[5] = (uint8_t)((bad[5] & 0x1Fu) | (6u << 5));
    CHECK(kira_adts_parse_header(bad, 7u, &hdr) == KIRA_ADTS_ERR_BAD_FRAME_LEN);

    /* frame_length == 8 with CRC present (requires >= 9) */
    memset(&hdr, 0, sizeof(hdr));
    hdr.protection_absent = false;
    hdr.sampling_freq_idx = 3u;
    hdr.channel_config    = 2u;
    hdr.frame_length      = 8u;
    CHECK(kira_adts_build_header(&hdr, buf, sizeof(buf), &written) == KIRA_ADTS_ERR_BAD_FRAME_LEN);

    /* Builder error checks */
    hdr.frame_length = 9u;
    CHECK(kira_adts_build_header(&hdr, buf, 8u, &written) == KIRA_ADTS_ERR_BUFFER_TOO_SMALL);
    hdr.profile = 4u;
    CHECK(kira_adts_build_header(&hdr, buf, sizeof(buf), &written) == KIRA_ADTS_ERR_BAD_PROFILE);
    hdr.profile = KIRA_ADTS_PROFILE_SSR;
    hdr.sampling_freq_idx = 13u;
    CHECK(kira_adts_build_header(&hdr, buf, sizeof(buf), &written) == KIRA_ADTS_ERR_BAD_SAMPLE_RATE);
    hdr.sampling_freq_idx = 12u; /* 7350 Hz */
    hdr.channel_config = 0u;
    CHECK(kira_adts_build_header(&hdr, buf, sizeof(buf), &written) == KIRA_ADTS_ERR_BAD_CHANNEL_CFG);
    hdr.channel_config = 6u; /* 5.1 */
    hdr.num_raw_blocks = 4u;
    CHECK(kira_adts_build_header(&hdr, buf, sizeof(buf), &written) == KIRA_ADTS_ERR_BAD_RAW_BLOCKS);

    /* NULL and short buffer checks */
    CHECK(kira_adts_parse_header(NULL, 7u, &hdr) == KIRA_ADTS_ERR_INVALID_ARG);
    CHECK(kira_adts_parse_header(buf, 6u, &hdr) == KIRA_ADTS_ERR_TRUNCATED);
    CHECK(kira_adts_status_str(KIRA_ADTS_ERR_BAD_SYNC) != NULL);
}

static void test_cbr_stream_scanner(void) {
    /* Build 100 CBR AAC-LC 48000 Hz stereo frames of 341 bytes each (~128 kbps):
     *   duration_ms = 100 * 1024 * 1000 / 48000 = 2133 ms
     *   avg_bitrate_bps = (34100 * 8 * 48000) / (100 * 1024) = 127875 bps -> 128 kbps */
    const uint32_t nframes = 100u;
    const uint16_t flen    = 341u;
    const size_t total_sz  = (size_t)nframes * (size_t)flen;
    uint8_t *stream = (uint8_t *)calloc(1u, total_sz);
    CHECK(stream != NULL);

    kira_adts_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.mpeg_id           = KIRA_ADTS_MPEG4;
    hdr.protection_absent = true;
    hdr.profile           = KIRA_ADTS_PROFILE_LC;
    hdr.sampling_freq_idx = 3u; /* 48000 Hz */
    hdr.channel_config    = 2u; /* stereo */
    hdr.frame_length      = flen;
    hdr.buffer_fullness   = 0x200u; /* CBR */
    hdr.num_raw_blocks    = 0u;

    for (uint32_t i = 0u; i < nframes; ++i) {
        size_t written = 0u;
        uint8_t *dst = stream + (size_t)i * flen;
        CHECK(kira_adts_build_header(&hdr, dst, flen, &written) == KIRA_ADTS_OK);
        CHECK(written == 7u);
        /* Fill payload with deterministic pattern */
        memset(dst + 7u, (int)(0xA0u + (i & 0x1Fu)), flen - 7u);
    }

    kira_adts_stream_info_t info;
    CHECK(kira_adts_scan_stream(stream, total_sz, &info) == KIRA_ADTS_OK);
    CHECK(info.frame_count == nframes);
    CHECK(info.total_raw_blocks == nframes);
    CHECK(info.total_samples == (uint64_t)nframes * 1024ULL);
    CHECK(info.total_frame_bytes == (uint64_t)total_sz);
    CHECK(info.sample_rate == 48000u);
    CHECK(info.channels == 2u);
    CHECK(info.profile == KIRA_ADTS_PROFILE_LC);
    CHECK(info.mpeg_id == KIRA_ADTS_MPEG4);
    CHECK(info.duration_ms == 2133u);
    CHECK(info.avg_bitrate_bps == 127875u);
    CHECK(info.avg_bitrate_kbps == 128u);
    CHECK(info.min_frame_length == flen);
    CHECK(info.max_frame_length == flen);
    CHECK(info.first_frame_offset == 0u);
    CHECK(info.skipped_bytes == 0u);
    CHECK(info.has_crc_frames == false);
    CHECK(info.is_vbr == false);
    CHECK(info.truncated_tail == false);

    free(stream);
}

static void test_vbr_mixed_crc_resync_and_truncation(void) {
    /* Leading garbage with a false 0xFF 0xF1 syncword + 5 VBR frames
     * (mix of 7B and 9B CRC headers) + truncated 12-byte trailing frame */
    uint8_t buf[4096];
    memset(buf, 0x55, sizeof(buf));

    /* Leading 19 bytes of junk, including a bogus 0xFFF sync at offset 4 */
    buf[4] = 0xFFu;
    buf[5] = 0xF1u;
    buf[6] = 0x50u;
    buf[7] = 0x80u;
    buf[8] = 0x05u;
    buf[9] = 0xFFu;
    buf[10] = 0xFCu;

    size_t pos = 19u;
    static const uint16_t lengths[5] = { 120u, 256u, 180u, 312u, 144u };
    static const bool no_crc[5]      = { true, false, true, false, true };

    for (size_t i = 0u; i < 5u; ++i) {
        kira_adts_header_t h;
        memset(&h, 0, sizeof(h));
        h.mpeg_id           = KIRA_ADTS_MPEG4;
        h.protection_absent = no_crc[i];
        h.profile           = KIRA_ADTS_PROFILE_LC;
        h.sampling_freq_idx = 4u; /* 44100 Hz */
        h.channel_config    = 2u;
        h.frame_length      = lengths[i];
        h.buffer_fullness   = KIRA_ADTS_VBR_FULLNESS;
        h.num_raw_blocks    = 0u;
        h.crc_check         = (uint16_t)(0x1234u + i);

        size_t written = 0u;
        CHECK(kira_adts_build_header(&h, buf + pos, sizeof(buf) - pos, &written) == KIRA_ADTS_OK);
        CHECK(written == (no_crc[i] ? 7u : 9u));
        pos += lengths[i];
    }

    /* Append a truncated frame claiming length 200 but only 12 bytes remain */
    kira_adts_header_t tail;
    memset(&tail, 0, sizeof(tail));
    tail.mpeg_id           = KIRA_ADTS_MPEG4;
    tail.protection_absent = true;
    tail.profile           = KIRA_ADTS_PROFILE_LC;
    tail.sampling_freq_idx = 4u;
    tail.channel_config    = 2u;
    tail.frame_length      = 200u;
    tail.buffer_fullness   = KIRA_ADTS_VBR_FULLNESS;
    size_t tail_written = 0u;
    CHECK(kira_adts_build_header(&tail, buf + pos, sizeof(buf) - pos, &tail_written) == KIRA_ADTS_OK);
    const size_t stream_len = pos + 12u;

    /* Test kira_adts_find_sync skips the leading junk and false sync */
    size_t sync_off = 0u;
    kira_adts_header_t found;
    CHECK(kira_adts_find_sync(buf, stream_len, &sync_off, &found) == KIRA_ADTS_OK);
    CHECK(sync_off == 19u);
    CHECK(found.frame_length == 120u);

    /* Test kira_adts_scan_stream */
    kira_adts_stream_info_t info;
    CHECK(kira_adts_scan_stream(buf, stream_len, &info) == KIRA_ADTS_OK);
    CHECK(info.frame_count == 5u);
    CHECK(info.first_frame_offset == 19u);
    CHECK(info.skipped_bytes == 19u);
    CHECK(info.total_frame_bytes == (120u + 256u + 180u + 312u + 144u));
    CHECK(info.min_frame_length == 120u);
    CHECK(info.max_frame_length == 312u);
    CHECK(info.has_crc_frames == true);
    CHECK(info.is_vbr == true);
    CHECK(info.truncated_tail == true);
    /* 5 * 1024 * 1000 / 44100 = 116 ms */
    CHECK(info.duration_ms == 116u);
    /* (1012 * 8 * 44100) / (5 * 1024) = 69733 bps -> 70 kbps */
    CHECK(info.avg_bitrate_bps == 69733u);
    CHECK(info.avg_bitrate_kbps == 70u);

    /* Empty / garbage-only stream returns NO_FRAMES */
    uint8_t junk[32];
    memset(junk, 0x00, sizeof(junk));
    CHECK(kira_adts_scan_stream(junk, sizeof(junk), &info) == KIRA_ADTS_ERR_NO_FRAMES);
}

int main(void) {
    test_lookup_tables();
    test_7byte_no_crc_roundtrip();
    test_9byte_crc_roundtrip_all_flags();
    test_validation_errors();
    test_cbr_stream_scanner();
    test_vbr_mixed_crc_resync_and_truncation();

    printf("PASS: test_aac_adts (%d checks, 7B/9B CRC, 13 rates, VBR/CBR stream scan)\n",
           g_checks);
    return 0;
}
