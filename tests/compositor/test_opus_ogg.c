#include "kira_opus_ogg.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int tests_passed = 0;

static void test_ogg_crc32(void) {
    /* Standard MPEG-2 / Ogg CRC32 (poly 0x04C11DB7, MSB-first, init 0, xorout 0):
     * "123456789" -> 0x89A1897F (different from MPEG-2's 0x0376E6E7 because init=0).
     * Verify deterministic bitwise reference calculation matches table implementation. */
    const uint8_t sample[] = "123456789";
    uint32_t ref_crc = 0u;
    for (size_t i = 0; i < 9u; i++) {
        ref_crc ^= ((uint32_t)sample[i] << 24);
        for (int b = 0; b < 8; b++) {
            if ((ref_crc & 0x80000000u) != 0u) {
                ref_crc = (ref_crc << 1) ^ 0x04C11DB7u;
            } else {
                ref_crc <<= 1;
            }
        }
    }

    uint32_t fast_crc = kira_ogg_crc32(sample, 9u);
    assert(fast_crc == ref_crc);
    assert(fast_crc == 0x89A1897Fu);

    /* Streaming update must equal one-shot CRC32 */
    uint32_t split_crc = kira_ogg_crc32_update(0u, sample, 4u);
    split_crc = kira_ogg_crc32_update(split_crc, sample + 4u, 5u);
    assert(split_crc == fast_crc);

    /* Empty input -> 0 */
    assert(kira_ogg_crc32(sample, 0u) == 0u);
    assert(kira_ogg_crc32(NULL, 0u) == 0u);

    tests_passed++;
}

static void test_ogg_page_roundtrip_and_crc_tamper(void) {
    uint8_t payload[600];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    }

    uint8_t page_buf[1024];
    size_t written = 0u;
    kira_ogg_status_t st = kira_ogg_page_build(
        KIRA_OGG_FLAG_BOS,
        0,
        0xCAFEBABEu,
        0u,
        payload,
        sizeof(payload),
        page_buf,
        sizeof(page_buf),
        &written
    );
    assert(st == KIRA_OGG_OK);
    /* 600 bytes -> 255 + 255 + 90 => 3 lacing segments; total = 27 + 3 + 600 = 630 */
    assert(written == 630u);
    assert(memcmp(page_buf, "OggS", 4u) == 0);
    assert(page_buf[4] == 0u);
    assert(page_buf[5] == KIRA_OGG_FLAG_BOS);
    assert(page_buf[26] == 3u);
    assert(page_buf[27] == 255u && page_buf[28] == 255u && page_buf[29] == 90u);

    kira_ogg_page_t parsed;
    size_t consumed = 0u;
    st = kira_ogg_page_parse(page_buf, written, &parsed, &consumed);
    assert(st == KIRA_OGG_OK);
    assert(consumed == written);
    assert(parsed.version == 0u);
    assert(parsed.header_type == KIRA_OGG_FLAG_BOS);
    assert(parsed.granule_position == 0);
    assert(parsed.serial_number == 0xCAFEBABEu);
    assert(parsed.page_sequence == 0u);
    assert(parsed.segment_count == 3u);
    assert(parsed.payload_len == sizeof(payload));
    assert(memcmp(parsed.payload, payload, sizeof(payload)) == 0);
    assert(kira_ogg_page_packet_count(&parsed) == 1u);

    const uint8_t *pkt = NULL;
    size_t pkt_len = 0u;
    bool continues = true;
    st = kira_ogg_page_get_packet(&parsed, 0u, &pkt, &pkt_len, &continues);
    assert(st == KIRA_OGG_OK);
    assert(pkt_len == sizeof(payload));
    assert(!continues);
    assert(memcmp(pkt, payload, sizeof(payload)) == 0);

    /* Tamper 1 bit in payload -> CRC mismatch */
    page_buf[written - 1u] ^= 0x01u;
    st = kira_ogg_page_parse(page_buf, written, &parsed, &consumed);
    assert(st == KIRA_OGG_ERR_BAD_CRC);

    /* Restore and tamper magic -> BAD_MAGIC */
    page_buf[written - 1u] ^= 0x01u;
    page_buf[0] = 'X';
    st = kira_ogg_page_parse(page_buf, written, &parsed, &consumed);
    assert(st == KIRA_OGG_ERR_BAD_MAGIC);

    /* Restore and test truncation */
    page_buf[0] = 'O';
    st = kira_ogg_page_parse(page_buf, written - 1u, &parsed, &consumed);
    assert(st == KIRA_OGG_ERR_TRUNCATED);

    tests_passed++;
}

static void test_ogg_multipacket_and_exact_255_lacing(void) {
    /* Exact 255-byte packet requires lacing [255, 0] */
    uint8_t segs[8];
    uint8_t sc = 0u;
    assert(kira_ogg_lace_packet(255u, segs, sizeof(segs), &sc) == KIRA_OGG_OK);
    assert(sc == 2u && segs[0] == 255u && segs[1] == 0u);

    /* Multi-packet page with 3 packets: [10 bytes], [260 bytes => 255, 5], [4 bytes] */
    uint8_t raw_segs[4] = { 10u, 255u, 5u, 4u };
    uint8_t combined[274];
    for (size_t i = 0; i < sizeof(combined); i++) {
        combined[i] = (uint8_t)(i & 0xFFu);
    }

    uint8_t page_buf[512];
    size_t written = 0u;
    kira_ogg_status_t st = kira_ogg_page_build_raw(
        KIRA_OGG_FLAG_CONT | KIRA_OGG_FLAG_EOS,
        -1,
        0x11223344u,
        7u,
        raw_segs,
        4u,
        combined,
        sizeof(combined),
        page_buf,
        sizeof(page_buf),
        &written
    );
    assert(st == KIRA_OGG_OK);

    kira_ogg_page_t page;
    assert(kira_ogg_page_parse(page_buf, written, &page, NULL) == KIRA_OGG_OK);
    assert(page.granule_position == -1);
    assert(page.header_type == (KIRA_OGG_FLAG_CONT | KIRA_OGG_FLAG_EOS));
    assert(kira_ogg_page_packet_count(&page) == 3u);

    const uint8_t *p0 = NULL, *p1 = NULL, *p2 = NULL;
    size_t l0 = 0u, l1 = 0u, l2 = 0u;
    assert(kira_ogg_page_get_packet(&page, 0u, &p0, &l0, NULL) == KIRA_OGG_OK && l0 == 10u);
    assert(kira_ogg_page_get_packet(&page, 1u, &p1, &l1, NULL) == KIRA_OGG_OK && l1 == 260u);
    assert(kira_ogg_page_get_packet(&page, 2u, &p2, &l2, NULL) == KIRA_OGG_OK && l2 == 4u);
    assert(kira_ogg_page_get_packet(&page, 3u, &p2, &l2, NULL) == KIRA_OGG_ERR_NOT_FOUND);
    assert(memcmp(p0, combined, 10u) == 0);
    assert(memcmp(p1, combined + 10u, 260u) == 0);
    assert(memcmp(p2, combined + 270u, 4u) == 0);

    tests_passed++;
}

static void test_opus_head_family0_and_family1(void) {
    /* Mapping family 0: Stereo 48 kHz, pre_skip 312, gain +1.5 dB (384 in Q7.8) */
    kira_ogg_opus_head_t h0;
    memset(&h0, 0, sizeof(h0));
    h0.version           = 1u;
    h0.channel_count     = 2u;
    h0.pre_skip          = 312u;
    h0.input_sample_rate = 48000u;
    h0.output_gain_q78   = 384; /* +1.5 dB */
    h0.mapping_family    = 0u;

    uint8_t buf[64];
    size_t written = 0u;
    assert(kira_ogg_opus_head_build(&h0, buf, sizeof(buf), &written) == KIRA_OGG_OK);
    assert(written == 19u);
    assert(memcmp(buf, "OpusHead", 8u) == 0);

    kira_ogg_opus_head_t parsed;
    assert(kira_ogg_opus_head_parse(buf, written, &parsed) == KIRA_OGG_OK);
    assert(parsed.version == 1u);
    assert(parsed.channel_count == 2u);
    assert(parsed.pre_skip == 312u);
    assert(parsed.input_sample_rate == 48000u);
    assert(parsed.output_gain_q78 == 384);
    assert(fabs(kira_ogg_opus_gain_db(parsed.output_gain_q78) - 1.5) < 1e-9);
    assert(parsed.mapping_family == 0u);
    assert(parsed.stream_count == 1u);
    assert(parsed.coupled_count == 1u);

    /* Mapping family 1: 5.1 surround (6 channels, 4 streams, 2 coupled) */
    kira_ogg_opus_head_t h51;
    memset(&h51, 0, sizeof(h51));
    h51.version           = 1u;
    h51.channel_count     = 6u;
    h51.pre_skip          = 3840u;
    h51.input_sample_rate = 44100u;
    h51.output_gain_q78   = -512; /* -2.0 dB */
    h51.mapping_family    = 1u;
    h51.stream_count      = 4u;
    h51.coupled_count     = 2u;
    const uint8_t map51[6] = { 0u, 4u, 1u, 2u, 3u, 5u };
    memcpy(h51.channel_mapping, map51, 6u);

    assert(kira_ogg_opus_head_build(&h51, buf, sizeof(buf), &written) == KIRA_OGG_OK);
    assert(written == 27u);
    assert(kira_ogg_opus_head_parse(buf, written, &parsed) == KIRA_OGG_OK);
    assert(parsed.channel_count == 6u);
    assert(parsed.mapping_family == 1u);
    assert(parsed.stream_count == 4u);
    assert(parsed.coupled_count == 2u);
    assert(memcmp(parsed.channel_mapping, map51, 6u) == 0);
    assert(fabs(kira_ogg_opus_gain_db(parsed.output_gain_q78) - (-2.0)) < 1e-9);

    /* Negative validation checks */
    buf[8] = 2u; /* Bad version */
    assert(kira_ogg_opus_head_parse(buf, written, &parsed) == KIRA_OGG_ERR_BAD_VERSION);
    buf[8] = 1u;
    buf[9] = 0u; /* Zero channels */
    assert(kira_ogg_opus_head_parse(buf, written, &parsed) == KIRA_OGG_ERR_BAD_HEADER);

    tests_passed++;
}

static void test_opus_tags_and_full_ogg_stream(void) {
    const char *vendor = "KiraOS Audio Engine v2.5.0";
    const char *comments[] = {
        "TITLE=Midnight Kernel",
        "ARTIST=KiraOS Synth",
        "ALBUM=System Boot OST",
        "ENCODER=kira_opus_ogg"
    };

    uint8_t head_pkt[32];
    size_t head_len = 0u;
    kira_ogg_opus_head_t head;
    memset(&head, 0, sizeof(head));
    head.version           = 1u;
    head.channel_count     = 2u;
    head.pre_skip          = 312u;
    head.input_sample_rate = 48000u;
    head.output_gain_q78   = 0;
    head.mapping_family    = 0u;
    assert(kira_ogg_opus_head_build(&head, head_pkt, sizeof(head_pkt), &head_len) == KIRA_OGG_OK);

    uint8_t tags_pkt[256];
    size_t tags_len = 0u;
    assert(kira_ogg_opus_tags_build(vendor, comments, 4u, tags_pkt, sizeof(tags_pkt), &tags_len) == KIRA_OGG_OK);

    /* Simulated Opus audio frame (TOC 0xFC = 20ms stereo CELT-only + payload) */
    const uint8_t audio_pkt[16] = {
        0xFCu, 0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u, 0x70u,
        0x80u, 0x90u, 0xA0u, 0xB0u, 0xC0u, 0xD0u, 0xE0u, 0xF0u
    };

    /* Assemble 3-page Ogg/Opus stream (BOS OpusHead -> OpusTags -> EOS Audio) */
    uint8_t stream[1024];
    size_t stream_len = 0u;
    size_t w = 0u;

    /* Add 5 bytes of leading junk to verify sync finder */
    memcpy(stream, "JUNK!", 5u);
    stream_len += 5u;

    assert(kira_ogg_page_build(KIRA_OGG_FLAG_BOS, 0, 0x20262500u, 0u,
                               head_pkt, head_len,
                               stream + stream_len, sizeof(stream) - stream_len, &w) == KIRA_OGG_OK);
    stream_len += w;

    assert(kira_ogg_page_build(KIRA_OGG_FLAG_NONE, 0, 0x20262500u, 1u,
                               tags_pkt, tags_len,
                               stream + stream_len, sizeof(stream) - stream_len, &w) == KIRA_OGG_OK);
    stream_len += w;

    assert(kira_ogg_page_build(KIRA_OGG_FLAG_EOS, 960, 0x20262500u, 2u,
                               audio_pkt, sizeof(audio_pkt),
                               stream + stream_len, sizeof(stream) - stream_len, &w) == KIRA_OGG_OK);
    stream_len += w;

    /* Parse stream back end-to-end */
    size_t off = 0u;
    assert(kira_ogg_page_find_sync(stream, stream_len, &off) == KIRA_OGG_OK);
    assert(off == 5u);

    kira_ogg_page_t p0, p1, p2;
    size_t c0 = 0u, c1 = 0u, c2 = 0u;
    assert(kira_ogg_page_parse(stream + off, stream_len - off, &p0, &c0) == KIRA_OGG_OK);
    off += c0;
    assert(kira_ogg_page_parse(stream + off, stream_len - off, &p1, &c1) == KIRA_OGG_OK);
    off += c1;
    assert(kira_ogg_page_parse(stream + off, stream_len - off, &p2, &c2) == KIRA_OGG_OK);
    off += c2;
    assert(off == stream_len);

    assert((p0.header_type & KIRA_OGG_FLAG_BOS) != 0u);
    assert(p1.page_sequence == 1u);
    assert((p2.header_type & KIRA_OGG_FLAG_EOS) != 0u && p2.granule_position == 960);

    kira_ogg_opus_head_t parsed_head;
    assert(kira_ogg_opus_head_parse(p0.payload, p0.payload_len, &parsed_head) == KIRA_OGG_OK);
    assert(parsed_head.channel_count == 2u && parsed_head.pre_skip == 312u);

    kira_ogg_opus_tags_t parsed_tags;
    assert(kira_ogg_opus_tags_parse(p1.payload, p1.payload_len, &parsed_tags) == KIRA_OGG_OK);
    assert(parsed_tags.vendor_len == strlen(vendor));
    assert(memcmp(parsed_tags.vendor, vendor, parsed_tags.vendor_len) == 0);
    assert(parsed_tags.total_comment_count == 4u);
    assert(parsed_tags.parsed_comment_count == 4u);

    const char *val = NULL;
    size_t val_len = 0u;
    assert(kira_ogg_opus_tags_find(&parsed_tags, "title", &val, &val_len) == KIRA_OGG_OK);
    assert(val_len == strlen("Midnight Kernel") && memcmp(val, "Midnight Kernel", val_len) == 0);

    assert(kira_ogg_opus_tags_find(&parsed_tags, "ARTIST", &val, &val_len) == KIRA_OGG_OK);
    assert(val_len == strlen("KiraOS Synth") && memcmp(val, "KiraOS Synth", val_len) == 0);

    assert(kira_ogg_opus_tags_find(&parsed_tags, "GENRE", &val, &val_len) == KIRA_OGG_ERR_NOT_FOUND);

    assert(p2.payload_len == sizeof(audio_pkt));
    assert(memcmp(p2.payload, audio_pkt, sizeof(audio_pkt)) == 0);

    tests_passed++;
}

int main(void) {
    test_ogg_crc32();
    test_ogg_page_roundtrip_and_crc_tamper();
    test_ogg_multipacket_and_exact_255_lacing();
    test_opus_head_family0_and_family1();
    test_opus_tags_and_full_ogg_stream();

    printf("PASS: test_opus_ogg (%d/5 suites: Ogg CRC32, OggS framing/lacing, OpusHead, OpusTags, full stream)\n",
           tests_passed);
    return 0;
}
