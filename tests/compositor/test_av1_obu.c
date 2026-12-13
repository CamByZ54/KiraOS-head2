#include "kira_av1_obu.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_leb128_codec(void) {
    const uint64_t vectors[] = {
        0ULL,
        1ULL,
        127ULL,
        128ULL,
        16383ULL,
        16384ULL,
        2097151ULL,
        2097152ULL,
        268435455ULL,
        268435456ULL,
        0xFFFFFFFFULL
    };
    const size_t expected_len[] = {
        1u, 1u, 1u, 2u, 2u, 3u, 3u, 4u, 4u, 5u, 5u
    };

    for (size_t i = 0u; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint8_t buf[KIRA_AV1_LEB128_MAX_BYTES];
        size_t written = 0u;
        kira_av1_status_t st = kira_av1_leb128_encode(vectors[i], buf, sizeof(buf), &written);
        assert(st == KIRA_AV1_OK);
        assert(written == expected_len[i]);
        assert(kira_av1_leb128_size(vectors[i]) == expected_len[i]);

        uint64_t decoded = 0ULL;
        size_t consumed = 0u;
        st = kira_av1_leb128_decode(buf, written, &decoded, &consumed);
        assert(st == KIRA_AV1_OK);
        assert(consumed == written);
        assert(decoded == vectors[i]);
    }

    /* Non-minimal 8-byte valid AV1 LEB128 representing 42 (0x2A) */
    const uint8_t non_minimal_8b[8] = {0xAA, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
    uint64_t decoded = 0ULL;
    size_t consumed = 0u;
    assert(kira_av1_leb128_decode(non_minimal_8b, sizeof(non_minimal_8b), &decoded, &consumed) == KIRA_AV1_OK);
    assert(decoded == 42ULL);
    assert(consumed == 8u);

    /* Overflow: > UINT32_MAX on encode */
    uint8_t tmp[8];
    size_t written = 0u;
    assert(kira_av1_leb128_encode(0x100000000ULL, tmp, sizeof(tmp), &written) == KIRA_AV1_ERR_OVERFLOW);
    assert(kira_av1_leb128_size(0x100000000ULL) == 0u);

    /* Overflow: 5-byte LEB128 decoding to (1ULL << 32) = 0x100000000 */
    const uint8_t over_u32[5] = {0x80, 0x80, 0x80, 0x80, 0x10};
    assert(kira_av1_leb128_decode(over_u32, sizeof(over_u32), &decoded, &consumed) == KIRA_AV1_ERR_OVERFLOW);

    /* Overflow: 8 bytes all with continuation bit set (>8 bytes) */
    const uint8_t over_8bytes[8] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80};
    assert(kira_av1_leb128_decode(over_8bytes, sizeof(over_8bytes), &decoded, &consumed) == KIRA_AV1_ERR_OVERFLOW);

    /* Truncated: continuation bit set at end of short buffer */
    const uint8_t trunc[2] = {0x81, 0x82};
    assert(kira_av1_leb128_decode(trunc, sizeof(trunc), &decoded, &consumed) == KIRA_AV1_ERR_TRUNCATED);
}

static void test_obu_headers_and_stream_walk(void) {
    /* Verify forbidden bit rejection */
    const uint8_t bad_forbidden[2] = {0x8Au, 0x00u}; /* bit 7 set */
    kira_av1_obu_header_t hdr;
    assert(kira_av1_obu_parse_header(bad_forbidden, sizeof(bad_forbidden), &hdr) == KIRA_AV1_ERR_FORBIDDEN_BIT);

    /* Build a multi-OBU stream:
     * 1) OBU_TEMPORAL_DELIMITER (type=2, size=0)
     * 2) OBU_METADATA (type=5, ext=1, temporal=3, spatial=1, payload=4 bytes)
     * 3) OBU_FRAME_HEADER (type=3, size=3)
     * 4) OBU_TILE_GROUP (type=4, size=5)
     * 5) OBU_FRAME (type=6, size=2)
     * 6) OBU_PADDING (type=15, size=3)
     */
    uint8_t stream[128];
    size_t offset = 0u;
    size_t w = 0u;

    const kira_av1_obu_type_t types[6] = {
        KIRA_AV1_OBU_TEMPORAL_DELIMITER,
        KIRA_AV1_OBU_METADATA,
        KIRA_AV1_OBU_FRAME_HEADER,
        KIRA_AV1_OBU_TILE_GROUP,
        KIRA_AV1_OBU_FRAME,
        KIRA_AV1_OBU_PADDING
    };
    const uint8_t payloads[6][5] = {
        {0},
        {0x01, 0xAA, 0xBB, 0xCC, 0},
        {0x10, 0x20, 0x30, 0, 0},
        {0xDE, 0xAD, 0xBE, 0xEF, 0x01},
        {0x55, 0x66, 0, 0, 0},
        {0x80, 0x00, 0x00, 0, 0}
    };
    const size_t lens[6] = {0u, 4u, 3u, 5u, 2u, 3u};

    for (size_t i = 0u; i < 6u; i++) {
        memset(&hdr, 0, sizeof(hdr));
        hdr.obu_type = types[i];
        hdr.obu_has_size_field = true;
        if (types[i] == KIRA_AV1_OBU_METADATA) {
            hdr.obu_extension_flag = true;
            hdr.temporal_id = 3u;
            hdr.spatial_id = 1u;
        }
        assert(kira_av1_obu_build(&hdr, payloads[i], lens[i],
                                  stream + offset, sizeof(stream) - offset, &w) == KIRA_AV1_OK);
        offset += w;
    }

    /* Walk the entire OBU stream */
    size_t cursor = 0u;
    for (size_t i = 0u; i < 6u; i++) {
        kira_av1_obu_unit_t unit;
        assert(kira_av1_obu_parse_unit(stream + cursor, offset - cursor, &unit) == KIRA_AV1_OK);
        assert(unit.header.obu_forbidden_bit == 0u);
        assert(unit.header.obu_type == types[i]);
        assert(unit.header.obu_has_size_field == true);
        assert(unit.payload_len == lens[i]);
        if (lens[i] > 0u) {
            assert(memcmp(unit.payload, payloads[i], lens[i]) == 0);
        }
        if (types[i] == KIRA_AV1_OBU_METADATA) {
            assert(unit.header.obu_extension_flag == true);
            assert(unit.header.temporal_id == 3u);
            assert(unit.header.spatial_id == 1u);
            assert(unit.header.header_size == 3u); /* 1 base + 1 ext + 1 leb128 */
        } else {
            assert(unit.header.obu_extension_flag == false);
            assert(unit.header.header_size == 2u); /* 1 base + 1 leb128 */
        }
        assert(strcmp(kira_av1_obu_type_name(types[i]), "OBU_UNKNOWN") != 0);
        cursor += unit.header.total_size;
    }
    assert(cursor == offset);
}

static void test_sequence_header_profiles_and_bit_depths(void) {
    /* 1. Profile 0 (Main), 8-bit, 1920x1080, standard video sequence */
    {
        kira_av1_seq_header_t in, out;
        assert(kira_av1_seq_header_init_defaults(&in, 1920u, 1080u, 8u, KIRA_AV1_PROFILE_MAIN) == KIRA_AV1_OK);
        in.film_grain_params_present = true;

        uint8_t obu[128];
        size_t obu_len = 0u;
        assert(kira_av1_seq_header_build_obu(&in, true, obu, sizeof(obu), &obu_len) == KIRA_AV1_OK);

        kira_av1_obu_header_t hdr;
        assert(kira_av1_seq_header_parse_obu(obu, obu_len, &hdr, &out) == KIRA_AV1_OK);
        assert(hdr.obu_type == KIRA_AV1_OBU_SEQUENCE_HEADER);
        assert(hdr.obu_has_size_field == true);
        assert(out.seq_profile == KIRA_AV1_PROFILE_MAIN);
        assert(strcmp(kira_av1_profile_name(out.seq_profile), "Main") == 0);
        assert(out.still_picture == false);
        assert(out.reduced_still_picture_header == false);
        assert(out.frame_width_bits_minus_1 == 10u);  /* 1919 needs 11 bits -> 11-1=10 */
        assert(out.frame_height_bits_minus_1 == 10u); /* 1079 needs 11 bits -> 11-1=10 */
        assert(out.max_frame_width == 1920u);
        assert(out.max_frame_height == 1080u);
        assert(out.bit_depth == 8u);
        assert(out.subsampling_x == 1u && out.subsampling_y == 1u);
        assert(out.film_grain_params_present == true);
    }

    /* 2. Profile 1 (High), 10-bit, 3840x2160 (4K UHD), 4:4:4 */
    {
        kira_av1_seq_header_t in, out;
        assert(kira_av1_seq_header_init_defaults(&in, 3840u, 2160u, 10u, KIRA_AV1_PROFILE_HIGH) == KIRA_AV1_OK);

        uint8_t obu[128];
        size_t obu_len = 0u;
        assert(kira_av1_seq_header_build_obu(&in, true, obu, sizeof(obu), &obu_len) == KIRA_AV1_OK);

        kira_av1_obu_header_t hdr;
        assert(kira_av1_seq_header_parse_obu(obu, obu_len, &hdr, &out) == KIRA_AV1_OK);
        assert(out.seq_profile == KIRA_AV1_PROFILE_HIGH);
        assert(strcmp(kira_av1_profile_name(out.seq_profile), "High") == 0);
        assert(out.frame_width_bits_minus_1 == 11u);  /* 3839 needs 12 bits */
        assert(out.frame_height_bits_minus_1 == 11u); /* 2159 needs 12 bits */
        assert(out.max_frame_width == 3840u);
        assert(out.max_frame_height == 2160u);
        assert(out.bit_depth == 10u);
        assert(out.mono_chrome == false);
        assert(out.subsampling_x == 0u && out.subsampling_y == 0u);
        assert(out.color_primaries == KIRA_AV1_CP_BT_2020);
        assert(out.transfer_characteristics == KIRA_AV1_TC_SMPTE_2084);
    }

    /* 3. Profile 2 (Professional), 12-bit, 7680x4320 (8K), 4:2:2, without size field */
    {
        kira_av1_seq_header_t in, out;
        assert(kira_av1_seq_header_init_defaults(&in, 7680u, 4320u, 12u, KIRA_AV1_PROFILE_PROFESSIONAL) == KIRA_AV1_OK);
        in.subsampling_x = 1u;
        in.subsampling_y = 0u;

        uint8_t obu[128];
        size_t obu_len = 0u;
        assert(kira_av1_seq_header_build_obu(&in, false, obu, sizeof(obu), &obu_len) == KIRA_AV1_OK);

        kira_av1_obu_header_t hdr;
        assert(kira_av1_seq_header_parse_obu(obu, obu_len, &hdr, &out) == KIRA_AV1_OK);
        assert(hdr.obu_has_size_field == false);
        assert(out.seq_profile == KIRA_AV1_PROFILE_PROFESSIONAL);
        assert(strcmp(kira_av1_profile_name(out.seq_profile), "Professional") == 0);
        assert(out.frame_width_bits_minus_1 == 12u);  /* 7679 needs 13 bits */
        assert(out.frame_height_bits_minus_1 == 12u); /* 4319 needs 13 bits */
        assert(out.max_frame_width == 7680u);
        assert(out.max_frame_height == 4320u);
        assert(out.bit_depth == 12u);
        assert(out.subsampling_x == 1u && out.subsampling_y == 0u);
    }

    /* 4. Reduced Still Picture Header (AVIF-style 512x512 8-bit Main) */
    {
        kira_av1_seq_header_t in, out;
        assert(kira_av1_seq_header_init_defaults(&in, 512u, 512u, 8u, KIRA_AV1_PROFILE_MAIN) == KIRA_AV1_OK);
        in.still_picture = true;
        in.reduced_still_picture_header = true;
        in.seq_level_idx[0] = 4u;

        uint8_t obu[64];
        size_t obu_len = 0u;
        assert(kira_av1_seq_header_build_obu(&in, true, obu, sizeof(obu), &obu_len) == KIRA_AV1_OK);

        kira_av1_obu_header_t hdr;
        assert(kira_av1_seq_header_parse_obu(obu, obu_len, &hdr, &out) == KIRA_AV1_OK);
        assert(out.still_picture == true);
        assert(out.reduced_still_picture_header == true);
        assert(out.frame_width_bits_minus_1 == 8u);   /* 511 needs 9 bits */
        assert(out.frame_height_bits_minus_1 == 8u);
        assert(out.max_frame_width == 512u);
        assert(out.max_frame_height == 512u);
        assert(out.bit_depth == 8u);
        assert(out.enable_order_hint == false);
    }

    /* 5. Validation: 12-bit rejected on Main profile */
    {
        kira_av1_seq_header_t bad;
        assert(kira_av1_seq_header_init_defaults(&bad, 1280u, 720u, 12u, KIRA_AV1_PROFILE_MAIN)
               == KIRA_AV1_ERR_INVALID_BIT_DEPTH);
    }
}

int main(void) {
    test_leb128_codec();
    test_obu_headers_and_stream_walk();
    test_sequence_header_profiles_and_bit_depths();

    printf("PASS: test_av1_obu (LEB128 1..8B + overflow, OBU headers/stream walk, "
           "Sequence Header Main/High/Professional 8/10/12-bit + AVIF reduced still)\n");
    return 0;
}
