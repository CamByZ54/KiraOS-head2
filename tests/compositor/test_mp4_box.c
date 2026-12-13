#include "kira_mp4_box.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct test_walk_stats {
    size_t count;
    size_t largesize_count;
    size_t eof_box_count;
    uint32_t max_depth;
} test_walk_stats_t;

static kira_mp4_status_t test_walk_cb(const kira_mp4_box_view_t *box, void *ctx) {
    test_walk_stats_t *st = (test_walk_stats_t *)ctx;
    st->count++;
    if (box->is_largesize) {
        st->largesize_count++;
    }
    if (box->is_to_eof) {
        st->eof_box_count++;
    }
    if (box->depth > st->max_depth) {
        st->max_depth = box->depth;
    }
    return KIRA_MP4_OK;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p,     (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

/* Test 1: Round-trip v0 mvhd + v0 tkhd (2 tracks + 2 mdat boxes, standard 32-bit sizes) */
static void test_roundtrip_v0(void) {
    const uint32_t brands[] = {
        KIRA_MP4_FOURCC('i', 's', 'o', 'm'),
        KIRA_MP4_FOURCC('i', 's', 'o', '2'),
        KIRA_MP4_FOURCC('a', 'v', 'c', '1'),
        KIRA_MP4_FOURCC('m', 'p', '4', '1')
    };
    const kira_mp4_track_spec_t tracks[] = {
        {
            .tkhd_version = 0u,
            .tkhd_flags   = KIRA_MP4_TKHD_FLAG_ENABLED | KIRA_MP4_TKHD_FLAG_IN_MOVIE,
            .track_id     = 1u,
            .duration     = 90000u * 12u,
            .width_fp16   = 1920u << 16,
            .height_fp16  = 1080u << 16
        },
        {
            .tkhd_version = 0u,
            .tkhd_flags   = KIRA_MP4_TKHD_FLAG_ENABLED | KIRA_MP4_TKHD_FLAG_IN_MOVIE,
            .track_id     = 2u,
            .duration     = 48000u * 12u,
            .width_fp16   = 0u,
            .height_fp16  = 0u
        }
    };
    const uint8_t payload[16] = {
        0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0xCA, 0xFE, 0xBA, 0xBE
    };

    kira_mp4_build_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    spec.major_brand         = KIRA_MP4_FOURCC('i', 's', 'o', 'm');
    spec.minor_version       = 0x00000200u;
    spec.compat_brands       = brands;
    spec.compat_brand_count  = 4u;
    spec.mvhd_version        = 0u;
    spec.timescale           = 1000u;
    spec.movie_duration      = 12345u;
    spec.next_track_id       = 3u;
    spec.tracks              = tracks;
    spec.track_count         = 2u;
    spec.mdat_payload        = payload;
    spec.mdat_payload_size   = sizeof(payload);
    spec.mdat_box_count      = 2u;
    spec.moov_size_mode      = KIRA_MP4_SIZE_STANDARD_32;
    spec.last_mdat_size_mode = KIRA_MP4_SIZE_STANDARD_32;

    uint8_t buf[2048];
    size_t out_len = 0u;
    assert(kira_mp4_build_synthetic(&spec, buf, sizeof(buf), &out_len) == KIRA_MP4_OK);
    assert(out_len > 0u);

    kira_mp4_info_t info;
    assert(kira_mp4_inspect(buf, out_len, &info) == KIRA_MP4_OK);

    char brand_str[5];
    kira_mp4_fourcc_to_str(info.ftyp.major_brand, brand_str);
    assert(info.ftyp.present);
    assert(strcmp(brand_str, "isom") == 0);
    assert(info.ftyp.minor_version == 0x200u);
    assert(info.ftyp.compat_brand_count == 4u);
    assert(info.ftyp.compat_brands[2] == KIRA_MP4_FOURCC('a', 'v', 'c', '1'));

    assert(info.mvhd.present);
    assert(info.mvhd.version == 0u);
    assert(info.mvhd.timescale == 1000u);
    assert(info.mvhd.duration == 12345u);
    assert(info.mvhd.duration_ms == 12345u);
    assert(info.mvhd.next_track_id == 3u);

    assert(info.moov_count == 1u);
    assert(info.trak_count == 2u);
    assert(info.tkhd_count == 2u);
    assert(info.tkhd_stored == 2u);
    assert(info.tracks[0].track_id == 1u);
    assert(info.tracks[0].width == 1920u);
    assert(info.tracks[0].height == 1080u);
    assert(info.tracks[0].width_fp16 == (1920u << 16));
    assert(info.tracks[0].height_fp16 == (1080u << 16));
    assert(info.tracks[1].track_id == 2u);
    assert(info.tracks[1].width == 0u);
    assert(info.tracks[1].height == 0u);

    assert(info.mdat_count == 2u);
    assert(info.mdat_total_bytes == 32u);
    assert(info.max_depth_seen == 2u);
}

/* Test 2: Round-trip v1 mvhd + v1 tkhd + 64-bit largesize moov + size==0 mdat (to EOF) */
static void test_roundtrip_v1_largesize_and_eof(void) {
    const uint32_t brands[] = { KIRA_MP4_FOURCC('m', 'p', '4', '2') };
    const kira_mp4_track_spec_t tracks[] = {
        {
            .tkhd_version = 1u,
            .tkhd_flags   = KIRA_MP4_TKHD_FLAG_ENABLED,
            .track_id     = 7u,
            .duration     = 0x0000000180000000ULL, /* > 32-bit duration */
            .width_fp16   = (3840u << 16) | 0x8000u, /* 3840.5 -> int 3840 */
            .height_fp16  = (2160u << 16)
        }
    };
    const uint8_t payload[24] = { 0x42 };

    kira_mp4_build_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    spec.major_brand         = KIRA_MP4_FOURCC('m', 'p', '4', '2');
    spec.minor_version       = 1u;
    spec.compat_brands       = brands;
    spec.compat_brand_count  = 1u;
    spec.mvhd_version        = 1u;
    spec.timescale           = 90000u;
    spec.movie_duration      = 90000ULL * 3600ULL * 24ULL; /* 24 hours in 90kHz ticks */
    spec.next_track_id       = 8u;
    spec.tracks              = tracks;
    spec.track_count         = 1u;
    spec.mdat_payload        = payload;
    spec.mdat_payload_size   = sizeof(payload);
    spec.mdat_box_count      = 1u;
    spec.moov_size_mode      = KIRA_MP4_SIZE_LARGE_64;
    spec.last_mdat_size_mode = KIRA_MP4_SIZE_TO_EOF;

    uint8_t buf[2048];
    size_t out_len = 0u;
    assert(kira_mp4_build_synthetic(&spec, buf, sizeof(buf), &out_len) == KIRA_MP4_OK);

    test_walk_stats_t ws;
    memset(&ws, 0, sizeof(ws));
    assert(kira_mp4_walk(buf, out_len, test_walk_cb, &ws) == KIRA_MP4_OK);
    assert(ws.largesize_count == 1u);
    assert(ws.eof_box_count == 1u);
    assert(ws.max_depth == 2u);

    kira_mp4_info_t info;
    assert(kira_mp4_inspect(buf, out_len, &info) == KIRA_MP4_OK);
    assert(info.mvhd.version == 1u);
    assert(info.mvhd.timescale == 90000u);
    assert(info.mvhd.duration == 90000ULL * 86400ULL);
    assert(info.mvhd.duration_ms == 86400000ULL);
    assert(info.trak_count == 1u);
    assert(info.tracks[0].version == 1u);
    assert(info.tracks[0].track_id == 7u);
    assert(info.tracks[0].duration == 0x0000000180000000ULL);
    assert(info.tracks[0].width == 3840u);
    assert(info.tracks[0].height == 2160u);
    assert(info.mdat_count == 1u);
    assert(info.mdat_total_bytes == sizeof(payload));
}

/* Test 3: Truncated and corrupt box rejections */
static void test_corrupt_and_truncated_rejection(void) {
    kira_mp4_info_t info;

    /* Empty buffer */
    assert(kira_mp4_inspect((const uint8_t *)"", 0u, &info) == KIRA_MP4_ERR_TRUNCATED);

    /* Truncated 8-byte header (only 5 bytes) */
    const uint8_t short_hdr[5] = { 0, 0, 0, 16, 'f' };
    assert(kira_mp4_inspect(short_hdr, sizeof(short_hdr), &info) == KIRA_MP4_ERR_TRUNCATED);

    /* Invalid size in [2..7] */
    uint8_t bad_size[8];
    put_be32(bad_size, 4u);
    put_be32(bad_size + 4, KIRA_MP4_BOX_FREE);
    assert(kira_mp4_inspect(bad_size, sizeof(bad_size), &info) == KIRA_MP4_ERR_CORRUPT_BOX);

    /* Box size exceeds buffer length */
    uint8_t overrun[12];
    put_be32(overrun, 64u);
    put_be32(overrun + 4, KIRA_MP4_BOX_FREE);
    put_be32(overrun + 8, 0u);
    assert(kira_mp4_inspect(overrun, sizeof(overrun), &info) == KIRA_MP4_ERR_TRUNCATED);

    /* Truncated 64-bit largesize header (size == 1, only 12 bytes present) */
    uint8_t trunc_large[12];
    put_be32(trunc_large, 1u);
    put_be32(trunc_large + 4, KIRA_MP4_BOX_MDAT);
    put_be32(trunc_large + 8, 0u);
    assert(kira_mp4_inspect(trunc_large, sizeof(trunc_large), &info) == KIRA_MP4_ERR_TRUNCATED);

    /* Corrupt 64-bit largesize < 16 */
    uint8_t bad_large[16];
    put_be32(bad_large, 1u);
    put_be32(bad_large + 4, KIRA_MP4_BOX_MDAT);
    put_be64(bad_large + 8, 12ULL);
    assert(kira_mp4_inspect(bad_large, sizeof(bad_large), &info) == KIRA_MP4_ERR_CORRUPT_BOX);

    /* Corrupt ftyp with non-multiple-of-4 compatible brands */
    uint8_t bad_ftyp[18];
    put_be32(bad_ftyp, 18u);
    put_be32(bad_ftyp + 4, KIRA_MP4_BOX_FTYP);
    put_be32(bad_ftyp + 8, KIRA_MP4_FOURCC('i', 's', 'o', 'm'));
    put_be32(bad_ftyp + 12, 0u);
    bad_ftyp[16] = 'x';
    bad_ftyp[17] = 'y';
    assert(kira_mp4_inspect(bad_ftyp, sizeof(bad_ftyp), &info) == KIRA_MP4_ERR_CORRUPT_BOX);

    /* Corrupt mvhd with timescale == 0 */
    uint8_t bad_mvhd[KIRA_MP4_HEADER_SIZE_32 + KIRA_MP4_MVHD_V0_PAYLOAD];
    memset(bad_mvhd, 0, sizeof(bad_mvhd));
    put_be32(bad_mvhd, (uint32_t)sizeof(bad_mvhd));
    put_be32(bad_mvhd + 4, KIRA_MP4_BOX_MVHD);
    assert(kira_mp4_inspect(bad_mvhd, sizeof(bad_mvhd), &info) == KIRA_MP4_ERR_CORRUPT_BOX);

    /* Unsupported mvhd version == 2 */
    bad_mvhd[8] = 2u;
    assert(kira_mp4_inspect(bad_mvhd, sizeof(bad_mvhd), &info) == KIRA_MP4_ERR_UNSUPPORTED_VER);

    /* Truncated tkhd v0 */
    uint8_t trunc_tkhd[40];
    memset(trunc_tkhd, 0, sizeof(trunc_tkhd));
    put_be32(trunc_tkhd, (uint32_t)sizeof(trunc_tkhd));
    put_be32(trunc_tkhd + 4, KIRA_MP4_BOX_TKHD);
    assert(kira_mp4_inspect(trunc_tkhd, sizeof(trunc_tkhd), &info) == KIRA_MP4_ERR_TRUNCATED);
}

/* Test 4: Strict recursion depth limit enforcement */
static void test_max_depth_rejection(void) {
    /* Nest (KIRA_MP4_MAX_DEPTH + 2) moov boxes inside each other */
    enum { LEVELS = KIRA_MP4_MAX_DEPTH + 2 };
    uint8_t buf[LEVELS * 8];
    for (size_t i = 0u; i < LEVELS; ++i) {
        size_t box_size = (LEVELS - i) * 8u;
        put_be32(buf + i * 8u, (uint32_t)box_size);
        put_be32(buf + i * 8u + 4u, KIRA_MP4_BOX_MOOV);
    }

    kira_mp4_info_t info;
    assert(kira_mp4_inspect(buf, sizeof(buf), &info) == KIRA_MP4_ERR_MAX_DEPTH);
}

/* Test 5: UUID box parsing & small output buffer error on builder */
static void test_uuid_and_builder_bounds(void) {
    uint8_t uuid_box[8 + 16 + 4];
    put_be32(uuid_box, (uint32_t)sizeof(uuid_box));
    put_be32(uuid_box + 4, KIRA_MP4_BOX_UUID);
    for (uint8_t i = 0u; i < 16u; ++i) {
        uuid_box[8u + i] = (uint8_t)(0xA0u + i);
    }
    put_be32(uuid_box + 24, 0x11223344u);

    kira_mp4_box_view_t view;
    assert(kira_mp4_parse_box_header(uuid_box, sizeof(uuid_box), 0u, 0u, &view) == KIRA_MP4_OK);
    assert(view.has_uuid);
    assert(view.header_size == 24u);
    assert(view.payload_size == 4u);
    assert(view.uuid[0] == 0xA0u && view.uuid[15] == 0xAFu);

    kira_mp4_build_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    spec.major_brand    = KIRA_MP4_FOURCC('i', 's', 'o', 'm');
    spec.timescale      = 1000u;
    spec.movie_duration = 5000u;
    spec.next_track_id  = 1u;

    uint8_t tiny[16];
    size_t out_len = 0u;
    assert(kira_mp4_build_synthetic(&spec, tiny, sizeof(tiny), &out_len) == KIRA_MP4_ERR_BUFFER_TOO_SMALL);
    assert(kira_mp4_strerror(KIRA_MP4_OK) != NULL);
}

int main(void) {
    test_roundtrip_v0();
    test_roundtrip_v1_largesize_and_eof();
    test_corrupt_and_truncated_rejection();
    test_max_depth_rejection();
    test_uuid_and_builder_bounds();

    printf("PASS: test_mp4_box (5/5 suites: v0/v1 round-trip, largesize/EOF, corrupt/truncated, depth, uuid)\n");
    return 0;
}
