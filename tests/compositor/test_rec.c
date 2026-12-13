#include "kira_rec.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
            g_fail++;                                                          \
        }                                                                      \
    } while (0)

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void fill_desktop_wallpaper(uint32_t *fb, uint32_t w, uint32_t h) {
    for (uint32_t y = 0U; y < h; ++y) {
        uint8_t r = (uint8_t)(20U + (y * 60U) / h);
        uint8_t g = (uint8_t)(30U + (y * 90U) / h);
        uint8_t b = (uint8_t)(60U + (y * 120U) / h);
        uint32_t px = 0xFF000000U | ((uint32_t)r << 16) | ((uint32_t)g << 8) | b;
        for (uint32_t x = 0U; x < w; ++x) {
            fb[(size_t)y * w + x] = px;
        }
    }
    /* Top taskbar */
    for (uint32_t y = 0U; y < (h < 16U ? h : 16U); ++y) {
        for (uint32_t x = 0U; x < w; ++x) {
            fb[(size_t)y * w + x] = 0xFF1A1D24U;
        }
    }
}

static void draw_rect(uint32_t *fb, uint32_t w, uint32_t h,
                      uint32_t rx, uint32_t ry, uint32_t rw, uint32_t rh,
                      uint32_t color) {
    for (uint32_t y = ry; y < ry + rh && y < h; ++y) {
        for (uint32_t x = rx; x < rx + rw && x < w; ++x) {
            fb[(size_t)y * w + x] = color;
        }
    }
}

static bool frames_equal(const uint32_t *a, const uint32_t *b, size_t n) {
    return memcmp(a, b, n * sizeof(uint32_t)) == 0;
}

static void test_static_frame_roundtrip(void) {
    const uint32_t w = 320U, h = 240U;
    const size_t n = (size_t)w * h;
    uint32_t *prev = (uint32_t *)malloc(n * sizeof(uint32_t));
    uint32_t *curr = (uint32_t *)malloc(n * sizeof(uint32_t));
    uint32_t *out  = (uint32_t *)malloc(n * sizeof(uint32_t));
    size_t cap = kira_rec_max_encoded_size(w, h);
    uint8_t *pkt = (uint8_t *)malloc(cap);

    fill_desktop_wallpaper(prev, w, h);
    memcpy(curr, prev, n * sizeof(uint32_t));
    memset(out, 0xAA, n * sizeof(uint32_t));

    kira_rec_frame_stats_t stats;
    size_t enc_len = 0U;
    int rc = kira_rec_encode_delta(prev, curr, w, h, pkt, cap, &enc_len, &stats);
    CHECK(rc == KIRA_REC_OK, "static frame encode succeeds");
    CHECK(enc_len == KIRA_REC_HEADER_SIZE, "static frame encodes to 40-byte header only");
    CHECK(stats.is_no_change && !stats.is_keyframe, "static frame flags set correctly");
    CHECK(stats.changed_pixels == 0U, "static frame changed_pixels == 0");
    CHECK(stats.dirty_rect.w == 0U && stats.dirty_rect.h == 0U, "static dirty rect is empty");
    CHECK(stats.compression_ratio > 7000.0, "static frame compression ratio > 7000x");

    kira_rec_header_t hdr;
    rc = kira_rec_decode_delta(prev, pkt, enc_len, out, w, h, &hdr);
    CHECK(rc == KIRA_REC_OK, "static frame decode succeeds");
    CHECK(frames_equal(curr, out, n), "static frame exact pixel-for-pixel match");

    /* Also verify in-place decode (out == prev) */
    rc = kira_rec_decode_delta(out, pkt, enc_len, out, w, h, NULL);
    CHECK(rc == KIRA_REC_OK, "static frame in-place decode succeeds");
    CHECK(frames_equal(curr, out, n), "static frame in-place exact match");

    free(pkt);
    free(out);
    free(curr);
    free(prev);
}

static void test_partial_update_roundtrip(void) {
    const uint32_t w = 640U, h = 480U;
    const size_t n = (size_t)w * h;
    uint32_t *prev = (uint32_t *)malloc(n * sizeof(uint32_t));
    uint32_t *curr = (uint32_t *)malloc(n * sizeof(uint32_t));
    uint32_t *out  = (uint32_t *)malloc(n * sizeof(uint32_t));
    size_t cap = kira_rec_max_encoded_size(w, h);
    uint8_t *pkt = (uint8_t *)malloc(cap);

    fill_desktop_wallpaper(prev, w, h);
    memcpy(curr, prev, n * sizeof(uint32_t));

    /* Simulate two disjoint dirty updates (e.g., cursor + notification badge) */
    draw_rect(curr, w, h, 100U, 80U, 24U, 24U, 0xFF33CCFFU);
    draw_rect(curr, w, h, 160U, 110U, 40U, 10U, 0x80FF4466U);

    kira_rec_rect_t rect;
    bool has_changes = false;
    uint32_t changed = 0U;
    int rc = kira_rec_detect_dirty_rect(prev, curr, w, h, &rect, &has_changes, &changed);
    CHECK(rc == KIRA_REC_OK, "partial dirty rect detection succeeds");
    CHECK(has_changes, "partial frame reports changes");
    CHECK(rect.x == 100U && rect.y == 80U && rect.w == 100U && rect.h == 40U,
          "partial dirty bounding box exact coordinates (100,80,100x40)");
    CHECK(changed == (24U * 24U + 40U * 10U), "partial changed pixel count exact");

    kira_rec_frame_stats_t stats;
    size_t enc_len = 0U;
    rc = kira_rec_encode_delta(prev, curr, w, h, pkt, cap, &enc_len, &stats);
    CHECK(rc == KIRA_REC_OK, "partial frame encode succeeds");
    CHECK(!stats.is_no_change && !stats.is_keyframe, "partial frame is delta");
    CHECK(stats.compression_ratio > 100.0, "partial frame achieves >100x compression");

    rc = kira_rec_decode_delta(prev, pkt, enc_len, out, w, h, NULL);
    CHECK(rc == KIRA_REC_OK, "partial frame decode succeeds");
    CHECK(frames_equal(curr, out, n), "partial frame exact pixel-for-pixel match");

    /* In-place decode on a copy of prev */
    memcpy(out, prev, n * sizeof(uint32_t));
    rc = kira_rec_decode_delta(out, pkt, enc_len, out, w, h, NULL);
    CHECK(rc == KIRA_REC_OK, "partial frame in-place decode succeeds");
    CHECK(frames_equal(curr, out, n), "partial frame in-place exact match");

    free(pkt);
    free(out);
    free(curr);
    free(prev);
}

static void test_full_change_roundtrip(void) {
    const uint32_t w = 257U, h = 193U; /* non-power-of-2 prime dimensions */
    const size_t n = (size_t)w * h;
    uint32_t *prev = (uint32_t *)malloc(n * sizeof(uint32_t));
    uint32_t *curr = (uint32_t *)malloc(n * sizeof(uint32_t));
    uint32_t *out  = (uint32_t *)malloc(n * sizeof(uint32_t));
    size_t cap = kira_rec_max_encoded_size(w, h);
    uint8_t *pkt = (uint8_t *)malloc(cap);

    /* Case A: Full-frame high-entropy noise (worst-case literal runs) */
    uint32_t rng = 0x12345678U;
    for (size_t i = 0; i < n; ++i) {
        prev[i] = xorshift32(&rng);
        curr[i] = xorshift32(&rng);
    }

    kira_rec_frame_stats_t stats;
    size_t enc_len = 0U;
    int rc = kira_rec_encode_delta(prev, curr, w, h, pkt, cap, &enc_len, &stats);
    CHECK(rc == KIRA_REC_OK, "full-change random frame encode succeeds");
    CHECK(enc_len <= cap, "full-change random frame fits within max_encoded_size");
    CHECK(stats.dirty_rect.x == 0U && stats.dirty_rect.y == 0U &&
          stats.dirty_rect.w == w && stats.dirty_rect.h == h,
          "full-change dirty rect covers entire frame");

    rc = kira_rec_decode_delta(prev, pkt, enc_len, out, w, h, NULL);
    CHECK(rc == KIRA_REC_OK, "full-change random frame decode succeeds");
    CHECK(frames_equal(curr, out, n), "full-change random frame exact pixel-for-pixel match");

    /* Case B: Full-frame solid color change (tests extended value run > 64 pixels) */
    for (size_t i = 0; i < n; ++i) {
        prev[i] = 0xFF102030U;
        curr[i] = 0xFFEEDDCCU;
    }
    rc = kira_rec_encode_delta(prev, curr, w, h, pkt, cap, &enc_len, &stats);
    CHECK(rc == KIRA_REC_OK, "full-change solid frame encode succeeds");
    CHECK(enc_len == KIRA_REC_HEADER_SIZE + 7U, "full-change solid frame uses single extended value run");
    CHECK(stats.compression_ratio > 4000.0, "full-change solid frame >4000x compression");

    rc = kira_rec_decode_delta(prev, pkt, enc_len, out, w, h, NULL);
    CHECK(rc == KIRA_REC_OK, "full-change solid frame decode succeeds");
    CHECK(frames_equal(curr, out, n), "full-change solid frame exact match");

    /* Case C: Standalone keyframe (prev == NULL) */
    fill_desktop_wallpaper(curr, w, h);
    rc = kira_rec_encode_delta(NULL, curr, w, h, pkt, cap, &enc_len, &stats);
    CHECK(rc == KIRA_REC_OK, "keyframe encode succeeds");
    CHECK(stats.is_keyframe && !stats.is_no_change, "keyframe flag set");

    memset(out, 0x55, n * sizeof(uint32_t));
    rc = kira_rec_decode_delta(NULL, pkt, enc_len, out, w, h, NULL);
    CHECK(rc == KIRA_REC_OK, "keyframe decode with NULL prev succeeds");
    CHECK(frames_equal(curr, out, n), "keyframe exact pixel-for-pixel match");

    free(pkt);
    free(out);
    free(curr);
    free(prev);
}

static void test_extended_zero_run_and_1x1(void) {
    /* 1x1 frame edge case */
    uint32_t p1 = 0x11223344U;
    uint32_t c1 = 0xAABBCCDDU;
    uint32_t o1 = 0U;
    size_t cap1 = kira_rec_max_encoded_size(1U, 1U);
    uint8_t pkt1[128];
    size_t len1 = 0U;
    CHECK(cap1 <= sizeof(pkt1), "1x1 max_encoded_size fits in 128 bytes");
    CHECK(kira_rec_encode_delta(&p1, &c1, 1U, 1U, pkt1, cap1, &len1, NULL) == KIRA_REC_OK,
          "1x1 encode succeeds");
    CHECK(kira_rec_decode_delta(&p1, pkt1, len1, &o1, 1U, 1U, NULL) == KIRA_REC_OK,
          "1x1 decode succeeds");
    CHECK(o1 == c1, "1x1 exact match");

    /* Extended zero-run (> 65536 unchanged pixels between top-left and bottom-right) */
    const uint32_t w = 300U, h = 300U; /* 90,000 pixels > 65536 */
    const size_t n = (size_t)w * h;
    uint32_t *prev = (uint32_t *)calloc(n, sizeof(uint32_t));
    uint32_t *curr = (uint32_t *)calloc(n, sizeof(uint32_t));
    uint32_t *out  = (uint32_t *)calloc(n, sizeof(uint32_t));
    size_t cap = kira_rec_max_encoded_size(w, h);
    uint8_t *pkt = (uint8_t *)malloc(cap);

    curr[0] = 0xFFFFFFFFU;
    curr[n - 1U] = 0x12345678U;

    size_t len = 0U;
    kira_rec_frame_stats_t stats;
    int rc = kira_rec_encode_delta(prev, curr, w, h, pkt, cap, &len, &stats);
    CHECK(rc == KIRA_REC_OK, "extended zero-run encode succeeds");
    CHECK(len < 100U, "89,998 unchanged pixels compress to <100 bytes");
    CHECK(kira_rec_decode_delta(prev, pkt, len, out, w, h, NULL) == KIRA_REC_OK,
          "extended zero-run decode succeeds");
    CHECK(frames_equal(curr, out, n), "extended zero-run exact pixel-for-pixel match");

    free(pkt);
    free(out);
    free(curr);
    free(prev);
}

static void test_streamer_session(void) {
    const uint32_t w = 400U, h = 300U;
    const size_t n = (size_t)w * h;
    uint32_t *frame = (uint32_t *)malloc(n * sizeof(uint32_t));
    uint32_t *recon = (uint32_t *)calloc(n, sizeof(uint32_t));
    size_t cap = kira_rec_max_encoded_size(w, h);
    uint8_t *pkt = (uint8_t *)malloc(cap);

    kira_rec_streamer_t streamer;
    CHECK(kira_rec_streamer_init(&streamer, w, h, 4U) == KIRA_REC_OK,
          "streamer init succeeds");

    fill_desktop_wallpaper(frame, w, h);

    for (uint32_t f = 0U; f < 6U; ++f) {
        if (f == 1U || f == 2U) {
            /* Moving window */
            draw_rect(frame, w, h, 20U + f * 15U, 40U, 80U, 60U, 0xFF224466U + f * 0x1111U);
        } else if (f == 3U) {
            /* Static frame (no changes) */
        } else if (f == 4U) {
            /* Periodic keyframe (f % 4 == 0) with small update */
            draw_rect(frame, w, h, 200U, 150U, 30U, 30U, 0xFFFFAA00U);
        } else if (f == 5U) {
            /* Full theme change */
            draw_rect(frame, w, h, 0U, 0U, w, h, 0xFF0F172AU);
        }

        size_t len = 0U;
        kira_rec_frame_stats_t fstats;
        int rc = kira_rec_streamer_push_frame(&streamer, frame, false,
                                              pkt, cap, &len, &fstats);
        CHECK(rc == KIRA_REC_OK, "streamer push_frame succeeds");

        if (f == 0U || f == 4U) {
            CHECK(fstats.is_keyframe, "periodic keyframe emitted at interval");
        } else {
            CHECK(!fstats.is_keyframe, "non-interval frame emitted as delta");
        }
        if (f == 3U) {
            CHECK(fstats.is_no_change, "static frame detected by streamer");
        }

        /* Reconstruct stream in-place on receiver side */
        rc = kira_rec_decode_delta(fstats.is_keyframe ? NULL : recon,
                                   pkt, len, recon, w, h, NULL);
        CHECK(rc == KIRA_REC_OK, "streamer packet decode succeeds");
        CHECK(frames_equal(frame, recon, n), "streamer reconstructed frame exact match");
    }

    kira_rec_stream_stats_t sstats;
    CHECK(kira_rec_streamer_get_stats(&streamer, &sstats) == KIRA_REC_OK,
          "streamer get_stats succeeds");
    CHECK(sstats.total_frames == 6U, "streamer recorded 6 total frames");
    CHECK(sstats.keyframes == 2U, "streamer recorded 2 keyframes");
    CHECK(sstats.delta_frames == 4U, "streamer recorded 4 delta frames");
    CHECK(sstats.static_frames == 1U, "streamer recorded 1 static frame");
    CHECK(sstats.overall_compression_ratio > 50.0,
          "streamer overall compression ratio > 50x");

    kira_rec_streamer_destroy(&streamer);
    free(pkt);
    free(recon);
    free(frame);
}

static void test_error_and_corruption_handling(void) {
    uint32_t prev[16];
    uint32_t curr[16];
    uint32_t out[16];
    uint8_t pkt[256];
    size_t len = 0U;

    for (uint32_t i = 0U; i < 16U; ++i) {
        prev[i] = 0xFF000000U | i;
        curr[i] = 0xFF000000U | (i * 7U + 3U);
    }

    /* Invalid args */
    CHECK(kira_rec_encode_delta(prev, NULL, 4U, 4U, pkt, sizeof(pkt), &len, NULL) == KIRA_REC_ERR_ARGS,
          "NULL curr rejected");
    CHECK(kira_rec_encode_delta(prev, curr, 0U, 4U, pkt, sizeof(pkt), &len, NULL) == KIRA_REC_ERR_ARGS,
          "zero width rejected");
    CHECK(kira_rec_encode_delta(prev, curr, 4U, 4U, pkt, 10U, &len, NULL) == KIRA_REC_ERR_DST_TOO_SMALL,
          "too-small dst rejected");

    CHECK(kira_rec_encode_delta(prev, curr, 4U, 4U, pkt, sizeof(pkt), &len, NULL) == KIRA_REC_OK,
          "valid 4x4 delta encode succeeds");

    /* Dimension mismatch */
    CHECK(kira_rec_decode_delta(prev, pkt, len, out, 8U, 2U, NULL) == KIRA_REC_ERR_DIM_MISMATCH,
          "dimension mismatch rejected");

    /* Delta without prev */
    CHECK(kira_rec_decode_delta(NULL, pkt, len, out, 4U, 4U, NULL) == KIRA_REC_ERR_ARGS,
          "delta packet with NULL prev rejected");

    /* Truncated packet */
    CHECK(kira_rec_decode_delta(prev, pkt, len - 1U, out, 4U, 4U, NULL) == KIRA_REC_ERR_CORRUPT,
          "truncated packet rejected");

    /* Bit-flip CRC corruption */
    pkt[len - 1U] ^= 0x01U;
    CHECK(kira_rec_decode_delta(prev, pkt, len, out, 4U, 4U, NULL) == KIRA_REC_ERR_CORRUPT,
          "corrupted payload bit-flip rejected by CRC-32");
    pkt[len - 1U] ^= 0x01U;

    /* Bad magic */
    pkt[0] ^= 0xFFU;
    CHECK(kira_rec_decode_delta(prev, pkt, len, out, 4U, 4U, NULL) == KIRA_REC_ERR_CORRUPT,
          "bad magic rejected");
}

int main(void) {
    test_static_frame_roundtrip();
    test_partial_update_roundtrip();
    test_full_change_roundtrip();
    test_extended_zero_run_and_1x1();
    test_streamer_session();
    test_error_and_corruption_handling();

    printf("kira_rec tests: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
