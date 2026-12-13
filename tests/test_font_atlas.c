#include "kira_font_atlas.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static void test_invalid_dimensions_and_overflow(void)
{
    kira_font_atlas_t atlas;
    kira_font_atlas_cfg_t cfg;

    CHECK(kira_font_atlas_default_cfg(NULL) == KIRA_ATLAS_ERR_INVAL);
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    CHECK(kira_font_atlas_init(NULL, &cfg) == KIRA_ATLAS_ERR_INVAL);
    CHECK(kira_font_atlas_init(&atlas, NULL) == KIRA_ATLAS_ERR_INVAL);

    /* Dimensions below minimum or above maximum */
    cfg.page_width = 0U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);
    cfg.page_width = 31U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);
    cfg.page_width = 8193U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);

    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.page_height = 16U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);
    cfg.page_height = 16384U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);

    /* Gutter bounds (0px disallowed, > max disallowed) */
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.gutter_px = 0U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);
    cfg.gutter_px = 17U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);

    /* Page count bounds */
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.max_pages = 0U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);
    cfg.max_pages = KIRA_FONT_ATLAS_MAX_PAGES + 1U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);

    /* Max glyph dim larger than usable interior (32 - 2*4 = 24) */
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.page_width = 32U;
    cfg.page_height = 32U;
    cfg.gutter_px = 4U;
    cfg.max_glyph_dim = 25U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);
    cfg.max_glyph_dim = 0U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_RANGE);

    /* Invalid tier */
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.default_tier = KIRA_ATLAS_TIER_COUNT;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_ERR_INVAL);
    CHECK(kira_font_atlas_tier_bpp(KIRA_ATLAS_TIER_COUNT) == 0U);
    CHECK(kira_font_atlas_tier_bpp(KIRA_ATLAS_TIER_R8) == 1U);
    CHECK(kira_font_atlas_tier_bpp(KIRA_ATLAS_TIER_MSDF_RGB8) == 3U);
    CHECK(kira_font_atlas_tier_bpp(KIRA_ATLAS_TIER_RGBA8) == 4U);
    CHECK(kira_font_atlas_tier_bpp(KIRA_ATLAS_TIER_SDF_R8) == 1U);

    /* Page byte calculation checks */
    size_t bytes = 0U;
    CHECK(kira_font_atlas_calc_page_bytes(512U, 512U, KIRA_ATLAS_TIER_R8, NULL) == KIRA_ATLAS_ERR_INVAL);
    CHECK(kira_font_atlas_calc_page_bytes(512U, 512U, KIRA_ATLAS_TIER_R8, &bytes) == KIRA_ATLAS_OK);
    CHECK(bytes == 512U * 512U);
    CHECK(kira_font_atlas_calc_page_bytes(512U, 512U, KIRA_ATLAS_TIER_MSDF_RGB8, &bytes) == KIRA_ATLAS_OK);
    CHECK(bytes == 512U * 512U * 3U);
    CHECK(kira_font_atlas_calc_page_bytes(8192U, 8192U, KIRA_ATLAS_TIER_RGBA8, &bytes) == KIRA_ATLAS_OK);
    CHECK(bytes == (size_t)8192U * 8192U * 4U);
    CHECK(kira_font_atlas_calc_page_bytes(16U, 512U, KIRA_ATLAS_TIER_R8, &bytes) == KIRA_ATLAS_ERR_RANGE);

    /* Glyph dimension and upload buffer validation */
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.page_width = 128U;
    cfg.page_height = 128U;
    cfg.max_glyph_dim = 64U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_OK);

    kira_glyph_upload_t up;
    memset(&up, 0, sizeof(up));
    up.key.font_id = 1U;
    up.key.glyph_id = 1U;
    up.key.ppem = 16U;
    up.key.tier = (uint8_t)KIRA_ATLAS_TIER_R8;

    up.width = 0U;
    up.height = 16U;
    CHECK(kira_font_atlas_insert(&atlas, &up, NULL) == KIRA_ATLAS_ERR_INVAL);

    up.width = 65U;
    up.height = 16U;
    CHECK(kira_font_atlas_insert(&atlas, &up, NULL) == KIRA_ATLAS_ERR_OVERSIZED);

    /* Undersized pixel buffer and invalid stride */
    uint8_t small_buf[16];
    memset(small_buf, 0xFF, sizeof(small_buf));
    up.width = 8U;
    up.height = 8U;
    up.pixels = small_buf;
    up.pixels_len = sizeof(small_buf); /* Needs 64 bytes */
    CHECK(kira_font_atlas_insert(&atlas, &up, NULL) == KIRA_ATLAS_ERR_RANGE);

    up.pixels_len = 64U;
    up.row_stride = 4U; /* Less than width * bpp (8) */
    CHECK(kira_font_atlas_insert(&atlas, &up, NULL) == KIRA_ATLAS_ERR_INVAL);

    printf("[PASS] test_invalid_dimensions_and_overflow\n");
}

static void test_shelf_packing_no_overlap(void)
{
    kira_font_atlas_t atlas;
    kira_font_atlas_cfg_t cfg;
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.page_width = 256U;
    cfg.page_height = 256U;
    cfg.max_glyph_dim = 64U;
    cfg.max_pages = 2U;
    cfg.gutter_px = 1U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_OK);

    enum { N_GLYPHS = 64 };
    kira_glyph_desc_t descs[N_GLYPHS];

    for (uint32_t i = 0U; i < N_GLYPHS; i++) {
        kira_glyph_upload_t up;
        memset(&up, 0, sizeof(up));
        up.key.font_id = 1U;
        up.key.glyph_id = 32U + i;
        up.key.ppem = 18U;
        up.key.weight = 400U;
        up.key.tier = (uint8_t)KIRA_ATLAS_TIER_R8;
        up.width = (uint16_t)(8U + (i * 7U) % 24U);
        up.height = (uint16_t)(10U + (i * 5U) % 22U);
        up.advance_q6 = (int32_t)up.width * 64 + 32;

        CHECK(kira_font_atlas_insert(&atlas, &up, &descs[i]) == KIRA_ATLAS_OK);

        /* Inside guttered page bounds */
        CHECK(descs[i].atlas_x >= cfg.gutter_px);
        CHECK(descs[i].atlas_y >= cfg.gutter_px);
        CHECK((uint32_t)descs[i].atlas_x + descs[i].width + cfg.gutter_px <= cfg.page_width);
        CHECK((uint32_t)descs[i].atlas_y + descs[i].height + cfg.gutter_px <= cfg.page_height);

        /* Valid normalized UVs */
        CHECK(descs[i].u0 > 0.0f && descs[i].u0 < descs[i].u1 && descs[i].u1 < 1.0f);
        CHECK(descs[i].v0 > 0.0f && descs[i].v0 < descs[i].v1 && descs[i].v1 < 1.0f);
    }

    /* Pairwise non-overlap AND >= 1 px gutter separation check */
    for (uint32_t i = 0U; i < N_GLYPHS; i++) {
        for (uint32_t j = i + 1U; j < N_GLYPHS; j++) {
            if (descs[i].page_idx != descs[j].page_idx) {
                continue;
            }
            uint32_t ax0 = descs[i].atlas_x;
            uint32_t ay0 = descs[i].atlas_y;
            uint32_t ax1 = ax0 + descs[i].width;
            uint32_t ay1 = ay0 + descs[i].height;

            uint32_t bx0 = descs[j].atlas_x;
            uint32_t by0 = descs[j].atlas_y;
            uint32_t bx1 = bx0 + descs[j].width;
            uint32_t by1 = by0 + descs[j].height;

            bool sep_x = (ax1 + cfg.gutter_px <= bx0) || (bx1 + cfg.gutter_px <= ax0);
            bool sep_y = (ay1 + cfg.gutter_px <= by0) || (by1 + cfg.gutter_px <= ay0);
            CHECK(sep_x || sep_y);
        }
    }

    printf("[PASS] test_shelf_packing_no_overlap\n");
}

static void verify_zero_gutter_ring(const uint8_t *buf,
                                    uint16_t page_w,
                                    uint8_t bpp,
                                    const kira_glyph_desc_t *d,
                                    uint8_t expected_fill)
{
    size_t stride = (size_t)page_w * bpp;
    uint32_t x0 = d->atlas_x - 1U;
    uint32_t y0 = d->atlas_y - 1U;
    uint32_t x1 = d->atlas_x + d->width;
    uint32_t y1 = d->atlas_y + d->height;

    /* Top & bottom 1 px gutter rows */
    for (uint32_t x = x0; x <= x1; x++) {
        for (uint8_t c = 0U; c < bpp; c++) {
            CHECK(buf[y0 * stride + x * bpp + c] == 0U);
            CHECK(buf[y1 * stride + x * bpp + c] == 0U);
        }
    }
    /* Left & right 1 px gutter columns + interior pixel integrity */
    for (uint32_t y = d->atlas_y; y < y1; y++) {
        for (uint8_t c = 0U; c < bpp; c++) {
            CHECK(buf[y * stride + x0 * bpp + c] == 0U);
            CHECK(buf[y * stride + x1 * bpp + c] == 0U);
        }
        for (uint32_t x = d->atlas_x; x < x1; x++) {
            for (uint8_t c = 0U; c < bpp; c++) {
                CHECK(buf[y * stride + x * bpp + c] == expected_fill);
            }
        }
    }
}

static void test_one_px_gutter_enforcement(void)
{
    kira_font_atlas_t atlas;
    kira_font_atlas_cfg_t cfg;
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.page_width = 64U;
    cfg.page_height = 64U;
    cfg.max_glyph_dim = 32U;
    cfg.max_pages = 2U;
    cfg.gutter_px = 1U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_OK);

    uint8_t r8_page[64U * 64U];
    uint8_t msdf_page[64U * 64U * 3U];
    memset(r8_page, 0xCC, sizeof(r8_page));
    memset(msdf_page, 0xCC, sizeof(msdf_page));

    /* Undersized page buffer rejected */
    CHECK(kira_font_atlas_attach_page_buffer(&atlas, 0U, KIRA_ATLAS_TIER_R8,
                                             r8_page, sizeof(r8_page) - 1U) == KIRA_ATLAS_ERR_RANGE);

    CHECK(kira_font_atlas_attach_page_buffer(&atlas, 0U, KIRA_ATLAS_TIER_R8,
                                             r8_page, sizeof(r8_page)) == KIRA_ATLAS_OK);
    CHECK(kira_font_atlas_attach_page_buffer(&atlas, 1U, KIRA_ATLAS_TIER_MSDF_RGB8,
                                             msdf_page, sizeof(msdf_page)) == KIRA_ATLAS_OK);

    uint8_t r8_pix[16U * 16U];
    uint8_t msdf_pix[16U * 16U * 3U];
    memset(r8_pix, 0xE7, sizeof(r8_pix));
    memset(msdf_pix, 0x9B, sizeof(msdf_pix));

    /* Insert 4 R8 glyphs (2 shelves x 2 glyphs) and verify 1 px zero gutters */
    kira_glyph_desc_t r8_descs[4];
    for (uint32_t i = 0U; i < 4U; i++) {
        kira_glyph_upload_t up;
        memset(&up, 0, sizeof(up));
        up.key.font_id = 1U;
        up.key.glyph_id = 10U + i;
        up.key.ppem = 16U;
        up.key.tier = (uint8_t)KIRA_ATLAS_TIER_R8;
        up.width = 16U;
        up.height = 16U;
        up.pixels = r8_pix;
        up.pixels_len = sizeof(r8_pix);
        CHECK(kira_font_atlas_insert(&atlas, &up, &r8_descs[i]) == KIRA_ATLAS_OK);
        CHECK(r8_descs[i].page_idx == 0U);
    }
    for (uint32_t i = 0U; i < 4U; i++) {
        verify_zero_gutter_ring(r8_page, 64U, 1U, &r8_descs[i], 0xE7U);
    }

    /* Insert 2 MSDF RGB8 glyphs and verify 3-channel 1 px zero gutters */
    kira_glyph_desc_t msdf_descs[2];
    for (uint32_t i = 0U; i < 2U; i++) {
        kira_glyph_upload_t up;
        memset(&up, 0, sizeof(up));
        up.key.font_id = 2U;
        up.key.glyph_id = 20U + i;
        up.key.ppem = 32U;
        up.key.tier = (uint8_t)KIRA_ATLAS_TIER_MSDF_RGB8;
        up.width = 16U;
        up.height = 16U;
        up.sdf_spread_q8 = 4U << 8;
        up.pixels = msdf_pix;
        up.pixels_len = sizeof(msdf_pix);
        CHECK(kira_font_atlas_insert(&atlas, &up, &msdf_descs[i]) == KIRA_ATLAS_OK);
        CHECK(msdf_descs[i].page_idx == 1U);
    }
    for (uint32_t i = 0U; i < 2U; i++) {
        verify_zero_gutter_ring(msdf_page, 64U, 3U, &msdf_descs[i], 0x9BU);
    }

    printf("[PASS] test_one_px_gutter_enforcement\n");
}

static void test_cache_hit_miss_and_lru_eviction(void)
{
    kira_font_atlas_t atlas;
    kira_font_atlas_cfg_t cfg;
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.page_width = 64U;
    cfg.page_height = 64U;
    cfg.max_glyph_dim = 60U;
    cfg.max_pages = 2U;
    cfg.gutter_px = 1U;
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_OK);

    /* Each 60x60 glyph fills an entire 64x64 page (1 glyph per page) */
    kira_glyph_upload_t up;
    memset(&up, 0, sizeof(up));
    up.key.font_id = 1U;
    up.key.ppem = 48U;
    up.key.tier = (uint8_t)KIRA_ATLAS_TIER_R8;
    up.width = 60U;
    up.height = 60U;

    /* Miss check */
    up.key.glyph_id = 'A';
    CHECK(kira_font_atlas_lookup(&atlas, &up.key, NULL) == KIRA_ATLAS_ERR_NOT_FOUND);

    /* Frame 1: insert 'A' -> Page 0 */
    kira_glyph_desc_t dA, dB, dC, out;
    CHECK(kira_font_atlas_insert(&atlas, &up, &dA) == KIRA_ATLAS_OK);
    CHECK(dA.page_idx == 0U);

    /* Frame 2: insert 'B' -> Page 1 */
    CHECK(kira_font_atlas_begin_frame(&atlas, 2U) == KIRA_ATLAS_OK);
    up.key.glyph_id = 'B';
    CHECK(kira_font_atlas_insert(&atlas, &up, &dB) == KIRA_ATLAS_OK);
    CHECK(dB.page_idx == 1U);

    /* Touch 'A' in Frame 2 so Page 0 becomes MRU and Page 1 becomes LRU */
    kira_glyph_key_t keyA = up.key;
    keyA.glyph_id = 'A';
    CHECK(kira_font_atlas_lookup(&atlas, &keyA, &out) == KIRA_ATLAS_OK);
    CHECK(out.page_idx == 0U);

    /* Both pages are pinned to Frame 2 -> inserting 'C' in Frame 2 must fail-closed */
    up.key.glyph_id = 'C';
    CHECK(kira_font_atlas_insert(&atlas, &up, &dC) == KIRA_ATLAS_ERR_ATLAS_FULL);

    /* Advance to Frame 3: 'C' must evict LRU Page 1 ('B'), preserving MRU Page 0 ('A') */
    CHECK(kira_font_atlas_begin_frame(&atlas, 3U) == KIRA_ATLAS_OK);
    CHECK(kira_font_atlas_insert(&atlas, &up, &dC) == KIRA_ATLAS_OK);
    CHECK(dC.page_idx == 1U);

    /* 'A' still hits, 'B' was evicted, 'C' hits */
    CHECK(kira_font_atlas_lookup(&atlas, &keyA, &out) == KIRA_ATLAS_OK);
    kira_glyph_key_t keyB = keyA;
    keyB.glyph_id = 'B';
    CHECK(kira_font_atlas_lookup(&atlas, &keyB, NULL) == KIRA_ATLAS_ERR_NOT_FOUND);
    kira_glyph_key_t keyC = keyA;
    keyC.glyph_id = 'C';
    CHECK(kira_font_atlas_lookup(&atlas, &keyC, &out) == KIRA_ATLAS_OK);

    kira_font_atlas_stats_t st;
    CHECK(kira_font_atlas_get_stats(&atlas, &st) == KIRA_ATLAS_OK);
    CHECK(st.cache_hits == 3U);
    CHECK(st.cache_misses == 2U);
    CHECK(st.pages_evicted == 1U);
    CHECK(st.glyphs_evicted == 1U);
    CHECK(st.active_glyphs == 2U);

    /* Hash-table load-ceiling single-glyph LRU eviction test (> 192 glyphs) */
    kira_font_atlas_t big_atlas;
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    cfg.page_width = 1024U;
    cfg.page_height = 1024U;
    cfg.max_pages = 2U;
    CHECK(kira_font_atlas_init(&big_atlas, &cfg) == KIRA_ATLAS_OK);

    for (uint32_t i = 0U; i < 210U; i++) {
        if (i == 192U) {
            CHECK(kira_font_atlas_begin_frame(&big_atlas, 2U) == KIRA_ATLAS_OK);
        }
        kira_glyph_upload_t g;
        memset(&g, 0, sizeof(g));
        g.key.font_id = 3U;
        g.key.glyph_id = 1000U + i;
        g.key.ppem = 14U;
        g.key.tier = (uint8_t)KIRA_ATLAS_TIER_R8;
        g.width = 10U;
        g.height = 10U;
        CHECK(kira_font_atlas_insert(&big_atlas, &g, NULL) == KIRA_ATLAS_OK);
    }

    CHECK(kira_font_atlas_get_stats(&big_atlas, &st) == KIRA_ATLAS_OK);
    CHECK(st.active_glyphs == KIRA_FONT_ATLAS_MAX_LOAD);
    CHECK(st.glyphs_evicted == 210U - KIRA_FONT_ATLAS_MAX_LOAD);

    /* Oldest glyph (1000) was evicted; newest glyph (1209) is still cached */
    kira_glyph_key_t k_old = { 3U, 1000U, 14U, 0U, (uint8_t)KIRA_ATLAS_TIER_R8, 0U, 0U };
    kira_glyph_key_t k_new = { 3U, 1209U, 14U, 0U, (uint8_t)KIRA_ATLAS_TIER_R8, 0U, 0U };
    CHECK(kira_font_atlas_lookup(&big_atlas, &k_old, NULL) == KIRA_ATLAS_ERR_NOT_FOUND);
    CHECK(kira_font_atlas_lookup(&big_atlas, &k_new, NULL) == KIRA_ATLAS_OK);

    printf("[PASS] test_cache_hit_miss_and_lru_eviction\n");
}

static void test_sdf_msdf_metadata_and_normalization(void)
{
    kira_font_atlas_t atlas;
    kira_font_atlas_cfg_t cfg;
    CHECK(kira_font_atlas_default_cfg(&cfg) == KIRA_ATLAS_OK);
    CHECK(kira_font_atlas_init(&atlas, &cfg) == KIRA_ATLAS_OK);

    /* Small ppem <= 24 preserves subpixel bin 0..3; weight quantizes to step 10 */
    kira_glyph_upload_t up;
    memset(&up, 0, sizeof(up));
    up.key.font_id = 5U;
    up.key.glyph_id = 'g';
    up.key.ppem = 16U;
    up.key.weight = 397U; /* Quantizes to 400 */
    up.key.tier = (uint8_t)KIRA_ATLAS_TIER_SDF_R8;
    up.key.subpixel_bin = 3U;
    up.width = 14U;
    up.height = 18U;
    up.bearing_x_px = -1;
    up.bearing_y_px = 12;
    up.advance_q6 = 9 * 64 + 48; /* 9.75 px */
    up.sdf_spread_q8 = 3U << 8;

    kira_glyph_desc_t d1, d2;
    CHECK(kira_font_atlas_insert(&atlas, &up, &d1) == KIRA_ATLAS_OK);
    CHECK(d1.subpixel_bin == 3U);
    CHECK(d1.flags == KIRA_GLYPH_FLAG_SDF);
    CHECK(d1.sdf_spread_q8 == (3U << 8));
    CHECK(d1.advance_q6 == (9 * 64 + 48));
    CHECK(d1.bearing_x_px == -1 && d1.bearing_y_px == 12);

    /* Looking up with weight 403 hits the quantized 400 entry */
    kira_glyph_key_t k_q = up.key;
    k_q.weight = 403U;
    CHECK(kira_font_atlas_lookup(&atlas, &k_q, &d2) == KIRA_ATLAS_OK);
    CHECK(d2.atlas_x == d1.atlas_x && d2.atlas_y == d1.atlas_y);

    /* Large ppem > 24 collapses subpixel_bin to 0 */
    up.key.ppem = 36U;
    up.key.tier = (uint8_t)KIRA_ATLAS_TIER_MSDF_RGB8;
    up.key.subpixel_bin = 2U;
    up.sdf_spread_q8 = 6U << 8;
    CHECK(kira_font_atlas_insert(&atlas, &up, &d1) == KIRA_ATLAS_OK);
    CHECK(d1.subpixel_bin == 0U);
    CHECK(d1.flags == (KIRA_GLYPH_FLAG_SDF | KIRA_GLYPH_FLAG_MSDF));
    CHECK(d1.sdf_spread_q8 == (6U << 8));

    /* RGBA8 color glyph zeroes sdf_spread_q8 and sets COLOR flag */
    up.key.tier = (uint8_t)KIRA_ATLAS_TIER_RGBA8;
    up.sdf_spread_q8 = 999U;
    CHECK(kira_font_atlas_insert(&atlas, &up, &d1) == KIRA_ATLAS_OK);
    CHECK(d1.flags == KIRA_GLYPH_FLAG_COLOR);
    CHECK(d1.sdf_spread_q8 == 0U);

    printf("[PASS] test_sdf_msdf_metadata_and_normalization\n");
}

static void test_kerning_pair_lookup(void)
{
    /* Proportional Latin pairs */
    CHECK(kira_font_atlas_kerning_em1000('A', 'V') == -80);
    CHECK(kira_font_atlas_kerning_em1000('V', 'A') == -80);
    CHECK(kira_font_atlas_kerning_em1000('A', 'Y') == -85);
    CHECK(kira_font_atlas_kerning_em1000('T', 'o') == -65);
    CHECK(kira_font_atlas_kerning_em1000('L', 'T') == -75);
    CHECK(kira_font_atlas_kerning_em1000('Q', 'u') == 15);

    /* UI punctuation pairs */
    CHECK(kira_font_atlas_kerning_em1000('P', '.') == -100);
    CHECK(kira_font_atlas_kerning_em1000('F', ',') == -95);
    CHECK(kira_font_atlas_kerning_em1000('T', ':') == -40);
    CHECK(kira_font_atlas_kerning_em1000('f', ')') == 40);
    CHECK(kira_font_atlas_kerning_em1000('f', ']') == 35);
    CHECK(kira_font_atlas_kerning_em1000('(', 'j') == 35);
    CHECK(kira_font_atlas_kerning_em1000('"', '-') == -30);
    CHECK(kira_font_atlas_kerning_em1000('.', '"') == -65);

    /* Non-kerned pairs return 0 */
    CHECK(kira_font_atlas_kerning_em1000('M', 'M') == 0);
    CHECK(kira_font_atlas_kerning_em1000('Z', 'Z') == 0);
    CHECK(kira_font_atlas_kerning_em1000(0x0915U, 0x0916U) == 0);

    /* 26.6 fixed-point subpixel scaling accuracy */
    CHECK(kira_font_atlas_kerning_q6('A', 'V', 0U) == 0);
    /* -100 * 20 * 64 / 1000 = -128.0 exact (-2.0 px) */
    CHECK(kira_font_atlas_kerning_q6('P', '.', 20U) == -128);
    /* -80 * 16 * 64 / 1000 = -81.92 -> -82 */
    CHECK(kira_font_atlas_kerning_q6('A', 'V', 16U) == -82);
    /* +40 * 25 * 64 / 1000 = +64.0 exact (+1.0 px) */
    CHECK(kira_font_atlas_kerning_q6('f', ')', 25U) == 64);

    printf("[PASS] test_kerning_pair_lookup\n");
}

static void test_builtin_selftest(void)
{
    CHECK(kira_font_atlas_selftest() == 0);
    printf("[PASS] test_builtin_selftest\n");
}

int main(void)
{
    test_invalid_dimensions_and_overflow();
    test_shelf_packing_no_overlap();
    test_one_px_gutter_enforcement();
    test_cache_hit_miss_and_lru_eviction();
    test_sdf_msdf_metadata_and_normalization();
    test_kerning_pair_lookup();
    test_builtin_selftest();
    printf("ALL FONT ATLAS TESTS PASSED\n");
    return 0;
}
