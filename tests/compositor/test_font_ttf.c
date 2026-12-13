#include "kira_font_ttf.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Big-endian writers for synthesizing test SFNT buffers */
static void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void put_i16(uint8_t *p, int16_t v) {
    put_u16(p, (uint16_t)v);
}

static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static size_t align4(size_t n) {
    return (n + 3U) & ~(size_t)3U;
}

typedef struct synth_table {
    char           tag[4];
    const uint8_t *data;
    size_t         length;
} synth_table_t;

/*
 * Synthesize a minimal, spec-compliant SFNT binary buffer containing
 * 'cmap' (Format 4), 'head', 'hhea', and 'maxp' tables.
 *
 * cmap Format 4 segments:
 *   0: ASCII 'A'..'Z' (U+0041..U+005A) via idDelta -> glyphs 1..26
 *   1: Devanagari U+0905..U+0907 (अ, आ, इ) via idRangeOffset + glyphIdArray
 *      -> non-contiguous glyph IDs {30, 35, 42}
 *   2: Devanagari U+0915..U+0918 (क, ख, ग, घ) via idDelta -> glyphs 50..53
 *   3: Sentinel 0xFFFF..0xFFFF
 */
static size_t build_test_sfnt(uint8_t *out, size_t out_cap, uint32_t sfnt_version) {
    memset(out, 0, out_cap);

    /* 1. Build 'head' table (54 bytes) */
    uint8_t head[54];
    memset(head, 0, sizeof(head));
    put_u16(head + 0, 1U);                    /* majorVersion */
    put_u16(head + 2, 0U);                    /* minorVersion */
    put_u32(head + 4, 0x00022000U);           /* fontRevision */
    put_u32(head + 8, 0U);                    /* checkSumAdjustment (filled later) */
    put_u32(head + 12, KIRA_TTF_HEAD_MAGIC);  /* magicNumber */
    put_u16(head + 16, 0x000BU);              /* flags */
    put_u16(head + 18, 1000U);                /* unitsPerEm */
    put_i16(head + 36, -120);                 /* xMin */
    put_i16(head + 38, -250);                 /* yMin */
    put_i16(head + 40, 1150);                 /* xMax */
    put_i16(head + 42, 950);                  /* yMax */
    put_i16(head + 50, 1);                    /* indexToLocFormat (long) */

    /* 2. Build 'hhea' table (36 bytes) */
    uint8_t hhea[36];
    memset(hhea, 0, sizeof(hhea));
    put_u16(hhea + 0, 1U);                    /* majorVersion */
    put_u16(hhea + 2, 0U);                    /* minorVersion */
    put_i16(hhea + 4, 880);                   /* ascender */
    put_i16(hhea + 6, -220);                  /* descender */
    put_i16(hhea + 8, 90);                    /* lineGap */
    put_u16(hhea + 34, 64U);                  /* numberOfHMetrics */

    /* 3. Build 'maxp' table (32 bytes for TrueType v1.0, 6 bytes for OTTO v0.5) */
    uint8_t maxp[32];
    memset(maxp, 0, sizeof(maxp));
    size_t maxp_len = (sfnt_version == KIRA_TTF_SFNT_OTTO) ? 6U : 32U;
    put_u32(maxp + 0, (sfnt_version == KIRA_TTF_SFNT_OTTO) ? 0x00005000U : 0x00010000U);
    put_u16(maxp + 4, 64U);                   /* numGlyphs */

    /* 4. Build 'cmap' table with 1 Windows Unicode BMP Format 4 subtable */
    const uint16_t seg_count = 4U;
    const uint16_t seg_count_x2 = seg_count * 2U;
    const uint16_t glyph_array_count = 3U; /* U+0905, U+0906, U+0907 */
    const uint16_t fmt4_len = (uint16_t)(16U + 4U * seg_count_x2 + glyph_array_count * 2U);
    uint8_t cmap[128];
    memset(cmap, 0, sizeof(cmap));
    const size_t cmap_sub_off = 12U; /* 4-byte header + 1 * 8-byte encoding record */
    const size_t cmap_len = cmap_sub_off + fmt4_len;
    assert(cmap_len <= sizeof(cmap));

    /* cmap header */
    put_u16(cmap + 0, 0U);                    /* version */
    put_u16(cmap + 2, 1U);                    /* numTables */
    /* Encoding record: Platform 3 (Windows), Encoding 1 (Unicode BMP) */
    put_u16(cmap + 4, 3U);
    put_u16(cmap + 6, 1U);
    put_u32(cmap + 8, (uint32_t)cmap_sub_off);

    uint8_t *sub = cmap + cmap_sub_off;
    put_u16(sub + 0, 4U);                     /* format = 4 */
    put_u16(sub + 2, fmt4_len);               /* length */
    put_u16(sub + 4, 0U);                     /* language */
    put_u16(sub + 6, seg_count_x2);           /* segCountX2 */
    put_u16(sub + 8, 8U);                     /* searchRange */
    put_u16(sub + 10, 2U);                    /* entrySelector */
    put_u16(sub + 12, 0U);                    /* rangeShift */

    const uint16_t end_codes[4]   = { 0x005AU, 0x0907U, 0x0918U, 0xFFFFU };
    const uint16_t start_codes[4] = { 0x0041U, 0x0905U, 0x0915U, 0xFFFFU };
    /*
     * Seg 0: 'A' (0x41) + (-64) = 1 .. 'Z' (0x5A) + (-64) = 26
     * Seg 1: idRangeOffset points into glyphIdArray[0..2] = {30, 35, 42}, idDelta = 0
     * Seg 2: U+0915 (2325) + (50 - 2325) = 50 .. U+0918 -> 53
     * Seg 3: sentinel
     */
    const int16_t id_deltas[4] = {
        (int16_t)(1 - 0x0041),
        0,
        (int16_t)(50 - 0x0915),
        1
    };
    /*
     * For seg 1, idRangeOffset[1] is at index 1 of a 4-entry u16 array.
     * Distance in bytes from &idRangeOffset[1] to glyphIdArray[0] is
     * (seg_count - 1) * 2 = 3 * 2 = 6 bytes.
     */
    const uint16_t id_range_offsets[4] = { 0U, 6U, 0U, 0U };
    const uint16_t glyph_id_array[3]   = { 30U, 35U, 42U };

    size_t off_end   = 14U;
    size_t off_start = 16U + seg_count_x2;
    size_t off_delta = 16U + 2U * seg_count_x2;
    size_t off_range = 16U + 3U * seg_count_x2;
    size_t off_gids  = 16U + 4U * seg_count_x2;

    for (uint16_t i = 0U; i < seg_count; ++i) {
        put_u16(sub + off_end + (size_t)i * 2U, end_codes[i]);
        put_u16(sub + off_start + (size_t)i * 2U, start_codes[i]);
        put_i16(sub + off_delta + (size_t)i * 2U, id_deltas[i]);
        put_u16(sub + off_range + (size_t)i * 2U, id_range_offsets[i]);
    }
    for (uint16_t i = 0U; i < glyph_array_count; ++i) {
        put_u16(sub + off_gids + (size_t)i * 2U, glyph_id_array[i]);
    }

    /* Assemble SFNT container in alphabetical tag order: cmap, head, hhea, maxp */
    synth_table_t tables[4] = {
        { { 'c', 'm', 'a', 'p' }, cmap, cmap_len },
        { { 'h', 'e', 'a', 'd' }, head, sizeof(head) },
        { { 'h', 'h', 'e', 'a' }, hhea, sizeof(hhea) },
        { { 'm', 'a', 'x', 'p' }, maxp, maxp_len }
    };

    const uint16_t num_tables = 4U;
    put_u32(out + 0, sfnt_version);
    put_u16(out + 4, num_tables);
    put_u16(out + 6, 64U);  /* searchRange */
    put_u16(out + 8, 2U);   /* entrySelector */
    put_u16(out + 10, 0U);  /* rangeShift */

    size_t cursor = 12U + (size_t)num_tables * 16U;
    size_t head_offset = 0U;

    for (uint16_t i = 0U; i < num_tables; ++i) {
        size_t padded = align4(tables[i].length);
        assert(cursor + padded <= out_cap);

        uint32_t csum = kira_ttf_table_checksum(tables[i].data, tables[i].length);
        uint8_t *rec = out + 12U + (size_t)i * 16U;
        memcpy(rec + 0, tables[i].tag, 4U);
        put_u32(rec + 4, csum);
        put_u32(rec + 8, (uint32_t)cursor);
        put_u32(rec + 12, (uint32_t)tables[i].length);

        memcpy(out + cursor, tables[i].data, tables[i].length);
        if (memcmp(tables[i].tag, "head", 4U) == 0) {
            head_offset = cursor;
        }
        cursor += padded;
    }

    /* Set spec-compliant head.checkSumAdjustment = 0xB1B0AFBA - whole_font_checksum */
    uint32_t whole_sum = kira_ttf_table_checksum(out, cursor);
    put_u32(out + head_offset + 8U, 0xB1B0AFBAU - whole_sum);

    return cursor;
}

static void test_valid_font(uint32_t sfnt_ver) {
    uint8_t buf[1024];
    size_t len = build_test_sfnt(buf, sizeof(buf), sfnt_ver);
    assert(len > 0U);

    kira_ttf_font_t font;
    int rc = kira_ttf_parse(&font, buf, len);
    assert(rc == KIRA_TTF_OK);

    assert(font.sfntVersion == sfnt_ver);
    assert(font.numTables == 4U);

    /* Verify head metrics */
    assert(font.head.unitsPerEm == 1000U);
    assert(font.head.xMin == -120);
    assert(font.head.yMin == -250);
    assert(font.head.xMax == 1150);
    assert(font.head.yMax == 950);
    assert(font.head.indexToLocFormat == 1);
    assert(font.head.magicNumber == KIRA_TTF_HEAD_MAGIC);

    /* Verify hhea metrics */
    assert(font.hhea.ascender == 880);
    assert(font.hhea.descender == -220);
    assert(font.hhea.lineGap == 90);
    assert(font.hhea.numberOfHMetrics == 64U);

    /* Verify maxp metrics */
    assert(font.maxp.numGlyphs == 64U);

    /* Verify table directory lookups & checksums */
    assert(kira_ttf_find_table(&font, "head") != NULL);
    assert(kira_ttf_find_table(&font, "hhea") != NULL);
    assert(kira_ttf_find_table(&font, "maxp") != NULL);
    assert(kira_ttf_find_table(&font, "cmap") != NULL);
    assert(kira_ttf_find_table(&font, "glyf") == NULL);
    assert(kira_ttf_verify_all_checksums(&font) == KIRA_TTF_OK);

    /* Verify whole-font OpenType checksum magic (0xB1B0AFBA) */
    assert(kira_ttf_table_checksum(buf, len) == 0xB1B0AFBAU);

    /* Verify ASCII idDelta mappings ('A'..'Z' -> 1..26) */
    assert(kira_ttf_lookup_glyph(&font, 'A') == 1U);
    assert(kira_ttf_lookup_glyph(&font, 'M') == 13U);
    assert(kira_ttf_lookup_glyph(&font, 'Z') == 26U);

    /* Verify Devanagari idRangeOffset + glyphIdArray mappings */
    assert(kira_ttf_lookup_glyph(&font, 0x0905U) == 30U); /* अ */
    assert(kira_ttf_lookup_glyph(&font, 0x0906U) == 35U); /* आ */
    assert(kira_ttf_lookup_glyph(&font, 0x0907U) == 42U); /* इ */

    /* Verify Devanagari idDelta mappings */
    assert(kira_ttf_lookup_glyph(&font, 0x0915U) == 50U); /* क */
    assert(kira_ttf_lookup_glyph(&font, 0x0916U) == 51U); /* ख */
    assert(kira_ttf_lookup_glyph(&font, 0x0917U) == 52U); /* ग */
    assert(kira_ttf_lookup_glyph(&font, 0x0918U) == 53U); /* घ */

    /* Verify unmapped BMP & non-BMP codepoints return 0 (.notdef) */
    assert(kira_ttf_lookup_glyph(&font, 'a') == 0U);
    assert(kira_ttf_lookup_glyph(&font, 0x0908U) == 0U);
    assert(kira_ttf_lookup_glyph(&font, 0xFFFFU) == 0U);
    assert(kira_ttf_lookup_glyph(&font, 0x1F600U) == 0U);

    /* Corrupt 1 byte in 'hhea' and verify checksum mismatch detection */
    const kira_ttf_table_record_t *hhea_rec = kira_ttf_find_table(&font, "hhea");
    assert(hhea_rec != NULL);
    buf[hhea_rec->offset + 4U] ^= 0xFFU;
    assert(!kira_ttf_verify_table_checksum(&font, hhea_rec));
    assert(kira_ttf_verify_all_checksums(&font) == KIRA_TTF_ERR_CHECKSUM);
}

static void test_checksum_unaligned_tail(void) {
    /* 5 bytes: 0x01020304 + 0x05000000 = 0x06020304 */
    const uint8_t sample[5] = { 0x01U, 0x02U, 0x03U, 0x04U, 0x05U };
    assert(kira_ttf_table_checksum(sample, sizeof(sample)) == 0x06020304U);
    assert(kira_ttf_table_checksum(NULL, 0U) == 0U);
}

static void test_rejection_and_truncation(void) {
    uint8_t buf[1024];
    size_t len = build_test_sfnt(buf, sizeof(buf), KIRA_TTF_SFNT_TRUETYPE);
    kira_ttf_font_t font;

    /* Invalid args */
    assert(kira_ttf_parse(NULL, buf, len) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_parse(&font, NULL, len) == KIRA_TTF_ERR_INVALID_ARG);

    /* Truncated header and truncated table directory / payloads */
    assert(kira_ttf_parse(&font, buf, 0U) == KIRA_TTF_ERR_TRUNCATED);
    assert(kira_ttf_parse(&font, buf, 11U) == KIRA_TTF_ERR_TRUNCATED);
    assert(kira_ttf_parse(&font, buf, 12U + 16U * 2U) == KIRA_TTF_ERR_TRUNCATED);
    assert(kira_ttf_parse(&font, buf, len - 8U) == KIRA_TTF_ERR_TRUNCATED);

    /* Invalid sfnt signature */
    uint8_t bad_sig[1024];
    memcpy(bad_sig, buf, len);
    put_u32(bad_sig, 0xDEADBEEFU);
    assert(kira_ttf_parse(&font, bad_sig, len) == KIRA_TTF_ERR_BAD_SIGNATURE);

    /* Verify strerror returns non-empty strings */
    assert(kira_ttf_strerror(KIRA_TTF_OK)[0] != '\0');
    assert(kira_ttf_strerror(KIRA_TTF_ERR_TRUNCATED)[0] != '\0');
}

static void test_fontdoor_glyph_dims_and_plan(void) {
    /* Verify KiraFontDoor RFC-W23-T2 N21 constants */
    assert(KIRA_FONTDOOR_MAX_GLYPH_PIXELS == 65536U);
    assert(KIRA_FONTDOOR_MAX_FONT_BYTES == (16U * 1024U * 1024U));
    assert(KIRA_FONTDOOR_WORKER_RECYCLE_N == 32U);

    /* Valid glyph dimensions (including exact boundary values) */
    assert(kira_ttf_validate_glyph_dims(1U, 1U) == KIRA_TTF_OK);
    assert(kira_ttf_validate_glyph_dims(64U, 64U) == KIRA_TTF_OK);
    assert(kira_ttf_validate_glyph_dims(256U, 256U) == KIRA_TTF_OK);
    assert(kira_ttf_validate_glyph_dims(4096U, 16U) == KIRA_TTF_OK);
    assert(kira_ttf_validate_glyph_dims(16U, 4096U) == KIRA_TTF_OK);

    /* Zero dimensions rejected */
    assert(kira_ttf_validate_glyph_dims(0U, 0U) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_validate_glyph_dims(0U, 64U) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_validate_glyph_dims(64U, 0U) == KIRA_TTF_ERR_INVALID_ARG);

    /* Per-axis > 4096 rejected even if product <= 65536 */
    assert(kira_ttf_validate_glyph_dims(4097U, 1U) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_validate_glyph_dims(1U, 4097U) == KIRA_TTF_ERR_INVALID_ARG);

    /* Pixel budget exceeded (> 65536) rejected */
    assert(kira_ttf_validate_glyph_dims(256U, 257U) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_validate_glyph_dims(257U, 256U) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_validate_glyph_dims(4096U, 17U) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_validate_glyph_dims(4096U, 4096U) == KIRA_TTF_ERR_INVALID_ARG);

    /* 32-bit multiplication overflow traps safely rejected */
    assert(kira_ttf_validate_glyph_dims(65536U, 65536U) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_validate_glyph_dims(0xFFFFFFFFU, 0xFFFFFFFFU) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_validate_glyph_dims(0x80000000U, 2U) == KIRA_TTF_ERR_INVALID_ARG);

    /* KiraFontDoor plan: valid cases (hinting disabled == 0) */
    assert(kira_ttf_fontdoor_plan(1U, 16U, 16U, 0) == KIRA_TTF_OK);
    assert(kira_ttf_fontdoor_plan(65536U, 256U, 256U, 0) == KIRA_TTF_OK);
    assert(kira_ttf_fontdoor_plan(KIRA_FONTDOOR_MAX_FONT_BYTES, 4096U, 16U, 0) == KIRA_TTF_OK);

    /* KiraFontDoor plan: font_bytes bounds */
    assert(kira_ttf_fontdoor_plan(0U, 32U, 32U, 0) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_fontdoor_plan((size_t)KIRA_FONTDOOR_MAX_FONT_BYTES + 1U, 32U, 32U, 0) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_fontdoor_plan(SIZE_MAX, 32U, 32U, 0) == KIRA_TTF_ERR_INVALID_ARG);

    /* KiraFontDoor plan: hinting VM must be disabled (hinting_enabled != 0 rejected) */
    assert(kira_ttf_fontdoor_plan(4096U, 32U, 32U, 1) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_fontdoor_plan(4096U, 32U, 32U, -1) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_fontdoor_plan(4096U, 32U, 32U, 42) == KIRA_TTF_ERR_INVALID_ARG);

    /* KiraFontDoor plan: invalid glyph dimensions rejected */
    assert(kira_ttf_fontdoor_plan(4096U, 0U, 32U, 0) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_fontdoor_plan(4096U, 257U, 256U, 0) == KIRA_TTF_ERR_INVALID_ARG);
    assert(kira_ttf_fontdoor_plan(4096U, 4097U, 1U, 0) == KIRA_TTF_ERR_INVALID_ARG);
}

int main(void) {
    test_valid_font(KIRA_TTF_SFNT_TRUETYPE);
    test_valid_font(KIRA_TTF_SFNT_OTTO);
    test_checksum_unaligned_tail();
    test_rejection_and_truncation();
    test_fontdoor_glyph_dims_and_plan();

    printf("PASS: test_font_ttf (TrueType+OTTO sfnt, head/hhea/maxp metrics, "
           "cmap fmt4 ASCII+Devanagari idDelta+idRangeOffset, checksums, truncation, "
           "KiraFontDoor dims+plan)\n");
    return 0;
}
