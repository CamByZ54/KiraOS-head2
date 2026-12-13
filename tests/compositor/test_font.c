#include "kira_font.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                      \
    if (cond) {                                                    \
        g_pass++;                                                  \
    } else {                                                       \
        g_fail++;                                                  \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
    }                                                              \
} while (0)

/* Big-endian writers for constructing synthetic SFNT binaries */
static void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_i16_be(uint8_t *p, int16_t v) {
    write_u16_be(p, (uint16_t)v);
}

static void write_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

/*
 * Build a standards-compliant synthetic SFNT font in memory with:
 *   - SFNT version (`0x00010000` TrueType or `OTTO` OpenType CFF)
 *   - 4 tables in ascending tag order: 'cmap', 'head', 'hhea', 'maxp'
 *   - 'head': unitsPerEm=2048, magic=0x5F0F3CF5, bbox=(-200,-400,1800,1900)
 *   - 'hhea': ascender=1854, descender=-434, lineGap=67, advanceWidthMax=2048
 *   - 'maxp': v1.0 (TrueType) or v0.5 (OTTO), numGlyphs=128
 *   - 'cmap': 2 encoding records:
 *       1) Platform 0 (Unicode), Encoding 3 -> Format 4 subtable
 *       2) Platform 3 (Windows), Encoding 1 -> Format 4 subtable (preferred)
 *     Segments in Format 4:
 *       seg 0: U+0020..U+0020 (space) -> idDelta = -31  => glyph 1
 *       seg 1: U+0041..U+005A ('A'..'Z') -> idDelta = -63 => glyphs 2..27
 *       seg 2: U+0061..U+0063 ('a'..'c') -> idRangeOffset -> glyphIdArray {40, 41, 0} + idDelta=0
 *       seg 3: U+0915..U+0917 (Devanagari Ka..Ga) -> idDelta = -2275 => glyphs 50..52
 *       seg 4: U+FFFF..U+FFFF (sentinel) -> idDelta = 1 => glyph 0
 */
static size_t build_synthetic_sfnt(uint8_t *out, size_t cap, uint32_t sfnt_ver) {
    memset(out, 0, cap);

    /* 1. Build 'head' (54 bytes) */
    uint8_t head[54];
    memset(head, 0, sizeof(head));
    write_u16_be(head + 0, 1U);                 /* majorVersion */
    write_u16_be(head + 2, 0U);                 /* minorVersion */
    write_u32_be(head + 4, 0x00010000U);        /* fontRevision 1.0 */
    write_u32_be(head + 8, 0x12345678U);        /* checkSumAdjustment (excluded) */
    write_u32_be(head + 12, KIRA_FONT_HEAD_MAGIC);
    write_u16_be(head + 16, 0x000BU);           /* flags */
    write_u16_be(head + 18, 2048U);             /* unitsPerEm */
    write_i16_be(head + 36, -200);              /* xMin */
    write_i16_be(head + 38, -400);              /* yMin */
    write_i16_be(head + 40, 1800);              /* xMax */
    write_i16_be(head + 42, 1900);              /* yMax */
    write_u16_be(head + 44, 0x0001U);           /* macStyle (Bold) */
    write_u16_be(head + 46, 8U);                /* lowestRecPPEM */
    write_i16_be(head + 48, 2);                 /* fontDirectionHint */
    write_i16_be(head + 50, 1);                 /* indexToLocFormat (long) */
    write_i16_be(head + 52, 0);                 /* glyphDataFormat */

    /* 2. Build 'hhea' (36 bytes) */
    uint8_t hhea[36];
    memset(hhea, 0, sizeof(hhea));
    write_u16_be(hhea + 0, 1U);                 /* majorVersion */
    write_u16_be(hhea + 2, 0U);                 /* minorVersion */
    write_i16_be(hhea + 4, 1854);               /* ascender */
    write_i16_be(hhea + 6, -434);               /* descender */
    write_i16_be(hhea + 8, 67);                 /* lineGap */
    write_u16_be(hhea + 10, 2048U);             /* advanceWidthMax */
    write_i16_be(hhea + 32, 0);                 /* metricDataFormat */
    write_u16_be(hhea + 34, 128U);              /* numberOfHMetrics */

    /* 3. Build 'maxp' (32 bytes for TrueType, 6 bytes for OTTO CFF) */
    uint8_t maxp[32];
    memset(maxp, 0, sizeof(maxp));
    size_t maxp_len = (sfnt_ver == KIRA_FONT_SFNT_OPENTYPE) ? 6U : 32U;
    write_u32_be(maxp + 0, (sfnt_ver == KIRA_FONT_SFNT_OPENTYPE)
                               ? KIRA_FONT_MAXP_V05
                               : KIRA_FONT_MAXP_V10);
    write_u16_be(maxp + 4, 128U);               /* numGlyphs */

    /* 4. Build 'cmap' with 2 encoding records sharing 1 Format 4 subtable */
    const uint16_t seg_count = 5U;
    const uint16_t seg_cnt_x2 = seg_count * 2U; /* 10 */
    const uint16_t glyph_arr_count = 3U;        /* for 'a', 'b', 'c' */
    const uint16_t sub4_len = (uint16_t)(16U + 4U * seg_cnt_x2 + 2U * glyph_arr_count);
    /* 16 + 40 + 6 = 62 bytes */
    const uint32_t sub4_off = 4U + 2U * 8U;     /* 20 bytes */
    const size_t cmap_len = (size_t)sub4_off + (size_t)sub4_len;

    uint8_t cmap[128];
    memset(cmap, 0, sizeof(cmap));
    write_u16_be(cmap + 0, 0U);                 /* version */
    write_u16_be(cmap + 2, 2U);                 /* numTables */

    /* Record 0: Unicode BMP (0, 3) */
    write_u16_be(cmap + 4, KIRA_FONT_PLATFORM_UNICODE);
    write_u16_be(cmap + 6, KIRA_FONT_ENC_UNI_BMP);
    write_u32_be(cmap + 8, sub4_off);

    /* Record 1: Windows Unicode BMP (3, 1) */
    write_u16_be(cmap + 12, KIRA_FONT_PLATFORM_WINDOWS);
    write_u16_be(cmap + 14, KIRA_FONT_ENC_WIN_BMP);
    write_u32_be(cmap + 16, sub4_off);

    uint8_t *s = cmap + sub4_off;
    write_u16_be(s + 0, 4U);                    /* format 4 */
    write_u16_be(s + 2, sub4_len);              /* length */
    write_u16_be(s + 4, 0U);                    /* language */
    write_u16_be(s + 6, seg_cnt_x2);            /* segCountX2 */
    write_u16_be(s + 8, 8U);                    /* searchRange = 2 * 2^2 */
    write_u16_be(s + 10, 2U);                   /* entrySelector = log2(4) */
    write_u16_be(s + 12, 2U);                   /* rangeShift = 10 - 8 */

    const uint16_t end_codes[5]   = {0x0020U, 0x005AU, 0x0063U, 0x0917U, 0xFFFFU};
    const uint16_t start_codes[5] = {0x0020U, 0x0041U, 0x0061U, 0x0915U, 0xFFFFU};
    const int16_t  id_deltas[5]   = {-31,     -63,     0,       -2275,   1};
    /*
     * idRangeOffset for seg 2:
     *   idRangeOffset[2] is at index 2 of a 5-element array, so distance from
     *   &idRangeOffset[2] to glyphIdArray[0] is (5 - 2) * 2 = 6 bytes.
     */
    const uint16_t id_ranges[5]   = {0U,      0U,      6U,      0U,      0U};
    const uint16_t glyph_arr[3]   = {40U, 41U, 0U};

    uint8_t *p_end   = s + 14U;
    uint8_t *p_pad   = s + 14U + seg_cnt_x2;
    uint8_t *p_start = s + 16U + seg_cnt_x2;
    uint8_t *p_delta = s + 16U + 2U * seg_cnt_x2;
    uint8_t *p_range = s + 16U + 3U * seg_cnt_x2;
    uint8_t *p_garr  = s + 16U + 4U * seg_cnt_x2;

    write_u16_be(p_pad, 0U);
    for (uint16_t i = 0; i < seg_count; ++i) {
        write_u16_be(p_end + 2U * i, end_codes[i]);
        write_u16_be(p_start + 2U * i, start_codes[i]);
        write_i16_be(p_delta + 2U * i, id_deltas[i]);
        write_u16_be(p_range + 2U * i, id_ranges[i]);
    }
    for (uint16_t i = 0; i < glyph_arr_count; ++i) {
        write_u16_be(p_garr + 2U * i, glyph_arr[i]);
    }

    /* Assemble SFNT Offset Table + 4 Table Directory Records */
    const uint16_t num_tables = 4U;
    write_u32_be(out + 0, sfnt_ver);
    write_u16_be(out + 4, num_tables);
    write_u16_be(out + 6, 64U);                 /* searchRange = 16 * 4 */
    write_u16_be(out + 8, 2U);                  /* entrySelector = 2 */
    write_u16_be(out + 10, 0U);                 /* rangeShift */

    struct {
        uint32_t       tag;
        const uint8_t *ptr;
        size_t         len;
    } entries[4] = {
        {KIRA_FONT_TAG_CMAP, cmap, cmap_len},
        {KIRA_FONT_TAG_HEAD, head, sizeof(head)},
        {KIRA_FONT_TAG_HHEA, hhea, sizeof(hhea)},
        {KIRA_FONT_TAG_MAXP, maxp, maxp_len}
    };

    size_t cursor = KIRA_FONT_OFFSET_TABLE_LEN + (size_t)num_tables * KIRA_FONT_TABLE_REC_LEN;
    for (uint16_t i = 0; i < num_tables; ++i) {
        /* 4-byte align table offset per SFNT spec */
        cursor = (cursor + 3U) & ~3U;
        if (cursor + entries[i].len > cap) {
            return 0U;
        }
        memcpy(out + cursor, entries[i].ptr, entries[i].len);

        uint32_t csum = kira_font_calc_checksum(entries[i].ptr, entries[i].len);
        if (entries[i].tag == KIRA_FONT_TAG_HEAD) {
            /* Exclude checkSumAdjustment field at bytes [8..11] */
            csum -= 0x12345678U;
        }

        uint8_t *rec = out + KIRA_FONT_OFFSET_TABLE_LEN + (size_t)i * KIRA_FONT_TABLE_REC_LEN;
        write_u32_be(rec + 0, entries[i].tag);
        write_u32_be(rec + 4, csum);
        write_u32_be(rec + 8, (uint32_t)cursor);
        write_u32_be(rec + 12, (uint32_t)entries[i].len);

        cursor += entries[i].len;
    }

    return cursor;
}

static void test_valid_truetype_font(void) {
    uint8_t buf[512];
    size_t len = build_synthetic_sfnt(buf, sizeof(buf), KIRA_FONT_SFNT_TRUETYPE);
    CHECK(len > 0U, "synthetic TrueType SFNT constructed");

    kira_font_t font;
    int rc = kira_font_parse(buf, len, &font);
    CHECK(rc == KIRA_FONT_OK, "parse valid TrueType SFNT returns OK");
    CHECK(font.sfnt_version == KIRA_FONT_SFNT_TRUETYPE, "sfnt_version == 0x00010000");
    CHECK(!font.is_cff, "TrueType font is_cff == false");
    CHECK(font.num_tables == 4U, "num_tables == 4");
    CHECK(font.stored_table_count == 4U, "stored_table_count == 4");

    /* Table directory lookup + checksum verification */
    const kira_font_table_record_t *t_head = kira_font_find_table(&font, KIRA_FONT_TAG_HEAD);
    const kira_font_table_record_t *t_hhea = kira_font_find_table(&font, KIRA_FONT_TAG_HHEA);
    const kira_font_table_record_t *t_maxp = kira_font_find_table(&font, KIRA_FONT_TAG_MAXP);
    const kira_font_table_record_t *t_cmap = kira_font_find_table(&font, KIRA_FONT_TAG_CMAP);
    CHECK(t_head != NULL && strcmp(t_head->tag_str, "head") == 0, "found 'head' table");
    CHECK(t_hhea != NULL && strcmp(t_hhea->tag_str, "hhea") == 0, "found 'hhea' table");
    CHECK(t_maxp != NULL && strcmp(t_maxp->tag_str, "maxp") == 0, "found 'maxp' table");
    CHECK(t_cmap != NULL && strcmp(t_cmap->tag_str, "cmap") == 0, "found 'cmap' table");
    CHECK(kira_font_find_table(&font, KIRA_FONT_TAG('G', 'S', 'U', 'B')) == NULL,
          "missing optional table returns NULL");

    CHECK(kira_font_verify_table_checksum(&font, KIRA_FONT_TAG_HEAD), "head checksum valid");
    CHECK(kira_font_verify_table_checksum(&font, KIRA_FONT_TAG_HHEA), "hhea checksum valid");
    CHECK(kira_font_verify_table_checksum(&font, KIRA_FONT_TAG_MAXP), "maxp checksum valid");
    CHECK(kira_font_verify_table_checksum(&font, KIRA_FONT_TAG_CMAP), "cmap checksum valid");

    /* Extracted metrics */
    CHECK(font.units_per_em == 2048U, "unitsPerEm == 2048");
    CHECK(font.x_min == -200 && font.y_min == -400 &&
          font.x_max == 1800 && font.y_max == 1900, "head bounding box matches");
    CHECK(font.index_to_loc_format == 1, "indexToLocFormat == 1");
    CHECK(font.ascender == 1854, "hhea ascender == 1854");
    CHECK(font.descender == -434, "hhea descender == -434");
    CHECK(font.line_gap == 67, "hhea lineGap == 67");
    CHECK(font.advance_width_max == 2048U, "hhea advanceWidthMax == 2048");
    CHECK(font.num_glyphs == 128U, "maxp numGlyphs == 128");
    CHECK(font.maxp_version == KIRA_FONT_MAXP_V10, "maxp v1.0 for TrueType");

    /* cmap Format 4 selection (Windows 3,1 preferred over Unicode 0,3) */
    CHECK(font.has_cmap4, "has_cmap4 == true");
    CHECK(font.cmap4.platform_id == KIRA_FONT_PLATFORM_WINDOWS, "preferred platform 3");
    CHECK(font.cmap4.encoding_id == KIRA_FONT_ENC_WIN_BMP, "preferred encoding 1");
    CHECK(font.cmap4.seg_count == 5U, "cmap4 seg_count == 5");

    /* cmap Format 4 lookups: delta segments, idRangeOffset array, unmapped, non-BMP */
    CHECK(kira_font_lookup_glyph(&font, 0x0020U) == 1U, "U+0020 space -> glyph 1");
    CHECK(kira_font_lookup_glyph(&font, 'A') == 2U, "U+0041 'A' -> glyph 2");
    CHECK(kira_font_lookup_glyph(&font, 'M') == 14U, "U+004D 'M' -> glyph 14");
    CHECK(kira_font_lookup_glyph(&font, 'Z') == 27U, "U+005A 'Z' -> glyph 27");
    CHECK(kira_font_lookup_glyph(&font, 'a') == 40U, "U+0061 'a' (idRangeOffset) -> glyph 40");
    CHECK(kira_font_lookup_glyph(&font, 'b') == 41U, "U+0062 'b' (idRangeOffset) -> glyph 41");
    CHECK(kira_font_lookup_glyph(&font, 'c') == 0U, "U+0063 'c' (explicit 0 in glyphIdArray) -> .notdef");
    CHECK(kira_font_lookup_glyph(&font, 0x0915U) == 50U, "U+0915 Devanagari Ka -> glyph 50");
    CHECK(kira_font_lookup_glyph(&font, 0x0917U) == 52U, "U+0917 Devanagari Ga -> glyph 52");

    /* Unmapped BMP & non-BMP codepoints */
    CHECK(kira_font_lookup_glyph(&font, '0') == 0U, "unmapped '0' -> .notdef (0)");
    CHECK(kira_font_lookup_glyph(&font, 0xFFFFU) == 0U, "sentinel U+FFFF -> .notdef (0)");
    CHECK(kira_font_lookup_glyph(&font, 0x1F600U) == 0U, "non-BMP U+1F600 -> .notdef (0)");

    uint16_t gid = 999U;
    CHECK(kira_font_map_codepoint(&font, 'A', &gid) == KIRA_FONT_OK && gid == 2U,
          "kira_font_map_codepoint('A') returns OK and gid=2");
}

static void test_valid_opentype_otto_font(void) {
    uint8_t buf[512];
    size_t len = build_synthetic_sfnt(buf, sizeof(buf), KIRA_FONT_SFNT_OPENTYPE);
    CHECK(len > 0U, "synthetic OpenType OTTO SFNT constructed");

    kira_font_t font;
    int rc = kira_font_parse(buf, len, &font);
    CHECK(rc == KIRA_FONT_OK, "parse valid OTTO OpenType SFNT returns OK");
    CHECK(font.sfnt_version == KIRA_FONT_SFNT_OPENTYPE, "sfnt_version == 'OTTO'");
    CHECK(font.is_cff, "OpenType OTTO font is_cff == true");
    CHECK(font.maxp_version == KIRA_FONT_MAXP_V05, "maxp v0.5 for OTTO");
    CHECK(font.num_glyphs == 128U, "OTTO numGlyphs == 128");
    CHECK(kira_font_lookup_glyph(&font, 'Z') == 27U, "OTTO cmap4 lookup 'Z' -> 27");
}

static void test_malformed_inputs(void) {
    uint8_t valid_buf[512];
    size_t valid_len = build_synthetic_sfnt(valid_buf, sizeof(valid_buf), KIRA_FONT_SFNT_TRUETYPE);
    uint8_t bad[512];
    kira_font_t font;

    /* 1. NULL arguments */
    CHECK(kira_font_parse(NULL, valid_len, &font) == KIRA_FONT_ERR_ARGS, "reject NULL data");
    CHECK(kira_font_parse(valid_buf, valid_len, NULL) == KIRA_FONT_ERR_ARGS, "reject NULL out");

    /* 2. Truncated header */
    CHECK(kira_font_parse(valid_buf, 8U, &font) == KIRA_FONT_ERR_TRUNCATED,
          "reject truncated SFNT header");

    /* 3. Bad SFNT signature */
    memcpy(bad, valid_buf, valid_len);
    write_u32_be(bad + 0, 0xDEADBEEFU);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_SIGNATURE,
          "reject invalid SFNT signature");

    /* 4. Zero tables */
    memcpy(bad, valid_buf, valid_len);
    write_u16_be(bad + 4, 0U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_TABLE_DIR,
          "reject numTables == 0");

    /* 5. Truncated table directory */
    memcpy(bad, valid_buf, valid_len);
    write_u16_be(bad + 4, 100U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_TRUNCATED,
          "reject truncated table directory");

    /* 6. Out-of-bounds table offset/length */
    memcpy(bad, valid_buf, valid_len);
    write_u32_be(bad + 12 + 8, 0x00FFFFFFU); /* record 0 offset OOB */
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_TABLE_DIR,
          "reject OOB table offset");

    /* 7. Integer-overflow table offset + length */
    memcpy(bad, valid_buf, valid_len);
    write_u32_be(bad + 12 + 8, 0xFFFFFFF0U);
    write_u32_be(bad + 12 + 12, 0x00000040U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_TABLE_DIR,
          "reject overflow table offset + length");

    /* 8. Missing required table (rename 'hhea' to 'xxxx') */
    memcpy(bad, valid_buf, valid_len);
    write_u32_be(bad + 12 + 2 * 16, KIRA_FONT_TAG('x', 'x', 'x', 'x'));
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_MISSING_TABLE,
          "reject missing 'hhea' table");

    /* 9. Bad 'head' magicNumber */
    kira_font_t ref;
    CHECK(kira_font_parse(valid_buf, valid_len, &ref) == KIRA_FONT_OK, "ref parse ok");
    const kira_font_table_record_t *r_head = kira_font_find_table(&ref, KIRA_FONT_TAG_HEAD);
    const kira_font_table_record_t *r_maxp = kira_font_find_table(&ref, KIRA_FONT_TAG_MAXP);
    const kira_font_table_record_t *r_cmap = kira_font_find_table(&ref, KIRA_FONT_TAG_CMAP);

    memcpy(bad, valid_buf, valid_len);
    write_u32_be(bad + r_head->offset + 12U, 0x11223344U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_HEAD,
          "reject invalid head magicNumber");

    /* 10. Invalid unitsPerEm (0) */
    memcpy(bad, valid_buf, valid_len);
    write_u16_be(bad + r_head->offset + 18U, 0U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_HEAD,
          "reject unitsPerEm == 0");

    /* 11. Invalid maxp numGlyphs == 0 */
    memcpy(bad, valid_buf, valid_len);
    write_u16_be(bad + r_maxp->offset + 4U, 0U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_MAXP,
          "reject maxp numGlyphs == 0");

    /* 12. Corrupted cmap Format 4: odd segCountX2 */
    memcpy(bad, valid_buf, valid_len);
    write_u16_be(bad + ref.cmap4.subtable_offset + 6U, 9U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_CMAP,
          "reject odd cmap4 segCountX2");

    /* 13. Corrupted cmap Format 4: OOB idRangeOffset */
    memcpy(bad, valid_buf, valid_len);
    size_t seg2_range_off = ref.cmap4.subtable_offset + 16U + 3U * 10U + 2U * 2U;
    write_u16_be(bad + seg2_range_off, 0x0FF0U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_CMAP,
          "reject OOB cmap4 idRangeOffset");

    /* 14. Unsupported cmap format (change format 4 -> format 12) */
    memcpy(bad, valid_buf, valid_len);
    write_u16_be(bad + ref.cmap4.subtable_offset + 0U, 12U);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_UNSUPPORTED,
          "reject cmap without Format 4 subtable");

    /* 15. Corrupted cmap subtable offset beyond cmap table length */
    memcpy(bad, valid_buf, valid_len);
    write_u32_be(bad + r_cmap->offset + 8U, 0x0000FFFFU);
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_ERR_CMAP,
          "reject OOB cmap subtable offset");

    /* 16. Checksum mismatch detection */
    memcpy(bad, valid_buf, valid_len);
    bad[r_maxp->offset + 10U] ^= 0xFFU; /* flip unused maxp v1.0 field */
    CHECK(kira_font_parse(bad, valid_len, &font) == KIRA_FONT_OK,
          "structurally valid font parses");
    CHECK(!kira_font_verify_table_checksum(&font, KIRA_FONT_TAG_MAXP),
          "checksum mismatch detected on mutated maxp table");

    /* 17. Error string helper sanity */
    CHECK(strcmp(kira_font_strerror(KIRA_FONT_OK), "OK") == 0, "strerror(OK)");
    CHECK(kira_font_strerror(KIRA_FONT_ERR_CMAP)[0] != '\0', "strerror(ERR_CMAP)");
}

int main(void) {
    printf("=== KiraOS v0.9.0 SFNT Font & cmap Inspector Tests ===\n");
    test_valid_truetype_font();
    test_valid_opentype_otto_font();
    test_malformed_inputs();
    printf("Results: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
