#include "kira_font_ttf.h"

#include <string.h>

/* Big-endian readers (alignment-safe, no UB) */
static uint16_t kira_ttf_read_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int16_t kira_ttf_read_i16(const uint8_t *p) {
    return (int16_t)kira_ttf_read_u16(p);
}

static uint32_t kira_ttf_read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static bool kira_ttf_tag_eq(const char a[4], const char b[4]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

uint32_t kira_ttf_table_checksum(const uint8_t *data, size_t length) {
    uint32_t sum = 0U;
    if (data == NULL || length == 0U) {
        return 0U;
    }

    size_t full_words = length / 4U;
    for (size_t i = 0U; i < full_words; ++i) {
        sum += kira_ttf_read_u32(data + i * 4U);
    }

    size_t rem = length % 4U;
    if (rem > 0U) {
        uint8_t tail[4] = {0U, 0U, 0U, 0U};
        memcpy(tail, data + full_words * 4U, rem);
        sum += kira_ttf_read_u32(tail);
    }
    return sum;
}

const kira_ttf_table_record_t *kira_ttf_find_table(const kira_ttf_font_t *font,
                                                   const char tag[4]) {
    if (font == NULL || tag == NULL) {
        return NULL;
    }
    for (uint16_t i = 0U; i < font->numTables; ++i) {
        if (kira_ttf_tag_eq(font->tables[i].tag, tag)) {
            return &font->tables[i];
        }
    }
    return NULL;
}

bool kira_ttf_verify_table_checksum(const kira_ttf_font_t *font,
                                    const kira_ttf_table_record_t *rec) {
    if (font == NULL || font->data == NULL || rec == NULL) {
        return false;
    }
    if ((size_t)rec->offset > font->size ||
        (size_t)rec->length > font->size - (size_t)rec->offset) {
        return false;
    }

    const uint8_t *tbl = font->data + rec->offset;
    uint32_t sum = kira_ttf_table_checksum(tbl, (size_t)rec->length);

    /* Per OpenType spec, 'head' checkSum excludes checkSumAdjustment at bytes 8..11 */
    if (kira_ttf_tag_eq(rec->tag, "head") && rec->length >= 12U) {
        uint32_t adj = kira_ttf_read_u32(tbl + 8U);
        sum -= adj;
    }

    return sum == rec->checkSum;
}

int kira_ttf_verify_all_checksums(const kira_ttf_font_t *font) {
    if (font == NULL || font->data == NULL) {
        return KIRA_TTF_ERR_INVALID_ARG;
    }
    for (uint16_t i = 0U; i < font->numTables; ++i) {
        if (!kira_ttf_verify_table_checksum(font, &font->tables[i])) {
            return KIRA_TTF_ERR_CHECKSUM;
        }
    }
    return KIRA_TTF_OK;
}

static int kira_ttf_parse_head(kira_ttf_font_t *font,
                               const kira_ttf_table_record_t *rec) {
    if (rec->length < 54U) {
        return KIRA_TTF_ERR_BAD_HEAD;
    }
    const uint8_t *p = font->data + rec->offset;
    uint32_t magic = kira_ttf_read_u32(p + 12U);
    if (magic != KIRA_TTF_HEAD_MAGIC) {
        return KIRA_TTF_ERR_BAD_HEAD;
    }
    uint16_t units_per_em = kira_ttf_read_u16(p + 18U);
    if (units_per_em < 16U || units_per_em > 16384U) {
        return KIRA_TTF_ERR_BAD_HEAD;
    }
    int16_t loc_fmt = kira_ttf_read_i16(p + 50U);
    if (loc_fmt != 0 && loc_fmt != 1) {
        return KIRA_TTF_ERR_BAD_HEAD;
    }

    font->head.checkSumAdjustment = kira_ttf_read_u32(p + 8U);
    font->head.magicNumber        = magic;
    font->head.flags              = kira_ttf_read_u16(p + 16U);
    font->head.unitsPerEm         = units_per_em;
    font->head.xMin               = kira_ttf_read_i16(p + 36U);
    font->head.yMin               = kira_ttf_read_i16(p + 38U);
    font->head.xMax               = kira_ttf_read_i16(p + 40U);
    font->head.yMax               = kira_ttf_read_i16(p + 42U);
    font->head.indexToLocFormat   = loc_fmt;
    return KIRA_TTF_OK;
}

static int kira_ttf_parse_hhea(kira_ttf_font_t *font,
                               const kira_ttf_table_record_t *rec) {
    if (rec->length < 36U) {
        return KIRA_TTF_ERR_BAD_HHEA;
    }
    const uint8_t *p = font->data + rec->offset;
    font->hhea.ascender         = kira_ttf_read_i16(p + 4U);
    font->hhea.descender        = kira_ttf_read_i16(p + 6U);
    font->hhea.lineGap          = kira_ttf_read_i16(p + 8U);
    font->hhea.numberOfHMetrics = kira_ttf_read_u16(p + 34U);
    return KIRA_TTF_OK;
}

static int kira_ttf_parse_maxp(kira_ttf_font_t *font,
                               const kira_ttf_table_record_t *rec) {
    if (rec->length < 6U) {
        return KIRA_TTF_ERR_BAD_MAXP;
    }
    const uint8_t *p = font->data + rec->offset;
    uint32_t ver = kira_ttf_read_u32(p + 0U);
    if (ver != 0x00005000U && ver != 0x00010000U) {
        return KIRA_TTF_ERR_BAD_MAXP;
    }
    if (ver == 0x00010000U && rec->length < 32U) {
        return KIRA_TTF_ERR_BAD_MAXP;
    }
    uint16_t num_glyphs = kira_ttf_read_u16(p + 4U);
    if (num_glyphs == 0U) {
        return KIRA_TTF_ERR_BAD_MAXP;
    }

    font->maxp.version   = ver;
    font->maxp.numGlyphs = num_glyphs;
    return KIRA_TTF_OK;
}

/* Score cmap encoding records to prefer Windows Unicode BMP (3,1) then Unicode (0,*) */
static int kira_ttf_cmap_priority(uint16_t platform_id, uint16_t encoding_id) {
    if (platform_id == 3U && encoding_id == 1U) {
        return 3; /* Windows Unicode BMP */
    }
    if (platform_id == 0U && (encoding_id == 3U || encoding_id == 4U)) {
        return 2; /* Unicode BMP / Full */
    }
    if (platform_id == 0U) {
        return 1; /* Generic Unicode */
    }
    return 0;
}

static int kira_ttf_parse_cmap(kira_ttf_font_t *font,
                               const kira_ttf_table_record_t *rec) {
    if (rec->length < 4U) {
        return KIRA_TTF_ERR_BAD_CMAP;
    }
    const uint8_t *cmap = font->data + rec->offset;
    size_t cmap_len = (size_t)rec->length;

    uint16_t version    = kira_ttf_read_u16(cmap + 0U);
    uint16_t num_tables = kira_ttf_read_u16(cmap + 2U);
    if (version != 0U || num_tables == 0U) {
        return KIRA_TTF_ERR_BAD_CMAP;
    }
    if ((size_t)num_tables > (cmap_len - 4U) / 8U) {
        return KIRA_TTF_ERR_TRUNCATED;
    }

    int best_prio = -1;
    kira_ttf_cmap_fmt4_t best;
    memset(&best, 0, sizeof(best));

    for (uint16_t i = 0U; i < num_tables; ++i) {
        const uint8_t *er = cmap + 4U + (size_t)i * 8U;
        uint16_t platform_id = kira_ttf_read_u16(er + 0U);
        uint16_t encoding_id = kira_ttf_read_u16(er + 2U);
        uint32_t sub_off     = kira_ttf_read_u32(er + 4U);

        if ((size_t)sub_off > cmap_len || cmap_len - (size_t)sub_off < 14U) {
            continue;
        }
        const uint8_t *sub = cmap + sub_off;
        uint16_t format = kira_ttf_read_u16(sub + 0U);
        if (format != 4U) {
            continue;
        }

        uint16_t sub_len = kira_ttf_read_u16(sub + 2U);
        if (sub_len < 16U || (size_t)sub_len > cmap_len - (size_t)sub_off) {
            return KIRA_TTF_ERR_TRUNCATED;
        }

        uint16_t seg_count_x2 = kira_ttf_read_u16(sub + 6U);
        if (seg_count_x2 < 2U || (seg_count_x2 & 1U) != 0U) {
            return KIRA_TTF_ERR_BAD_CMAP;
        }

        /* 14-byte header + 4 arrays of segCountX2 + 2-byte reservedPad */
        size_t min_needed = 16U + 4U * (size_t)seg_count_x2;
        if (min_needed > (size_t)sub_len) {
            return KIRA_TTF_ERR_TRUNCATED;
        }

        int prio = kira_ttf_cmap_priority(platform_id, encoding_id);
        if (prio > best_prio) {
            best_prio                = prio;
            best.subtable_offset     = (size_t)rec->offset + (size_t)sub_off;
            best.subtable_length     = sub_len;
            best.platform_id         = platform_id;
            best.encoding_id         = encoding_id;
            best.seg_count           = (uint16_t)(seg_count_x2 / 2U);
            best.end_code_off        = 14U;
            best.start_code_off      = 16U + (size_t)seg_count_x2;
            best.id_delta_off        = 16U + 2U * (size_t)seg_count_x2;
            best.id_range_offset_off = 16U + 3U * (size_t)seg_count_x2;
        }
    }

    if (best_prio < 0) {
        return KIRA_TTF_ERR_BAD_CMAP;
    }

    font->cmap4     = best;
    font->has_cmap4 = true;
    return KIRA_TTF_OK;
}

int kira_ttf_parse(kira_ttf_font_t *font, const uint8_t *data, size_t size) {
    if (font == NULL || data == NULL) {
        return KIRA_TTF_ERR_INVALID_ARG;
    }
    memset(font, 0, sizeof(*font));

    /* Offset table is 12 bytes */
    if (size < 12U) {
        return KIRA_TTF_ERR_TRUNCATED;
    }

    uint32_t sfnt_ver   = kira_ttf_read_u32(data + 0U);
    uint16_t num_tables = kira_ttf_read_u16(data + 4U);

    if (sfnt_ver != KIRA_TTF_SFNT_TRUETYPE && sfnt_ver != KIRA_TTF_SFNT_OTTO) {
        return KIRA_TTF_ERR_BAD_SIGNATURE;
    }
    if (num_tables == 0U || num_tables > KIRA_TTF_MAX_TABLES) {
        return KIRA_TTF_ERR_BAD_TABLE_DIR;
    }
    if ((size_t)num_tables > (size - 12U) / 16U) {
        return KIRA_TTF_ERR_TRUNCATED;
    }

    font->data        = data;
    font->size        = size;
    font->sfntVersion = sfnt_ver;
    font->numTables   = num_tables;

    for (uint16_t i = 0U; i < num_tables; ++i) {
        const uint8_t *rec_p = data + 12U + (size_t)i * 16U;
        kira_ttf_table_record_t *dst = &font->tables[i];
        memcpy(dst->tag, rec_p, 4U);
        dst->checkSum = kira_ttf_read_u32(rec_p + 4U);
        dst->offset   = kira_ttf_read_u32(rec_p + 8U);
        dst->length   = kira_ttf_read_u32(rec_p + 12U);

        if ((size_t)dst->offset > size ||
            (size_t)dst->length > size - (size_t)dst->offset) {
            return KIRA_TTF_ERR_TRUNCATED;
        }
    }

    const kira_ttf_table_record_t *head_rec = kira_ttf_find_table(font, "head");
    const kira_ttf_table_record_t *hhea_rec = kira_ttf_find_table(font, "hhea");
    const kira_ttf_table_record_t *maxp_rec = kira_ttf_find_table(font, "maxp");
    const kira_ttf_table_record_t *cmap_rec = kira_ttf_find_table(font, "cmap");

    if (head_rec == NULL || hhea_rec == NULL ||
        maxp_rec == NULL || cmap_rec == NULL) {
        return KIRA_TTF_ERR_MISSING_TABLE;
    }

    int rc = kira_ttf_parse_head(font, head_rec);
    if (rc != KIRA_TTF_OK) {
        return rc;
    }

    rc = kira_ttf_parse_hhea(font, hhea_rec);
    if (rc != KIRA_TTF_OK) {
        return rc;
    }

    rc = kira_ttf_parse_maxp(font, maxp_rec);
    if (rc != KIRA_TTF_OK) {
        return rc;
    }

    rc = kira_ttf_parse_cmap(font, cmap_rec);
    if (rc != KIRA_TTF_OK) {
        return rc;
    }

    return KIRA_TTF_OK;
}

uint16_t kira_ttf_lookup_glyph(const kira_ttf_font_t *font, uint32_t codepoint) {
    if (font == NULL || font->data == NULL || !font->has_cmap4) {
        return 0U;
    }
    /* cmap Format 4 covers Unicode BMP only (U+0000..U+FFFF) */
    if (codepoint > 0xFFFFU) {
        return 0U;
    }

    const kira_ttf_cmap_fmt4_t *c4 = &font->cmap4;
    if (c4->subtable_offset > font->size ||
        (size_t)c4->subtable_length > font->size - c4->subtable_offset) {
        return 0U;
    }

    const uint8_t *sub = font->data + c4->subtable_offset;
    uint16_t cp = (uint16_t)codepoint;

    /* Binary search for the first segment where endCode[seg] >= cp */
    uint16_t lo = 0U;
    uint16_t hi = c4->seg_count;
    while (lo < hi) {
        uint16_t mid = (uint16_t)(lo + (hi - lo) / 2U);
        uint16_t end_code = kira_ttf_read_u16(sub + c4->end_code_off + (size_t)mid * 2U);
        if (end_code < cp) {
            lo = (uint16_t)(mid + 1U);
        } else {
            hi = mid;
        }
    }

    if (lo >= c4->seg_count) {
        return 0U;
    }

    uint16_t end_code = kira_ttf_read_u16(sub + c4->end_code_off + (size_t)lo * 2U);
    uint16_t start_code = kira_ttf_read_u16(sub + c4->start_code_off + (size_t)lo * 2U);
    if (cp < start_code || cp > end_code) {
        return 0U;
    }
    /* Sentinel segment 0xFFFF..0xFFFF maps to .notdef unless explicitly overridden */
    if (start_code == 0xFFFFU && end_code == 0xFFFFU) {
        return 0U;
    }

    uint16_t id_delta = kira_ttf_read_u16(sub + c4->id_delta_off + (size_t)lo * 2U);
    uint16_t id_range_offset = kira_ttf_read_u16(sub + c4->id_range_offset_off + (size_t)lo * 2U);

    uint16_t glyph_id = 0U;
    if (id_range_offset == 0U) {
        glyph_id = (uint16_t)((cp + id_delta) & 0xFFFFU);
    } else {
        /*
         * OpenType spec: glyphIndexAddress = idRangeOffset[i] +
         *   2 * (c - startCode[i]) + &idRangeOffset[i]
         */
        size_t range_entry_off = c4->id_range_offset_off + (size_t)lo * 2U;
        size_t glyph_off = range_entry_off +
                           (size_t)id_range_offset +
                           (size_t)(cp - start_code) * 2U;

        if (glyph_off + 2U > (size_t)c4->subtable_length) {
            return 0U;
        }
        uint16_t raw_gid = kira_ttf_read_u16(sub + glyph_off);
        if (raw_gid == 0U) {
            return 0U;
        }
        glyph_id = (uint16_t)((raw_gid + id_delta) & 0xFFFFU);
    }

    if (glyph_id >= font->maxp.numGlyphs) {
        return 0U;
    }
    return glyph_id;
}

const char *kira_ttf_strerror(int status) {
    switch (status) {
        case KIRA_TTF_OK:                return "ok";
        case KIRA_TTF_ERR_INVALID_ARG:   return "invalid argument";
        case KIRA_TTF_ERR_TRUNCATED:     return "truncated sfnt buffer";
        case KIRA_TTF_ERR_BAD_SIGNATURE: return "unsupported sfnt signature";
        case KIRA_TTF_ERR_BAD_TABLE_DIR: return "invalid table directory";
        case KIRA_TTF_ERR_MISSING_TABLE: return "missing required sfnt table";
        case KIRA_TTF_ERR_BAD_HEAD:      return "invalid head table";
        case KIRA_TTF_ERR_BAD_HHEA:      return "invalid hhea table";
        case KIRA_TTF_ERR_BAD_MAXP:      return "invalid maxp table";
        case KIRA_TTF_ERR_BAD_CMAP:      return "invalid cmap table";
        case KIRA_TTF_ERR_CHECKSUM:      return "table checksum mismatch";
        default:                         return "unknown error";
    }
}

int kira_ttf_validate_glyph_dims(uint32_t w, uint32_t h) {
    if (w == 0U || h == 0U || w > 4096U || h > 4096U) {
        return KIRA_TTF_ERR_INVALID_ARG;
    }
    if ((uint64_t)w * (uint64_t)h > (uint64_t)KIRA_FONTDOOR_MAX_GLYPH_PIXELS) {
        return KIRA_TTF_ERR_INVALID_ARG;
    }
    return KIRA_TTF_OK;
}

int kira_ttf_fontdoor_plan(size_t font_bytes, uint32_t w, uint32_t h,
                           int hinting_enabled) {
    if (font_bytes == 0U || font_bytes > (size_t)KIRA_FONTDOOR_MAX_FONT_BYTES) {
        return KIRA_TTF_ERR_INVALID_ARG;
    }
    if (hinting_enabled != 0) {
        return KIRA_TTF_ERR_INVALID_ARG;
    }
    return kira_ttf_validate_glyph_dims(w, h);
}
