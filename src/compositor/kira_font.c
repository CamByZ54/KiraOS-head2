#include "kira_font.h"

#include <string.h>

/* Big-endian readers (alignment-safe, pure C11) */
static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int16_t read_i16_be(const uint8_t *p) {
    return (int16_t)read_u16_be(p);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

void kira_font_tag_to_str(uint32_t tag, char out[5]) {
    if (!out) {
        return;
    }
    out[0] = (char)((tag >> 24) & 0xFFU);
    out[1] = (char)((tag >> 16) & 0xFFU);
    out[2] = (char)((tag >> 8) & 0xFFU);
    out[3] = (char)(tag & 0xFFU);
    out[4] = '\0';
}

uint32_t kira_font_calc_checksum(const uint8_t *table_data, size_t table_len) {
    if (!table_data || table_len == 0U) {
        return 0U;
    }

    uint32_t sum = 0U;
    size_t full_words = table_len / 4U;
    for (size_t i = 0; i < full_words; ++i) {
        sum += read_u32_be(table_data + (i * 4U));
    }

    size_t rem = table_len & 3U;
    if (rem > 0U) {
        uint8_t tail[4] = {0, 0, 0, 0};
        for (size_t i = 0; i < rem; ++i) {
            tail[i] = table_data[(full_words * 4U) + i];
        }
        sum += read_u32_be(tail);
    }

    return sum;
}

static int parse_head_table(const uint8_t *buf, size_t len, kira_font_t *out) {
    if (len < KIRA_FONT_HEAD_MIN_LEN) {
        return KIRA_FONT_ERR_HEAD;
    }

    uint16_t major = read_u16_be(buf + 0);
    uint16_t minor = read_u16_be(buf + 2);
    uint32_t magic = read_u32_be(buf + 12);
    uint16_t upem  = read_u16_be(buf + 18);
    int16_t  loca_fmt = read_i16_be(buf + 50);
    int16_t  glyph_fmt = read_i16_be(buf + 52);

    if (major != 1U || minor != 0U) {
        return KIRA_FONT_ERR_HEAD;
    }
    if (magic != KIRA_FONT_HEAD_MAGIC) {
        return KIRA_FONT_ERR_HEAD;
    }
    /* OpenType spec: unitsPerEm must be in [16, 16384] */
    if (upem < 16U || upem > 16384U) {
        return KIRA_FONT_ERR_HEAD;
    }
    if (loca_fmt != 0 && loca_fmt != 1) {
        return KIRA_FONT_ERR_HEAD;
    }
    if (glyph_fmt != 0) {
        return KIRA_FONT_ERR_HEAD;
    }

    out->head_flags          = read_u16_be(buf + 16);
    out->units_per_em        = upem;
    out->x_min               = read_i16_be(buf + 36);
    out->y_min               = read_i16_be(buf + 38);
    out->x_max               = read_i16_be(buf + 40);
    out->y_max               = read_i16_be(buf + 42);
    out->mac_style           = read_u16_be(buf + 44);
    out->lowest_rec_ppem     = read_u16_be(buf + 46);
    out->index_to_loc_format = loca_fmt;
    return KIRA_FONT_OK;
}

static int parse_hhea_table(const uint8_t *buf, size_t len, kira_font_t *out) {
    if (len < KIRA_FONT_HHEA_MIN_LEN) {
        return KIRA_FONT_ERR_HHEA;
    }

    uint16_t major = read_u16_be(buf + 0);
    uint16_t minor = read_u16_be(buf + 2);
    int16_t  metric_fmt = read_i16_be(buf + 32);

    if (major != 1U || minor != 0U) {
        return KIRA_FONT_ERR_HHEA;
    }
    if (metric_fmt != 0) {
        return KIRA_FONT_ERR_HHEA;
    }

    out->ascender           = read_i16_be(buf + 4);
    out->descender          = read_i16_be(buf + 6);
    out->line_gap           = read_i16_be(buf + 8);
    out->advance_width_max  = read_u16_be(buf + 10);
    out->number_of_hmetrics = read_u16_be(buf + 34);
    return KIRA_FONT_OK;
}

static int parse_maxp_table(const uint8_t *buf, size_t len, kira_font_t *out) {
    if (len < KIRA_FONT_MAXP_V05_LEN) {
        return KIRA_FONT_ERR_MAXP;
    }

    uint32_t version = read_u32_be(buf + 0);
    if (version == KIRA_FONT_MAXP_V10) {
        if (len < KIRA_FONT_MAXP_V10_LEN) {
            return KIRA_FONT_ERR_MAXP;
        }
    } else if (version != KIRA_FONT_MAXP_V05) {
        return KIRA_FONT_ERR_MAXP;
    }

    uint16_t num_glyphs = read_u16_be(buf + 4);
    if (num_glyphs == 0U) {
        return KIRA_FONT_ERR_MAXP;
    }

    out->maxp_version = version;
    out->num_glyphs   = num_glyphs;
    return KIRA_FONT_OK;
}

static int validate_cmap_format4(const uint8_t *sub, size_t sub_avail,
                                 kira_font_cmap4_t *cmap4_out) {
    if (sub_avail < KIRA_FONT_CMAP4_MIN_LEN) {
        return KIRA_FONT_ERR_CMAP;
    }

    uint16_t format     = read_u16_be(sub + 0);
    uint16_t length     = read_u16_be(sub + 2);
    uint16_t language   = read_u16_be(sub + 4);
    uint16_t seg_cnt_x2 = read_u16_be(sub + 6);

    if (format != 4U) {
        return KIRA_FONT_ERR_UNSUPPORTED;
    }
    if (length < KIRA_FONT_CMAP4_MIN_LEN || (size_t)length > sub_avail) {
        return KIRA_FONT_ERR_CMAP;
    }
    if (seg_cnt_x2 < 2U || (seg_cnt_x2 & 1U) != 0U) {
        return KIRA_FONT_ERR_CMAP;
    }

    uint16_t seg_count = (uint16_t)(seg_cnt_x2 / 2U);
    /* Fixed header (14) + endCode + pad (2) + startCode + idDelta + idRangeOffset */
    size_t min_bytes = 16U + (4U * (size_t)seg_cnt_x2);
    if (min_bytes > (size_t)length) {
        return KIRA_FONT_ERR_CMAP;
    }

    const uint8_t *end_codes   = sub + 14U;
    const uint8_t *start_codes = sub + 16U + (size_t)seg_cnt_x2;
    const uint8_t *id_range    = sub + 16U + (3U * (size_t)seg_cnt_x2);

    /* Validate monotonic non-overlapping segments and 0xFFFF sentinel */
    uint16_t prev_end = 0U;
    for (uint16_t i = 0; i < seg_count; ++i) {
        uint16_t end_c   = read_u16_be(end_codes + (2U * (size_t)i));
        uint16_t start_c = read_u16_be(start_codes + (2U * (size_t)i));
        uint16_t range_o = read_u16_be(id_range + (2U * (size_t)i));

        if (start_c > end_c) {
            return KIRA_FONT_ERR_CMAP;
        }
        if (i > 0U && start_c <= prev_end) {
            return KIRA_FONT_ERR_CMAP;
        }
        if ((range_o & 1U) != 0U) {
            return KIRA_FONT_ERR_CMAP;
        }
        if (range_o != 0U) {
            size_t field_off = 16U + (3U * (size_t)seg_cnt_x2) + (2U * (size_t)i);
            size_t span      = (size_t)(end_c - start_c);
            size_t max_off   = field_off + (size_t)range_o + (2U * span);
            if (max_off + 2U > (size_t)length) {
                return KIRA_FONT_ERR_CMAP;
            }
        }
        prev_end = end_c;
    }

    if (prev_end != 0xFFFFU) {
        return KIRA_FONT_ERR_CMAP;
    }

    cmap4_out->subtable_length = length;
    cmap4_out->language        = language;
    cmap4_out->seg_count       = seg_count;
    return KIRA_FONT_OK;
}

/* Priority ranking for selecting the best Unicode BMP Format 4 subtable */
static int cmap_encoding_priority(uint16_t platform_id, uint16_t encoding_id) {
    if (platform_id == KIRA_FONT_PLATFORM_WINDOWS &&
        encoding_id == KIRA_FONT_ENC_WIN_BMP) {
        return 3;
    }
    if (platform_id == KIRA_FONT_PLATFORM_UNICODE &&
        (encoding_id == KIRA_FONT_ENC_UNI_BMP ||
         encoding_id == KIRA_FONT_ENC_UNI_FULL)) {
        return 2;
    }
    if (platform_id == KIRA_FONT_PLATFORM_UNICODE) {
        return 1;
    }
    return 0;
}

static int parse_cmap_table(const uint8_t *font_data, uint32_t cmap_offset,
                            size_t cmap_len, kira_font_t *out) {
    if (cmap_len < KIRA_FONT_CMAP_HDR_LEN) {
        return KIRA_FONT_ERR_CMAP;
    }

    const uint8_t *cmap = font_data + cmap_offset;
    uint16_t version    = read_u16_be(cmap + 0);
    uint16_t num_tables = read_u16_be(cmap + 2);

    if (version != 0U || num_tables == 0U) {
        return KIRA_FONT_ERR_CMAP;
    }

    size_t records_bytes = (size_t)num_tables * KIRA_FONT_CMAP_ENC_LEN;
    if (KIRA_FONT_CMAP_HDR_LEN + records_bytes > cmap_len) {
        return KIRA_FONT_ERR_CMAP;
    }

    out->cmap_num_subtables = num_tables;
    out->has_cmap4          = false;

    int best_prio = -1;
    bool saw_format4_error = false;

    for (uint16_t i = 0; i < num_tables; ++i) {
        const uint8_t *rec = cmap + KIRA_FONT_CMAP_HDR_LEN +
                             ((size_t)i * KIRA_FONT_CMAP_ENC_LEN);
        uint16_t platform_id = read_u16_be(rec + 0);
        uint16_t encoding_id = read_u16_be(rec + 2);
        uint32_t sub_off     = read_u32_be(rec + 4);

        if ((size_t)sub_off >= cmap_len || (cmap_len - (size_t)sub_off) < 2U) {
            return KIRA_FONT_ERR_CMAP;
        }

        const uint8_t *sub = cmap + sub_off;
        uint16_t fmt = read_u16_be(sub);
        if (fmt != 4U) {
            continue;
        }

        kira_font_cmap4_t cand;
        memset(&cand, 0, sizeof(cand));
        int rc = validate_cmap_format4(sub, cmap_len - (size_t)sub_off, &cand);
        if (rc != KIRA_FONT_OK) {
            saw_format4_error = true;
            continue;
        }

        int prio = cmap_encoding_priority(platform_id, encoding_id);
        if (!out->has_cmap4 || prio > best_prio) {
            cand.platform_id     = platform_id;
            cand.encoding_id     = encoding_id;
            cand.subtable_offset = cmap_offset + sub_off;
            out->cmap4           = cand;
            out->has_cmap4       = true;
            best_prio            = prio;
        }
    }

    if (!out->has_cmap4) {
        return saw_format4_error ? KIRA_FONT_ERR_CMAP : KIRA_FONT_ERR_UNSUPPORTED;
    }
    return KIRA_FONT_OK;
}

int kira_font_parse(const uint8_t *data, size_t len, kira_font_t *out) {
    if (!data || !out) {
        return KIRA_FONT_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (len < KIRA_FONT_OFFSET_TABLE_LEN) {
        return KIRA_FONT_ERR_TRUNCATED;
    }

    uint32_t sfnt_version = read_u32_be(data + 0);
    if (sfnt_version != KIRA_FONT_SFNT_TRUETYPE &&
        sfnt_version != KIRA_FONT_SFNT_OPENTYPE) {
        return KIRA_FONT_ERR_SIGNATURE;
    }

    uint16_t num_tables     = read_u16_be(data + 4);
    uint16_t search_range   = read_u16_be(data + 6);
    uint16_t entry_selector = read_u16_be(data + 8);
    uint16_t range_shift    = read_u16_be(data + 10);

    if (num_tables == 0U) {
        return KIRA_FONT_ERR_TABLE_DIR;
    }

    size_t dir_bytes = (size_t)num_tables * KIRA_FONT_TABLE_REC_LEN;
    if (KIRA_FONT_OFFSET_TABLE_LEN + dir_bytes > len) {
        return KIRA_FONT_ERR_TRUNCATED;
    }

    out->data           = data;
    out->data_len       = len;
    out->sfnt_version   = sfnt_version;
    out->is_cff         = (sfnt_version == KIRA_FONT_SFNT_OPENTYPE);
    out->num_tables     = num_tables;
    out->search_range   = search_range;
    out->entry_selector = entry_selector;
    out->range_shift    = range_shift;

    bool has_head = false, has_hhea = false, has_maxp = false, has_cmap = false;
    kira_font_table_record_t head_rec, hhea_rec, maxp_rec, cmap_rec;
    memset(&head_rec, 0, sizeof(head_rec));
    memset(&hhea_rec, 0, sizeof(hhea_rec));
    memset(&maxp_rec, 0, sizeof(maxp_rec));
    memset(&cmap_rec, 0, sizeof(cmap_rec));

    for (uint16_t i = 0; i < num_tables; ++i) {
        const uint8_t *rec = data + KIRA_FONT_OFFSET_TABLE_LEN +
                             ((size_t)i * KIRA_FONT_TABLE_REC_LEN);
        kira_font_table_record_t tr;
        tr.tag      = read_u32_be(rec + 0);
        kira_font_tag_to_str(tr.tag, tr.tag_str);
        tr.checksum = read_u32_be(rec + 4);
        tr.offset   = read_u32_be(rec + 8);
        tr.length   = read_u32_be(rec + 12);

        /* Overflow-safe bounds check for every table record */
        if ((size_t)tr.offset > len || (size_t)tr.length > (len - (size_t)tr.offset)) {
            return KIRA_FONT_ERR_TABLE_DIR;
        }

        if (out->stored_table_count < KIRA_FONT_MAX_TABLES) {
            out->tables[out->stored_table_count++] = tr;
        }

        if (tr.tag == KIRA_FONT_TAG_HEAD && !has_head) {
            head_rec = tr;
            has_head = true;
        } else if (tr.tag == KIRA_FONT_TAG_HHEA && !has_hhea) {
            hhea_rec = tr;
            has_hhea = true;
        } else if (tr.tag == KIRA_FONT_TAG_MAXP && !has_maxp) {
            maxp_rec = tr;
            has_maxp = true;
        } else if (tr.tag == KIRA_FONT_TAG_CMAP && !has_cmap) {
            cmap_rec = tr;
            has_cmap = true;
        }
    }

    if (!has_head || !has_hhea || !has_maxp || !has_cmap) {
        return KIRA_FONT_ERR_MISSING_TABLE;
    }

    int rc = parse_head_table(data + head_rec.offset, head_rec.length, out);
    if (rc != KIRA_FONT_OK) {
        return rc;
    }

    rc = parse_hhea_table(data + hhea_rec.offset, hhea_rec.length, out);
    if (rc != KIRA_FONT_OK) {
        return rc;
    }

    rc = parse_maxp_table(data + maxp_rec.offset, maxp_rec.length, out);
    if (rc != KIRA_FONT_OK) {
        return rc;
    }

    rc = parse_cmap_table(data, cmap_rec.offset, cmap_rec.length, out);
    if (rc != KIRA_FONT_OK) {
        return rc;
    }

    return KIRA_FONT_OK;
}

const kira_font_table_record_t *kira_font_find_table(const kira_font_t *font,
                                                     uint32_t tag) {
    if (!font) {
        return NULL;
    }
    for (size_t i = 0; i < font->stored_table_count; ++i) {
        if (font->tables[i].tag == tag) {
            return &font->tables[i];
        }
    }
    return NULL;
}

uint16_t kira_font_lookup_glyph(const kira_font_t *font, uint32_t codepoint) {
    uint16_t gid = 0U;
    if (kira_font_map_codepoint(font, codepoint, &gid) != KIRA_FONT_OK) {
        return 0U;
    }
    return gid;
}

int kira_font_map_codepoint(const kira_font_t *font, uint32_t codepoint,
                            uint16_t *out_glyph_id) {
    if (!font || !out_glyph_id || !font->data) {
        return KIRA_FONT_ERR_ARGS;
    }
    if (!font->has_cmap4) {
        return KIRA_FONT_ERR_UNSUPPORTED;
    }

    *out_glyph_id = 0U;

    /* Format 4 covers Unicode BMP (U+0000..U+FFFF) only; 0xFFFF is sentinel */
    if (codepoint >= 0xFFFFU) {
        return KIRA_FONT_OK;
    }

    uint16_t cp = (uint16_t)codepoint;
    const uint8_t *sub = font->data + font->cmap4.subtable_offset;
    uint16_t seg_count = font->cmap4.seg_count;
    size_t seg_cnt_x2  = (size_t)seg_count * 2U;

    const uint8_t *end_codes   = sub + 14U;
    const uint8_t *start_codes = sub + 16U + seg_cnt_x2;
    const uint8_t *id_deltas   = sub + 16U + (2U * seg_cnt_x2);
    const uint8_t *id_ranges   = sub + 16U + (3U * seg_cnt_x2);

    /* Binary search for first segment where endCode[idx] >= cp */
    uint16_t lo = 0U;
    uint16_t hi = seg_count;
    while (lo < hi) {
        uint16_t mid = (uint16_t)(lo + ((hi - lo) / 2U));
        uint16_t end_c = read_u16_be(end_codes + (2U * (size_t)mid));
        if (end_c < cp) {
            lo = (uint16_t)(mid + 1U);
        } else {
            hi = mid;
        }
    }

    if (lo >= seg_count) {
        return KIRA_FONT_OK;
    }

    uint16_t start_c = read_u16_be(start_codes + (2U * (size_t)lo));
    if (cp < start_c) {
        return KIRA_FONT_OK;
    }

    uint16_t id_delta = read_u16_be(id_deltas + (2U * (size_t)lo));
    uint16_t id_range = read_u16_be(id_ranges + (2U * (size_t)lo));
    uint16_t gid = 0U;

    if (id_range == 0U) {
        gid = (uint16_t)((cp + id_delta) & 0xFFFFU);
    } else {
        size_t field_off = 16U + (3U * seg_cnt_x2) + (2U * (size_t)lo);
        size_t glyph_off = field_off + (size_t)id_range +
                           (2U * (size_t)(cp - start_c));
        if (glyph_off + 2U > (size_t)font->cmap4.subtable_length) {
            return KIRA_FONT_ERR_CMAP;
        }
        uint16_t raw_gid = read_u16_be(sub + glyph_off);
        if (raw_gid != 0U) {
            gid = (uint16_t)((raw_gid + id_delta) & 0xFFFFU);
        }
    }

    if (gid >= font->num_glyphs) {
        gid = 0U;
    }

    *out_glyph_id = gid;
    return KIRA_FONT_OK;
}

bool kira_font_verify_table_checksum(const kira_font_t *font, uint32_t tag) {
    if (!font || !font->data) {
        return false;
    }
    const kira_font_table_record_t *rec = kira_font_find_table(font, tag);
    if (!rec) {
        return false;
    }
    if ((size_t)rec->offset > font->data_len ||
        (size_t)rec->length > (font->data_len - (size_t)rec->offset)) {
        return false;
    }

    const uint8_t *tbl = font->data + rec->offset;
    uint32_t sum = kira_font_calc_checksum(tbl, rec->length);

    /* Per OpenType spec, 'head' checksum excludes checkSumAdjustment at [8..11] */
    if (tag == KIRA_FONT_TAG_HEAD && rec->length >= 12U) {
        sum -= read_u32_be(tbl + 8U);
    }

    return sum == rec->checksum;
}

const char *kira_font_strerror(int err) {
    switch (err) {
        case KIRA_FONT_OK:                return "OK";
        case KIRA_FONT_ERR_ARGS:          return "invalid arguments";
        case KIRA_FONT_ERR_TRUNCATED:     return "truncated SFNT buffer";
        case KIRA_FONT_ERR_SIGNATURE:     return "unsupported SFNT signature";
        case KIRA_FONT_ERR_TABLE_DIR:     return "invalid table directory";
        case KIRA_FONT_ERR_MISSING_TABLE: return "missing required SFNT table";
        case KIRA_FONT_ERR_HEAD:          return "invalid 'head' table";
        case KIRA_FONT_ERR_HHEA:          return "invalid 'hhea' table";
        case KIRA_FONT_ERR_MAXP:          return "invalid 'maxp' table";
        case KIRA_FONT_ERR_CMAP:          return "invalid 'cmap' table";
        case KIRA_FONT_ERR_UNSUPPORTED:   return "unsupported cmap format";
        default:                          return "unknown font error";
    }
}
