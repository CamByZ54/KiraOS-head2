#ifndef KIRA_FONT_H
#define KIRA_FONT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.9.0 TrueType/OpenType SFNT Font Table & cmap Inspector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses SFNT binary font headers (0x00010000 TrueType / 'OTTO' OpenType CFF),
 * validates table directory records ('head', 'hhea', 'maxp', 'cmap'), extracts
 * core font metrics (unitsPerEm, numGlyphs, ascender, descender, lineGap,
 * bounding box), verifies SFNT table checksums, and maps Unicode BMP
 * codepoints to glyph IDs via cmap Format 4 (delta + idRangeOffset segments).
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_FONT_OK                 0
#define KIRA_FONT_ERR_ARGS          -1
#define KIRA_FONT_ERR_TRUNCATED     -2
#define KIRA_FONT_ERR_SIGNATURE     -3
#define KIRA_FONT_ERR_TABLE_DIR     -4
#define KIRA_FONT_ERR_MISSING_TABLE -5
#define KIRA_FONT_ERR_HEAD          -6
#define KIRA_FONT_ERR_HHEA          -7
#define KIRA_FONT_ERR_MAXP          -8
#define KIRA_FONT_ERR_CMAP          -9
#define KIRA_FONT_ERR_UNSUPPORTED   -10

/* SFNT specification constants */
#define KIRA_FONT_SFNT_TRUETYPE     0x00010000U
#define KIRA_FONT_SFNT_OPENTYPE     0x4F54544FU /* 'OTTO' */
#define KIRA_FONT_HEAD_MAGIC        0x5F0F3CF5U
#define KIRA_FONT_MAXP_V05          0x00005000U
#define KIRA_FONT_MAXP_V10          0x00010000U

#define KIRA_FONT_OFFSET_TABLE_LEN  12U
#define KIRA_FONT_TABLE_REC_LEN     16U
#define KIRA_FONT_HEAD_MIN_LEN      54U
#define KIRA_FONT_HHEA_MIN_LEN      36U
#define KIRA_FONT_MAXP_V05_LEN      6U
#define KIRA_FONT_MAXP_V10_LEN      32U
#define KIRA_FONT_CMAP_HDR_LEN      4U
#define KIRA_FONT_CMAP_ENC_LEN      8U
#define KIRA_FONT_CMAP4_MIN_LEN     16U

#define KIRA_FONT_MAX_TABLES        64U

#define KIRA_FONT_TAG(a, b, c, d) \
    (((uint32_t)(uint8_t)(a) << 24) | \
     ((uint32_t)(uint8_t)(b) << 16) | \
     ((uint32_t)(uint8_t)(c) << 8)  | \
     ((uint32_t)(uint8_t)(d)))

#define KIRA_FONT_TAG_HEAD          KIRA_FONT_TAG('h', 'e', 'a', 'd')
#define KIRA_FONT_TAG_HHEA          KIRA_FONT_TAG('h', 'h', 'e', 'a')
#define KIRA_FONT_TAG_MAXP          KIRA_FONT_TAG('m', 'a', 'x', 'p')
#define KIRA_FONT_TAG_CMAP          KIRA_FONT_TAG('c', 'm', 'a', 'p')

/* cmap platform & encoding IDs */
#define KIRA_FONT_PLATFORM_UNICODE  0U
#define KIRA_FONT_PLATFORM_WINDOWS  3U
#define KIRA_FONT_ENC_WIN_BMP       1U
#define KIRA_FONT_ENC_UNI_BMP       3U
#define KIRA_FONT_ENC_UNI_FULL      4U

typedef struct {
    uint32_t tag;
    char     tag_str[5];
    uint32_t checksum;
    uint32_t offset;
    uint32_t length;
} kira_font_table_record_t;

typedef struct {
    uint16_t platform_id;
    uint16_t encoding_id;
    uint32_t subtable_offset; /* Offset from start of font buffer */
    uint16_t subtable_length;
    uint16_t language;
    uint16_t seg_count;
} kira_font_cmap4_t;

typedef struct {
    /* Non-owning view into the caller's SFNT binary buffer */
    const uint8_t *data;
    size_t         data_len;

    /* SFNT Offset Table */
    uint32_t sfnt_version;
    bool     is_cff;
    uint16_t num_tables;
    uint16_t search_range;
    uint16_t entry_selector;
    uint16_t range_shift;

    /* Parsed Table Directory (first KIRA_FONT_MAX_TABLES entries stored) */
    kira_font_table_record_t tables[KIRA_FONT_MAX_TABLES];
    size_t                   stored_table_count;

    /* 'head' metrics */
    uint16_t units_per_em;
    int16_t  x_min;
    int16_t  y_min;
    int16_t  x_max;
    int16_t  y_max;
    uint16_t head_flags;
    uint16_t mac_style;
    uint16_t lowest_rec_ppem;
    int16_t  index_to_loc_format;

    /* 'hhea' metrics */
    int16_t  ascender;
    int16_t  descender;
    int16_t  line_gap;
    uint16_t advance_width_max;
    uint16_t number_of_hmetrics;

    /* 'maxp' metrics */
    uint32_t maxp_version;
    uint16_t num_glyphs;

    /* 'cmap' Format 4 state */
    uint16_t          cmap_num_subtables;
    bool              has_cmap4;
    kira_font_cmap4_t cmap4;
} kira_font_t;

/*
 * Parse an in-memory TrueType/OpenType SFNT binary font buffer.
 * The caller must keep `data` alive for the lifetime of `out` if calling
 * cmap lookup or checksum verification functions.
 *
 * Returns KIRA_FONT_OK (0) on success, or a negative KIRA_FONT_ERR_* code.
 */
int kira_font_parse(const uint8_t *data, size_t len, kira_font_t *out);

/*
 * Look up a table directory record by its 32-bit big-endian tag
 * (e.g. KIRA_FONT_TAG_HEAD). Returns NULL if not found.
 */
const kira_font_table_record_t *kira_font_find_table(const kira_font_t *font,
                                                     uint32_t tag);

/*
 * Map a Unicode codepoint to a glyph ID using the parsed cmap Format 4
 * subtable. Returns 0 (.notdef) if unmapped, outside BMP (> 0xFFFF), or on
 * invalid input.
 */
uint16_t kira_font_lookup_glyph(const kira_font_t *font, uint32_t codepoint);

/*
 * Checked variant of kira_font_lookup_glyph(). Writes the resolved glyph ID
 * (0 for .notdef) to `*out_glyph_id` and returns KIRA_FONT_OK, or a negative
 * error code if `font` or `out_glyph_id` is NULL or cmap Format 4 is absent.
 */
int kira_font_map_codepoint(const kira_font_t *font, uint32_t codepoint,
                            uint16_t *out_glyph_id);

/*
 * Compute the standard SFNT 32-bit big-endian table checksum (zero-padded to
 * a 4-byte boundary).
 */
uint32_t kira_font_calc_checksum(const uint8_t *table_data, size_t table_len);

/*
 * Verify the stored SFNT table checksum for `tag` (handling the 'head'
 * checkSumAdjustment exclusion rule automatically).
 */
bool kira_font_verify_table_checksum(const kira_font_t *font, uint32_t tag);

/* Convert a 32-bit SFNT tag into a NUL-terminated 4-character string. */
void kira_font_tag_to_str(uint32_t tag, char out[5]);

/* Human-readable error string for KIRA_FONT_* status codes. */
const char *kira_font_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FONT_H */
