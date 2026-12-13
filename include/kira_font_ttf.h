#ifndef KIRA_FONT_TTF_H
#define KIRA_FONT_TTF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.2.0 TrueType/OpenType (sfnt) Binary Font Header,
 * Table Directory & cmap Format 4 Unicode-to-Glyph Inspector.
 *
 * Pure C11, zero external dependencies, strict bounds checking.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* SFNT version signatures */
#define KIRA_TTF_SFNT_TRUETYPE  0x00010000U
#define KIRA_TTF_SFNT_OTTO      0x4F54544FU /* 'OTTO' */
#define KIRA_TTF_HEAD_MAGIC     0x5F0F3CF5U
#define KIRA_TTF_MAX_TABLES     64U

/* KiraFontDoor (RFC-W23-T2 N21) isolation limits */
#define KIRA_FONTDOOR_MAX_GLYPH_PIXELS 65536U
#define KIRA_FONTDOOR_MAX_FONT_BYTES   (16U * 1024U * 1024U)
#define KIRA_FONTDOOR_WORKER_RECYCLE_N 32U

/* Status / error codes */
typedef enum kira_ttf_status {
    KIRA_TTF_OK                 =  0,
    KIRA_TTF_ERR_INVALID_ARG    = -1,
    KIRA_TTF_ERR_TRUNCATED      = -2,
    KIRA_TTF_ERR_BAD_SIGNATURE  = -3,
    KIRA_TTF_ERR_BAD_TABLE_DIR  = -4,
    KIRA_TTF_ERR_MISSING_TABLE  = -5,
    KIRA_TTF_ERR_BAD_HEAD       = -6,
    KIRA_TTF_ERR_BAD_HHEA       = -7,
    KIRA_TTF_ERR_BAD_MAXP       = -8,
    KIRA_TTF_ERR_BAD_CMAP       = -9,
    KIRA_TTF_ERR_CHECKSUM       = -10
} kira_ttf_status_t;

/* SFNT Table Directory Record (16 bytes on disk) */
typedef struct kira_ttf_table_record {
    char     tag[4];
    uint32_t checkSum;
    uint32_t offset;
    uint32_t length;
} kira_ttf_table_record_t;

/* Parsed 'head' table metrics */
typedef struct kira_ttf_head {
    uint16_t unitsPerEm;
    int16_t  xMin;
    int16_t  yMin;
    int16_t  xMax;
    int16_t  yMax;
    int16_t  indexToLocFormat;
    uint32_t magicNumber;
    uint32_t checkSumAdjustment;
    uint16_t flags;
} kira_ttf_head_t;

/* Parsed 'hhea' table metrics */
typedef struct kira_ttf_hhea {
    int16_t  ascender;
    int16_t  descender;
    int16_t  lineGap;
    uint16_t numberOfHMetrics;
} kira_ttf_hhea_t;

/* Parsed 'maxp' table metrics */
typedef struct kira_ttf_maxp {
    uint32_t version;
    uint16_t numGlyphs;
} kira_ttf_maxp_t;

/* Parsed 'cmap' Format 4 subtable descriptor */
typedef struct kira_ttf_cmap_fmt4 {
    size_t   subtable_offset;     /* Absolute offset in font buffer */
    uint16_t subtable_length;
    uint16_t platform_id;
    uint16_t encoding_id;
    uint16_t seg_count;
    size_t   end_code_off;        /* Relative to subtable_offset */
    size_t   start_code_off;      /* Relative to subtable_offset */
    size_t   id_delta_off;        /* Relative to subtable_offset */
    size_t   id_range_offset_off; /* Relative to subtable_offset */
} kira_ttf_cmap_fmt4_t;

/* Parsed SFNT font handle (borrows caller's buffer) */
typedef struct kira_ttf_font {
    const uint8_t          *data;
    size_t                  size;
    uint32_t                sfntVersion;
    uint16_t                numTables;
    kira_ttf_table_record_t tables[KIRA_TTF_MAX_TABLES];
    kira_ttf_head_t         head;
    kira_ttf_hhea_t         hhea;
    kira_ttf_maxp_t         maxp;
    kira_ttf_cmap_fmt4_t    cmap4;
    bool                    has_cmap4;
} kira_ttf_font_t;

/*
 * Parse a TrueType/OpenType SFNT binary buffer into `font`.
 * `data` must remain valid for the lifetime of `font` (used by cmap lookup
 * and checksum verification).
 */
int kira_ttf_parse(kira_ttf_font_t *font, const uint8_t *data, size_t size);

/*
 * Find a table directory record by its 4-byte tag (e.g. "head", "cmap").
 * Returns NULL if not found.
 */
const kira_ttf_table_record_t *kira_ttf_find_table(const kira_ttf_font_t *font,
                                                   const char tag[4]);

/*
 * Compute standard OpenType/TrueType 32-bit big-endian table checksum.
 * Trailing 1..3 bytes (when length % 4 != 0) are zero-padded on the right.
 */
uint32_t kira_ttf_table_checksum(const uint8_t *data, size_t length);

/*
 * Verify a single table directory record's checksum against the font buffer.
 * For the 'head' table, bytes 8..11 (checkSumAdjustment) are treated as zero
 * per the OpenType specification.
 */
bool kira_ttf_verify_table_checksum(const kira_ttf_font_t *font,
                                    const kira_ttf_table_record_t *rec);

/*
 * Verify checksums for all table records in the font directory.
 * Returns KIRA_TTF_OK if all match, or KIRA_TTF_ERR_CHECKSUM on mismatch.
 */
int kira_ttf_verify_all_checksums(const kira_ttf_font_t *font);

/*
 * Look up the glyph ID for a Unicode codepoint using the parsed cmap Format 4
 * subtable (BMP U+0000..U+FFFF). Supports both idDelta and idRangeOffset
 * glyphIdArray indexing. Returns 0 (.notdef) if unmapped or out of range.
 */
uint16_t kira_ttf_lookup_glyph(const kira_ttf_font_t *font, uint32_t codepoint);

/*
 * Human-readable error string for a kira_ttf_status_t code.
 */
const char *kira_ttf_strerror(int status);

/*
 * KiraFontDoor (RFC-W23-T2 N21): Overflow-safe glyph dimension validation.
 * Requires w > 0, h > 0, w <= 4096, h <= 4096, and
 * (uint64_t)w * (uint64_t)h <= KIRA_FONTDOOR_MAX_GLYPH_PIXELS.
 * Returns KIRA_TTF_OK (0) if valid, or KIRA_TTF_ERR_INVALID_ARG (-1).
 */
int kira_ttf_validate_glyph_dims(uint32_t w, uint32_t h);

/*
 * KiraFontDoor (RFC-W23-T2 N21): Validate font rasterization plan.
 * Rejects font_bytes == 0 or font_bytes > KIRA_FONTDOOR_MAX_FONT_BYTES,
 * hinting_enabled != 0 (TrueType hinting VM disabled by default), or
 * invalid glyph dimensions.
 * Returns KIRA_TTF_OK (0) if accepted, or KIRA_TTF_ERR_INVALID_ARG (-1).
 */
int kira_ttf_fontdoor_plan(size_t font_bytes, uint32_t w, uint32_t h,
                           int hinting_enabled);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FONT_TTF_H */
