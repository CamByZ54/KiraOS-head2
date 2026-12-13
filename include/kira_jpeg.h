#ifndef KIRA_JPEG_H
#define KIRA_JPEG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.5.0 Pure-C11 JPEG/JFIF Header & Dimension Inspector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses ITU-T T.81 (ISO/IEC 10918-1) & JFIF 1.02 JPEG marker streams:
 *   - 0xFFD8 (SOI)  : Start of Image verification
 *   - 0xFFE0 (APP0) : JFIF version, density units (none/DPI/DPCM), X/Y density, thumbnail dims
 *   - 0xFFC0 (SOF0) : Baseline DCT frame header (width, height, precision, channels, sampling)
 *   - 0xFFC2 (SOF2) : Progressive DCT frame header (progressive flag = true)
 *   - 0xFFDA (SOS)  : Start of Scan traversal with 0xFF00 byte-stuffing & RST0..RST7 handling
 *   - 0xFFD9 (EOI)  : End of Image detection and offset tracking
 *
 * All reads perform strict, overflow-safe bounds checking.
 */

/* Standard JPEG 16-bit markers */
#define KIRA_JPEG_MARKER_SOI        0xFFD8U
#define KIRA_JPEG_MARKER_EOI        0xFFD9U
#define KIRA_JPEG_MARKER_APP0       0xFFE0U
#define KIRA_JPEG_MARKER_APP14      0xFFEEU
#define KIRA_JPEG_MARKER_SOF0       0xFFC0U /* Baseline DCT */
#define KIRA_JPEG_MARKER_SOF1       0xFFC1U /* Extended sequential DCT */
#define KIRA_JPEG_MARKER_SOF2       0xFFC2U /* Progressive DCT */
#define KIRA_JPEG_MARKER_DHT        0xFFC4U
#define KIRA_JPEG_MARKER_DQT        0xFFDBU
#define KIRA_JPEG_MARKER_DRI        0xFFDDU
#define KIRA_JPEG_MARKER_SOS        0xFFDAU
#define KIRA_JPEG_MARKER_COM        0xFFFEU

#define KIRA_JPEG_MAX_COMPONENTS    4U
#define KIRA_JPEG_MAX_FILE_BYTES    (64U * 1024U * 1024U)

/* Status / error codes */
#define KIRA_JPEG_OK                 0
#define KIRA_JPEG_ERR_ARGS          -1  /* NULL pointer or zero-length buffer */
#define KIRA_JPEG_ERR_NO_SOI        -2  /* Missing 0xFFD8 SOI magic at offset 0 */
#define KIRA_JPEG_ERR_TRUNCATED     -3  /* Unexpected EOF inside marker or segment */
#define KIRA_JPEG_ERR_MALFORMED     -4  /* Invalid marker, segment length, or JFIF/SOF layout */
#define KIRA_JPEG_ERR_NO_SOF        -5  /* No supported SOF frame header found before EOI/EOF */
#define KIRA_JPEG_ERR_NO_EOI        -6  /* Strict mode: missing 0xFFD9 EOI marker */
#define KIRA_JPEG_ERR_UNSUPPORTED   -7  /* Unsupported precision, channel count, or SOF mode */
#define KIRA_JPEG_ERR_DIMENSIONS    -8  /* Zero width or zero height in SOF header */
#define KIRA_JPEG_ERR_IO            -9  /* File I/O failure */

typedef enum {
    KIRA_JPEG_CS_UNKNOWN   = 0,
    KIRA_JPEG_CS_GRAYSCALE = 1, /* 1 channel  */
    KIRA_JPEG_CS_YCBCR     = 3, /* 3 channels */
    KIRA_JPEG_CS_CMYK      = 4  /* 4 channels */
} kira_jpeg_colorspace_t;

typedef enum {
    KIRA_JPEG_DENSITY_NONE = 0, /* Aspect ratio only (no physical units) */
    KIRA_JPEG_DENSITY_DPI  = 1, /* Dots per inch */
    KIRA_JPEG_DENSITY_DPCM = 2  /* Dots per centimeter */
} kira_jpeg_density_units_t;

typedef struct {
    uint8_t id;             /* Component identifier (e.g. 1=Y, 2=Cb, 3=Cr) */
    uint8_t h_sampling;     /* Horizontal sampling factor (1..4) */
    uint8_t v_sampling;     /* Vertical sampling factor (1..4) */
    uint8_t quant_table_id; /* Quantization table selector (0..3) */
} kira_jpeg_component_t;

typedef struct {
    /* Frame / SOF metadata */
    uint16_t                  width;
    uint16_t                  height;
    uint8_t                   precision;      /* Sample bit depth (e.g. 8, 12) */
    uint8_t                   channels;       /* Component count: 1 (Gray), 3 (YCbCr), 4 (CMYK) */
    kira_jpeg_colorspace_t    colorspace;
    bool                      progressive;    /* true for SOF2 (0xFFC2), false for SOF0 (0xFFC0) */
    uint16_t                  sof_marker;     /* 0xFFC0 (SOF0) or 0xFFC2 (SOF2) */
    kira_jpeg_component_t     components[KIRA_JPEG_MAX_COMPONENTS];

    /* JFIF APP0 (0xFFE0) metadata */
    bool                      has_jfif;
    uint8_t                   jfif_major;
    uint8_t                   jfif_minor;
    kira_jpeg_density_units_t density_units;
    uint16_t                  x_density;
    uint16_t                  y_density;
    uint8_t                   thumb_width;
    uint8_t                   thumb_height;

    /* Stream structure & markers */
    bool                      has_eoi;        /* true if 0xFFD9 EOI was reached */
    size_t                    sof_offset;     /* Byte offset of SOF marker in stream */
    size_t                    eoi_offset;     /* Byte offset of EOI marker (0 if !has_eoi) */
    uint32_t                  marker_count;   /* Total markers parsed (including SOI/EOI) */
    uint32_t                  scan_count;     /* Number of SOS (0xFFDA) scans encountered */
} kira_jpeg_info_t;

/* Low-level validation */
bool kira_jpeg_verify_soi(const uint8_t *data, size_t len);

/*
 * Inspect a JPEG/JFIF byte stream in memory.
 * Succeeds once a valid SOF0/SOF2 frame is parsed and all encountered segments
 * are well-formed; sets out->has_eoi = true if 0xFFD9 EOI is present.
 */
int kira_jpeg_inspect(const uint8_t *data, size_t len, kira_jpeg_info_t *out);

/*
 * Strict inspection: identical to kira_jpeg_inspect(), except requires a valid
 * 0xFFD9 EOI marker at the end of the JPEG stream (returns KIRA_JPEG_ERR_NO_EOI
 * if absent).
 */
int kira_jpeg_inspect_strict(const uint8_t *data, size_t len, kira_jpeg_info_t *out);

/* Inspect a JPEG/JFIF file on disk (non-strict and strict variants). */
int kira_jpeg_inspect_file(const char *path, kira_jpeg_info_t *out);
int kira_jpeg_inspect_file_strict(const char *path, kira_jpeg_info_t *out);

/* Human-readable diagnostics */
const char *kira_jpeg_strerror(int err);
const char *kira_jpeg_colorspace_name(kira_jpeg_colorspace_t cs);
const char *kira_jpeg_density_units_name(kira_jpeg_density_units_t units);
const char *kira_jpeg_subsampling_name(const kira_jpeg_info_t *info);

#endif /* KIRA_JPEG_H */
