/*
 * KiraOS v1.5.0 Pure-C11 JPEG/JFIF Header & Dimension Inspector Test Suite
 * Self-contained standalone verification harness.
 */

#include "kira_jpeg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

/* Simple byte buffer builder for constructing synthetic JPEG streams */
typedef struct {
    uint8_t data[512];
    size_t  len;
} jpeg_buf_t;

static void jb_init(jpeg_buf_t *b) {
    memset(b, 0, sizeof(*b));
}

static void jb_u8(jpeg_buf_t *b, uint8_t v) {
    if (b->len < sizeof(b->data)) {
        b->data[b->len++] = v;
    }
}

static void jb_u16(jpeg_buf_t *b, uint16_t v) {
    jb_u8(b, (uint8_t)((v >> 8U) & 0xFFU));
    jb_u8(b, (uint8_t)(v & 0xFFU));
}

static void jb_bytes(jpeg_buf_t *b, const uint8_t *src, size_t n) {
    for (size_t i = 0U; i < n; i++) {
        jb_u8(b, src[i]);
    }
}

static void jb_app0_jfif(jpeg_buf_t *b,
                         uint8_t major,
                         uint8_t minor,
                         uint8_t units,
                         uint16_t x_dens,
                         uint16_t y_dens) {
    jb_u16(b, KIRA_JPEG_MARKER_APP0);
    jb_u16(b, 16U); /* 2 + 14 bytes */
    static const uint8_t sig[5] = { 'J', 'F', 'I', 'F', '\0' };
    jb_bytes(b, sig, 5U);
    jb_u8(b, major);
    jb_u8(b, minor);
    jb_u8(b, units);
    jb_u16(b, x_dens);
    jb_u16(b, y_dens);
    jb_u8(b, 0U); /* thumb_w */
    jb_u8(b, 0U); /* thumb_h */
}

static void jb_sof(jpeg_buf_t *b,
                   uint16_t marker,
                   uint8_t precision,
                   uint16_t width,
                   uint16_t height,
                   uint8_t channels,
                   uint8_t y_sampling) {
    jb_u16(b, marker);
    jb_u16(b, (uint16_t)(8U + (uint16_t)channels * 3U));
    jb_u8(b, precision);
    jb_u16(b, height);
    jb_u16(b, width);
    jb_u8(b, channels);
    for (uint8_t i = 0U; i < channels; i++) {
        jb_u8(b, (uint8_t)(i + 1U));
        jb_u8(b, (i == 0U) ? y_sampling : 0x11U);
        jb_u8(b, (i == 0U) ? 0U : 1U);
    }
}

static void jb_sos_dummy(jpeg_buf_t *b, uint8_t channels) {
    jb_u16(b, KIRA_JPEG_MARKER_SOS);
    jb_u16(b, (uint16_t)(6U + (uint16_t)channels * 2U));
    jb_u8(b, channels);
    for (uint8_t i = 0U; i < channels; i++) {
        jb_u8(b, (uint8_t)(i + 1U));
        jb_u8(b, 0x00U);
    }
    jb_u8(b, 0U);  /* Ss */
    jb_u8(b, 63U); /* Se */
    jb_u8(b, 0U);  /* Ah/Al */

    /* Entropy-coded payload containing byte-stuffed 0xFF00 and RST0 (0xFFD0) */
    jb_u8(b, 0xABU);
    jb_u8(b, 0xFFU);
    jb_u8(b, 0x00U); /* stuffed 0xFF */
    jb_u8(b, 0xCDU);
    jb_u8(b, 0xFFU);
    jb_u8(b, 0xD0U); /* RST0 */
    jb_u8(b, 0xEFU);
}

/* 1. Baseline SOF0 YCbCr 4:2:0 with JFIF APP0 DPI & SOS + EOI */
static void test_baseline_ycbcr_jfif(void) {
    jpeg_buf_t jb;
    jb_init(&jb);
    jb_u16(&jb, KIRA_JPEG_MARKER_SOI);
    jb_app0_jfif(&jb, 1U, 2U, (uint8_t)KIRA_JPEG_DENSITY_DPI, 300U, 300U);
    /* Add a COM comment segment to exercise generic segment skipping */
    jb_u16(&jb, KIRA_JPEG_MARKER_COM);
    jb_u16(&jb, 8U);
    jb_bytes(&jb, (const uint8_t *)"KiraOS", 6U);
    jb_sof(&jb, KIRA_JPEG_MARKER_SOF0, 8U, 1920U, 1080U, 3U, 0x22U);
    jb_sos_dummy(&jb, 3U);
    jb_u16(&jb, KIRA_JPEG_MARKER_EOI);

    kira_jpeg_info_t info;
    int rc = kira_jpeg_inspect_strict(jb.data, jb.len, &info);

    check_cond("Baseline YCbCr: verify SOI", kira_jpeg_verify_soi(jb.data, jb.len));
    check_cond("Baseline YCbCr: inspect_strict OK", rc == KIRA_JPEG_OK);
    check_cond("Baseline YCbCr: width == 1920", info.width == 1920U);
    check_cond("Baseline YCbCr: height == 1080", info.height == 1080U);
    check_cond("Baseline YCbCr: precision == 8", info.precision == 8U);
    check_cond("Baseline YCbCr: channels == 3", info.channels == 3U);
    check_cond("Baseline YCbCr: colorspace == YCbCr", info.colorspace == KIRA_JPEG_CS_YCBCR);
    check_cond("Baseline YCbCr: progressive == false", !info.progressive);
    check_cond("Baseline YCbCr: sof_marker == 0xFFC0", info.sof_marker == KIRA_JPEG_MARKER_SOF0);
    check_cond("Baseline YCbCr: JFIF 1.2 300x300 DPI",
               info.has_jfif && info.jfif_major == 1U && info.jfif_minor == 2U &&
               info.density_units == KIRA_JPEG_DENSITY_DPI &&
               info.x_density == 300U && info.y_density == 300U);
    check_cond("Baseline YCbCr: subsampling 4:2:0",
               strcmp(kira_jpeg_subsampling_name(&info), "4:2:0") == 0);
    check_cond("Baseline YCbCr: EOI detected after stuffed SOS",
               info.has_eoi && info.eoi_offset == jb.len - 2U && info.scan_count == 1U);
}

/* 2. Progressive SOF2 Grayscale with DPCM density & 0xFF fill bytes */
static void test_progressive_grayscale(void) {
    jpeg_buf_t jb;
    jb_init(&jb);
    jb_u16(&jb, KIRA_JPEG_MARKER_SOI);
    /* Extra 0xFF fill bytes before APP0 per ITU-T T.81 B.1.1.2 */
    jb_u8(&jb, 0xFFU);
    jb_u8(&jb, 0xFFU);
    jb_app0_jfif(&jb, 1U, 1U, (uint8_t)KIRA_JPEG_DENSITY_DPCM, 118U, 118U);
    /* Multi-scan progressive SOF2 12-bit Grayscale */
    jb_u8(&jb, 0xFFU); /* fill byte before SOF2 */
    jb_sof(&jb, KIRA_JPEG_MARKER_SOF2, 12U, 4096U, 2160U, 1U, 0x11U);
    jb_sos_dummy(&jb, 1U);
    jb_sos_dummy(&jb, 1U);
    jb_u16(&jb, KIRA_JPEG_MARKER_EOI);

    kira_jpeg_info_t info;
    int rc = kira_jpeg_inspect_strict(jb.data, jb.len, &info);

    check_cond("Progressive Grayscale: inspect_strict OK", rc == KIRA_JPEG_OK);
    check_cond("Progressive Grayscale: 4096x2160", info.width == 4096U && info.height == 2160U);
    check_cond("Progressive Grayscale: 12-bit precision", info.precision == 12U);
    check_cond("Progressive Grayscale: 1 channel Grayscale",
               info.channels == 1U && info.colorspace == KIRA_JPEG_CS_GRAYSCALE &&
               strcmp(kira_jpeg_colorspace_name(info.colorspace), "Grayscale") == 0);
    check_cond("Progressive Grayscale: progressive == true (SOF2)",
               info.progressive && info.sof_marker == KIRA_JPEG_MARKER_SOF2);
    check_cond("Progressive Grayscale: JFIF DPCM 118x118",
               info.has_jfif && info.density_units == KIRA_JPEG_DENSITY_DPCM &&
               info.x_density == 118U && info.y_density == 118U);
    check_cond("Progressive Grayscale: 2 scans & EOI",
               info.has_eoi && info.scan_count == 2U);
}

/* 3. CMYK 4-channel baseline without JFIF APP0 (raw JPEG/Adobe) */
static void test_cmyk_no_jfif(void) {
    jpeg_buf_t jb;
    jb_init(&jb);
    jb_u16(&jb, KIRA_JPEG_MARKER_SOI);
    jb_sof(&jb, KIRA_JPEG_MARKER_SOF0, 8U, 640U, 480U, 4U, 0x11U);
    jb_u16(&jb, KIRA_JPEG_MARKER_EOI);

    kira_jpeg_info_t info;
    int rc = kira_jpeg_inspect_strict(jb.data, jb.len, &info);

    check_cond("CMYK 4-channel: inspect_strict OK", rc == KIRA_JPEG_OK);
    check_cond("CMYK 4-channel: 640x480", info.width == 640U && info.height == 480U);
    check_cond("CMYK 4-channel: 4 channels CMYK",
               info.channels == 4U && info.colorspace == KIRA_JPEG_CS_CMYK &&
               strcmp(kira_jpeg_colorspace_name(info.colorspace), "CMYK") == 0);
    check_cond("CMYK 4-channel: has_jfif == false", !info.has_jfif);
    check_cond("CMYK 4-channel: has_eoi == true", info.has_eoi);
}

/* 4. Header-only prefix (no EOI): non-strict succeeds, strict fails with NO_EOI */
static void test_header_only_vs_strict(void) {
    jpeg_buf_t jb;
    jb_init(&jb);
    jb_u16(&jb, KIRA_JPEG_MARKER_SOI);
    jb_app0_jfif(&jb, 1U, 1U, (uint8_t)KIRA_JPEG_DENSITY_NONE, 1U, 1U);
    jb_sof(&jb, KIRA_JPEG_MARKER_SOF0, 8U, 800U, 600U, 3U, 0x21U);

    kira_jpeg_info_t info;
    int rc_lenient = kira_jpeg_inspect(jb.data, jb.len, &info);
    check_cond("Header-only: non-strict inspect OK", rc_lenient == KIRA_JPEG_OK);
    check_cond("Header-only: 800x600 4:2:2 and has_eoi == false",
               info.width == 800U && info.height == 600U && !info.has_eoi &&
               strcmp(kira_jpeg_subsampling_name(&info), "4:2:2") == 0);

    int rc_strict = kira_jpeg_inspect_strict(jb.data, jb.len, &info);
    check_cond("Header-only: strict inspect rejects missing EOI",
               rc_strict == KIRA_JPEG_ERR_NO_EOI);
}

/* 5. Strict bounds checks & malformed / hostile input rejection */
static void test_bounds_and_errors(void) {
    kira_jpeg_info_t info;

    /* NULL / empty args */
    check_cond("Error: NULL buffer", kira_jpeg_inspect(NULL, 10U, &info) == KIRA_JPEG_ERR_ARGS);
    check_cond("Error: zero length", kira_jpeg_inspect((const uint8_t *)"\xFF\xD8", 0U, &info) == KIRA_JPEG_ERR_ARGS);
    check_cond("Error: NULL out", kira_jpeg_inspect((const uint8_t *)"\xFF\xD8", 2U, NULL) == KIRA_JPEG_ERR_ARGS);

    /* Bad SOI */
    const uint8_t png_magic[8] = { 0x89U, 'P', 'N', 'G', 0x0DU, 0x0AU, 0x1AU, 0x0AU };
    check_cond("Error: PNG rejected as NO_SOI",
               kira_jpeg_inspect(png_magic, sizeof(png_magic), &info) == KIRA_JPEG_ERR_NO_SOI);

    /* Truncated SOI only */
    const uint8_t soi_only[2] = { 0xFFU, 0xD8U };
    check_cond("Error: SOI only -> NO_SOF",
               kira_jpeg_inspect(soi_only, sizeof(soi_only), &info) == KIRA_JPEG_ERR_NO_SOF);

    /* SOI + EOI (no SOF) */
    const uint8_t soi_eoi[4] = { 0xFFU, 0xD8U, 0xFFU, 0xD9U };
    check_cond("Error: SOI+EOI without SOF -> NO_SOF",
               kira_jpeg_inspect(soi_eoi, sizeof(soi_eoi), &info) == KIRA_JPEG_ERR_NO_SOF);

    /* Segment length overflows buffer (0xFFFF) */
    const uint8_t seg_overflow[6] = { 0xFFU, 0xD8U, 0xFFU, 0xE0U, 0xFFU, 0xFFU };
    check_cond("Error: segment length overflow -> TRUNCATED",
               kira_jpeg_inspect(seg_overflow, sizeof(seg_overflow), &info) == KIRA_JPEG_ERR_TRUNCATED);

    /* Segment length < 2 (invalid 0x0001) */
    const uint8_t seg_underflow[6] = { 0xFFU, 0xD8U, 0xFFU, 0xFEU, 0x00U, 0x01U };
    check_cond("Error: segment length < 2 -> MALFORMED",
               kira_jpeg_inspect(seg_underflow, sizeof(seg_underflow), &info) == KIRA_JPEG_ERR_MALFORMED);

    /* Truncated segment length field (only 1 byte after marker) */
    const uint8_t trunc_len[5] = { 0xFFU, 0xD8U, 0xFFU, 0xC0U, 0x00U };
    check_cond("Error: truncated length field -> TRUNCATED",
               kira_jpeg_inspect(trunc_len, sizeof(trunc_len), &info) == KIRA_JPEG_ERR_TRUNCATED);

    /* Dangling 0xFF at EOF */
    const uint8_t dangling_ff[3] = { 0xFFU, 0xD8U, 0xFFU };
    check_cond("Error: dangling 0xFF -> TRUNCATED",
               kira_jpeg_inspect(dangling_ff, sizeof(dangling_ff), &info) == KIRA_JPEG_ERR_TRUNCATED);

    /* Zero dimensions in SOF0 */
    jpeg_buf_t jb_zero;
    jb_init(&jb_zero);
    jb_u16(&jb_zero, KIRA_JPEG_MARKER_SOI);
    jb_sof(&jb_zero, KIRA_JPEG_MARKER_SOF0, 8U, 0U, 100U, 3U, 0x11U);
    jb_u16(&jb_zero, KIRA_JPEG_MARKER_EOI);
    check_cond("Error: zero width -> DIMENSIONS",
               kira_jpeg_inspect(jb_zero.data, jb_zero.len, &info) == KIRA_JPEG_ERR_DIMENSIONS);

    /* Unsupported channel count (2 channels) */
    jpeg_buf_t jb_ch2;
    jb_init(&jb_ch2);
    jb_u16(&jb_ch2, KIRA_JPEG_MARKER_SOI);
    jb_sof(&jb_ch2, KIRA_JPEG_MARKER_SOF0, 8U, 100U, 100U, 2U, 0x11U);
    jb_u16(&jb_ch2, KIRA_JPEG_MARKER_EOI);
    check_cond("Error: 2 channels -> UNSUPPORTED",
               kira_jpeg_inspect(jb_ch2.data, jb_ch2.len, &info) == KIRA_JPEG_ERR_UNSUPPORTED);

    /* Malformed SOF0 length mismatch (claims 3 channels but truncated payload) */
    const uint8_t bad_sof_len[] = {
        0xFFU, 0xD8U,
        0xFFU, 0xC0U, 0x00U, 0x0BU, /* seg_len = 11, but 3 channels requires 17 */
        0x08U, 0x00U, 0x10U, 0x00U, 0x10U, 0x03U,
        0x01U, 0x11U, 0x00U
    };
    check_cond("Error: SOF length/channel mismatch -> MALFORMED",
               kira_jpeg_inspect(bad_sof_len, sizeof(bad_sof_len), &info) == KIRA_JPEG_ERR_MALFORMED);

    /* Invalid JFIF density unit (3) */
    jpeg_buf_t jb_bad_unit;
    jb_init(&jb_bad_unit);
    jb_u16(&jb_bad_unit, KIRA_JPEG_MARKER_SOI);
    jb_app0_jfif(&jb_bad_unit, 1U, 1U, 3U, 72U, 72U);
    jb_sof(&jb_bad_unit, KIRA_JPEG_MARKER_SOF0, 8U, 64U, 64U, 1U, 0x11U);
    jb_u16(&jb_bad_unit, KIRA_JPEG_MARKER_EOI);
    check_cond("Error: invalid JFIF density unit -> MALFORMED",
               kira_jpeg_inspect(jb_bad_unit.data, jb_bad_unit.len, &info) == KIRA_JPEG_ERR_MALFORMED);
}

/* 6. File I/O round-trip test */
static void test_file_inspect(void) {
    const char *tmp_path = "/tmp/kira_jpeg_test_sample.jpg";

    jpeg_buf_t jb;
    jb_init(&jb);
    jb_u16(&jb, KIRA_JPEG_MARKER_SOI);
    jb_app0_jfif(&jb, 1U, 1U, (uint8_t)KIRA_JPEG_DENSITY_DPI, 96U, 96U);
    jb_sof(&jb, KIRA_JPEG_MARKER_SOF0, 8U, 1280U, 720U, 3U, 0x11U);
    jb_sos_dummy(&jb, 3U);
    jb_u16(&jb, KIRA_JPEG_MARKER_EOI);

    FILE *fp = fopen(tmp_path, "wb");
    check_cond("File I/O: create temp JPEG", fp != NULL);
    if (fp != NULL) {
        size_t nw = fwrite(jb.data, 1U, jb.len, fp);
        fclose(fp);
        check_cond("File I/O: wrote all bytes", nw == jb.len);

        kira_jpeg_info_t info;
        int rc = kira_jpeg_inspect_file_strict(tmp_path, &info);
        check_cond("File I/O: inspect_file_strict OK", rc == KIRA_JPEG_OK);
        check_cond("File I/O: 1280x720 4:4:4 96 DPI",
                   info.width == 1280U && info.height == 720U &&
                   info.x_density == 96U && info.y_density == 96U &&
                   strcmp(kira_jpeg_subsampling_name(&info), "4:4:4") == 0);
        remove(tmp_path);
    }

    kira_jpeg_info_t missing_info;
    check_cond("File I/O: missing file -> ERR_IO",
               kira_jpeg_inspect_file("/tmp/kira_jpeg_does_not_exist_12345.jpg", &missing_info) == KIRA_JPEG_ERR_IO);
    check_cond("Diagnostics: strerror & density_units_name",
               strcmp(kira_jpeg_strerror(KIRA_JPEG_OK), "OK") == 0 &&
               strcmp(kira_jpeg_density_units_name(KIRA_JPEG_DENSITY_DPI), "DPI") == 0);
}

int main(void) {
    printf("=== KiraOS v1.5.0 JPEG/JFIF Header & Dimension Inspector Tests ===\n");

    test_baseline_ycbcr_jfif();
    test_progressive_grayscale();
    test_cmyk_no_jfif();
    test_header_only_vs_strict();
    test_bounds_and_errors();
    test_file_inspect();

    printf("\nSummary: %d/%d passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);

    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
