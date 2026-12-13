#define _POSIX_C_SOURCE 200809L

#include "kira_edid.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

static double abs_d(double x) {
    return x < 0.0 ? -x : x;
}

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_U32(actual, expected, msg) do { \
    uint32_t _a = (actual); \
    uint32_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %u, expected %u)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_NEAR(actual, expected, tol, msg) do { \
    double _a = (actual); \
    double _e = (expected); \
    if (abs_d(_a - _e) <= (tol)) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %.4f, expected %.4f +/- %.4f)\n", \
                __FILE__, __LINE__, (msg), _a, _e, (tol)); \
    } \
} while (0)

static uint16_t encode_pnp_be(char a, char b, char c) {
    uint16_t v = (uint16_t)(((uint16_t)(a - 'A' + 1) << 10) |
                            ((uint16_t)(b - 'A' + 1) << 5) |
                            ((uint16_t)(c - 'A' + 1)));
    return v;
}

static void write_dtd18(uint8_t *d,
                        uint16_t pclk_10khz,
                        uint16_t h_active, uint16_t h_blank,
                        uint16_t v_active, uint16_t v_blank,
                        uint16_t h_mm, uint16_t v_mm) {
    memset(d, 0, 18U);
    d[0] = (uint8_t)(pclk_10khz & 0xFFU);
    d[1] = (uint8_t)((pclk_10khz >> 8) & 0xFFU);
    d[2] = (uint8_t)(h_active & 0xFFU);
    d[3] = (uint8_t)(h_blank & 0xFFU);
    d[4] = (uint8_t)((((h_active >> 8) & 0x0FU) << 4) | ((h_blank >> 8) & 0x0FU));
    d[5] = (uint8_t)(v_active & 0xFFU);
    d[6] = (uint8_t)(v_blank & 0xFFU);
    d[7] = (uint8_t)((((v_active >> 8) & 0x0FU) << 4) | ((v_blank >> 8) & 0x0FU));
    d[12] = (uint8_t)(h_mm & 0xFFU);
    d[13] = (uint8_t)(v_mm & 0xFFU);
    d[14] = (uint8_t)((((h_mm >> 8) & 0x0FU) << 4) | ((v_mm >> 8) & 0x0FU));
    d[17] = 0x1EU; /* Non-interlaced, digital separate sync */
}

static void write_text_desc(uint8_t *d, uint8_t tag, const char *text) {
    memset(d, 0, 18U);
    d[3] = tag;
    size_t len = strlen(text);
    for (size_t i = 0U; i < 13U; i++) {
        if (i < len) {
            d[5U + i] = (uint8_t)text[i];
        } else if (i == len) {
            d[5U + i] = 0x0AU;
        } else {
            d[5U + i] = 0x20U;
        }
    }
}

/* Build a valid 128-byte VESA EDID 1.4 block for 1920x1080@60Hz (exact CEA-861 VIC 16 timing) */
static void build_1080p60_edid(uint8_t out[128]) {
    memset(out, 0, 128U);
    /* 8-byte VESA EDID header */
    out[0] = 0x00U; out[1] = 0xFFU; out[2] = 0xFFU; out[3] = 0xFFU;
    out[4] = 0xFFU; out[5] = 0xFFU; out[6] = 0xFFU; out[7] = 0x00U;

    /* Manufacturer "DEL" (Dell) */
    uint16_t pnp = encode_pnp_be('D', 'E', 'L');
    out[8] = (uint8_t)((pnp >> 8) & 0xFFU);
    out[9] = (uint8_t)(pnp & 0xFFU);

    /* Product code 0xA108, serial 0x12345678, week 12, year 2026 (36 + 1990) */
    out[10] = 0x08U; out[11] = 0xA1U;
    out[12] = 0x78U; out[13] = 0x56U; out[14] = 0x34U; out[15] = 0x12U;
    out[16] = 12U;
    out[17] = 36U;

    /* EDID 1.4 */
    out[18] = 1U;
    out[19] = 4U;

    /* Digital input (8-bit DisplayPort), 53 cm x 30 cm (~24" 16:9), gamma 2.20 */
    out[20] = 0xA5U;
    out[21] = 53U;
    out[22] = 30U;
    out[23] = 120U;
    out[24] = 0xEAU;

    /* DTD 0: 1920x1080@60.00Hz: pclk=148.50MHz (14850*10kHz), h_blank=280, v_blank=45 */
    write_dtd18(&out[54], 14850U, 1920U, 280U, 1080U, 45U, 527U, 296U);

    /* Descriptor 1: Monitor Name */
    write_text_desc(&out[72], 0xFCU, "Dell U2426H");

    /* Descriptor 2: Serial String */
    write_text_desc(&out[90], 0xFFU, "KIRA1080P60");

    out[126] = 0U; /* 0 extension blocks */
    out[127] = kira_edid_compute_checksum(out);
}

/*
 * Build a valid 256-byte VESA EDID 1.4 + DisplayID 1.3 block for 3840x2160@120Hz:
 *   - Base 128-byte EDID 1.4 block carries 3840x2160@60Hz (533.25 MHz) in DTD0
 *   - Extension block 1 (DisplayID 1.3, tag 0x70) carries Type I Preferred Timing
 *     for 3840x2160@120.00Hz (pixel clock 1066.56 MHz = 106656 * 10kHz, 4000x2222 total),
 *     which exceeds the 16-bit 655.35 MHz ceiling of a base 18-byte DTD.
 */
static void build_4k120_edid(uint8_t out[256]) {
    memset(out, 0, 256U);
    out[0] = 0x00U; out[1] = 0xFFU; out[2] = 0xFFU; out[3] = 0xFFU;
    out[4] = 0xFFU; out[5] = 0xFFU; out[6] = 0xFFU; out[7] = 0x00U;

    /* Manufacturer "KRA" (KiraOS Reference Display) */
    uint16_t pnp = encode_pnp_be('K', 'R', 'A');
    out[8] = (uint8_t)((pnp >> 8) & 0xFFU);
    out[9] = (uint8_t)(pnp & 0xFFU);

    /* Product code 0x4120, serial 0x00004120, week 49, year 2026 */
    out[10] = 0x20U; out[11] = 0x41U;
    out[12] = 0x20U; out[13] = 0x41U; out[14] = 0x00U; out[15] = 0x00U;
    out[16] = 49U;
    out[17] = 36U;

    /* EDID 1.4 */
    out[18] = 1U;
    out[19] = 4U;

    /* Digital input (10-bit DisplayPort), 60 cm x 34 cm (~27" 16:9), gamma 2.20 */
    out[20] = 0xB5U;
    out[21] = 60U;
    out[22] = 34U;
    out[23] = 120U;
    out[24] = 0xEAU;

    /* Base DTD 0: 3840x2160@60Hz (pclk=533.28MHz = 53328*10kHz, h_blank=160, v_blank=62) */
    write_dtd18(&out[54], 53328U, 3840U, 160U, 2160U, 62U, 597U, 336U);

    /* Monitor Name */
    write_text_desc(&out[72], 0xFCU, "Kira 4K120");

    out[126] = 1U; /* 1 extension block */
    out[127] = kira_edid_compute_checksum(out);

    /* Extension Block 1: VESA DisplayID 1.3 (tag 0x70) */
    uint8_t *ext = &out[128];
    ext[0] = 0x70U; /* DisplayID extension tag */
    ext[1] = 0x12U; /* DisplayID v1.2/1.3 */
    ext[2] = 23U;   /* Section payload length: 3-byte block header + 20-byte Type I timing */
    ext[3] = 0x03U; /* Standalone display device */
    ext[4] = 0x00U; /* Extension count */

    /* Type I Detailed Timing Data Block (tag 0x03, rev 0, len 20) */
    ext[5] = 0x03U;
    ext[6] = 0x00U;
    ext[7] = 20U;

    /* 20-byte Type I Timing: 3840x2160@120.00Hz
     * h_total = 3840 + 160 = 4000, v_total = 2160 + 62 = 2222
     * pclk = 4000 * 2222 * 120 = 1,066,560,000 Hz = 106656 * 10kHz
     * Stored as (pclk_10khz - 1) = 106655 = 0x01A09F */
    uint8_t *td = &ext[8];
    uint32_t pclk_minus_1 = 106656U - 1U;
    td[0] = (uint8_t)(pclk_minus_1 & 0xFFU);
    td[1] = (uint8_t)((pclk_minus_1 >> 8) & 0xFFU);
    td[2] = (uint8_t)((pclk_minus_1 >> 16) & 0xFFU);
    td[3] = 0x80U; /* Bit 7 = Preferred timing, non-interlaced */

    uint16_t ha = 3840U - 1U;
    uint16_t hb = 160U - 1U;
    uint16_t va = 2160U - 1U;
    uint16_t vb = 62U - 1U;

    td[4]  = (uint8_t)(ha & 0xFFU); td[5]  = (uint8_t)(ha >> 8);
    td[6]  = (uint8_t)(hb & 0xFFU); td[7]  = (uint8_t)(hb >> 8);
    td[8]  = 47U;                   td[9]  = 0x00U; /* h_sync_offset - 1 */
    td[10] = 31U;                   td[11] = 0x00U; /* h_sync_width - 1 */
    td[12] = (uint8_t)(va & 0xFFU); td[13] = (uint8_t)(va >> 8);
    td[14] = (uint8_t)(vb & 0xFFU); td[15] = (uint8_t)(vb >> 8);
    td[16] = 2U;                    td[17] = 0x00U; /* v_sync_offset - 1 */
    td[18] = 4U;                    td[19] = 0x00U; /* v_sync_width - 1 */

    /* DisplayID section checksum at ext[28]: sum(ext[1..28]) mod 256 == 0 */
    uint32_t sec_sum = 0U;
    for (size_t i = 1U; i <= 27U; i++) {
        sec_sum += ext[i];
    }
    ext[28] = (uint8_t)((256U - (sec_sum & 0xFFU)) & 0xFFU);

    /* EDID 128-byte extension block checksum at ext[127] */
    ext[127] = kira_edid_compute_checksum(ext);
}

static void test_1080p60(void) {
    uint8_t raw[128];
    build_1080p60_edid(raw);

    EXPECT_TRUE(kira_edid_verify_header(raw, sizeof(raw)), "1080p60 header valid");
    EXPECT_TRUE(kira_edid_verify_checksum(raw), "1080p60 checksum valid");

    kira_edid_info_t info;
    int rc = kira_edid_parse(raw, sizeof(raw), &info);
    EXPECT_EQ_INT(rc, KIRA_EDID_OK, "1080p60 parse returns OK");
    EXPECT_TRUE(strcmp(info.manufacturer_id, "DEL") == 0, "1080p60 PNP ID == DEL");
    EXPECT_EQ_U32(info.product_code, 0xA108U, "1080p60 product code");
    EXPECT_EQ_U32(info.serial_number, 0x12345678U, "1080p60 serial number");
    EXPECT_EQ_U32(info.version, 1U, "1080p60 EDID version == 1");
    EXPECT_EQ_U32(info.revision, 4U, "1080p60 EDID revision == 4");
    EXPECT_EQ_U32(info.mfg_year, 2026U, "1080p60 mfg year == 2026");
    EXPECT_TRUE(info.digital_input, "1080p60 digital input");
    EXPECT_EQ_U32(info.width_cm, 53U, "1080p60 width_cm == 53");
    EXPECT_EQ_U32(info.height_cm, 30U, "1080p60 height_cm == 30");
    EXPECT_NEAR(info.gamma, 2.20, 0.01, "1080p60 gamma == 2.20");
    EXPECT_TRUE(strcmp(info.monitor_name, "Dell U2426H") == 0, "1080p60 monitor name");
    EXPECT_TRUE(strcmp(info.serial_string, "KIRA1080P60") == 0, "1080p60 serial string");

    EXPECT_TRUE(info.has_preferred, "1080p60 has preferred DTD");
    EXPECT_EQ_U32(info.preferred.width, 1920U, "1080p60 width == 1920");
    EXPECT_EQ_U32(info.preferred.height, 1080U, "1080p60 height == 1080");
    EXPECT_EQ_U32(info.preferred.pixel_clock_khz, 148500U, "1080p60 pclk == 148500 kHz");
    EXPECT_NEAR(info.preferred.refresh_hz, 60.00, 0.01, "1080p60 refresh == 60.00 Hz");
    EXPECT_TRUE(!info.preferred.interlaced, "1080p60 progressive");

    /* DPI: 1920/(53/2.54)=92.015, 1080/(30/2.54)=91.440, avg=91.728 */
    EXPECT_NEAR(info.dpi_x, 92.015, 0.05, "1080p60 dpi_x");
    EXPECT_NEAR(info.dpi_y, 91.440, 0.05, "1080p60 dpi_y");
    EXPECT_NEAR(info.dpi, 91.728, 0.05, "1080p60 mean dpi");
}

static void test_4k120(void) {
    uint8_t raw[256];
    build_4k120_edid(raw);

    EXPECT_TRUE(kira_edid_verify_header(raw, sizeof(raw)), "4k120 header valid");
    EXPECT_TRUE(kira_edid_verify_checksum(&raw[0]), "4k120 base checksum valid");
    EXPECT_TRUE(kira_edid_verify_checksum(&raw[128]), "4k120 ext checksum valid");

    kira_edid_info_t info;
    int rc = kira_edid_parse(raw, sizeof(raw), &info);
    EXPECT_EQ_INT(rc, KIRA_EDID_OK, "4k120 parse returns OK");
    EXPECT_TRUE(strcmp(info.manufacturer_id, "KRA") == 0, "4k120 PNP ID == KRA");
    EXPECT_EQ_U32(info.product_code, 0x4120U, "4k120 product code");
    EXPECT_EQ_U32(info.version, 1U, "4k120 EDID version == 1");
    EXPECT_EQ_U32(info.revision, 4U, "4k120 EDID revision == 4");
    EXPECT_EQ_U32(info.width_cm, 60U, "4k120 width_cm == 60");
    EXPECT_EQ_U32(info.height_cm, 34U, "4k120 height_cm == 34");
    EXPECT_EQ_U32(info.extension_count, 1U, "4k120 extension_count == 1");
    EXPECT_TRUE(strcmp(info.monitor_name, "Kira 4K120") == 0, "4k120 monitor name");

    EXPECT_TRUE(info.has_preferred, "4k120 has preferred timing");
    EXPECT_EQ_U32(info.preferred.width, 3840U, "4k120 width == 3840");
    EXPECT_EQ_U32(info.preferred.height, 2160U, "4k120 height == 2160");
    EXPECT_EQ_U32(info.preferred.pixel_clock_khz, 1066560U, "4k120 pclk == 1066560 kHz");
    EXPECT_NEAR(info.preferred.refresh_hz, 120.00, 0.01, "4k120 refresh == 120.00 Hz");
    EXPECT_EQ_U32((uint32_t)info.timing_count, 2U, "4k120 parsed both base 60Hz & ext 120Hz");

    /* DPI: 3840/(60/2.54)=162.56, 2160/(34/2.54)=161.365, avg=161.962 */
    EXPECT_NEAR(info.dpi_x, 162.560, 0.05, "4k120 dpi_x");
    EXPECT_NEAR(info.dpi_y, 161.365, 0.05, "4k120 dpi_y");
    EXPECT_NEAR(info.dpi, 161.962, 0.05, "4k120 mean dpi");
}

static void test_corruption_and_errors(void) {
    uint8_t raw[128];
    build_1080p60_edid(raw);
    kira_edid_info_t info;

    /* Corrupted checksum (flip bit in byte 127) */
    uint8_t bad_sum[128];
    memcpy(bad_sum, raw, sizeof(raw));
    bad_sum[127] ^= 0x01U;
    EXPECT_TRUE(!kira_edid_verify_checksum(bad_sum), "corrupted checksum detected");
    EXPECT_EQ_INT(kira_edid_parse(bad_sum, sizeof(bad_sum), &info),
                  KIRA_EDID_ERR_CHECKSUM, "corrupted checksum rejected");

    /* Corrupted payload byte without updating checksum */
    uint8_t bad_payload[128];
    memcpy(bad_payload, raw, sizeof(raw));
    bad_payload[54] ^= 0x10U;
    EXPECT_EQ_INT(kira_edid_parse(bad_payload, sizeof(bad_payload), &info),
                  KIRA_EDID_ERR_CHECKSUM, "tampered payload rejected");

    /* Corrupted extension block checksum */
    uint8_t bad_ext[256];
    build_4k120_edid(bad_ext);
    bad_ext[255] ^= 0xFFU;
    EXPECT_EQ_INT(kira_edid_parse(bad_ext, sizeof(bad_ext), &info),
                  KIRA_EDID_ERR_CHECKSUM, "corrupted extension checksum rejected");

    /* Corrupted 8-byte header */
    uint8_t bad_hdr[128];
    memcpy(bad_hdr, raw, sizeof(raw));
    bad_hdr[0] = 0xAAU;
    bad_hdr[127] = kira_edid_compute_checksum(bad_hdr);
    EXPECT_TRUE(!kira_edid_verify_header(bad_hdr, sizeof(bad_hdr)), "bad header detected");
    EXPECT_EQ_INT(kira_edid_parse(bad_hdr, sizeof(bad_hdr), &info),
                  KIRA_EDID_ERR_HEADER, "bad header rejected");

    /* Truncated buffer & NULL arguments */
    EXPECT_EQ_INT(kira_edid_parse(raw, 64U, &info), KIRA_EDID_ERR_SIZE, "short buffer rejected");
    EXPECT_EQ_INT(kira_edid_parse(NULL, 128U, &info), KIRA_EDID_ERR_ARGS, "NULL raw rejected");
    EXPECT_EQ_INT(kira_edid_parse(raw, 128U, NULL), KIRA_EDID_ERR_ARGS, "NULL out rejected");
}

static bool write_bin_file(const char *path, const uint8_t *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return false;
    }
    bool ok = (len == 0U) || (fwrite(data, 1U, len, fp) == len);
    fclose(fp);
    return ok;
}

static void test_drm_scanner(void) {
    /* 1. Live /sys/class/drm scan must succeed gracefully even in headless environments */
    kira_edid_output_t live_outputs[8];
    size_t live_count = 999U;
    int rc = kira_edid_scan_drm(live_outputs, 8U, &live_count);
    EXPECT_EQ_INT(rc, KIRA_EDID_OK, "live /sys/class/drm scan succeeds gracefully");
    EXPECT_TRUE(live_count <= 8U, "live scan count within bounds");

    /* 2. Missing directory also fails gracefully with 0 outputs */
    size_t missing_count = 99U;
    rc = kira_edid_scan_drm_dir("/tmp/kira_edid_nonexistent_dir_xyz", live_outputs, 8U, &missing_count);
    EXPECT_EQ_INT(rc, KIRA_EDID_OK, "missing drm dir succeeds gracefully");
    EXPECT_EQ_U32((uint32_t)missing_count, 0U, "missing drm dir yields 0 outputs");

    /* 3. Synthetic sysfs DRM tree with connected 1080p60, 4K120, and disconnected VGA */
    char root[128];
    snprintf(root, sizeof(root), "/tmp/kira_edid_drm_test_%ld", (long)getpid());
    char c1[192], c2[192], c3[192], p[256];
    snprintf(c1, sizeof(c1), "%s/card0-HDMI-A-1", root);
    snprintf(c2, sizeof(c2), "%s/card0-DP-1", root);
    snprintf(c3, sizeof(c3), "%s/card0-VGA-1", root);

    EXPECT_TRUE(mkdir(root, 0700) == 0, "create mock drm root");
    EXPECT_TRUE(mkdir(c1, 0700) == 0, "create mock HDMI connector");
    EXPECT_TRUE(mkdir(c2, 0700) == 0, "create mock DP connector");
    EXPECT_TRUE(mkdir(c3, 0700) == 0, "create mock VGA connector");

    uint8_t edid_1080[128];
    uint8_t edid_4k[256];
    build_1080p60_edid(edid_1080);
    build_4k120_edid(edid_4k);

    snprintf(p, sizeof(p), "%s/edid", c1);
    EXPECT_TRUE(write_bin_file(p, edid_1080, sizeof(edid_1080)), "write HDMI edid");
    snprintf(p, sizeof(p), "%s/status", c1);
    EXPECT_TRUE(write_bin_file(p, (const uint8_t *)"connected\n", 10U), "write HDMI status");

    snprintf(p, sizeof(p), "%s/edid", c2);
    EXPECT_TRUE(write_bin_file(p, edid_4k, sizeof(edid_4k)), "write DP edid");
    snprintf(p, sizeof(p), "%s/status", c2);
    EXPECT_TRUE(write_bin_file(p, (const uint8_t *)"connected\n", 10U), "write DP status");

    snprintf(p, sizeof(p), "%s/edid", c3);
    EXPECT_TRUE(write_bin_file(p, NULL, 0U), "write empty VGA edid");
    snprintf(p, sizeof(p), "%s/status", c3);
    EXPECT_TRUE(write_bin_file(p, (const uint8_t *)"disconnected\n", 13U), "write VGA status");

    kira_edid_output_t outputs[8];
    size_t count = 0U;
    rc = kira_edid_scan_drm_dir(root, outputs, 8U, &count);
    EXPECT_EQ_INT(rc, KIRA_EDID_OK, "mock drm dir scan returns OK");
    EXPECT_EQ_U32((uint32_t)count, 3U, "mock drm dir found 3 connectors");

    bool saw_hdmi = false;
    bool saw_dp = false;
    bool saw_vga = false;
    for (size_t i = 0U; i < count; i++) {
        if (strcmp(outputs[i].connector, "card0-HDMI-A-1") == 0) {
            saw_hdmi = true;
            EXPECT_TRUE(outputs[i].connected && outputs[i].has_edid, "HDMI connected with EDID");
            EXPECT_EQ_U32(outputs[i].edid.preferred.width, 1920U, "HDMI 1920px");
            EXPECT_NEAR(outputs[i].edid.preferred.refresh_hz, 60.0, 0.01, "HDMI 60Hz");
        } else if (strcmp(outputs[i].connector, "card0-DP-1") == 0) {
            saw_dp = true;
            EXPECT_TRUE(outputs[i].connected && outputs[i].has_edid, "DP connected with EDID");
            EXPECT_EQ_U32(outputs[i].edid.preferred.width, 3840U, "DP 3840px");
            EXPECT_NEAR(outputs[i].edid.preferred.refresh_hz, 120.0, 0.01, "DP 120Hz");
        } else if (strcmp(outputs[i].connector, "card0-VGA-1") == 0) {
            saw_vga = true;
            EXPECT_TRUE(!outputs[i].connected && !outputs[i].has_edid, "VGA disconnected no EDID");
        }
    }
    EXPECT_TRUE(saw_hdmi && saw_dp && saw_vga, "all 3 mock connectors verified");

    /* Cleanup temp files */
    snprintf(p, sizeof(p), "%s/edid", c1);   unlink(p);
    snprintf(p, sizeof(p), "%s/status", c1); unlink(p);
    rmdir(c1);
    snprintf(p, sizeof(p), "%s/edid", c2);   unlink(p);
    snprintf(p, sizeof(p), "%s/status", c2); unlink(p);
    rmdir(c2);
    snprintf(p, sizeof(p), "%s/edid", c3);   unlink(p);
    snprintf(p, sizeof(p), "%s/status", c3); unlink(p);
    rmdir(c3);
    rmdir(root);
}

int main(void) {
    test_1080p60();
    test_4k120();
    test_corruption_and_errors();
    test_drm_scanner();

    printf("test_edid: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
