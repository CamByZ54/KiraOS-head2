#define _POSIX_C_SOURCE 200809L

#include "kira_cam.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static int make_dir(const char *path) {
    if (mkdir(path, 0755) == 0 || errno == EEXIST) {
        return 0;
    }
    return -1;
}

static int write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    if (content && fputs(content, fp) == EOF) {
        fclose(fp);
        return -1;
    }
    return fclose(fp);
}

static void rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        if (dir) {
            struct dirent *ent = NULL;
            while ((ent = readdir(dir)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                    continue;
                }
                char child[512];
                int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) {
                    rm_rf(child);
                }
            }
            closedir(dir);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int abs_diff_u8(uint8_t a, uint8_t b) {
    return (a >= b) ? (int)(a - b) : (int)(b - a);
}

/* -------------------------------------------------------------------------
 * Test 1: Mock sysfs V4L2 enumeration, numeric sorting & metadata detection
 * ------------------------------------------------------------------------- */
static void test_sysfs_enumeration(void) {
    char root_tpl[] = "/tmp/kira_cam_test_XXXXXX";
    char *root = mkdtemp(root_tpl);
    CHECK(root != NULL, "mkdtemp creates temporary sysfs root");
    if (!root) {
        return;
    }

    char path[512];
    snprintf(path, sizeof(path), "%s/class", root);
    CHECK(make_dir(path) == 0, "create class dir");
    snprintf(path, sizeof(path), "%s/class/video4linux", root);
    CHECK(make_dir(path) == 0, "create video4linux dir");

    /* Create video10 (USB webcam, capture index 0) */
    snprintf(path, sizeof(path), "%s/class/video4linux/video10", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/video10/name", root);
    write_text_file(path, "Logitech C920 Pro HD\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video10/index", root);
    write_text_file(path, "0\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video10/dev", root);
    write_text_file(path, "81:10\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video10/device", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/video10/device/uevent", root);
    write_text_file(path, "DEVTYPE=usb_interface\nDRIVER=uvcvideo\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video10/device/modalias", root);
    write_text_file(path, "usb:v046Dp082Dd0011dcEFdsc02dp01\n");

    /* Create video0 (metadata-only node with index 1 to verify primary skips metadata) */
    snprintf(path, sizeof(path), "%s/class/video4linux/video0", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/video0/name", root);
    write_text_file(path, "Integrated Camera Metadata  \r\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video0/index", root);
    write_text_file(path, "1\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video0/dev", root);
    write_text_file(path, "81:0\n");

    /* Create video2 (capture node without name file -> fallback to "video2", USB IDs via device/idVendor) */
    snprintf(path, sizeof(path), "%s/class/video4linux/video2", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/video2/index", root);
    write_text_file(path, "0\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video2/dev", root);
    write_text_file(path, "81:2\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video2/device", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/video2/device/idVendor", root);
    write_text_file(path, "13d3\n");
    snprintf(path, sizeof(path), "%s/class/video4linux/video2/device/idProduct", root);
    write_text_file(path, "56a2\n");

    /* Create non-matching / invalid entries that must be ignored */
    snprintf(path, sizeof(path), "%s/class/video4linux/vbi0", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/radio0", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/videoabc", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/video", root);
    make_dir(path);
    snprintf(path, sizeof(path), "%s/class/video4linux/video99", root);
    write_text_file(path, "regular file, not a dir\n");

    kira_cam_snapshot_t snap;
    CHECK(kira_cam_scan_from(root, &snap) == 0, "kira_cam_scan_from succeeds");
    CHECK(snap.sysfs_present, "sysfs_present is true");
    CHECK(!snap.fallback_mode, "fallback_mode is false");
    CHECK(snap.state == KIRA_CAM_STATE_READY, "state is READY");
    CHECK(snap.count == 3U, "enumerates exactly 3 valid video* directories");
    CHECK(snap.capture_count == 2U, "capture_count excludes metadata node");

    /* Verify numeric sorting: video0, video2, video10 */
    CHECK(snap.devices[0].video_index == 0, "devices[0] is video0");
    CHECK(snap.devices[1].video_index == 2, "devices[1] is video2");
    CHECK(snap.devices[2].video_index == 10, "devices[2] is video10");

    /* Verify video0 fields */
    CHECK(strcmp(snap.devices[0].node_name, "video0") == 0, "video0 node_name");
    CHECK(strcmp(snap.devices[0].dev_path, "/dev/video0") == 0, "video0 dev_path");
    CHECK(strcmp(snap.devices[0].name, "Integrated Camera Metadata") == 0,
          "video0 name trimmed");
    CHECK(snap.devices[0].stream_index == 1, "video0 stream_index == 1");
    CHECK(snap.devices[0].is_metadata_node, "video0 marked as metadata node");
    CHECK(snap.devices[0].has_dev_numbers && snap.devices[0].dev_major == 81U &&
          snap.devices[0].dev_minor == 0U, "video0 dev 81:0");

    /* Verify video2 fields (primary capture node) */
    const kira_cam_device_t *primary = kira_cam_primary(&snap);
    CHECK(primary == &snap.devices[1], "primary skips metadata node and picks video2");
    CHECK(strcmp(snap.devices[1].name, "video2") == 0, "video2 falls back to node_name");
    CHECK(snap.devices[1].has_usb_ids && snap.devices[1].vendor_id == 0x13D3U &&
          snap.devices[1].product_id == 0x56A2U, "video2 USB VID/PID parsed");
    CHECK(strcmp(snap.devices[1].bus, "USB") == 0, "video2 bus inferred as USB");

    /* Verify video10 fields */
    CHECK(strcmp(snap.devices[2].name, "Logitech C920 Pro HD") == 0, "video10 name");
    CHECK(strcmp(snap.devices[2].driver, "uvcvideo") == 0, "video10 driver uvcvideo");
    CHECK(strcmp(snap.devices[2].bus, "USB") == 0, "video10 bus USB from modalias");
    CHECK(snap.devices[2].has_usb_ids && snap.devices[2].vendor_id == 0x046DU &&
          snap.devices[2].product_id == 0x082DU, "video10 modalias VID/PID parsed");
    CHECK(snap.devices[2].dev_major == 81U && snap.devices[2].dev_minor == 10U,
          "video10 dev 81:10");

    /* Verify status formatting & privacy shutter toggle */
    char status[256];
    CHECK(kira_cam_format_status(&snap, status, sizeof(status)) > 0, "format status ready");
    CHECK(strstr(status, "Ready") != NULL && strstr(status, "/dev/video2") != NULL,
          "status contains Ready and /dev/video2");

    kira_cam_set_privacy_shutter(&snap, true);
    CHECK(snap.privacy_shutter, "privacy_shutter enabled");
    CHECK(snap.state == KIRA_CAM_STATE_PRIVACY_BLANKED, "state is PRIVACY_BLANKED");
    CHECK(strcmp(kira_cam_state_name(snap.state), "Privacy Blanked") == 0,
          "state_name Privacy Blanked");
    CHECK(kira_cam_format_status(&snap, status, sizeof(status)) > 0, "format status blanked");
    CHECK(strstr(status, "Privacy Blanked") != NULL, "status mentions Privacy Blanked");

    kira_cam_set_privacy_shutter(&snap, false);
    CHECK(snap.state == KIRA_CAM_STATE_READY, "state restored to READY");

    rm_rf(root);
}

/* -------------------------------------------------------------------------
 * Test 2: Graceful VM/headless fallback & live /sys smoke test
 * ------------------------------------------------------------------------- */
static void test_fallback_and_live_scan(void) {
    kira_cam_snapshot_t snap;
    CHECK(kira_cam_scan_from("/tmp/kira_cam_nonexistent_sysfs_root_98765", &snap) == 0,
          "missing sysfs returns 0 (graceful fallback)");
    CHECK(!snap.sysfs_present, "sysfs_present is false for missing root");
    CHECK(snap.fallback_mode, "fallback_mode is true");
    CHECK(snap.count == 0U, "count is 0");
    CHECK(snap.primary_index == -1, "primary_index is -1");
    CHECK(kira_cam_primary(&snap) == NULL, "kira_cam_primary is NULL");
    CHECK(snap.state == KIRA_CAM_STATE_UNAVAILABLE, "state is UNAVAILABLE");

    /* Toggling privacy shutter when unavailable keeps state UNAVAILABLE */
    kira_cam_set_privacy_shutter(&snap, true);
    CHECK(snap.state == KIRA_CAM_STATE_UNAVAILABLE,
          "state remains UNAVAILABLE when no cameras exist");

    char status[128];
    CHECK(kira_cam_format_status(&snap, status, sizeof(status)) > 0,
          "format status unavailable");
    CHECK(strstr(status, "Unavailable") != NULL, "status contains Unavailable");

    /* Live /sys scan smoke test */
    kira_cam_snapshot_t live;
    CHECK(kira_cam_scan(&live) == 0, "live kira_cam_scan succeeds");
}

/* -------------------------------------------------------------------------
 * Test 3: Fast integer BT.601 YUYV -> ARGB32 color accuracy & clamping
 * ------------------------------------------------------------------------- */
static void test_bt601_yuyv_conversion(void) {
    /* 12 pixels wide (6 YUYV macropixels) x 1 row:
     *   Pair 0: Studio Black (Y=16, U=128, V=128) & Studio White (Y=235, U=128, V=128)
     *   Pair 1: Mid Gray (Y=126, U=128, V=128) x2
     *   Pair 2: Studio Red (Y=81, U=90, V=240) x2
     *   Pair 3: Studio Green (Y=145, U=54, V=34) x2
     *   Pair 4: Studio Blue (Y=41, U=240, V=110) x2
     *   Pair 5: Extreme clamping: (Y=0, U=0, V=0) and (Y=255, U=0, V=0)
     */
    const uint8_t yuyv[24] = {
        16,  128, 235, 128,  /* Black, White */
        126, 128, 126, 128,  /* Mid Gray */
        81,  90,  81,  240,  /* Pure Red */
        145, 54,  145, 34,   /* Pure Green */
        41,  240, 41,  110,  /* Pure Blue */
        0,   0,   255, 0     /* Clamping extremes */
    };
    uint32_t argb[12];
    memset(argb, 0, sizeof(argb));

    CHECK(kira_cam_yuyv_to_argb32(yuyv, argb, 12U, 1U, false) == 0,
          "BT.601 YUYV conversion succeeds");

    /* Pair 0: Black & White */
    CHECK(argb[0] == 0xFF000000U, "BT.601 studio black == 0xFF000000");
    CHECK(argb[1] == 0xFFFFFFFFU, "BT.601 studio white == 0xFFFFFFFF");

    /* Pair 1: Mid Gray (128, 128, 128) */
    CHECK(argb[2] == 0xFF808080U && argb[3] == 0xFF808080U,
          "BT.601 mid gray == 0xFF808080");

    /* Pair 2: Pure Red */
    uint8_t rr = (uint8_t)((argb[4] >> 16) & 0xFFU);
    uint8_t rg = (uint8_t)((argb[4] >> 8) & 0xFFU);
    uint8_t rb = (uint8_t)(argb[4] & 0xFFU);
    CHECK((argb[4] >> 24) == 0xFFU && abs_diff_u8(rr, 255) <= 1 &&
          rg <= 1 && rb <= 1, "BT.601 studio red accuracy");
    CHECK(argb[4] == argb[5], "paired red pixels identical");

    /* Pair 3: Pure Green */
    uint8_t gr = (uint8_t)((argb[6] >> 16) & 0xFFU);
    uint8_t gg = (uint8_t)((argb[6] >> 8) & 0xFFU);
    uint8_t gb = (uint8_t)(argb[6] & 0xFFU);
    CHECK((argb[6] >> 24) == 0xFFU && gr <= 1 &&
          abs_diff_u8(gg, 255) <= 1 && gb <= 2, "BT.601 studio green accuracy");

    /* Pair 4: Pure Blue */
    uint8_t br = (uint8_t)((argb[8] >> 16) & 0xFFU);
    uint8_t bg = (uint8_t)((argb[8] >> 8) & 0xFFU);
    uint8_t bb = (uint8_t)(argb[8] & 0xFFU);
    CHECK((argb[8] >> 24) == 0xFFU && br <= 1 && bg <= 1 &&
          abs_diff_u8(bb, 255) <= 1, "BT.601 studio blue accuracy");

    /* Pair 5: Extreme clamping (alpha always 0xFF, no wraparound) */
    CHECK((argb[10] >> 24) == 0xFFU, "clamped underflow pixel has alpha 0xFF");
    CHECK((argb[11] >> 24) == 0xFFU, "clamped overflow pixel has alpha 0xFF");
    CHECK(((argb[10] >> 16) & 0xFFU) == 0U && (argb[10] & 0xFFU) == 0U,
          "Y=0, U=0, V=0 clamps R and B to 0");
    CHECK(((argb[11] >> 8) & 0xFFU) == 255U,
          "Y=255, U=0, V=0 clamps G to 255");
}

/* -------------------------------------------------------------------------
 * Test 4: Privacy-shutter blanking override & strided buffers
 * ------------------------------------------------------------------------- */
static void test_privacy_shutter_and_strides(void) {
    /* Bright white YUYV 4x2 frame */
    uint8_t src[4 * 2 * 2];
    for (size_t i = 0U; i < sizeof(src); i += 4U) {
        src[i + 0U] = 235U;
        src[i + 1U] = 128U;
        src[i + 2U] = 235U;
        src[i + 3U] = 128U;
    }

    uint32_t dst[8];
    for (size_t i = 0U; i < 8U; i++) {
        dst[i] = 0xDEADBEEFU;
    }

    /* Privacy shutter ON with real camera buffer -> zero camera leakage */
    CHECK(kira_cam_yuyv_to_argb32(src, dst, 4U, 2U, true) == 0,
          "privacy_shutter=true succeeds with non-NULL src");
    bool all_blank = true;
    for (size_t i = 0U; i < 8U; i++) {
        if (dst[i] != KIRA_CAM_PRIVACY_BLANK_ARGB) {
            all_blank = false;
            break;
        }
    }
    CHECK(all_blank, "all pixels blanked to 0xFF000000 when privacy_shutter=true");

    /* Privacy shutter ON with NULL src_yuyv -> still succeeds cleanly */
    dst[0] = 0x12345678U;
    CHECK(kira_cam_yuyv_to_argb32(NULL, dst, 4U, 2U, true) == 0,
          "privacy_shutter=true allows NULL src_yuyv");
    CHECK(dst[0] == KIRA_CAM_PRIVACY_BLANK_ARGB,
          "NULL src_yuyv with privacy_shutter=true blanks dst");

    /* Strided conversion with padding canary verification */
    const uint32_t w = 4U;
    const uint32_t h = 2U;
    const size_t src_stride = 12U; /* 8 bytes active + 4 bytes padding */
    const size_t dst_stride = 6U;  /* 4 pixels active + 2 canary pixels */
    uint8_t src_strided[2 * 12];
    memset(src_strided, 0xAA, sizeof(src_strided));
    for (uint32_t y = 0U; y < h; y++) {
        uint8_t *row = src_strided + y * src_stride;
        /* Row 0 = White, Row 1 = Black */
        uint8_t luma = (y == 0U) ? 235U : 16U;
        for (uint32_t p = 0U; p < w / 2U; p++) {
            row[p * 4U + 0U] = luma;
            row[p * 4U + 1U] = 128U;
            row[p * 4U + 2U] = luma;
            row[p * 4U + 3U] = 128U;
        }
    }

    uint32_t dst_strided[2 * 6];
    const uint32_t canary = 0xCAFEBABEU;
    for (size_t i = 0U; i < 12U; i++) {
        dst_strided[i] = canary;
    }

    CHECK(kira_cam_yuyv_to_argb32_strided(src_strided, src_stride,
                                          dst_strided, dst_stride,
                                          w, h, false,
                                          KIRA_CAM_PRIVACY_BLANK_ARGB) == 0,
          "strided conversion succeeds");
    CHECK(dst_strided[0] == 0xFFFFFFFFU && dst_strided[3] == 0xFFFFFFFFU,
          "strided row 0 is white");
    CHECK(dst_strided[4] == canary && dst_strided[5] == canary,
          "strided row 0 padding canaries untouched");
    CHECK(dst_strided[6] == 0xFF000000U && dst_strided[9] == 0xFF000000U,
          "strided row 1 is black");
    CHECK(dst_strided[10] == canary && dst_strided[11] == canary,
          "strided row 1 padding canaries untouched");

    /* Strided privacy blanking with custom blank color preserves canaries */
    const uint32_t custom_blank = 0xFF1A1A2EU;
    CHECK(kira_cam_yuyv_to_argb32_strided(src_strided, src_stride,
                                          dst_strided, dst_stride,
                                          w, h, true, custom_blank) == 0,
          "strided privacy blanking succeeds");
    CHECK(dst_strided[0] == custom_blank && dst_strided[9] == custom_blank,
          "strided active pixels set to custom_blank");
    CHECK(dst_strided[4] == canary && dst_strided[11] == canary,
          "strided privacy blanking preserves padding canaries");
}

/* -------------------------------------------------------------------------
 * Test 5: Invalid arguments & Full-HD (1920x1080) integrity test
 * ------------------------------------------------------------------------- */
static void test_validation_and_1080p(void) {
    uint8_t dummy_src[16] = { 0 };
    uint32_t dummy_dst[8] = { 0 };

    CHECK(kira_cam_scan(NULL) == -1, "kira_cam_scan(NULL) returns -1");
    CHECK(kira_cam_scan_from("/sys", NULL) == -1, "kira_cam_scan_from(..., NULL) returns -1");
    CHECK(kira_cam_format_status(NULL, (char *)dummy_src, sizeof(dummy_src)) == -1,
          "format_status(NULL, ...) returns -1");
    CHECK(kira_cam_yuyv_to_argb32(NULL, dummy_dst, 2U, 1U, false) == -1,
          "NULL src when shutter off returns -1");
    CHECK(kira_cam_yuyv_to_argb32(dummy_src, NULL, 2U, 1U, false) == -1,
          "NULL dst returns -1");
    CHECK(kira_cam_yuyv_to_argb32(dummy_src, dummy_dst, 0U, 1U, false) == -1,
          "zero width returns -1");
    CHECK(kira_cam_yuyv_to_argb32(dummy_src, dummy_dst, 2U, 0U, false) == -1,
          "zero height returns -1");
    CHECK(kira_cam_yuyv_to_argb32(dummy_src, dummy_dst, 3U, 1U, false) == -1,
          "odd width returns -1");
    CHECK(kira_cam_yuyv_to_argb32(dummy_src, dummy_dst, KIRA_CAM_MAX_DIM + 2U, 1U, true) == -1,
          "oversized width returns -1");
    CHECK(kira_cam_yuyv_to_argb32_strided(dummy_src, 2U, dummy_dst, 4U, 4U, 1U, false, 0U) == -1,
          "undersized src_stride_bytes returns -1");
    CHECK(kira_cam_yuyv_to_argb32_strided(dummy_src, 8U, dummy_dst, 2U, 4U, 1U, false, 0U) == -1,
          "undersized dst_stride_pixels returns -1");

    /* Full-HD 1920x1080 frame conversion */
    const uint32_t fhd_w = 1920U;
    const uint32_t fhd_h = 1080U;
    const size_t fhd_pixels = (size_t)fhd_w * (size_t)fhd_h;
    uint8_t *fhd_src = (uint8_t *)malloc(fhd_pixels * 2U);
    uint32_t *fhd_dst = (uint32_t *)malloc(fhd_pixels * sizeof(uint32_t));
    CHECK(fhd_src != NULL && fhd_dst != NULL, "allocate 1920x1080 buffers");
    if (fhd_src && fhd_dst) {
        for (size_t i = 0U; i < fhd_pixels * 2U; i += 4U) {
            fhd_src[i + 0U] = 126U;
            fhd_src[i + 1U] = 128U;
            fhd_src[i + 2U] = 235U;
            fhd_src[i + 3U] = 128U;
        }
        CHECK(kira_cam_yuyv_to_argb32(fhd_src, fhd_dst, fhd_w, fhd_h, false) == 0,
              "1920x1080 YUYV->ARGB32 succeeds");
        CHECK(fhd_dst[0] == 0xFF808080U && fhd_dst[1] == 0xFFFFFFFFU &&
              fhd_dst[fhd_pixels - 2U] == 0xFF808080U &&
              fhd_dst[fhd_pixels - 1U] == 0xFFFFFFFFU,
              "1920x1080 first and last pixel pairs match expected ARGB32");

        CHECK(kira_cam_yuyv_to_argb32(fhd_src, fhd_dst, fhd_w, fhd_h, true) == 0,
              "1920x1080 privacy shutter blanking succeeds");
        CHECK(fhd_dst[0] == KIRA_CAM_PRIVACY_BLANK_ARGB &&
              fhd_dst[fhd_pixels - 1U] == KIRA_CAM_PRIVACY_BLANK_ARGB,
              "1920x1080 privacy shutter blanked corners");
    }
    free(fhd_src);
    free(fhd_dst);
}

int main(void) {
    test_sysfs_enumeration();
    test_fallback_and_live_scan();
    test_bt601_yuyv_conversion();
    test_privacy_shutter_and_strides();
    test_validation_and_1080p();

    printf("test_cam: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
