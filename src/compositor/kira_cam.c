#define _POSIX_C_SOURCE 200809L

#include "kira_cam.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* -------------------------------------------------------------------------
 * Internal helpers: string trimming, sysfs reading, parsing
 * ------------------------------------------------------------------------- */

static void kira_cam_copy_str(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void kira_cam_rtrim(char *s) {
    if (!s) {
        return;
    }
    size_t len = strlen(s);
    while (len > 0U) {
        unsigned char c = (unsigned char)s[len - 1U];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') {
            s[len - 1U] = '\0';
            len--;
        } else {
            break;
        }
    }
}

static bool kira_cam_read_sysfs_line(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap == 0U) {
        return false;
    }
    buf[0] = '\0';

    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    if (!fgets(buf, (int)cap, fp)) {
        fclose(fp);
        buf[0] = '\0';
        return false;
    }
    fclose(fp);
    kira_cam_rtrim(buf);
    return buf[0] != '\0';
}

static bool kira_cam_parse_video_index(const char *entry_name, int32_t *out_idx) {
    if (!entry_name || !out_idx) {
        return false;
    }
    if (strncmp(entry_name, "video", 5U) != 0) {
        return false;
    }
    const char *p = entry_name + 5U;
    if (*p == '\0') {
        return false;
    }

    uint64_t val = 0U;
    while (*p != '\0') {
        if (*p < '0' || *p > '9') {
            return false;
        }
        val = val * 10U + (uint64_t)(*p - '0');
        if (val > (uint64_t)INT32_MAX) {
            return false;
        }
        p++;
    }
    *out_idx = (int32_t)val;
    return true;
}

static bool kira_cam_parse_u32_strict(const char *s, uint32_t *out_val) {
    if (!s || !out_val || *s == '\0') {
        return false;
    }
    uint64_t val = 0U;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        val = val * 10U + (uint64_t)(*p - '0');
        if (val > (uint64_t)UINT32_MAX) {
            return false;
        }
    }
    *out_val = (uint32_t)val;
    return true;
}

static bool kira_cam_parse_hex_u16(const char *s, uint16_t *out_val) {
    if (!s || !out_val || *s == '\0') {
        return false;
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    if (*s == '\0') {
        return false;
    }
    uint32_t val = 0U;
    size_t digits = 0U;
    for (const char *p = s; *p != '\0'; p++) {
        uint32_t d = 0U;
        if (*p >= '0' && *p <= '9') {
            d = (uint32_t)(*p - '0');
        } else if (*p >= 'a' && *p <= 'f') {
            d = (uint32_t)(*p - 'a' + 10);
        } else if (*p >= 'A' && *p <= 'F') {
            d = (uint32_t)(*p - 'A' + 10);
        } else {
            return false;
        }
        val = (val << 4) | d;
        digits++;
        if (digits > 4U) {
            return false;
        }
    }
    *out_val = (uint16_t)val;
    return true;
}

static bool kira_cam_parse_dev_numbers(const char *s,
                                       uint32_t *out_major,
                                       uint32_t *out_minor) {
    if (!s || !out_major || !out_minor) {
        return false;
    }
    const char *colon = strchr(s, ':');
    if (!colon || colon == s || colon[1] == '\0') {
        return false;
    }

    char major_buf[32];
    size_t major_len = (size_t)(colon - s);
    if (major_len >= sizeof(major_buf)) {
        return false;
    }
    memcpy(major_buf, s, major_len);
    major_buf[major_len] = '\0';

    uint32_t maj = 0U;
    uint32_t min = 0U;
    if (!kira_cam_parse_u32_strict(major_buf, &maj) ||
        !kira_cam_parse_u32_strict(colon + 1, &min)) {
        return false;
    }
    *out_major = maj;
    *out_minor = min;
    return true;
}

static void kira_cam_read_uevent_driver(const char *uevent_path,
                                        char *driver_out,
                                        size_t driver_cap) {
    if (!uevent_path || !driver_out || driver_cap == 0U) {
        return;
    }
    FILE *fp = fopen(uevent_path, "r");
    if (!fp) {
        return;
    }
    char line[256];
    while (fgets(line, (int)sizeof(line), fp)) {
        kira_cam_rtrim(line);
        if (strncmp(line, "DRIVER=", 7U) == 0 && line[7] != '\0') {
            kira_cam_copy_str(driver_out, driver_cap, line + 7);
            break;
        }
    }
    fclose(fp);
}

static void kira_cam_parse_modalias(const char *modalias,
                                    kira_cam_device_t *dev) {
    if (!modalias || !dev || modalias[0] == '\0') {
        return;
    }
    if (strncmp(modalias, "usb:", 4U) == 0) {
        kira_cam_copy_str(dev->bus, sizeof(dev->bus), "USB");
        /* Format: usb:vXXXXpYYYYd... */
        const char *v = strchr(modalias + 4, 'v');
        if (v && strlen(v) >= 10U && v[5] == 'p') {
            char vid_s[5];
            char pid_s[5];
            memcpy(vid_s, v + 1, 4U);
            vid_s[4] = '\0';
            memcpy(pid_s, v + 6, 4U);
            pid_s[4] = '\0';
            uint16_t vid = 0U;
            uint16_t pid = 0U;
            if (kira_cam_parse_hex_u16(vid_s, &vid) &&
                kira_cam_parse_hex_u16(pid_s, &pid)) {
                dev->vendor_id = vid;
                dev->product_id = pid;
                dev->has_usb_ids = true;
            }
        }
    } else if (strncmp(modalias, "pci:", 4U) == 0) {
        kira_cam_copy_str(dev->bus, sizeof(dev->bus), "PCI");
    } else if (strncmp(modalias, "platform:", 9U) == 0 ||
               strncmp(modalias, "of:", 3U) == 0 ||
               strncmp(modalias, "acpi:", 5U) == 0) {
        kira_cam_copy_str(dev->bus, sizeof(dev->bus), "PLATFORM");
    } else if (strncmp(modalias, "virtual:", 8U) == 0) {
        kira_cam_copy_str(dev->bus, sizeof(dev->bus), "VIRTUAL");
    }
}

static void kira_cam_probe_device(const char *v4l2_dir,
                                  const char *node_name,
                                  int32_t video_index,
                                  kira_cam_device_t *dev) {
    memset(dev, 0, sizeof(*dev));
    dev->video_index = video_index;
    dev->stream_index = -1;
    kira_cam_copy_str(dev->node_name, sizeof(dev->node_name), node_name);
    (void)snprintf(dev->dev_path, sizeof(dev->dev_path), "/dev/%.250s", node_name);
    kira_cam_copy_str(dev->bus, sizeof(dev->bus), "UNKNOWN");

    char path[512];
    char buf[256];

    /* Friendly name */
    int n = snprintf(path, sizeof(path), "%s/%s/name", v4l2_dir, node_name);
    if (n > 0 && (size_t)n < sizeof(path) &&
        kira_cam_read_sysfs_line(path, buf, sizeof(buf))) {
        kira_cam_copy_str(dev->name, sizeof(dev->name), buf);
    } else {
        kira_cam_copy_str(dev->name, sizeof(dev->name), node_name);
    }

    /* Stream index (0 = capture, >0 = typically metadata on UVC) */
    n = snprintf(path, sizeof(path), "%s/%s/index", v4l2_dir, node_name);
    if (n > 0 && (size_t)n < sizeof(path) &&
        kira_cam_read_sysfs_line(path, buf, sizeof(buf))) {
        uint32_t sidx = 0U;
        if (kira_cam_parse_u32_strict(buf, &sidx) && sidx <= (uint32_t)INT32_MAX) {
            dev->stream_index = (int32_t)sidx;
            dev->is_metadata_node = (sidx > 0U);
        }
    }

    /* Character device MAJOR:MINOR */
    n = snprintf(path, sizeof(path), "%s/%s/dev", v4l2_dir, node_name);
    if (n > 0 && (size_t)n < sizeof(path) &&
        kira_cam_read_sysfs_line(path, buf, sizeof(buf))) {
        if (kira_cam_parse_dev_numbers(buf, &dev->dev_major, &dev->dev_minor)) {
            dev->has_dev_numbers = true;
        }
    }

    /* Optional kernel driver from device/uevent */
    n = snprintf(path, sizeof(path), "%s/%s/device/uevent", v4l2_dir, node_name);
    if (n > 0 && (size_t)n < sizeof(path)) {
        kira_cam_read_uevent_driver(path, dev->driver, sizeof(dev->driver));
    }

    /* Optional bus & USB IDs from device/modalias */
    n = snprintf(path, sizeof(path), "%s/%s/device/modalias", v4l2_dir, node_name);
    if (n > 0 && (size_t)n < sizeof(path) &&
        kira_cam_read_sysfs_line(path, buf, sizeof(buf))) {
        kira_cam_parse_modalias(buf, dev);
    }

    /* Direct USB idVendor/idProduct fallback (device/../idVendor or device/idVendor) */
    if (!dev->has_usb_ids) {
        static const char *const k_usb_rel[2] = { "device/..", "device" };
        for (size_t i = 0U; i < 2U; i++) {
            char vpath[512];
            char ppath[512];
            char vbuf[32];
            char pbuf[32];
            int vn = snprintf(vpath, sizeof(vpath), "%s/%s/%s/idVendor",
                              v4l2_dir, node_name, k_usb_rel[i]);
            int pn = snprintf(ppath, sizeof(ppath), "%s/%s/%s/idProduct",
                              v4l2_dir, node_name, k_usb_rel[i]);
            if (vn > 0 && (size_t)vn < sizeof(vpath) &&
                pn > 0 && (size_t)pn < sizeof(ppath) &&
                kira_cam_read_sysfs_line(vpath, vbuf, sizeof(vbuf)) &&
                kira_cam_read_sysfs_line(ppath, pbuf, sizeof(pbuf))) {
                uint16_t vid = 0U;
                uint16_t pid = 0U;
                if (kira_cam_parse_hex_u16(vbuf, &vid) &&
                    kira_cam_parse_hex_u16(pbuf, &pid)) {
                    dev->vendor_id = vid;
                    dev->product_id = pid;
                    dev->has_usb_ids = true;
                    if (strcmp(dev->bus, "UNKNOWN") == 0) {
                        kira_cam_copy_str(dev->bus, sizeof(dev->bus), "USB");
                    }
                    break;
                }
            }
        }
    }
}

static void kira_cam_sort_devices(kira_cam_device_t *devices, size_t count) {
    for (size_t i = 1U; i < count; i++) {
        kira_cam_device_t key = devices[i];
        size_t j = i;
        while (j > 0U && devices[j - 1U].video_index > key.video_index) {
            devices[j] = devices[j - 1U];
            j--;
        }
        devices[j] = key;
    }
}

static void kira_cam_refresh_state(kira_cam_snapshot_t *snap) {
    if (!snap) {
        return;
    }
    if (snap->count == 0U) {
        snap->state = KIRA_CAM_STATE_UNAVAILABLE;
    } else if (snap->privacy_shutter) {
        snap->state = KIRA_CAM_STATE_PRIVACY_BLANKED;
    } else {
        snap->state = KIRA_CAM_STATE_READY;
    }
}

/* -------------------------------------------------------------------------
 * Public V4L2 sysfs scanner API
 * ------------------------------------------------------------------------- */

int kira_cam_scan(kira_cam_snapshot_t *out) {
    return kira_cam_scan_from(NULL, out);
}

int kira_cam_scan_from(const char *sysfs_root, kira_cam_snapshot_t *out) {
    if (!out) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->primary_index = -1;

    const char *root = (sysfs_root && sysfs_root[0] != '\0')
                           ? sysfs_root
                           : KIRA_CAM_DEFAULT_SYSFS_ROOT;
    kira_cam_copy_str(out->sysfs_root, sizeof(out->sysfs_root), root);

    /* Trim trailing slashes on root (except "/") when building path */
    size_t root_len = strlen(out->sysfs_root);
    while (root_len > 1U && out->sysfs_root[root_len - 1U] == '/') {
        out->sysfs_root[root_len - 1U] = '\0';
        root_len--;
    }

    char v4l2_dir[512];
    int n = (root_len == 1U && out->sysfs_root[0] == '/')
                ? snprintf(v4l2_dir, sizeof(v4l2_dir), "/%s", KIRA_CAM_V4L2_SUBDIR)
                : snprintf(v4l2_dir, sizeof(v4l2_dir), "%s/%s",
                           out->sysfs_root, KIRA_CAM_V4L2_SUBDIR);
    if (n <= 0 || (size_t)n >= sizeof(v4l2_dir)) {
        out->fallback_mode = true;
        out->state = KIRA_CAM_STATE_UNAVAILABLE;
        return 0;
    }

    DIR *dir = opendir(v4l2_dir);
    if (!dir) {
        out->sysfs_present = false;
        out->fallback_mode = true;
        out->state = KIRA_CAM_STATE_UNAVAILABLE;
        return 0;
    }

    out->sysfs_present = true;

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (out->count >= KIRA_CAM_MAX_DEVICES) {
            break;
        }
        int32_t video_index = -1;
        if (!kira_cam_parse_video_index(ent->d_name, &video_index)) {
            continue;
        }

        char entry_path[512];
        int en = snprintf(entry_path, sizeof(entry_path), "%s/%s",
                          v4l2_dir, ent->d_name);
        if (en <= 0 || (size_t)en >= sizeof(entry_path)) {
            continue;
        }

        struct stat st;
        if (stat(entry_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }

        kira_cam_probe_device(v4l2_dir, ent->d_name, video_index,
                              &out->devices[out->count]);
        out->count++;
    }
    closedir(dir);

    kira_cam_sort_devices(out->devices, out->count);

    for (size_t i = 0U; i < out->count; i++) {
        if (!out->devices[i].is_metadata_node) {
            out->capture_count++;
            if (out->primary_index < 0) {
                out->primary_index = (int)i;
            }
        }
    }
    if (out->primary_index < 0 && out->count > 0U) {
        out->primary_index = 0;
    }

    out->fallback_mode = (out->count == 0U);
    kira_cam_refresh_state(out);
    return 0;
}

void kira_cam_set_privacy_shutter(kira_cam_snapshot_t *snap, bool enabled) {
    if (!snap) {
        return;
    }
    snap->privacy_shutter = enabled;
    kira_cam_refresh_state(snap);
}

const kira_cam_device_t *kira_cam_primary(const kira_cam_snapshot_t *snap) {
    if (!snap || snap->primary_index < 0 ||
        (size_t)snap->primary_index >= snap->count) {
        return NULL;
    }
    return &snap->devices[snap->primary_index];
}

const char *kira_cam_state_name(kira_cam_state_t state) {
    switch (state) {
        case KIRA_CAM_STATE_READY:
            return "Ready";
        case KIRA_CAM_STATE_PRIVACY_BLANKED:
            return "Privacy Blanked";
        case KIRA_CAM_STATE_UNAVAILABLE:
        default:
            return "Unavailable";
    }
}

int kira_cam_format_status(const kira_cam_snapshot_t *snap,
                           char *buf,
                           size_t buf_cap) {
    if (!snap || !buf || buf_cap == 0U) {
        return -1;
    }
    const kira_cam_device_t *primary = kira_cam_primary(snap);
    int written = 0;
    if (!primary) {
        written = snprintf(buf, buf_cap, "Camera: Unavailable (0 devices)");
    } else if (snap->privacy_shutter) {
        written = snprintf(buf, buf_cap,
                           "Camera: Privacy Blanked (%s @ %s, %zu/%zu capture)",
                           primary->name, primary->dev_path,
                           snap->capture_count, snap->count);
    } else {
        written = snprintf(buf, buf_cap,
                           "Camera: Ready (%s @ %s, %zu/%zu capture)",
                           primary->name, primary->dev_path,
                           snap->capture_count, snap->count);
    }
    if (written < 0) {
        buf[0] = '\0';
        return -1;
    }
    if ((size_t)written >= buf_cap) {
        return (int)(buf_cap - 1U);
    }
    return written;
}

/* -------------------------------------------------------------------------
 * Fast integer BT.601 YUYV (4:2:2) -> ARGB32 (0xAARRGGBB) conversion
 * ------------------------------------------------------------------------- */

static inline uint8_t kira_cam_clamp_u8_shift8(int32_t v) {
    if (v <= 0) {
        return 0U;
    }
    if (v >= (255 << 8)) {
        return 255U;
    }
    return (uint8_t)((uint32_t)v >> 8);
}

int kira_cam_yuyv_to_argb32_strided(const uint8_t *src_yuyv,
                                    size_t src_stride_bytes,
                                    uint32_t *dst_argb,
                                    size_t dst_stride_pixels,
                                    uint32_t width,
                                    uint32_t height,
                                    bool privacy_shutter,
                                    uint32_t blank_argb) {
    if (!dst_argb || width == 0U || height == 0U || (width & 1U) != 0U) {
        return -1;
    }
    if (width > KIRA_CAM_MAX_DIM || height > KIRA_CAM_MAX_DIM) {
        return -1;
    }
    if (dst_stride_pixels < (size_t)width) {
        return -1;
    }

    /* Privacy-shutter override: blank destination without reading camera input */
    if (privacy_shutter) {
        for (uint32_t y = 0U; y < height; y++) {
            uint32_t *dst_row = dst_argb + (size_t)y * dst_stride_pixels;
            for (uint32_t x = 0U; x < width; x++) {
                dst_row[x] = blank_argb;
            }
        }
        return 0;
    }

    if (!src_yuyv || src_stride_bytes < (size_t)width * 2U) {
        return -1;
    }

    const uint32_t pairs = width >> 1;
    for (uint32_t y = 0U; y < height; y++) {
        const uint8_t *src_row = src_yuyv + (size_t)y * src_stride_bytes;
        uint32_t *dst_row = dst_argb + (size_t)y * dst_stride_pixels;

        for (uint32_t p = 0U; p < pairs; p++) {
            const size_t si = (size_t)p * 4U;
            const int32_t c0 = (int32_t)src_row[si + 0U] - 16;
            const int32_t d  = (int32_t)src_row[si + 1U] - 128;
            const int32_t c1 = (int32_t)src_row[si + 2U] - 16;
            const int32_t e  = (int32_t)src_row[si + 3U] - 128;

            /* ITU-R BT.601 limited-range YCbCr -> full-range RGB (Q8 fixed-point):
             *   R = clamp((298*C + 409*E + 128) >> 8)
             *   G = clamp((298*C - 100*D - 208*E + 128) >> 8)
             *   B = clamp((298*C + 516*D + 128) >> 8)
             */
            const int32_t rv  = 409 * e + 128;
            const int32_t guv = -100 * d - 208 * e + 128;
            const int32_t bu  = 516 * d + 128;

            const int32_t y0_scaled = 298 * c0;
            const uint8_t r0 = kira_cam_clamp_u8_shift8(y0_scaled + rv);
            const uint8_t g0 = kira_cam_clamp_u8_shift8(y0_scaled + guv);
            const uint8_t b0 = kira_cam_clamp_u8_shift8(y0_scaled + bu);

            const int32_t y1_scaled = 298 * c1;
            const uint8_t r1 = kira_cam_clamp_u8_shift8(y1_scaled + rv);
            const uint8_t g1 = kira_cam_clamp_u8_shift8(y1_scaled + guv);
            const uint8_t b1 = kira_cam_clamp_u8_shift8(y1_scaled + bu);

            const size_t di = (size_t)p * 2U;
            dst_row[di + 0U] = 0xFF000000U |
                               ((uint32_t)r0 << 16) |
                               ((uint32_t)g0 << 8) |
                               (uint32_t)b0;
            dst_row[di + 1U] = 0xFF000000U |
                               ((uint32_t)r1 << 16) |
                               ((uint32_t)g1 << 8) |
                               (uint32_t)b1;
        }
    }

    return 0;
}

int kira_cam_yuyv_to_argb32(const uint8_t *src_yuyv,
                            uint32_t *dst_argb,
                            uint32_t width,
                            uint32_t height,
                            bool privacy_shutter) {
    return kira_cam_yuyv_to_argb32_strided(src_yuyv,
                                           (size_t)width * 2U,
                                           dst_argb,
                                           (size_t)width,
                                           width,
                                           height,
                                           privacy_shutter,
                                           KIRA_CAM_PRIVACY_BLANK_ARGB);
}
