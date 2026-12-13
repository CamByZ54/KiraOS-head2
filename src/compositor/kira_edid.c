#define _POSIX_C_SOURCE 200809L

#include "kira_edid.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const uint8_t KIRA_EDID_HEADER[8] = {
    0x00U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U
};

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t read_le24(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16);
}

bool kira_edid_verify_header(const uint8_t *raw, size_t len) {
    if (!raw || len < sizeof(KIRA_EDID_HEADER)) {
        return false;
    }
    return memcmp(raw, KIRA_EDID_HEADER, sizeof(KIRA_EDID_HEADER)) == 0;
}

bool kira_edid_verify_checksum(const uint8_t *block128) {
    if (!block128) {
        return false;
    }
    uint32_t sum = 0U;
    for (size_t i = 0U; i < KIRA_EDID_BLOCK_SIZE; i++) {
        sum += block128[i];
    }
    return (sum & 0xFFU) == 0U;
}

uint8_t kira_edid_compute_checksum(const uint8_t *block128) {
    if (!block128) {
        return 0U;
    }
    uint32_t sum = 0U;
    for (size_t i = 0U; i < KIRA_EDID_BLOCK_SIZE - 1U; i++) {
        sum += block128[i];
    }
    return (uint8_t)((256U - (sum & 0xFFU)) & 0xFFU);
}

int kira_edid_decode_pnp_id(uint16_t raw_be, char out_pnp[4]) {
    if (!out_pnp) {
        return KIRA_EDID_ERR_ARGS;
    }
    uint8_t c1 = (uint8_t)((raw_be >> 10) & 0x1FU);
    uint8_t c2 = (uint8_t)((raw_be >> 5) & 0x1FU);
    uint8_t c3 = (uint8_t)(raw_be & 0x1FU);

    if (c1 < 1U || c1 > 26U || c2 < 1U || c2 > 26U || c3 < 1U || c3 > 26U) {
        out_pnp[0] = '?';
        out_pnp[1] = '?';
        out_pnp[2] = '?';
        out_pnp[3] = '\0';
        return KIRA_EDID_ERR_ARGS;
    }

    out_pnp[0] = (char)('A' + (c1 - 1U));
    out_pnp[1] = (char)('A' + (c2 - 1U));
    out_pnp[2] = (char)('A' + (c3 - 1U));
    out_pnp[3] = '\0';
    return KIRA_EDID_OK;
}

double kira_edid_calc_dpi(uint32_t pixels, uint8_t size_cm) {
    if (pixels == 0U || size_cm == 0U) {
        return 0.0;
    }
    /* 1 inch = 2.54 cm => DPI = pixels / (size_cm / 2.54) */
    return ((double)pixels * 2.54) / (double)size_cm;
}

static void add_timing(kira_edid_info_t *info, const kira_edid_timing_t *t) {
    if (!info || !t || t->width == 0U || t->height == 0U) {
        return;
    }
    if (info->timing_count < KIRA_EDID_MAX_TIMINGS) {
        info->timings[info->timing_count++] = *t;
    }
    if (!info->has_preferred) {
        info->preferred = *t;
        info->has_preferred = true;
    } else if (t->preferred) {
        /* Prefer a DisplayID/extension preferred timing when it provides a higher
         * pixel clock or refresh rate (e.g. 3840x2160@120Hz over 60Hz base DTD). */
        if (t->pixel_clock_khz > info->preferred.pixel_clock_khz ||
            (t->width >= info->preferred.width &&
             t->height >= info->preferred.height &&
             t->refresh_hz > info->preferred.refresh_hz)) {
            info->preferred = *t;
        }
    }
}

static bool parse_dtd18(const uint8_t *d, bool is_first_dtd, kira_edid_timing_t *out) {
    if (!d || !out) {
        return false;
    }
    uint16_t pclk_10khz = read_le16(d);
    if (pclk_10khz == 0U) {
        return false;
    }

    uint32_t h_active = (uint32_t)d[2] | (((uint32_t)(d[4] & 0xF0U)) << 4);
    uint32_t h_blank  = (uint32_t)d[3] | (((uint32_t)(d[4] & 0x0FU)) << 8);
    uint32_t v_active = (uint32_t)d[5] | (((uint32_t)(d[7] & 0xF0U)) << 4);
    uint32_t v_blank  = (uint32_t)d[6] | (((uint32_t)(d[7] & 0x0FU)) << 8);

    uint32_t h_total = h_active + h_blank;
    uint32_t v_total = v_active + v_blank;
    if (h_active == 0U || v_active == 0U || h_total == 0U || v_total == 0U) {
        return false;
    }

    uint32_t h_size_mm = (uint32_t)d[12] | (((uint32_t)(d[14] & 0xF0U)) << 4);
    uint32_t v_size_mm = (uint32_t)d[13] | (((uint32_t)(d[14] & 0x0FU)) << 8);
    bool interlaced = (d[17] & 0x80U) != 0U;

    uint32_t pclk_khz = (uint32_t)pclk_10khz * 10U;
    double pclk_hz = (double)pclk_khz * 1000.0;
    double total_pixels = (double)h_total * (double)v_total;

    memset(out, 0, sizeof(*out));
    out->width = h_active;
    out->height = v_active;
    out->h_blank = h_blank;
    out->v_blank = v_blank;
    out->pixel_clock_khz = pclk_khz;
    out->refresh_hz = pclk_hz / total_pixels;
    out->h_size_mm = h_size_mm;
    out->v_size_mm = v_size_mm;
    out->interlaced = interlaced;
    out->preferred = is_first_dtd;
    return true;
}

static void extract_descriptor_text(const uint8_t *d, char *dst, size_t dst_size) {
    if (!d || !dst || dst_size == 0U) {
        return;
    }
    /* Bytes 5..17 carry up to 13 ASCII bytes, terminated by 0x0A and padded with 0x20. */
    size_t len = 0U;
    for (size_t i = 0U; i < 13U && (len + 1U) < dst_size; i++) {
        uint8_t ch = d[5U + i];
        if (ch == 0x0AU || ch == 0x00U) {
            break;
        }
        if (ch >= 0x20U && ch <= 0x7EU) {
            dst[len++] = (char)ch;
        }
    }
    while (len > 0U && dst[len - 1U] == ' ') {
        len--;
    }
    dst[len] = '\0';
}

static void parse_displayid_extension(const uint8_t *ext, kira_edid_info_t *info) {
    /*
     * VESA DisplayID 1.3 Extension Block (EDID extension tag 0x70):
     *   ext[0] = 0x70 (EDID extension tag)
     *   ext[1] = DisplayID version/revision
     *   ext[2] = section payload byte count (N)
     *   ext[3] = product type
     *   ext[4] = extension count
     *   ext[5 .. 5+N-1] = data blocks
     *   ext[5+N] = DisplayID section checksum (sum of ext[1 .. 5+N] mod 256 == 0)
     */
    uint8_t payload_len = ext[2];
    if (payload_len == 0U || (size_t)payload_len > 121U) {
        return;
    }

    uint32_t sec_sum = 0U;
    for (size_t i = 1U; i <= (size_t)payload_len + 5U; i++) {
        sec_sum += ext[i];
    }
    if ((sec_sum & 0xFFU) != 0U) {
        return;
    }

    size_t pos = 5U;
    size_t end = 5U + (size_t)payload_len;
    while (pos + 3U <= end) {
        uint8_t db_tag = ext[pos];
        uint8_t db_len = ext[pos + 2U];
        pos += 3U;
        if (pos + db_len > end) {
            break;
        }

        /* Data Block Tag 0x03: Type I Detailed Timing (20 bytes per descriptor) */
        if (db_tag == 0x03U) {
            for (size_t off = 0U; off + 20U <= db_len; off += 20U) {
                const uint8_t *td = &ext[pos + off];
                uint32_t pclk_10khz = read_le24(td) + 1U;
                uint8_t  flags      = td[3];
                uint32_t h_active   = (uint32_t)read_le16(&td[4]) + 1U;
                uint32_t h_blank    = (uint32_t)read_le16(&td[6]) + 1U;
                uint32_t v_active   = (uint32_t)read_le16(&td[12]) + 1U;
                uint32_t v_blank    = (uint32_t)read_le16(&td[14]) + 1U;

                uint32_t h_total = h_active + h_blank;
                uint32_t v_total = v_active + v_blank;
                if (h_total == 0U || v_total == 0U) {
                    continue;
                }

                kira_edid_timing_t t;
                memset(&t, 0, sizeof(t));
                t.width = h_active;
                t.height = v_active;
                t.h_blank = h_blank;
                t.v_blank = v_blank;
                t.pixel_clock_khz = pclk_10khz * 10U;
                t.refresh_hz = ((double)t.pixel_clock_khz * 1000.0) /
                               ((double)h_total * (double)v_total);
                t.interlaced = (flags & 0x10U) != 0U;
                t.preferred = (flags & 0x80U) != 0U;
                add_timing(info, &t);
            }
        }
        pos += db_len;
    }
}

static void parse_cta861_extension(const uint8_t *ext, kira_edid_info_t *info) {
    /*
     * CTA-861 Extension Block (EDID extension tag 0x02):
     *   ext[0] = 0x02
     *   ext[1] = revision
     *   ext[2] = dtd_offset (4..127; 0 means no DTDs)
     */
    uint8_t dtd_offset = ext[2];
    if (dtd_offset < 4U || dtd_offset > 127U) {
        return;
    }
    for (size_t off = dtd_offset; off + 18U <= 127U; off += 18U) {
        const uint8_t *d = &ext[off];
        if (d[0] == 0U && d[1] == 0U) {
            break;
        }
        kira_edid_timing_t t;
        if (parse_dtd18(d, false, &t)) {
            add_timing(info, &t);
        }
    }
}

int kira_edid_parse(const uint8_t *raw, size_t len, kira_edid_info_t *out) {
    if (!raw || !out) {
        return KIRA_EDID_ERR_ARGS;
    }
    if (len < KIRA_EDID_BLOCK_SIZE) {
        return KIRA_EDID_ERR_SIZE;
    }
    if (!kira_edid_verify_header(raw, len)) {
        return KIRA_EDID_ERR_HEADER;
    }
    if (!kira_edid_verify_checksum(raw)) {
        return KIRA_EDID_ERR_CHECKSUM;
    }

    uint8_t version = raw[18];
    uint8_t revision = raw[19];
    if (version != 1U || revision > 4U) {
        return KIRA_EDID_ERR_VERSION;
    }

    memset(out, 0, sizeof(*out));

    uint16_t mfg_be = read_be16(&raw[8]);
    (void)kira_edid_decode_pnp_id(mfg_be, out->manufacturer_id);

    out->product_code    = read_le16(&raw[10]);
    out->serial_number   = read_le32(&raw[12]);
    out->mfg_week        = raw[16];
    out->mfg_year        = (uint16_t)(1990U + (uint16_t)raw[17]);
    out->version         = version;
    out->revision        = revision;
    out->digital_input   = (raw[20] & 0x80U) != 0U;
    out->width_cm        = raw[21];
    out->height_cm       = raw[22];
    out->gamma           = (raw[23] == 0xFFU) ? 0.0 : ((double)raw[23] + 100.0) / 100.0;
    out->extension_count = raw[126];

    /* Parse the 4 standard 18-byte descriptor blocks (offsets 54, 72, 90, 108) */
    for (size_t i = 0U; i < 4U; i++) {
        const uint8_t *d = &raw[54U + (i * 18U)];
        if (d[0] != 0U || d[1] != 0U) {
            kira_edid_timing_t t;
            if (parse_dtd18(d, (i == 0U), &t)) {
                add_timing(out, &t);
            }
        } else if (d[2] == 0U && d[4] == 0U) {
            uint8_t tag = d[3];
            if (tag == 0xFCU && out->monitor_name[0] == '\0') {
                extract_descriptor_text(d, out->monitor_name, sizeof(out->monitor_name));
            } else if (tag == 0xFFU && out->serial_string[0] == '\0') {
                extract_descriptor_text(d, out->serial_string, sizeof(out->serial_string));
            }
        }
    }

    /* Parse any present 128-byte extension blocks */
    size_t avail_exts = (len / KIRA_EDID_BLOCK_SIZE) - 1U;
    size_t exts_to_parse = out->extension_count;
    if (exts_to_parse > avail_exts) {
        exts_to_parse = avail_exts;
    }
    if (exts_to_parse > KIRA_EDID_MAX_EXTENSIONS) {
        exts_to_parse = KIRA_EDID_MAX_EXTENSIONS;
    }

    for (size_t e = 0U; e < exts_to_parse; e++) {
        const uint8_t *ext = &raw[(e + 1U) * KIRA_EDID_BLOCK_SIZE];
        if (!kira_edid_verify_checksum(ext)) {
            return KIRA_EDID_ERR_CHECKSUM;
        }
        if (ext[0] == 0x70U) {
            parse_displayid_extension(ext, out);
        } else if (ext[0] == 0x02U) {
            parse_cta861_extension(ext, out);
        }
    }

    /* Calculate DPI from preferred resolution and physical dimensions (cm) */
    if (out->has_preferred) {
        out->dpi_x = kira_edid_calc_dpi(out->preferred.width, out->width_cm);
        out->dpi_y = kira_edid_calc_dpi(out->preferred.height, out->height_cm);
        if (out->dpi_x > 0.0 && out->dpi_y > 0.0) {
            out->dpi = (out->dpi_x + out->dpi_y) * 0.5;
        } else if (out->dpi_x > 0.0) {
            out->dpi = out->dpi_x;
        } else {
            out->dpi = out->dpi_y;
        }
    }

    return KIRA_EDID_OK;
}

int kira_edid_parse_file(const char *path, kira_edid_info_t *out) {
    if (!path || !out) {
        return KIRA_EDID_ERR_ARGS;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return KIRA_EDID_ERR_IO;
    }

    uint8_t buf[KIRA_EDID_MAX_RAW_SIZE];
    size_t n = fread(buf, 1U, sizeof(buf), fp);
    fclose(fp);

    if (n < KIRA_EDID_BLOCK_SIZE) {
        return KIRA_EDID_ERR_SIZE;
    }
    return kira_edid_parse(buf, n, out);
}

static void read_connector_status(const char *status_path, char *out_status, size_t out_size) {
    if (!out_status || out_size == 0U) {
        return;
    }
    snprintf(out_status, out_size, "unknown");
    FILE *fp = fopen(status_path, "r");
    if (!fp) {
        return;
    }
    if (fgets(out_status, (int)out_size, fp) != NULL) {
        size_t len = strlen(out_status);
        while (len > 0U && (out_status[len - 1U] == '\n' ||
                            out_status[len - 1U] == '\r' ||
                            out_status[len - 1U] == ' ')) {
            out_status[--len] = '\0';
        }
    }
    fclose(fp);
}

int kira_edid_scan_drm_dir(const char *drm_dir,
                           kira_edid_output_t *out_list,
                           size_t max_outputs,
                           size_t *out_count) {
    if (!drm_dir || !out_count) {
        return KIRA_EDID_ERR_ARGS;
    }
    if (max_outputs > 0U && !out_list) {
        return KIRA_EDID_ERR_ARGS;
    }

    *out_count = 0U;

    DIR *dir = opendir(drm_dir);
    if (!dir) {
        /* Headless/container environments may not expose /sys/class/drm: fail gracefully. */
        return KIRA_EDID_OK;
    }

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.') {
            continue;
        }
        /* DRM connector entries follow card<N>-<connector> (e.g. card0-DP-1) */
        if (strncmp(name, "card", 4U) != 0 || strchr(name, '-') == NULL) {
            continue;
        }

        char edid_path[512];
        int written = snprintf(edid_path, sizeof(edid_path), "%s/%s/edid", drm_dir, name);
        if (written <= 0 || (size_t)written >= sizeof(edid_path)) {
            continue;
        }

        struct stat st;
        if (stat(edid_path, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }

        if (*out_count >= max_outputs) {
            break;
        }

        kira_edid_output_t *slot = &out_list[*out_count];
        memset(slot, 0, sizeof(*slot));

        size_t name_len = strlen(name);
        if (name_len >= sizeof(slot->connector)) {
            name_len = sizeof(slot->connector) - 1U;
        }
        memcpy(slot->connector, name, name_len);
        slot->connector[name_len] = '\0';

        char status_path[512];
        int sw = snprintf(status_path, sizeof(status_path), "%s/%s/status", drm_dir, name);
        if (sw > 0 && (size_t)sw < sizeof(status_path)) {
            read_connector_status(status_path, slot->status, sizeof(slot->status));
        } else {
            snprintf(slot->status, sizeof(slot->status), "unknown");
        }
        slot->connected = (strcmp(slot->status, "connected") == 0);

        if (kira_edid_parse_file(edid_path, &slot->edid) == KIRA_EDID_OK) {
            slot->has_edid = true;
            if (strcmp(slot->status, "unknown") == 0) {
                slot->connected = true;
            }
        }

        (*out_count)++;
    }

    closedir(dir);
    return KIRA_EDID_OK;
}

int kira_edid_scan_drm(kira_edid_output_t *out_list,
                       size_t max_outputs,
                       size_t *out_count) {
    return kira_edid_scan_drm_dir(KIRA_EDID_SYSFS_DRM_DIR, out_list, max_outputs, out_count);
}

const char *kira_edid_strerror(int err) {
    switch (err) {
        case KIRA_EDID_OK:            return "OK";
        case KIRA_EDID_ERR_ARGS:      return "invalid arguments";
        case KIRA_EDID_ERR_SIZE:      return "buffer too small for EDID block";
        case KIRA_EDID_ERR_HEADER:    return "invalid VESA EDID header";
        case KIRA_EDID_ERR_CHECKSUM:  return "EDID modulo-256 checksum mismatch";
        case KIRA_EDID_ERR_VERSION:   return "unsupported EDID version";
        case KIRA_EDID_ERR_IO:        return "file I/O error";
        case KIRA_EDID_ERR_NO_TIMING: return "no detailed timing descriptor found";
        default:                      return "unknown EDID error";
    }
}
