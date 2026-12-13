/*
 * KiraOS v1.5.0 Pure-C11 JPEG/JFIF Header & Dimension Inspector
 * Pure C11, 100% self-contained, zero external libraries.
 */

#include "kira_jpeg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static bool is_rst_marker(uint8_t code) {
    return code >= 0xD0U && code <= 0xD7U;
}

static bool is_standalone_marker(uint8_t code) {
    return code == 0x01U || code == 0xD8U || code == 0xD9U || is_rst_marker(code);
}

static bool is_unsupported_sof_marker(uint8_t code) {
    switch (code) {
        case 0xC1U: /* SOF1: Extended sequential DCT */
        case 0xC3U: /* SOF3: Lossless */
        case 0xC5U: /* SOF5: Differential sequential DCT */
        case 0xC6U: /* SOF6: Differential progressive DCT */
        case 0xC7U: /* SOF7: Differential lossless */
        case 0xC9U: /* SOF9: Extended sequential arithmetic */
        case 0xCAU: /* SOF10: Progressive arithmetic */
        case 0xCBU: /* SOF11: Lossless arithmetic */
        case 0xCDU: /* SOF13: Differential sequential arithmetic */
        case 0xCEU: /* SOF14: Differential progressive arithmetic */
        case 0xCFU: /* SOF15: Differential lossless arithmetic */
            return true;
        default:
            return false;
    }
}

bool kira_jpeg_verify_soi(const uint8_t *data, size_t len) {
    if (data == NULL || len < 2U) {
        return false;
    }
    return data[0] == 0xFFU && data[1] == 0xD8U;
}

/*
 * Parse APP0 (0xFFE0) JFIF segment payload.
 * Layout (14 bytes minimum):
 *   [0..4]  : "JFIF\0"
 *   [5]     : major version
 *   [6]     : minor version
 *   [7]     : density units (0=none, 1=DPI, 2=DPCM)
 *   [8..9]  : Xdensity (big-endian u16)
 *   [10..11]: Ydensity (big-endian u16)
 *   [12]    : Xthumbnail
 *   [13]    : Ythumbnail
 *   [14..]  : 3 * Xthumbnail * Ythumbnail RGB bytes (optional)
 */
static int parse_app0_jfif(const uint8_t *payload, size_t payload_len, kira_jpeg_info_t *out) {
    static const uint8_t jfif_sig[5] = { 'J', 'F', 'I', 'F', '\0' };

    if (payload_len < 5U || memcmp(payload, jfif_sig, sizeof(jfif_sig)) != 0) {
        /* Non-JFIF APP0 (e.g. JFXX extension) — skip safely. */
        return KIRA_JPEG_OK;
    }

    if (payload_len < 14U) {
        return KIRA_JPEG_ERR_MALFORMED;
    }

    uint8_t units = payload[7];
    if (units > (uint8_t)KIRA_JPEG_DENSITY_DPCM) {
        return KIRA_JPEG_ERR_MALFORMED;
    }

    uint8_t tw = payload[12];
    uint8_t th = payload[13];
    size_t thumb_bytes = (size_t)tw * (size_t)th * 3U;
    if (thumb_bytes > payload_len - 14U) {
        return KIRA_JPEG_ERR_MALFORMED;
    }

    /* Record the first valid JFIF APP0 header encountered. */
    if (!out->has_jfif) {
        out->has_jfif      = true;
        out->jfif_major    = payload[5];
        out->jfif_minor    = payload[6];
        out->density_units = (kira_jpeg_density_units_t)units;
        out->x_density     = read_be16(payload + 8U);
        out->y_density     = read_be16(payload + 10U);
        out->thumb_width   = tw;
        out->thumb_height  = th;
    }

    return KIRA_JPEG_OK;
}

/*
 * Parse SOF0 (0xFFC0) or SOF2 (0xFFC2) frame header payload.
 * Layout (6 + 3 * Nf bytes exact):
 *   [0]    : P  (sample precision in bits)
 *   [1..2] : Y  (height, big-endian u16)
 *   [3..4] : X  (width, big-endian u16)
 *   [5]    : Nf (number of components: 1=Gray, 3=YCbCr, 4=CMYK)
 *   [6..]  : Nf * 3 bytes: (Ci, (Hi<<4)|Vi, Tqi)
 */
static int parse_sof(uint8_t marker_code,
                     size_t marker_offset,
                     const uint8_t *payload,
                     size_t payload_len,
                     kira_jpeg_info_t *out) {
    if (payload_len < 6U) {
        return KIRA_JPEG_ERR_MALFORMED;
    }

    uint8_t  precision = payload[0];
    uint16_t height    = read_be16(payload + 1U);
    uint16_t width     = read_be16(payload + 3U);
    uint8_t  channels  = payload[5];

    /* ITU-T T.81: Baseline (SOF0) requires 8-bit precision; Progressive (SOF2) allows 8 or 12. */
    if (marker_code == 0xC0U) {
        if (precision != 8U) {
            return KIRA_JPEG_ERR_UNSUPPORTED;
        }
    } else {
        if (precision != 8U && precision != 12U) {
            return KIRA_JPEG_ERR_UNSUPPORTED;
        }
    }

    if (width == 0U || height == 0U) {
        return KIRA_JPEG_ERR_DIMENSIONS;
    }

    if (channels != 1U && channels != 3U && channels != 4U) {
        return KIRA_JPEG_ERR_UNSUPPORTED;
    }

    size_t expected_len = 6U + ((size_t)channels * 3U);
    if (payload_len != expected_len) {
        return KIRA_JPEG_ERR_MALFORMED;
    }

    kira_jpeg_component_t comps[KIRA_JPEG_MAX_COMPONENTS];
    memset(comps, 0, sizeof(comps));

    for (uint8_t i = 0U; i < channels; i++) {
        size_t base = 6U + ((size_t)i * 3U);
        uint8_t id  = payload[base];
        uint8_t sf  = payload[base + 1U];
        uint8_t qid = payload[base + 2U];

        uint8_t h_sf = (uint8_t)((sf >> 4U) & 0x0FU);
        uint8_t v_sf = (uint8_t)(sf & 0x0FU);

        /* ITU-T T.81 Table B.2: Hi, Vi in [1..4], Tqi in [0..3]. */
        if (h_sf < 1U || h_sf > 4U || v_sf < 1U || v_sf > 4U || qid > 3U) {
            return KIRA_JPEG_ERR_MALFORMED;
        }

        comps[i].id             = id;
        comps[i].h_sampling     = h_sf;
        comps[i].v_sampling     = v_sf;
        comps[i].quant_table_id = qid;
    }

    out->width       = width;
    out->height      = height;
    out->precision   = precision;
    out->channels    = channels;
    out->progressive = (marker_code == 0xC2U);
    out->sof_marker  = (uint16_t)(0xFF00U | (uint16_t)marker_code);
    out->sof_offset  = marker_offset;

    if (channels == 1U) {
        out->colorspace = KIRA_JPEG_CS_GRAYSCALE;
    } else if (channels == 3U) {
        out->colorspace = KIRA_JPEG_CS_YCBCR;
    } else {
        out->colorspace = KIRA_JPEG_CS_CMYK;
    }

    memcpy(out->components, comps, sizeof(comps));
    return KIRA_JPEG_OK;
}

/*
 * Advance past entropy-coded scan data following an SOS (0xFFDA) segment.
 * Handles 0xFF 0x00 byte-stuffing and 0xFFD0..0xFFD7 restart markers.
 * On return:
 *   - If another marker is found, *pos points to the first 0xFF of that marker
 *     and returns true.
 *   - If end-of-buffer is reached before any non-RST marker, *pos = len and
 *     returns false.
 */
static bool skip_entropy_scan(const uint8_t *data, size_t len, size_t *pos) {
    size_t i = *pos;

    while (i < len) {
        if (data[i] != 0xFFU) {
            i++;
            continue;
        }

        size_t marker_start = i;
        while (i < len && data[i] == 0xFFU) {
            i++;
        }
        if (i >= len) {
            *pos = len;
            return false;
        }

        uint8_t next = data[i];
        if (next == 0x00U) {
            /* Byte-stuffed 0xFF literal inside entropy-coded data. */
            i++;
            continue;
        }
        if (is_rst_marker(next)) {
            /* Restart marker inside entropy-coded data. */
            i++;
            continue;
        }

        /* Reached the next real marker (typically EOI 0xD9 or another SOS/DHT). */
        *pos = marker_start;
        return true;
    }

    *pos = len;
    return false;
}

static int inspect_internal(const uint8_t *data,
                            size_t len,
                            bool require_eoi,
                            kira_jpeg_info_t *out) {
    if (data == NULL || out == NULL || len == 0U) {
        return KIRA_JPEG_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (!kira_jpeg_verify_soi(data, len)) {
        return KIRA_JPEG_ERR_NO_SOI;
    }

    bool   has_sof = false;
    size_t pos     = 2U;
    out->marker_count = 1U; /* Count SOI */

    while (pos < len) {
        /* Every marker begins with 0xFF, optionally preceded by 0xFF fill bytes. */
        if (data[pos] != 0xFFU) {
            return KIRA_JPEG_ERR_MALFORMED;
        }

        size_t marker_offset = pos;
        while (pos < len && data[pos] == 0xFFU) {
            pos++;
        }

        if (pos >= len) {
            /* Dangling 0xFF fill byte(s) with no marker code. */
            return KIRA_JPEG_ERR_TRUNCATED;
        }

        uint8_t code = data[pos++];
        if (code == 0x00U) {
            /* 0xFF 0x00 is only valid inside entropy-coded scan data. */
            return KIRA_JPEG_ERR_MALFORMED;
        }

        out->marker_count++;

        /* End of Image (0xFFD9) */
        if (code == 0xD9U) {
            out->has_eoi    = true;
            out->eoi_offset = marker_offset;
            break;
        }

        /* Duplicate SOI inside a JPEG stream is malformed. */
        if (code == 0xD8U) {
            return KIRA_JPEG_ERR_MALFORMED;
        }

        /* Standalone markers (TEM, RST0..RST7) have no length field. */
        if (is_standalone_marker(code)) {
            continue;
        }

        /* All other markers carry a 2-byte big-endian segment length (inclusive). */
        if (len - pos < 2U) {
            return KIRA_JPEG_ERR_TRUNCATED;
        }

        uint16_t seg_len = read_be16(data + pos);
        if (seg_len < 2U) {
            return KIRA_JPEG_ERR_MALFORMED;
        }

        /* Strict overflow-safe bounds check: pos + seg_len <= len */
        if ((size_t)seg_len > len - pos) {
            return KIRA_JPEG_ERR_TRUNCATED;
        }

        const uint8_t *payload     = data + pos + 2U;
        size_t         payload_len = (size_t)seg_len - 2U;
        pos += (size_t)seg_len;

        if (code == 0xE0U) {
            /* APP0 (JFIF) */
            int rc = parse_app0_jfif(payload, payload_len, out);
            if (rc != KIRA_JPEG_OK) {
                return rc;
            }
        } else if (code == 0xC0U || code == 0xC2U) {
            /* SOF0 (Baseline) or SOF2 (Progressive) */
            if (!has_sof) {
                int rc = parse_sof(code, marker_offset, payload, payload_len, out);
                if (rc != KIRA_JPEG_OK) {
                    return rc;
                }
                has_sof = true;
            }
        } else if (is_unsupported_sof_marker(code)) {
            if (!has_sof) {
                return KIRA_JPEG_ERR_UNSUPPORTED;
            }
        } else if (code == 0xDAU) {
            /* SOS (Start of Scan): validate minimal scan header (Ns >= 1) and skip entropy data. */
            if (payload_len < 4U) {
                return KIRA_JPEG_ERR_MALFORMED;
            }
            uint8_t ns = payload[0];
            if (ns < 1U || ns > KIRA_JPEG_MAX_COMPONENTS) {
                return KIRA_JPEG_ERR_MALFORMED;
            }
            if (payload_len != 1U + ((size_t)ns * 2U) + 3U) {
                return KIRA_JPEG_ERR_MALFORMED;
            }
            out->scan_count++;
            if (!skip_entropy_scan(data, len, &pos)) {
                break;
            }
        }
    }

    if (!has_sof) {
        return KIRA_JPEG_ERR_NO_SOF;
    }

    if (require_eoi && !out->has_eoi) {
        return KIRA_JPEG_ERR_NO_EOI;
    }

    return KIRA_JPEG_OK;
}

int kira_jpeg_inspect(const uint8_t *data, size_t len, kira_jpeg_info_t *out) {
    return inspect_internal(data, len, false, out);
}

int kira_jpeg_inspect_strict(const uint8_t *data, size_t len, kira_jpeg_info_t *out) {
    return inspect_internal(data, len, true, out);
}

static int inspect_file_internal(const char *path, bool require_eoi, kira_jpeg_info_t *out) {
    if (path == NULL || out == NULL || path[0] == '\0') {
        return KIRA_JPEG_ERR_ARGS;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return KIRA_JPEG_ERR_IO;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return KIRA_JPEG_ERR_IO;
    }

    long file_size = ftell(fp);
    if (file_size <= 0 || (unsigned long)file_size > (unsigned long)KIRA_JPEG_MAX_FILE_BYTES) {
        fclose(fp);
        return (file_size == 0) ? KIRA_JPEG_ERR_TRUNCATED : KIRA_JPEG_ERR_IO;
    }

    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return KIRA_JPEG_ERR_IO;
    }

    size_t len = (size_t)file_size;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (buf == NULL) {
        fclose(fp);
        return KIRA_JPEG_ERR_IO;
    }

    size_t nread = fread(buf, 1U, len, fp);
    fclose(fp);

    if (nread != len) {
        free(buf);
        return KIRA_JPEG_ERR_IO;
    }

    int rc = inspect_internal(buf, len, require_eoi, out);
    free(buf);
    return rc;
}

int kira_jpeg_inspect_file(const char *path, kira_jpeg_info_t *out) {
    return inspect_file_internal(path, false, out);
}

int kira_jpeg_inspect_file_strict(const char *path, kira_jpeg_info_t *out) {
    return inspect_file_internal(path, true, out);
}

const char *kira_jpeg_strerror(int err) {
    switch (err) {
        case KIRA_JPEG_OK:              return "OK";
        case KIRA_JPEG_ERR_ARGS:        return "Invalid arguments";
        case KIRA_JPEG_ERR_NO_SOI:      return "Missing JPEG SOI marker (0xFFD8)";
        case KIRA_JPEG_ERR_TRUNCATED:   return "Truncated JPEG stream or segment";
        case KIRA_JPEG_ERR_MALFORMED:   return "Malformed JPEG marker or segment";
        case KIRA_JPEG_ERR_NO_SOF:      return "Missing SOF0/SOF2 frame header";
        case KIRA_JPEG_ERR_NO_EOI:      return "Missing JPEG EOI marker (0xFFD9)";
        case KIRA_JPEG_ERR_UNSUPPORTED: return "Unsupported JPEG precision, channels, or SOF mode";
        case KIRA_JPEG_ERR_DIMENSIONS:  return "Invalid zero image dimensions";
        case KIRA_JPEG_ERR_IO:          return "File I/O error";
        default:                        return "Unknown JPEG error";
    }
}

const char *kira_jpeg_colorspace_name(kira_jpeg_colorspace_t cs) {
    switch (cs) {
        case KIRA_JPEG_CS_GRAYSCALE: return "Grayscale";
        case KIRA_JPEG_CS_YCBCR:     return "YCbCr";
        case KIRA_JPEG_CS_CMYK:      return "CMYK";
        case KIRA_JPEG_CS_UNKNOWN:
        default:                     return "Unknown";
    }
}

const char *kira_jpeg_density_units_name(kira_jpeg_density_units_t units) {
    switch (units) {
        case KIRA_JPEG_DENSITY_NONE: return "AspectRatio";
        case KIRA_JPEG_DENSITY_DPI:  return "DPI";
        case KIRA_JPEG_DENSITY_DPCM: return "DPCM";
        default:                     return "Unknown";
    }
}

const char *kira_jpeg_subsampling_name(const kira_jpeg_info_t *info) {
    if (info == NULL) {
        return "Unknown";
    }
    if (info->channels == 1U) {
        return "4:0:0";
    }
    if (info->channels == 4U) {
        return "CMYK";
    }
    if (info->channels == 3U) {
        uint8_t hy = info->components[0].h_sampling;
        uint8_t vy = info->components[0].v_sampling;
        uint8_t hcb = info->components[1].h_sampling;
        uint8_t vcb = info->components[1].v_sampling;
        uint8_t hcr = info->components[2].h_sampling;
        uint8_t vcr = info->components[2].v_sampling;

        if (hcb == 1U && vcb == 1U && hcr == 1U && vcr == 1U) {
            if (hy == 1U && vy == 1U) {
                return "4:4:4";
            }
            if (hy == 2U && vy == 1U) {
                return "4:2:2";
            }
            if (hy == 2U && vy == 2U) {
                return "4:2:0";
            }
            if (hy == 1U && vy == 2U) {
                return "4:4:0";
            }
            if (hy == 4U && vy == 1U) {
                return "4:1:1";
            }
        }
    }
    return "Custom";
}
