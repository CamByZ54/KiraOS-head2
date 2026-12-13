#include "kira_webp_hdr.h"

#include <string.h>

static uint16_t kira_webp_read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kira_webp_read_le24(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static uint32_t kira_webp_read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void kira_webp_write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void kira_webp_write_le24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
}

static void kira_webp_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

kira_webp_status_t kira_webp_validate_riff(const uint8_t *data, size_t len,
                                           uint32_t *out_riff_size) {
    if (!data) {
        return KIRA_WEBP_ERR_ARGS;
    }
    if (len < KIRA_WEBP_MIN_FILE_LEN) {
        return KIRA_WEBP_ERR_TRUNCATED;
    }
    if (memcmp(data, "RIFF", 4) != 0 || memcmp(data + 8, "WEBP", 4) != 0) {
        return KIRA_WEBP_ERR_BAD_RIFF;
    }

    uint32_t riff_size = kira_webp_read_le32(data + 4);
    /* Must hold at least "WEBP" (4 bytes) + one chunk header (8 bytes). */
    if (riff_size < 12U) {
        return KIRA_WEBP_ERR_BAD_RIFF;
    }
    /* Declared RIFF container cannot extend past the provided buffer. */
    if ((uint64_t)riff_size + 8ULL > (uint64_t)len) {
        return KIRA_WEBP_ERR_TRUNCATED;
    }

    if (out_riff_size) {
        *out_riff_size = riff_size;
    }
    return KIRA_WEBP_OK;
}

kira_webp_status_t kira_webp_decode_vp8_header(const uint8_t *payload,
                                               size_t len,
                                               kira_webp_info_t *out) {
    if (!payload || !out) {
        return KIRA_WEBP_ERR_ARGS;
    }
    if (len < KIRA_WEBP_VP8_HDR_LEN) {
        return KIRA_WEBP_ERR_TRUNCATED;
    }

    /* 3-byte uncompressed data chunk frame tag (RFC 6386 Section 9.1) */
    uint32_t tag = kira_webp_read_le24(payload);
    uint8_t frame_type = (uint8_t)(tag & 0x01U);
    if (frame_type != 0U) {
        /* Interframes are not valid standalone WebP keyframe headers */
        return KIRA_WEBP_ERR_BAD_VP8;
    }

    /* Keyframe 3-byte start code: 0x9D 0x01 0x2A */
    if (payload[3] != 0x9DU || payload[4] != 0x01U || payload[5] != 0x2AU) {
        return KIRA_WEBP_ERR_BAD_VP8;
    }

    uint16_t raw_w = kira_webp_read_le16(payload + 6);
    uint16_t raw_h = kira_webp_read_le16(payload + 8);
    uint32_t width  = (uint32_t)(raw_w & 0x3FFFU);
    uint32_t height = (uint32_t)(raw_h & 0x3FFFU);

    if (width == 0U || height == 0U) {
        return KIRA_WEBP_ERR_INVALID_DIMS;
    }

    out->format              = KIRA_WEBP_FMT_VP8;
    out->width               = width;
    out->height              = height;
    out->vp8_version         = (uint8_t)((tag >> 1) & 0x07U);
    out->vp8_show_frame      = ((tag >> 4) & 0x01U) != 0U;
    out->vp8_first_part_size = (tag >> 5) & 0x7FFFFU;
    out->vp8_h_scale         = (uint8_t)((raw_w >> 14) & 0x03U);
    out->vp8_v_scale         = (uint8_t)((raw_h >> 14) & 0x03U);
    out->flags               = 0U;
    out->has_alpha           = false;
    out->has_icc             = false;
    out->has_exif            = false;
    out->has_xmp             = false;
    out->has_anim            = false;

    return KIRA_WEBP_OK;
}

kira_webp_status_t kira_webp_decode_vp8l_header(const uint8_t *payload,
                                                size_t len,
                                                kira_webp_info_t *out) {
    if (!payload || !out) {
        return KIRA_WEBP_ERR_ARGS;
    }
    if (len < KIRA_WEBP_VP8L_HDR_LEN) {
        return KIRA_WEBP_ERR_TRUNCATED;
    }
    if (payload[0] != KIRA_WEBP_VP8L_SIG) {
        return KIRA_WEBP_ERR_BAD_VP8L;
    }

    uint32_t bits = kira_webp_read_le32(payload + 1);
    uint32_t version = (bits >> 29) & 0x07U;
    if (version != 0U) {
        return KIRA_WEBP_ERR_BAD_VP8L;
    }

    uint32_t width  = (bits & 0x3FFFU) + 1U;
    uint32_t height = ((bits >> 14) & 0x3FFFU) + 1U;
    bool alpha_used = ((bits >> 28) & 0x01U) != 0U;

    out->format              = KIRA_WEBP_FMT_VP8L;
    out->width               = width;
    out->height              = height;
    out->vp8_version         = (uint8_t)version;
    out->vp8_show_frame      = true;
    out->vp8_first_part_size = 0U;
    out->vp8_h_scale         = 0U;
    out->vp8_v_scale         = 0U;
    out->has_alpha           = alpha_used;
    out->flags               = alpha_used ? KIRA_WEBP_FLAG_ALPHA : 0U;
    out->has_icc             = false;
    out->has_exif            = false;
    out->has_xmp             = false;
    out->has_anim            = false;

    return KIRA_WEBP_OK;
}

kira_webp_status_t kira_webp_decode_vp8x_header(const uint8_t *payload,
                                                size_t len,
                                                kira_webp_info_t *out) {
    if (!payload || !out) {
        return KIRA_WEBP_ERR_ARGS;
    }
    if (len < KIRA_WEBP_VP8X_HDR_LEN) {
        return KIRA_WEBP_ERR_TRUNCATED;
    }
    if (len != KIRA_WEBP_VP8X_HDR_LEN) {
        return KIRA_WEBP_ERR_BAD_VP8X;
    }

    uint8_t flags = payload[0];
    /* Reserved bits in byte 0 (bits 7, 6, 0) and reserved bytes 1..3 must be 0. */
    if ((flags & (uint8_t)(~KIRA_WEBP_FLAG_VALID_MASK)) != 0U) {
        return KIRA_WEBP_ERR_BAD_VP8X;
    }
    if (payload[1] != 0U || payload[2] != 0U || payload[3] != 0U) {
        return KIRA_WEBP_ERR_BAD_VP8X;
    }

    uint32_t width  = kira_webp_read_le24(payload + 4) + 1U;
    uint32_t height = kira_webp_read_le24(payload + 7) + 1U;

    /* RFC 9649 Section 2.7: product of canvas width and height <= 2^32 - 1 */
    if ((uint64_t)width * (uint64_t)height > 0xFFFFFFFFULL) {
        return KIRA_WEBP_ERR_INVALID_DIMS;
    }

    out->format              = KIRA_WEBP_FMT_VP8X;
    out->width               = width;
    out->height              = height;
    out->flags               = (uint32_t)flags;
    out->has_icc             = (flags & KIRA_WEBP_FLAG_ICC) != 0U;
    out->has_alpha           = (flags & KIRA_WEBP_FLAG_ALPHA) != 0U;
    out->has_exif            = (flags & KIRA_WEBP_FLAG_EXIF) != 0U;
    out->has_xmp             = (flags & KIRA_WEBP_FLAG_XMP) != 0U;
    out->has_anim            = (flags & KIRA_WEBP_FLAG_ANIM) != 0U;
    out->vp8_version         = 0U;
    out->vp8_show_frame      = true;
    out->vp8_first_part_size = 0U;
    out->vp8_h_scale         = 0U;
    out->vp8_v_scale         = 0U;

    return KIRA_WEBP_OK;
}

kira_webp_status_t kira_webp_inspect(const uint8_t *data, size_t len,
                                     kira_webp_info_t *out) {
    if (!data || !out) {
        return KIRA_WEBP_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    uint32_t riff_size = 0U;
    kira_webp_status_t st = kira_webp_validate_riff(data, len, &riff_size);
    if (st != KIRA_WEBP_OK) {
        return st;
    }

    uint64_t container_end = (uint64_t)riff_size + 8ULL;
    const uint8_t *fourcc = data + KIRA_WEBP_RIFF_HDR_LEN;
    uint32_t chunk_size = kira_webp_read_le32(data + KIRA_WEBP_RIFF_HDR_LEN + 4U);
    uint64_t payload_start = KIRA_WEBP_MIN_FILE_LEN;
    uint64_t payload_end = payload_start + (uint64_t)chunk_size;

    if (payload_end > container_end) {
        return KIRA_WEBP_ERR_TRUNCATED;
    }

    const uint8_t *payload = data + payload_start;
    if (memcmp(fourcc, "VP8 ", 4) == 0) {
        st = kira_webp_decode_vp8_header(payload, (size_t)chunk_size, out);
    } else if (memcmp(fourcc, "VP8L", 4) == 0) {
        st = kira_webp_decode_vp8l_header(payload, (size_t)chunk_size, out);
    } else if (memcmp(fourcc, "VP8X", 4) == 0) {
        st = kira_webp_decode_vp8x_header(payload, (size_t)chunk_size, out);
    } else {
        return KIRA_WEBP_ERR_BAD_CHUNK;
    }

    if (st != KIRA_WEBP_OK) {
        return st;
    }

    out->riff_size = riff_size;
    out->first_chunk_size = chunk_size;

    /* Walk and validate all RIFF chunks within container_end */
    uint32_t chunks = 0U;
    uint64_t offset = KIRA_WEBP_RIFF_HDR_LEN;
    while (offset < container_end) {
        if (container_end - offset < KIRA_WEBP_CHUNK_HDR_LEN) {
            return KIRA_WEBP_ERR_TRUNCATED;
        }
        uint32_t csz = kira_webp_read_le32(data + offset + 4U);
        uint64_t cend = offset + KIRA_WEBP_CHUNK_HDR_LEN + (uint64_t)csz;
        if (cend > container_end) {
            return KIRA_WEBP_ERR_TRUNCATED;
        }
        /* Advance past odd-length RIFF pad byte when present */
        if ((csz & 1U) != 0U && cend < container_end) {
            cend += 1ULL;
        }
        offset = cend;
        chunks++;
    }

    out->chunk_count = chunks;
    return KIRA_WEBP_OK;
}

static kira_webp_status_t kira_webp_write_single_chunk(
    const char fourcc[4], const uint8_t *payload, uint32_t payload_len,
    uint8_t *out_buf, size_t buf_cap, size_t *out_len) {
    uint32_t pad = payload_len & 1U;
    uint32_t riff_size = 4U + KIRA_WEBP_CHUNK_HDR_LEN + payload_len + pad;
    size_t total_len = (size_t)riff_size + 8U;

    if (out_len) {
        *out_len = total_len;
    }
    if (!out_buf) {
        return KIRA_WEBP_ERR_ARGS;
    }
    if (buf_cap < total_len) {
        return KIRA_WEBP_ERR_BUFFER_TOO_SMALL;
    }

    memcpy(out_buf, "RIFF", 4);
    kira_webp_write_le32(out_buf + 4, riff_size);
    memcpy(out_buf + 8, "WEBP", 4);
    memcpy(out_buf + 12, fourcc, 4);
    kira_webp_write_le32(out_buf + 16, payload_len);
    memcpy(out_buf + 20, payload, payload_len);
    if (pad) {
        out_buf[20U + payload_len] = 0x00U;
    }
    return KIRA_WEBP_OK;
}

kira_webp_status_t kira_webp_build_vp8(uint32_t width, uint32_t height,
                                       uint8_t version, bool show_frame,
                                       uint8_t h_scale, uint8_t v_scale,
                                       uint32_t first_part_size,
                                       uint8_t *out_buf, size_t buf_cap,
                                       size_t *out_len) {
    if (width == 0U || width > KIRA_WEBP_VP8_MAX_DIM ||
        height == 0U || height > KIRA_WEBP_VP8_MAX_DIM) {
        return KIRA_WEBP_ERR_INVALID_DIMS;
    }
    if (version > 7U || h_scale > 3U || v_scale > 3U ||
        first_part_size > KIRA_WEBP_VP8_MAX_PART0) {
        return KIRA_WEBP_ERR_ARGS;
    }

    uint8_t payload[KIRA_WEBP_VP8_HDR_LEN];
    uint32_t tag = (((uint32_t)version & 0x07U) << 1)
                 | ((show_frame ? 1U : 0U) << 4)
                 | ((first_part_size & 0x7FFFFU) << 5);

    kira_webp_write_le24(payload, tag);
    payload[3] = 0x9DU;
    payload[4] = 0x01U;
    payload[5] = 0x2AU;

    uint16_t raw_w = (uint16_t)((width & 0x3FFFU) | ((uint32_t)h_scale << 14));
    uint16_t raw_h = (uint16_t)((height & 0x3FFFU) | ((uint32_t)v_scale << 14));
    kira_webp_write_le16(payload + 6, raw_w);
    kira_webp_write_le16(payload + 8, raw_h);

    return kira_webp_write_single_chunk("VP8 ", payload, KIRA_WEBP_VP8_HDR_LEN,
                                        out_buf, buf_cap, out_len);
}

kira_webp_status_t kira_webp_build_vp8l(uint32_t width, uint32_t height,
                                        bool alpha_is_used,
                                        uint8_t *out_buf, size_t buf_cap,
                                        size_t *out_len) {
    if (width == 0U || width > KIRA_WEBP_VP8L_MAX_DIM ||
        height == 0U || height > KIRA_WEBP_VP8L_MAX_DIM) {
        return KIRA_WEBP_ERR_INVALID_DIMS;
    }

    uint8_t payload[KIRA_WEBP_VP8L_HDR_LEN];
    payload[0] = KIRA_WEBP_VP8L_SIG;

    uint32_t bits = ((width - 1U) & 0x3FFFU)
                  | (((height - 1U) & 0x3FFFU) << 14)
                  | ((alpha_is_used ? 1U : 0U) << 28);
    kira_webp_write_le32(payload + 1, bits);

    return kira_webp_write_single_chunk("VP8L", payload, KIRA_WEBP_VP8L_HDR_LEN,
                                        out_buf, buf_cap, out_len);
}

kira_webp_status_t kira_webp_build_vp8x(uint32_t canvas_width,
                                        uint32_t canvas_height,
                                        uint32_t flags,
                                        uint8_t *out_buf, size_t buf_cap,
                                        size_t *out_len) {
    if (canvas_width == 0U || canvas_width > KIRA_WEBP_VP8X_MAX_DIM ||
        canvas_height == 0U || canvas_height > KIRA_WEBP_VP8X_MAX_DIM) {
        return KIRA_WEBP_ERR_INVALID_DIMS;
    }
    if ((uint64_t)canvas_width * (uint64_t)canvas_height > 0xFFFFFFFFULL) {
        return KIRA_WEBP_ERR_INVALID_DIMS;
    }
    if ((flags & ~KIRA_WEBP_FLAG_VALID_MASK) != 0U) {
        return KIRA_WEBP_ERR_ARGS;
    }

    uint8_t payload[KIRA_WEBP_VP8X_HDR_LEN];
    payload[0] = (uint8_t)flags;
    payload[1] = 0x00U;
    payload[2] = 0x00U;
    payload[3] = 0x00U;
    kira_webp_write_le24(payload + 4, canvas_width - 1U);
    kira_webp_write_le24(payload + 7, canvas_height - 1U);

    return kira_webp_write_single_chunk("VP8X", payload, KIRA_WEBP_VP8X_HDR_LEN,
                                        out_buf, buf_cap, out_len);
}

const char *kira_webp_format_name(kira_webp_format_t fmt) {
    switch (fmt) {
        case KIRA_WEBP_FMT_VP8:  return "VP8 ";
        case KIRA_WEBP_FMT_VP8L: return "VP8L";
        case KIRA_WEBP_FMT_VP8X: return "VP8X";
        default:                 return "UNKNOWN";
    }
}

const char *kira_webp_status_str(kira_webp_status_t status) {
    switch (status) {
        case KIRA_WEBP_OK:                   return "OK";
        case KIRA_WEBP_ERR_ARGS:             return "INVALID_ARGS";
        case KIRA_WEBP_ERR_TRUNCATED:        return "TRUNCATED";
        case KIRA_WEBP_ERR_BAD_RIFF:         return "BAD_RIFF";
        case KIRA_WEBP_ERR_BAD_CHUNK:        return "BAD_CHUNK";
        case KIRA_WEBP_ERR_BAD_VP8:          return "BAD_VP8";
        case KIRA_WEBP_ERR_BAD_VP8L:         return "BAD_VP8L";
        case KIRA_WEBP_ERR_BAD_VP8X:         return "BAD_VP8X";
        case KIRA_WEBP_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
        case KIRA_WEBP_ERR_INVALID_DIMS:     return "INVALID_DIMS";
        default:                             return "UNKNOWN_ERROR";
    }
}
