#include "kira_rec.h"

#include <stdlib.h>
#include <string.h>

/*
 * Internal RLE token layout for 32-bit XOR deltas:
 *   0x00 .. 0x3F : Zero-delta run of (tag + 1) pixels (1..64)         [1 byte]
 *   0x40         : Extended zero-delta run: uint16_le(count - 1)      [3 bytes]
 *   0x80 .. 0xBE : Non-zero value run of (tag - 0x80 + 2) (2..64)     [5 bytes]
 *   0xBF         : Extended value run: uint16_le(count - 1) + u32_le  [7 bytes]
 *   0xC0 .. 0xFF : Literal run of (tag - 0xC0 + 1) pixels (1..64)     [1 + 4*N bytes]
 */

#define RLE_ZERO_SHORT_MAX   64U
#define RLE_ZERO_EXT_TAG     0x40U
#define RLE_ZERO_EXT_MAX     65536U

#define RLE_VAL_SHORT_BASE   0x80U
#define RLE_VAL_SHORT_MIN    2U
#define RLE_VAL_SHORT_MAX    64U
#define RLE_VAL_EXT_TAG      0xBFU
#define RLE_VAL_EXT_MAX      65536U

#define RLE_LIT_BASE         0xC0U
#define RLE_LIT_MAX          64U

static inline void write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t rec_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = -(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return crc;
}

static int validate_dims(uint32_t width, uint32_t height, size_t *out_pixels) {
    if (width == 0U || height == 0U) {
        return KIRA_REC_ERR_ARGS;
    }
    if (width > KIRA_REC_MAX_DIM || height > KIRA_REC_MAX_DIM) {
        return KIRA_REC_ERR_OVERFLOW;
    }
    uint64_t pixels = (uint64_t)width * (uint64_t)height;
    if (pixels > (uint64_t)KIRA_REC_MAX_PIXELS) {
        return KIRA_REC_ERR_OVERFLOW;
    }
    if (pixels > (uint64_t)(SIZE_MAX / sizeof(uint32_t))) {
        return KIRA_REC_ERR_OVERFLOW;
    }
    if (out_pixels != NULL) {
        *out_pixels = (size_t)pixels;
    }
    return KIRA_REC_OK;
}

size_t kira_rec_max_encoded_size(uint32_t width, uint32_t height) {
    size_t pixels = 0;
    if (validate_dims(width, height, &pixels) != KIRA_REC_OK) {
        return 0U;
    }
    size_t literal_tags = (pixels + (RLE_LIT_MAX - 1U)) / RLE_LIT_MAX;
    size_t payload_max = pixels * sizeof(uint32_t);
    if (SIZE_MAX - payload_max < literal_tags + KIRA_REC_HEADER_SIZE) {
        return 0U;
    }
    return KIRA_REC_HEADER_SIZE + literal_tags + payload_max;
}

int kira_rec_detect_dirty_rect(const uint32_t *prev,
                               const uint32_t *curr,
                               uint32_t width,
                               uint32_t height,
                               kira_rec_rect_t *out_rect,
                               bool *out_has_changes,
                               uint32_t *out_changed_pixels) {
    if (curr == NULL || out_rect == NULL || out_has_changes == NULL) {
        return KIRA_REC_ERR_ARGS;
    }

    size_t pixels = 0;
    int rc = validate_dims(width, height, &pixels);
    if (rc != KIRA_REC_OK) {
        return rc;
    }

    if (prev == NULL) {
        out_rect->x = 0U;
        out_rect->y = 0U;
        out_rect->w = width;
        out_rect->h = height;
        *out_has_changes = true;
        if (out_changed_pixels != NULL) {
            *out_changed_pixels = (uint32_t)pixels;
        }
        return KIRA_REC_OK;
    }

    uint32_t min_x = width;
    uint32_t min_y = height;
    uint32_t max_x = 0U;
    uint32_t max_y = 0U;
    uint32_t changed = 0U;

    for (uint32_t y = 0U; y < height; ++y) {
        size_t row_off = (size_t)y * (size_t)width;
        const uint32_t *p_row = prev + row_off;
        const uint32_t *c_row = curr + row_off;
        for (uint32_t x = 0U; x < width; ++x) {
            if (p_row[x] != c_row[x]) {
                if (x < min_x) {
                    min_x = x;
                }
                if (x > max_x) {
                    max_x = x;
                }
                if (y < min_y) {
                    min_y = y;
                }
                if (y > max_y) {
                    max_y = y;
                }
                ++changed;
            }
        }
    }

    if (changed == 0U) {
        out_rect->x = 0U;
        out_rect->y = 0U;
        out_rect->w = 0U;
        out_rect->h = 0U;
        *out_has_changes = false;
    } else {
        out_rect->x = min_x;
        out_rect->y = min_y;
        out_rect->w = (max_x - min_x) + 1U;
        out_rect->h = (max_y - min_y) + 1U;
        *out_has_changes = true;
    }

    if (out_changed_pixels != NULL) {
        *out_changed_pixels = changed;
    }
    return KIRA_REC_OK;
}

static inline uint32_t sample_delta(const uint32_t *prev,
                                    const uint32_t *curr,
                                    uint32_t stride,
                                    const kira_rec_rect_t *rect,
                                    size_t rect_idx) {
    uint32_t ry = (uint32_t)(rect_idx / (size_t)rect->w);
    uint32_t rx = (uint32_t)(rect_idx % (size_t)rect->w);
    size_t off = (size_t)(rect->y + ry) * (size_t)stride + (size_t)(rect->x + rx);
    uint32_t p = (prev != NULL) ? prev[off] : 0U;
    return curr[off] ^ p;
}

static int flush_literals(uint8_t *dst,
                          size_t dst_cap,
                          size_t *pos,
                          const uint32_t *lit_buf,
                          size_t lit_count) {
    if (lit_count == 0U) {
        return KIRA_REC_OK;
    }
    size_t needed = 1U + lit_count * sizeof(uint32_t);
    if (*pos > dst_cap || dst_cap - *pos < needed) {
        return KIRA_REC_ERR_DST_TOO_SMALL;
    }
    dst[(*pos)++] = (uint8_t)(RLE_LIT_BASE + (lit_count - 1U));
    for (size_t i = 0; i < lit_count; ++i) {
        write_u32_le(dst + *pos, lit_buf[i]);
        *pos += 4U;
    }
    return KIRA_REC_OK;
}

int kira_rec_encode_delta(const uint32_t *prev,
                          const uint32_t *curr,
                          uint32_t width,
                          uint32_t height,
                          uint8_t *dst,
                          size_t dst_cap,
                          size_t *out_len,
                          kira_rec_frame_stats_t *out_stats) {
    if (curr == NULL || dst == NULL || out_len == NULL) {
        return KIRA_REC_ERR_ARGS;
    }

    size_t total_pixels = 0;
    int rc = validate_dims(width, height, &total_pixels);
    if (rc != KIRA_REC_OK) {
        return rc;
    }
    if (dst_cap < KIRA_REC_HEADER_SIZE) {
        return KIRA_REC_ERR_DST_TOO_SMALL;
    }

    kira_rec_rect_t dirty = {0U, 0U, 0U, 0U};
    bool has_changes = false;
    uint32_t changed_pixels = 0U;

    rc = kira_rec_detect_dirty_rect(prev, curr, width, height,
                                    &dirty, &has_changes, &changed_pixels);
    if (rc != KIRA_REC_OK) {
        return rc;
    }

    uint16_t flags = 0U;
    if (prev == NULL) {
        flags |= KIRA_REC_FLAG_KEYFRAME;
    }
    if (!has_changes) {
        flags |= KIRA_REC_FLAG_NO_CHANGE;
    }

    size_t pos = KIRA_REC_HEADER_SIZE;

    if (has_changes) {
        size_t rect_pixels = (size_t)dirty.w * (size_t)dirty.h;
        uint32_t lit_buf[RLE_LIT_MAX];
        size_t lit_count = 0U;
        size_t i = 0U;

        while (i < rect_pixels) {
            uint32_t d = sample_delta(prev, curr, width, &dirty, i);

            if (d == 0U) {
                rc = flush_literals(dst, dst_cap, &pos, lit_buf, lit_count);
                if (rc != KIRA_REC_OK) {
                    return rc;
                }
                lit_count = 0U;

                size_t run = 1U;
                while ((i + run) < rect_pixels && run < RLE_ZERO_EXT_MAX) {
                    if (sample_delta(prev, curr, width, &dirty, i + run) != 0U) {
                        break;
                    }
                    ++run;
                }

                if (run <= RLE_ZERO_SHORT_MAX) {
                    if (dst_cap - pos < 1U) {
                        return KIRA_REC_ERR_DST_TOO_SMALL;
                    }
                    dst[pos++] = (uint8_t)(run - 1U);
                } else {
                    if (dst_cap - pos < 3U) {
                        return KIRA_REC_ERR_DST_TOO_SMALL;
                    }
                    dst[pos++] = (uint8_t)RLE_ZERO_EXT_TAG;
                    write_u16_le(dst + pos, (uint16_t)(run - 1U));
                    pos += 2U;
                }
                i += run;
                continue;
            }

            /* Non-zero delta: check for a repeat run of length >= 2 */
            size_t run = 1U;
            while ((i + run) < rect_pixels && run < RLE_VAL_EXT_MAX) {
                if (sample_delta(prev, curr, width, &dirty, i + run) != d) {
                    break;
                }
                ++run;
            }

            if (run >= RLE_VAL_SHORT_MIN) {
                rc = flush_literals(dst, dst_cap, &pos, lit_buf, lit_count);
                if (rc != KIRA_REC_OK) {
                    return rc;
                }
                lit_count = 0U;

                if (run <= RLE_VAL_SHORT_MAX) {
                    if (dst_cap - pos < 5U) {
                        return KIRA_REC_ERR_DST_TOO_SMALL;
                    }
                    dst[pos++] = (uint8_t)(RLE_VAL_SHORT_BASE + (run - RLE_VAL_SHORT_MIN));
                    write_u32_le(dst + pos, d);
                    pos += 4U;
                } else {
                    if (dst_cap - pos < 7U) {
                        return KIRA_REC_ERR_DST_TOO_SMALL;
                    }
                    dst[pos++] = (uint8_t)RLE_VAL_EXT_TAG;
                    write_u16_le(dst + pos, (uint16_t)(run - 1U));
                    pos += 2U;
                    write_u32_le(dst + pos, d);
                    pos += 4U;
                }
                i += run;
            } else {
                lit_buf[lit_count++] = d;
                if (lit_count == RLE_LIT_MAX) {
                    rc = flush_literals(dst, dst_cap, &pos, lit_buf, lit_count);
                    if (rc != KIRA_REC_OK) {
                        return rc;
                    }
                    lit_count = 0U;
                }
                ++i;
            }
        }

        rc = flush_literals(dst, dst_cap, &pos, lit_buf, lit_count);
        if (rc != KIRA_REC_OK) {
            return rc;
        }
    }

    size_t payload_bytes = pos - KIRA_REC_HEADER_SIZE;
    if (payload_bytes > 0xFFFFFFFFU) {
        return KIRA_REC_ERR_OVERFLOW;
    }

    /* Serialize 40-byte header */
    write_u32_le(dst + 0U,  KIRA_REC_MAGIC);
    write_u16_le(dst + 4U,  (uint16_t)KIRA_REC_VERSION);
    write_u16_le(dst + 6U,  flags);
    write_u32_le(dst + 8U,  width);
    write_u32_le(dst + 12U, height);
    write_u32_le(dst + 16U, dirty.x);
    write_u32_le(dst + 20U, dirty.y);
    write_u32_le(dst + 24U, dirty.w);
    write_u32_le(dst + 28U, dirty.h);
    write_u32_le(dst + 32U, (uint32_t)payload_bytes);

    uint32_t crc = 0xFFFFFFFFU;
    crc = rec_crc32_update(crc, dst, 36U);
    crc = rec_crc32_update(crc, dst + KIRA_REC_HEADER_SIZE, payload_bytes);
    crc ^= 0xFFFFFFFFU;
    write_u32_le(dst + 36U, crc);

    *out_len = pos;

    if (out_stats != NULL) {
        size_t raw_bytes = total_pixels * sizeof(uint32_t);
        out_stats->width = width;
        out_stats->height = height;
        out_stats->dirty_rect = dirty;
        out_stats->changed_pixels = changed_pixels;
        out_stats->raw_bytes = raw_bytes;
        out_stats->encoded_bytes = pos;
        out_stats->compression_ratio = (pos > 0U) ? ((double)raw_bytes / (double)pos) : 0.0;
        out_stats->space_savings_pct = (raw_bytes > 0U)
            ? ((1.0 - ((double)pos / (double)raw_bytes)) * 100.0)
            : 0.0;
        out_stats->is_keyframe = ((flags & KIRA_REC_FLAG_KEYFRAME) != 0U);
        out_stats->is_no_change = ((flags & KIRA_REC_FLAG_NO_CHANGE) != 0U);
    }

    return KIRA_REC_OK;
}

int kira_rec_inspect_header(const uint8_t *src,
                            size_t src_len,
                            kira_rec_header_t *out_hdr) {
    if (src == NULL || out_hdr == NULL) {
        return KIRA_REC_ERR_ARGS;
    }
    if (src_len < KIRA_REC_HEADER_SIZE) {
        return KIRA_REC_ERR_CORRUPT;
    }

    kira_rec_header_t h;
    h.magic         = read_u32_le(src + 0U);
    h.version       = read_u16_le(src + 4U);
    h.flags         = read_u16_le(src + 6U);
    h.width         = read_u32_le(src + 8U);
    h.height        = read_u32_le(src + 12U);
    h.dirty_rect.x  = read_u32_le(src + 16U);
    h.dirty_rect.y  = read_u32_le(src + 20U);
    h.dirty_rect.w  = read_u32_le(src + 24U);
    h.dirty_rect.h  = read_u32_le(src + 28U);
    h.payload_bytes = read_u32_le(src + 32U);
    h.crc32         = read_u32_le(src + 36U);

    if (h.magic != KIRA_REC_MAGIC || h.version != KIRA_REC_VERSION) {
        return KIRA_REC_ERR_CORRUPT;
    }
    if ((h.flags & (uint16_t)~(KIRA_REC_FLAG_KEYFRAME | KIRA_REC_FLAG_NO_CHANGE)) != 0U) {
        return KIRA_REC_ERR_CORRUPT;
    }
    if (validate_dims(h.width, h.height, NULL) != KIRA_REC_OK) {
        return KIRA_REC_ERR_CORRUPT;
    }
    if ((size_t)h.payload_bytes != src_len - KIRA_REC_HEADER_SIZE) {
        return KIRA_REC_ERR_CORRUPT;
    }

    /* Bounds-check dirty rect against frame dimensions */
    if (h.dirty_rect.x > h.width || h.dirty_rect.w > h.width - h.dirty_rect.x ||
        h.dirty_rect.y > h.height || h.dirty_rect.h > h.height - h.dirty_rect.y) {
        return KIRA_REC_ERR_CORRUPT;
    }

    if ((h.flags & KIRA_REC_FLAG_NO_CHANGE) != 0U) {
        if (h.dirty_rect.w != 0U || h.dirty_rect.h != 0U || h.payload_bytes != 0U) {
            return KIRA_REC_ERR_CORRUPT;
        }
    } else if (h.dirty_rect.w == 0U || h.dirty_rect.h == 0U) {
        return KIRA_REC_ERR_CORRUPT;
    }

    /* Verify CRC-32 across header[0..35] + payload */
    uint32_t crc = 0xFFFFFFFFU;
    crc = rec_crc32_update(crc, src, 36U);
    crc = rec_crc32_update(crc, src + KIRA_REC_HEADER_SIZE, (size_t)h.payload_bytes);
    crc ^= 0xFFFFFFFFU;
    if (crc != h.crc32) {
        return KIRA_REC_ERR_CORRUPT;
    }

    *out_hdr = h;
    return KIRA_REC_OK;
}

int kira_rec_decode_delta(const uint32_t *prev,
                          const uint8_t *src,
                          size_t src_len,
                          uint32_t *out,
                          uint32_t width,
                          uint32_t height,
                          kira_rec_header_t *out_hdr) {
    if (src == NULL || out == NULL) {
        return KIRA_REC_ERR_ARGS;
    }

    size_t total_pixels = 0;
    int rc = validate_dims(width, height, &total_pixels);
    if (rc != KIRA_REC_OK) {
        return rc;
    }

    kira_rec_header_t h;
    rc = kira_rec_inspect_header(src, src_len, &h);
    if (rc != KIRA_REC_OK) {
        return rc;
    }

    if (h.width != width || h.height != height) {
        return KIRA_REC_ERR_DIM_MISMATCH;
    }

    bool is_keyframe = ((h.flags & KIRA_REC_FLAG_KEYFRAME) != 0U);
    bool is_no_change = ((h.flags & KIRA_REC_FLAG_NO_CHANGE) != 0U);

    if (!is_keyframe && prev == NULL) {
        return KIRA_REC_ERR_ARGS;
    }

    /* Prepare baseline frame in `out` */
    if (is_keyframe) {
        memset(out, 0, total_pixels * sizeof(uint32_t));
    } else if (out != prev) {
        memcpy(out, prev, total_pixels * sizeof(uint32_t));
    }

    if (is_no_change) {
        if (out_hdr != NULL) {
            *out_hdr = h;
        }
        return KIRA_REC_OK;
    }

    size_t rect_pixels = (size_t)h.dirty_rect.w * (size_t)h.dirty_rect.h;
    size_t pos = KIRA_REC_HEADER_SIZE;
    size_t end = src_len;
    size_t rect_idx = 0U;

    while (pos < end) {
        uint8_t tag = src[pos++];

        if (tag <= 0x3FU) {
            /* Short zero-delta run */
            size_t run = (size_t)tag + 1U;
            if (run > rect_pixels - rect_idx) {
                return KIRA_REC_ERR_CORRUPT;
            }
            rect_idx += run;
        } else if (tag == RLE_ZERO_EXT_TAG) {
            /* Extended zero-delta run */
            if (end - pos < 2U) {
                return KIRA_REC_ERR_CORRUPT;
            }
            size_t run = (size_t)read_u16_le(src + pos) + 1U;
            pos += 2U;
            if (run > rect_pixels - rect_idx) {
                return KIRA_REC_ERR_CORRUPT;
            }
            rect_idx += run;
        } else if (tag >= RLE_VAL_SHORT_BASE && tag < RLE_VAL_EXT_TAG) {
            /* Short non-zero value run */
            if (end - pos < 4U) {
                return KIRA_REC_ERR_CORRUPT;
            }
            size_t run = (size_t)(tag - RLE_VAL_SHORT_BASE) + RLE_VAL_SHORT_MIN;
            uint32_t delta = read_u32_le(src + pos);
            pos += 4U;
            if (run > rect_pixels - rect_idx) {
                return KIRA_REC_ERR_CORRUPT;
            }
            for (size_t k = 0; k < run; ++k) {
                uint32_t ry = (uint32_t)(rect_idx / (size_t)h.dirty_rect.w);
                uint32_t rx = (uint32_t)(rect_idx % (size_t)h.dirty_rect.w);
                size_t off = (size_t)(h.dirty_rect.y + ry) * (size_t)width +
                             (size_t)(h.dirty_rect.x + rx);
                out[off] ^= delta;
                ++rect_idx;
            }
        } else if (tag == RLE_VAL_EXT_TAG) {
            /* Extended non-zero value run */
            if (end - pos < 6U) {
                return KIRA_REC_ERR_CORRUPT;
            }
            size_t run = (size_t)read_u16_le(src + pos) + 1U;
            pos += 2U;
            uint32_t delta = read_u32_le(src + pos);
            pos += 4U;
            if (run > rect_pixels - rect_idx) {
                return KIRA_REC_ERR_CORRUPT;
            }
            for (size_t k = 0; k < run; ++k) {
                uint32_t ry = (uint32_t)(rect_idx / (size_t)h.dirty_rect.w);
                uint32_t rx = (uint32_t)(rect_idx % (size_t)h.dirty_rect.w);
                size_t off = (size_t)(h.dirty_rect.y + ry) * (size_t)width +
                             (size_t)(h.dirty_rect.x + rx);
                out[off] ^= delta;
                ++rect_idx;
            }
        } else if (tag >= RLE_LIT_BASE) {
            /* Literal run */
            size_t run = (size_t)(tag - RLE_LIT_BASE) + 1U;
            if (run > rect_pixels - rect_idx || (end - pos) < run * 4U) {
                return KIRA_REC_ERR_CORRUPT;
            }
            for (size_t k = 0; k < run; ++k) {
                uint32_t delta = read_u32_le(src + pos);
                pos += 4U;
                uint32_t ry = (uint32_t)(rect_idx / (size_t)h.dirty_rect.w);
                uint32_t rx = (uint32_t)(rect_idx % (size_t)h.dirty_rect.w);
                size_t off = (size_t)(h.dirty_rect.y + ry) * (size_t)width +
                             (size_t)(h.dirty_rect.x + rx);
                out[off] ^= delta;
                ++rect_idx;
            }
        } else {
            /* Reserved / invalid tag */
            return KIRA_REC_ERR_CORRUPT;
        }
    }

    if (rect_idx != rect_pixels) {
        return KIRA_REC_ERR_CORRUPT;
    }

    if (out_hdr != NULL) {
        *out_hdr = h;
    }
    return KIRA_REC_OK;
}

int kira_rec_streamer_init(kira_rec_streamer_t *s,
                           uint32_t width,
                           uint32_t height,
                           uint32_t keyframe_interval) {
    if (s == NULL) {
        return KIRA_REC_ERR_ARGS;
    }
    size_t pixels = 0;
    int rc = validate_dims(width, height, &pixels);
    if (rc != KIRA_REC_OK) {
        return rc;
    }

    memset(s, 0, sizeof(*s));
    s->prev_frame = (uint32_t *)malloc(pixels * sizeof(uint32_t));
    if (s->prev_frame == NULL) {
        return KIRA_REC_ERR_NOMEM;
    }

    s->width = width;
    s->height = height;
    s->keyframe_interval = keyframe_interval;
    return KIRA_REC_OK;
}

void kira_rec_streamer_destroy(kira_rec_streamer_t *s) {
    if (s == NULL) {
        return;
    }
    free(s->prev_frame);
    memset(s, 0, sizeof(*s));
}

int kira_rec_streamer_push_frame(kira_rec_streamer_t *s,
                                 const uint32_t *frame,
                                 bool force_keyframe,
                                 uint8_t *dst,
                                 size_t dst_cap,
                                 size_t *out_len,
                                 kira_rec_frame_stats_t *out_stats) {
    if (s == NULL || s->prev_frame == NULL || frame == NULL ||
        dst == NULL || out_len == NULL) {
        return KIRA_REC_ERR_ARGS;
    }

    bool emit_keyframe = (!s->has_prev) || force_keyframe ||
        (s->keyframe_interval > 0U && (s->frame_index % s->keyframe_interval) == 0U);

    kira_rec_frame_stats_t stats;
    const uint32_t *ref = emit_keyframe ? NULL : s->prev_frame;

    int rc = kira_rec_encode_delta(ref, frame, s->width, s->height,
                                   dst, dst_cap, out_len, &stats);
    if (rc != KIRA_REC_OK) {
        return rc;
    }

    size_t pixels = (size_t)s->width * (size_t)s->height;
    memcpy(s->prev_frame, frame, pixels * sizeof(uint32_t));
    s->has_prev = true;
    s->frame_index++;
    s->total_frames++;
    if (stats.is_keyframe) {
        s->keyframes++;
    } else {
        s->delta_frames++;
    }
    if (stats.is_no_change) {
        s->static_frames++;
    }
    s->total_raw_bytes += (uint64_t)stats.raw_bytes;
    s->total_encoded_bytes += (uint64_t)stats.encoded_bytes;

    double dirty_area = (double)stats.dirty_rect.w * (double)stats.dirty_rect.h;
    s->dirty_coverage_sum += (dirty_area / (double)pixels) * 100.0;

    if (out_stats != NULL) {
        *out_stats = stats;
    }
    return KIRA_REC_OK;
}

int kira_rec_streamer_get_stats(const kira_rec_streamer_t *s,
                                kira_rec_stream_stats_t *out_stats) {
    if (s == NULL || out_stats == NULL) {
        return KIRA_REC_ERR_ARGS;
    }
    out_stats->total_frames = s->total_frames;
    out_stats->keyframes = s->keyframes;
    out_stats->delta_frames = s->delta_frames;
    out_stats->static_frames = s->static_frames;
    out_stats->total_raw_bytes = s->total_raw_bytes;
    out_stats->total_encoded_bytes = s->total_encoded_bytes;
    out_stats->overall_compression_ratio = (s->total_encoded_bytes > 0U)
        ? ((double)s->total_raw_bytes / (double)s->total_encoded_bytes)
        : 0.0;
    out_stats->avg_dirty_coverage_pct = (s->total_frames > 0U)
        ? (s->dirty_coverage_sum / (double)s->total_frames)
        : 0.0;
    return KIRA_REC_OK;
}
