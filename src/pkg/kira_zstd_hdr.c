#include "kira_zstd_hdr.h"

#include <string.h>

/* Little-endian serialization helpers */
static uint16_t kira_zstd_read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kira_zstd_read_u24_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16);
}

static uint32_t kira_zstd_read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t kira_zstd_read_u64_le(const uint8_t *p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static void kira_zstd_write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void kira_zstd_write_u24_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
}

static void kira_zstd_write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void kira_zstd_write_u64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFULL);
    p[1] = (uint8_t)((v >> 8) & 0xFFULL);
    p[2] = (uint8_t)((v >> 16) & 0xFFULL);
    p[3] = (uint8_t)((v >> 24) & 0xFFULL);
    p[4] = (uint8_t)((v >> 32) & 0xFFULL);
    p[5] = (uint8_t)((v >> 40) & 0xFFULL);
    p[6] = (uint8_t)((v >> 48) & 0xFFULL);
    p[7] = (uint8_t)((v >> 56) & 0xFFULL);
}

static int kira_zstd_exceeds_ratio(uint64_t expanded, uint64_t wire, uint32_t max_ratio) {
    if (max_ratio == 0U || expanded == 0ULL) {
        return 0;
    }
    if (wire == 0ULL) {
        return 1;
    }
    if (wire > UINT64_MAX / (uint64_t)max_ratio) {
        return 0;
    }
    return expanded > wire * (uint64_t)max_ratio;
}

int kira_zstd_is_standard_magic(uint32_t magic) {
    return magic == KIRA_ZSTD_MAGIC;
}

int kira_zstd_is_skippable_magic(uint32_t magic) {
    return (magic & KIRA_ZSTD_SKIPPABLE_MAGIC_MASK) == KIRA_ZSTD_SKIPPABLE_MAGIC_BASE;
}

uint64_t kira_zstd_decode_window_descriptor(uint8_t wd) {
    uint8_t exponent = (uint8_t)(wd >> 3);
    uint8_t mantissa = (uint8_t)(wd & 0x07U);
    uint64_t window_base = 1ULL << (10U + exponent);
    uint64_t window_add  = (window_base / 8ULL) * (uint64_t)mantissa;
    return window_base + window_add;
}

uint8_t kira_zstd_encode_window_descriptor(uint64_t target_window_size) {
    unsigned int lo = 0U;
    unsigned int hi = 255U;

    if (target_window_size <= kira_zstd_decode_window_descriptor(0U)) {
        return 0U;
    }
    if (target_window_size >= kira_zstd_decode_window_descriptor(255U)) {
        return 255U;
    }

    /* Window size is strictly increasing across wd in [0..255]. */
    while (lo < hi) {
        unsigned int mid = lo + ((hi - lo) / 2U);
        if (kira_zstd_decode_window_descriptor((uint8_t)mid) >= target_window_size) {
            hi = mid;
        } else {
            lo = mid + 1U;
        }
    }
    return (uint8_t)lo;
}

int kira_zstd_parse_header(const uint8_t *buf, size_t len, kira_zstd_header_t *out) {
    static const uint8_t dict_id_sizes[4] = { 0U, 1U, 2U, 4U };
    size_t pos = 0U;
    uint32_t magic;
    uint8_t fhd;
    uint8_t reserved_bit;

    if (buf == NULL || out == NULL) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (len < 5U) {
        return KIRA_ZSTD_ERR_TRUNCATED;
    }

    magic = kira_zstd_read_u32_le(buf);
    if (!kira_zstd_is_standard_magic(magic)) {
        return KIRA_ZSTD_ERR_BAD_MAGIC;
    }

    fhd = buf[4];
    pos = 5U;

    /* RFC 8878 Section 3.1.1.1.1: Reserved_bit (bit 3) MUST be zero. */
    reserved_bit = (uint8_t)((fhd >> 3) & 0x01U);
    if (reserved_bit != 0U) {
        return KIRA_ZSTD_ERR_RESERVED;
    }

    out->magic            = magic;
    out->fhd              = fhd;
    out->fcs_flag         = (uint8_t)((fhd >> 6) & 0x03U);
    out->single_segment   = (uint8_t)((fhd >> 5) & 0x01U);
    out->unused_bit       = (uint8_t)((fhd >> 4) & 0x01U);
    out->content_checksum = (uint8_t)((fhd >> 2) & 0x01U);
    out->dict_id_flag     = (uint8_t)(fhd & 0x03U);

    /* Window_Descriptor (present iff Single_Segment_Flag == 0) */
    if (out->single_segment == 0U) {
        if (pos >= len) {
            return KIRA_ZSTD_ERR_TRUNCATED;
        }
        out->has_window_descriptor = 1U;
        out->window_descriptor     = buf[pos++];
        out->window_exponent       = (uint8_t)(out->window_descriptor >> 3);
        out->window_mantissa       = (uint8_t)(out->window_descriptor & 0x07U);
        out->window_size           = kira_zstd_decode_window_descriptor(out->window_descriptor);
    }

    /* Dictionary_ID (0, 1, 2, or 4 bytes LE) */
    out->dict_id_size = dict_id_sizes[out->dict_id_flag];
    if (out->dict_id_size > 0U) {
        if (len - pos < out->dict_id_size) {
            return KIRA_ZSTD_ERR_TRUNCATED;
        }
        switch (out->dict_id_size) {
            case 1U:
                out->dict_id = (uint32_t)buf[pos];
                break;
            case 2U:
                out->dict_id = (uint32_t)kira_zstd_read_u16_le(buf + pos);
                break;
            case 4U:
                out->dict_id = kira_zstd_read_u32_le(buf + pos);
                break;
            default:
                return KIRA_ZSTD_ERR_ARGS;
        }
        pos += out->dict_id_size;
    }

    /* Frame_Content_Size (0, 1, 2 [+256], 4, or 8 bytes LE) */
    switch (out->fcs_flag) {
        case 0U:
            out->fcs_field_size = (out->single_segment != 0U) ? 1U : 0U;
            break;
        case 1U:
            out->fcs_field_size = 2U;
            break;
        case 2U:
            out->fcs_field_size = 4U;
            break;
        case 3U:
            out->fcs_field_size = 8U;
            break;
        default:
            return KIRA_ZSTD_ERR_ARGS;
    }

    if (out->fcs_field_size > 0U) {
        if (len - pos < out->fcs_field_size) {
            return KIRA_ZSTD_ERR_TRUNCATED;
        }
        out->has_content_size = 1U;
        switch (out->fcs_field_size) {
            case 1U:
                out->content_size = (uint64_t)buf[pos];
                break;
            case 2U:
                /* RFC 8878 Section 3.1.1.1.4: 2-byte FCS has +256 offset */
                out->content_size = (uint64_t)kira_zstd_read_u16_le(buf + pos) +
                                    KIRA_ZSTD_FCS_2BYTE_OFFSET;
                break;
            case 4U:
                out->content_size = (uint64_t)kira_zstd_read_u32_le(buf + pos);
                break;
            case 8U:
                out->content_size = kira_zstd_read_u64_le(buf + pos);
                break;
            default:
                return KIRA_ZSTD_ERR_ARGS;
        }
        pos += out->fcs_field_size;
    }

    /* RFC 8878 Section 3.1.1.1.2: when Single_Segment_Flag == 1, Window_Size == FCS */
    if (out->single_segment != 0U) {
        out->window_size = out->content_size;
    }

    out->header_size = pos;
    return KIRA_ZSTD_OK;
}

int kira_zstd_parse_skippable(const uint8_t *buf, size_t len, kira_zstd_skippable_t *out) {
    uint32_t magic;
    uint32_t payload_size;
    size_t payload_sz;

    if (buf == NULL || out == NULL) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (len < KIRA_ZSTD_SKIPPABLE_HDR_SZ) {
        return KIRA_ZSTD_ERR_TRUNCATED;
    }

    magic = kira_zstd_read_u32_le(buf);
    if (!kira_zstd_is_skippable_magic(magic)) {
        return KIRA_ZSTD_ERR_BAD_MAGIC;
    }

    payload_size = kira_zstd_read_u32_le(buf + 4);
    payload_sz   = (size_t)payload_size;
    if (payload_sz > SIZE_MAX - KIRA_ZSTD_SKIPPABLE_HDR_SZ) {
        return KIRA_ZSTD_ERR_OVERFLOW;
    }

    out->magic            = magic;
    out->variant          = (uint8_t)(magic & 0x0FU);
    out->payload_size     = payload_size;
    out->total_frame_size = KIRA_ZSTD_SKIPPABLE_HDR_SZ + payload_sz;
    return KIRA_ZSTD_OK;
}

int kira_zstd_parse_block_header(const uint8_t *buf, size_t len, kira_zstd_block_header_t *out) {
    uint32_t raw;
    uint32_t btype;

    if (buf == NULL || out == NULL) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (len < KIRA_ZSTD_BLOCK_HDR_SIZE) {
        return KIRA_ZSTD_ERR_TRUNCATED;
    }

    raw = kira_zstd_read_u24_le(buf);
    out->last_block = (uint8_t)(raw & 0x01U);
    btype           = (raw >> 1) & 0x03U;
    out->block_type = (kira_zstd_block_type_t)btype;
    out->block_size = raw >> 3;

    if (out->block_type == KIRA_ZSTD_BLOCK_RESERVED ||
        out->block_size > KIRA_ZSTD_MAX_BLOCK_SIZE) {
        return KIRA_ZSTD_ERR_CORRUPT_BLK;
    }

    if (out->block_type == KIRA_ZSTD_BLOCK_RLE) {
        out->wire_payload_size = 1U;
    } else {
        out->wire_payload_size = (size_t)out->block_size;
    }

    return KIRA_ZSTD_OK;
}

static int kira_zstd_scan_frame_internal(const uint8_t *buf, size_t len,
                                         int enforce_bounds,
                                         uint64_t max_window_size,
                                         uint32_t max_rle_ratio,
                                         uint64_t max_rle_bytes,
                                         uint64_t stream_len,
                                         uint64_t *total_rle_expanded,
                                         kira_zstd_frame_info_t *out) {
    uint32_t magic;
    int rc;

    if (buf == NULL || out == NULL) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (len < 4U) {
        return KIRA_ZSTD_ERR_TRUNCATED;
    }

    magic = kira_zstd_read_u32_le(buf);

    if (kira_zstd_is_skippable_magic(magic)) {
        rc = kira_zstd_parse_skippable(buf, len, &out->skippable);
        if (rc != KIRA_ZSTD_OK) {
            return rc;
        }
        if ((size_t)out->skippable.payload_size > len - KIRA_ZSTD_SKIPPABLE_HDR_SZ) {
            return KIRA_ZSTD_ERR_TRUNCATED;
        }
        out->kind       = KIRA_ZSTD_FRAME_SKIPPABLE;
        out->frame_size = out->skippable.total_frame_size;
        return KIRA_ZSTD_OK;
    }

    if (kira_zstd_is_standard_magic(magic)) {
        size_t pos;
        int last_block = 0;
        uint64_t max_blk_size = (uint64_t)KIRA_ZSTD_MAX_BLOCK_SIZE;

        rc = kira_zstd_parse_header(buf, len, &out->header);
        if (rc != KIRA_ZSTD_OK) {
            return rc;
        }

        if (enforce_bounds) {
            if (out->header.window_size > max_window_size) {
                return KIRA_ZSTD_ERR_WINDOW_LIMIT;
            }
            if (out->header.window_size < max_blk_size) {
                max_blk_size = out->header.window_size;
            }
        }

        out->kind = KIRA_ZSTD_FRAME_STANDARD;
        pos       = out->header.header_size;

        while (!last_block) {
            kira_zstd_block_header_t bh;
            rc = kira_zstd_parse_block_header(buf + pos, len - pos, &bh);
            if (rc != KIRA_ZSTD_OK) {
                return rc;
            }
            if (enforce_bounds) {
                if ((uint64_t)bh.block_size > max_blk_size) {
                    return KIRA_ZSTD_ERR_BLOCK_LIMIT;
                }
                if (bh.block_type == KIRA_ZSTD_BLOCK_RLE && total_rle_expanded != NULL) {
                    if ((uint64_t)bh.block_size > UINT64_MAX - *total_rle_expanded) {
                        return KIRA_ZSTD_ERR_OVERFLOW;
                    }
                    *total_rle_expanded += (uint64_t)bh.block_size;
                    if (max_rle_bytes > 0ULL && *total_rle_expanded > max_rle_bytes) {
                        return KIRA_ZSTD_ERR_RLE_BOMB;
                    }
                    if (kira_zstd_exceeds_ratio(*total_rle_expanded, stream_len, max_rle_ratio)) {
                        return KIRA_ZSTD_ERR_RLE_BOMB;
                    }
                }
            }
            pos += KIRA_ZSTD_BLOCK_HDR_SIZE;
            if (bh.wire_payload_size > len - pos) {
                return KIRA_ZSTD_ERR_TRUNCATED;
            }
            pos += bh.wire_payload_size;
            out->block_count++;
            last_block = (bh.last_block != 0U);
        }

        if (out->header.content_checksum != 0U) {
            if (len - pos < KIRA_ZSTD_CHECKSUM_SIZE) {
                return KIRA_ZSTD_ERR_TRUNCATED;
            }
            pos += KIRA_ZSTD_CHECKSUM_SIZE;
        }

        out->frame_size = pos;
        return KIRA_ZSTD_OK;
    }

    return KIRA_ZSTD_ERR_BAD_MAGIC;
}

int kira_zstd_scan_frame(const uint8_t *buf, size_t len, kira_zstd_frame_info_t *out) {
    return kira_zstd_scan_frame_internal(buf, len, 0, 0ULL, 0U, 0ULL, 0ULL, NULL, out);
}

int kira_zstd_scan_stream(const uint8_t *buf, size_t len,
                          kira_zstd_stream_summary_t *summary,
                          kira_zstd_frame_info_t *frames_out,
                          size_t max_frames) {
    size_t pos = 0U;

    if (summary == NULL || (buf == NULL && len > 0U) ||
        (frames_out == NULL && max_frames > 0U)) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    memset(summary, 0, sizeof(*summary));
    summary->all_content_sizes_known = 1U;

    while (pos < len) {
        kira_zstd_frame_info_t info;
        int rc = kira_zstd_scan_frame(buf + pos, len - pos, &info);
        if (rc != KIRA_ZSTD_OK) {
            return rc;
        }

        info.offset = pos;

        if (info.kind == KIRA_ZSTD_FRAME_STANDARD) {
            summary->zstd_frames++;
            summary->total_blocks += info.block_count;
            if (info.header.content_checksum != 0U) {
                summary->checksummed_frames++;
            }
            if (info.header.dict_id_size > 0U) {
                summary->dict_frames++;
            }
            if (info.header.has_content_size != 0U) {
                if (info.header.content_size > UINT64_MAX - summary->total_content_size) {
                    return KIRA_ZSTD_ERR_OVERFLOW;
                }
                summary->total_content_size += info.header.content_size;
            } else {
                summary->all_content_sizes_known = 0U;
            }
            if (info.header.window_size > summary->max_window_size) {
                summary->max_window_size = info.header.window_size;
            }
        } else {
            summary->skippable_frames++;
            if ((uint64_t)info.skippable.payload_size >
                UINT64_MAX - summary->total_skippable_payload_bytes) {
                return KIRA_ZSTD_ERR_OVERFLOW;
            }
            summary->total_skippable_payload_bytes += (uint64_t)info.skippable.payload_size;
        }

        if (frames_out != NULL && summary->total_frames < max_frames) {
            frames_out[summary->total_frames] = info;
        }

        summary->total_frames++;
        pos += info.frame_size;
    }

    summary->total_compressed_bytes = pos;
    return KIRA_ZSTD_OK;
}

int kira_zstd_scan_stream_bounded(const uint8_t *buf, size_t len,
                                  const kira_zstd_scan_limits_t *limits,
                                  kira_zstd_stream_summary_t *summary,
                                  kira_zstd_frame_info_t *frames_out,
                                  size_t max_frames) {
    size_t pos = 0U;
    uint64_t eff_max_window = KIRA_ZSTD_DEFAULT_MAX_WINDOW_SIZE;
    uint32_t eff_max_rle_ratio = KIRA_ZSTD_DEFAULT_MAX_RLE_RATIO;
    uint64_t eff_max_rle_bytes = 0ULL;
    uint64_t eff_max_content_size = 0ULL;
    uint64_t total_rle_expanded = 0ULL;
    uint64_t total_zstd_wire_bytes = 0ULL;

    if (summary == NULL || (buf == NULL && len > 0U) ||
        (frames_out == NULL && max_frames > 0U)) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    if (limits != NULL) {
        if (limits->max_window_size > 0ULL &&
            limits->max_window_size < KIRA_ZSTD_DEFAULT_MAX_WINDOW_SIZE) {
            eff_max_window = limits->max_window_size;
        }
        if (limits->max_rle_ratio > 0U) {
            eff_max_rle_ratio = limits->max_rle_ratio;
        }
        eff_max_rle_bytes    = limits->max_rle_bytes;
        eff_max_content_size = limits->max_content_size;
    }

    memset(summary, 0, sizeof(*summary));
    summary->all_content_sizes_known = 1U;

    while (pos < len) {
        kira_zstd_frame_info_t info;
        int rc = kira_zstd_scan_frame_internal(buf + pos, len - pos, 1,
                                               eff_max_window,
                                               eff_max_rle_ratio,
                                               eff_max_rle_bytes,
                                               (uint64_t)len,
                                               &total_rle_expanded,
                                               &info);
        if (rc != KIRA_ZSTD_OK) {
            return rc;
        }

        info.offset = pos;

        if (info.kind == KIRA_ZSTD_FRAME_STANDARD) {
            summary->zstd_frames++;
            summary->total_blocks += info.block_count;
            total_zstd_wire_bytes += (uint64_t)info.frame_size;
            if (info.header.content_checksum != 0U) {
                summary->checksummed_frames++;
            }
            if (info.header.dict_id_size > 0U) {
                summary->dict_frames++;
            }
            if (info.header.has_content_size != 0U) {
                if (info.header.content_size > UINT64_MAX - summary->total_content_size) {
                    return KIRA_ZSTD_ERR_OVERFLOW;
                }
                summary->total_content_size += info.header.content_size;
                if (eff_max_content_size > 0ULL &&
                    summary->total_content_size > eff_max_content_size) {
                    return KIRA_ZSTD_ERR_RLE_BOMB;
                }
            } else {
                summary->all_content_sizes_known = 0U;
            }
            if (info.header.window_size > summary->max_window_size) {
                summary->max_window_size = info.header.window_size;
            }
        } else {
            summary->skippable_frames++;
            if ((uint64_t)info.skippable.payload_size >
                UINT64_MAX - summary->total_skippable_payload_bytes) {
                return KIRA_ZSTD_ERR_OVERFLOW;
            }
            summary->total_skippable_payload_bytes += (uint64_t)info.skippable.payload_size;
        }

        if (frames_out != NULL && summary->total_frames < max_frames) {
            frames_out[summary->total_frames] = info;
        }

        summary->total_frames++;
        pos += info.frame_size;
    }

    /* Final RLE ratio check against non-skippable Zstd wire bytes (blocks skippable padding bypass) */
    if (kira_zstd_exceeds_ratio(total_rle_expanded, total_zstd_wire_bytes, eff_max_rle_ratio)) {
        return KIRA_ZSTD_ERR_RLE_BOMB;
    }

    summary->total_compressed_bytes = pos;
    return KIRA_ZSTD_OK;
}

int kira_zstd_build_header(const kira_zstd_build_opts_t *opts,
                           uint8_t *dst, size_t dst_cap, size_t *out_len) {
    uint8_t single_seg;
    uint8_t checksum;
    uint8_t has_fcs;
    uint8_t dict_id_flag = 0U;
    uint8_t dict_id_size = 0U;
    uint8_t fcs_flag = 0U;
    uint8_t fcs_size = 0U;
    uint8_t wd = 0U;
    uint8_t fhd;
    size_t needed;
    size_t pos = 0U;

    if (opts == NULL || dst == NULL || out_len == NULL) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    single_seg = (opts->single_segment != 0U) ? 1U : 0U;
    checksum   = (opts->content_checksum != 0U) ? 1U : 0U;
    has_fcs    = (single_seg != 0U || opts->has_content_size != 0U) ? 1U : 0U;

    /* Determine Dictionary_ID encoding */
    if (opts->dict_id_size == 0U) {
        if (opts->dict_id == 0U) {
            dict_id_flag = 0U;
            dict_id_size = 0U;
        } else if (opts->dict_id <= 0xFFU) {
            dict_id_flag = 1U;
            dict_id_size = 1U;
        } else if (opts->dict_id <= 0xFFFFU) {
            dict_id_flag = 2U;
            dict_id_size = 2U;
        } else {
            dict_id_flag = 3U;
            dict_id_size = 4U;
        }
    } else if (opts->dict_id_size == 1U) {
        if (opts->dict_id > 0xFFU) {
            return KIRA_ZSTD_ERR_ARGS;
        }
        dict_id_flag = 1U;
        dict_id_size = 1U;
    } else if (opts->dict_id_size == 2U) {
        if (opts->dict_id > 0xFFFFU) {
            return KIRA_ZSTD_ERR_ARGS;
        }
        dict_id_flag = 2U;
        dict_id_size = 2U;
    } else if (opts->dict_id_size == 4U) {
        dict_id_flag = 3U;
        dict_id_size = 4U;
    } else {
        return KIRA_ZSTD_ERR_ARGS;
    }

    /* Determine Frame_Content_Size encoding per RFC 8878 Section 3.1.1.1.4 */
    if (has_fcs == 0U) {
        fcs_flag = 0U;
        fcs_size = 0U;
    } else if (single_seg != 0U && opts->content_size <= 255ULL) {
        fcs_flag = 0U;
        fcs_size = 1U;
    } else if (opts->content_size >= KIRA_ZSTD_FCS_2BYTE_OFFSET &&
               opts->content_size <= 65535ULL + KIRA_ZSTD_FCS_2BYTE_OFFSET) {
        fcs_flag = 1U;
        fcs_size = 2U;
    } else if (opts->content_size <= 0xFFFFFFFFULL) {
        fcs_flag = 2U;
        fcs_size = 4U;
    } else {
        fcs_flag = 3U;
        fcs_size = 8U;
    }

    /* Determine Window_Descriptor byte when Single_Segment_Flag == 0 */
    if (single_seg == 0U) {
        if (opts->use_explicit_window_desc != 0U) {
            wd = opts->window_descriptor;
        } else {
            uint64_t ws = (opts->window_size > 0ULL) ? opts->window_size : KIRA_ZSTD_MAX_BLOCK_SIZE;
            wd = kira_zstd_encode_window_descriptor(ws);
        }
    }

    needed = 5U + (size_t)(single_seg == 0U ? 1U : 0U) + (size_t)dict_id_size + (size_t)fcs_size;
    if (dst_cap < needed) {
        return KIRA_ZSTD_ERR_DST_SMALL;
    }

    fhd = (uint8_t)((fcs_flag << 6) |
                    (single_seg << 5) |
                    (checksum << 2) |
                    dict_id_flag);

    kira_zstd_write_u32_le(dst + pos, KIRA_ZSTD_MAGIC);
    pos += 4U;
    dst[pos++] = fhd;

    if (single_seg == 0U) {
        dst[pos++] = wd;
    }

    if (dict_id_size == 1U) {
        dst[pos++] = (uint8_t)opts->dict_id;
    } else if (dict_id_size == 2U) {
        kira_zstd_write_u16_le(dst + pos, (uint16_t)opts->dict_id);
        pos += 2U;
    } else if (dict_id_size == 4U) {
        kira_zstd_write_u32_le(dst + pos, opts->dict_id);
        pos += 4U;
    }

    if (fcs_size == 1U) {
        dst[pos++] = (uint8_t)opts->content_size;
    } else if (fcs_size == 2U) {
        kira_zstd_write_u16_le(dst + pos, (uint16_t)(opts->content_size - KIRA_ZSTD_FCS_2BYTE_OFFSET));
        pos += 2U;
    } else if (fcs_size == 4U) {
        kira_zstd_write_u32_le(dst + pos, (uint32_t)opts->content_size);
        pos += 4U;
    } else if (fcs_size == 8U) {
        kira_zstd_write_u64_le(dst + pos, opts->content_size);
        pos += 8U;
    }

    *out_len = pos;
    return KIRA_ZSTD_OK;
}

int kira_zstd_build_raw_frame(const kira_zstd_build_opts_t *opts,
                              const uint8_t *payload, size_t payload_len,
                              uint8_t *dst, size_t dst_cap, size_t *out_len) {
    kira_zstd_build_opts_t eff_opts;
    size_t hdr_len = 0U;
    size_t pos;
    size_t remaining;
    size_t offset = 0U;
    int rc;

    if (opts == NULL || dst == NULL || out_len == NULL ||
        (payload == NULL && payload_len > 0U)) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    eff_opts = *opts;
    if ((eff_opts.single_segment != 0U || eff_opts.has_content_size != 0U) &&
        eff_opts.content_size == 0ULL && payload_len > 0U) {
        eff_opts.content_size = (uint64_t)payload_len;
    }

    rc = kira_zstd_build_header(&eff_opts, dst, dst_cap, &hdr_len);
    if (rc != KIRA_ZSTD_OK) {
        return rc;
    }

    pos       = hdr_len;
    remaining = payload_len;

    if (remaining == 0U) {
        uint32_t bh = 1U | ((uint32_t)KIRA_ZSTD_BLOCK_RAW << 1); /* last=1, raw, size=0 */
        if (dst_cap - pos < KIRA_ZSTD_BLOCK_HDR_SIZE) {
            return KIRA_ZSTD_ERR_DST_SMALL;
        }
        kira_zstd_write_u24_le(dst + pos, bh);
        pos += KIRA_ZSTD_BLOCK_HDR_SIZE;
    } else {
        while (remaining > 0U) {
            size_t chunk = (remaining > KIRA_ZSTD_MAX_BLOCK_SIZE)
                               ? KIRA_ZSTD_MAX_BLOCK_SIZE
                               : remaining;
            uint32_t last = (chunk == remaining) ? 1U : 0U;
            uint32_t bh   = last |
                            ((uint32_t)KIRA_ZSTD_BLOCK_RAW << 1) |
                            ((uint32_t)chunk << 3);

            if (dst_cap - pos < KIRA_ZSTD_BLOCK_HDR_SIZE + chunk) {
                return KIRA_ZSTD_ERR_DST_SMALL;
            }
            kira_zstd_write_u24_le(dst + pos, bh);
            pos += KIRA_ZSTD_BLOCK_HDR_SIZE;
            memcpy(dst + pos, payload + offset, chunk);
            pos += chunk;
            offset += chunk;
            remaining -= chunk;
        }
    }

    if (eff_opts.content_checksum != 0U) {
        if (dst_cap - pos < KIRA_ZSTD_CHECKSUM_SIZE) {
            return KIRA_ZSTD_ERR_DST_SMALL;
        }
        kira_zstd_write_u32_le(dst + pos, eff_opts.checksum_value);
        pos += KIRA_ZSTD_CHECKSUM_SIZE;
    }

    *out_len = pos;
    return KIRA_ZSTD_OK;
}

int kira_zstd_build_rle_frame(const kira_zstd_build_opts_t *opts,
                              uint8_t byte_val, size_t repeat_len,
                              uint8_t *dst, size_t dst_cap, size_t *out_len) {
    kira_zstd_build_opts_t eff_opts;
    size_t hdr_len = 0U;
    size_t pos;
    size_t remaining;
    int rc;

    if (opts == NULL || dst == NULL || out_len == NULL || repeat_len == 0U) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    eff_opts = *opts;
    if ((eff_opts.single_segment != 0U || eff_opts.has_content_size != 0U) &&
        eff_opts.content_size == 0ULL) {
        eff_opts.content_size = (uint64_t)repeat_len;
    }

    rc = kira_zstd_build_header(&eff_opts, dst, dst_cap, &hdr_len);
    if (rc != KIRA_ZSTD_OK) {
        return rc;
    }

    pos       = hdr_len;
    remaining = repeat_len;

    while (remaining > 0U) {
        size_t chunk  = (remaining > KIRA_ZSTD_MAX_BLOCK_SIZE)
                            ? KIRA_ZSTD_MAX_BLOCK_SIZE
                            : remaining;
        uint32_t last = (chunk == remaining) ? 1U : 0U;
        uint32_t bh   = last |
                        ((uint32_t)KIRA_ZSTD_BLOCK_RLE << 1) |
                        ((uint32_t)chunk << 3);

        if (dst_cap - pos < KIRA_ZSTD_BLOCK_HDR_SIZE + 1U) {
            return KIRA_ZSTD_ERR_DST_SMALL;
        }
        kira_zstd_write_u24_le(dst + pos, bh);
        pos += KIRA_ZSTD_BLOCK_HDR_SIZE;
        dst[pos++] = byte_val;
        remaining -= chunk;
    }

    if (eff_opts.content_checksum != 0U) {
        if (dst_cap - pos < KIRA_ZSTD_CHECKSUM_SIZE) {
            return KIRA_ZSTD_ERR_DST_SMALL;
        }
        kira_zstd_write_u32_le(dst + pos, eff_opts.checksum_value);
        pos += KIRA_ZSTD_CHECKSUM_SIZE;
    }

    *out_len = pos;
    return KIRA_ZSTD_OK;
}

int kira_zstd_build_skippable_frame(uint8_t variant,
                                    const uint8_t *payload, uint32_t payload_len,
                                    uint8_t *dst, size_t dst_cap, size_t *out_len) {
    uint32_t magic;
    size_t payload_sz;

    if (dst == NULL || out_len == NULL || variant > 0x0FU ||
        (payload == NULL && payload_len > 0U)) {
        return KIRA_ZSTD_ERR_ARGS;
    }

    payload_sz = (size_t)payload_len;
    if (payload_sz > SIZE_MAX - KIRA_ZSTD_SKIPPABLE_HDR_SZ ||
        dst_cap < KIRA_ZSTD_SKIPPABLE_HDR_SZ + payload_sz) {
        return KIRA_ZSTD_ERR_DST_SMALL;
    }

    magic = KIRA_ZSTD_SKIPPABLE_MAGIC_BASE | (uint32_t)variant;
    kira_zstd_write_u32_le(dst, magic);
    kira_zstd_write_u32_le(dst + 4, payload_len);
    if (payload_len > 0U) {
        memcpy(dst + KIRA_ZSTD_SKIPPABLE_HDR_SZ, payload, payload_sz);
    }

    *out_len = KIRA_ZSTD_SKIPPABLE_HDR_SZ + payload_sz;
    return KIRA_ZSTD_OK;
}

const char *kira_zstd_strerror(int err) {
    switch (err) {
        case KIRA_ZSTD_OK:               return "ok";
        case KIRA_ZSTD_ERR_ARGS:         return "invalid arguments";
        case KIRA_ZSTD_ERR_TRUNCATED:    return "truncated zstd frame or stream";
        case KIRA_ZSTD_ERR_BAD_MAGIC:    return "invalid zstd magic number";
        case KIRA_ZSTD_ERR_RESERVED:     return "reserved frame header bit set";
        case KIRA_ZSTD_ERR_CORRUPT_BLK:  return "corrupt or reserved zstd block header";
        case KIRA_ZSTD_ERR_OVERFLOW:     return "integer overflow in zstd size calculation";
        case KIRA_ZSTD_ERR_DST_SMALL:    return "destination buffer too small";
        case KIRA_ZSTD_ERR_WINDOW_LIMIT: return "zstd window size exceeds safety limit";
        case KIRA_ZSTD_ERR_BLOCK_LIMIT:  return "zstd block size exceeds min(window_size, 128 KiB)";
        case KIRA_ZSTD_ERR_RLE_BOMB:     return "zstd RLE expansion exceeds bomb protection limit";
        default:                         return "unknown zstd error";
    }
}
