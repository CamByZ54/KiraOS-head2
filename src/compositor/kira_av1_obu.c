#include "kira_av1_obu.h"

#include <string.h>

/* =========================================================================
 * Internal Helpers
 * ========================================================================= */

static unsigned int kira_av1_min_bits_for_u32(uint32_t value) {
    unsigned int bits = 1u;
    while (bits < 32u && (value >> bits) != 0u) {
        bits++;
    }
    return bits;
}

/* =========================================================================
 * Unsigned LEB128 Codec (AV1 Spec Section 4.10.5)
 * ========================================================================= */

size_t kira_av1_leb128_size(uint64_t value) {
    if (value > KIRA_AV1_LEB128_MAX_VALUE) {
        return 0u;
    }
    size_t count = 1u;
    while (value >= 0x80ULL) {
        value >>= 7u;
        count++;
    }
    return count;
}

kira_av1_status_t kira_av1_leb128_encode(uint64_t value,
                                         uint8_t *dst,
                                         size_t dst_cap,
                                         size_t *out_written) {
    if (dst == NULL || out_written == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (value > KIRA_AV1_LEB128_MAX_VALUE) {
        return KIRA_AV1_ERR_OVERFLOW;
    }

    size_t needed = kira_av1_leb128_size(value);
    if (needed == 0u || needed > KIRA_AV1_LEB128_MAX_BYTES) {
        return KIRA_AV1_ERR_OVERFLOW;
    }
    if (dst_cap < needed) {
        return KIRA_AV1_ERR_BUFFER_TOO_SMALL;
    }

    size_t idx = 0u;
    uint64_t v = value;
    do {
        uint8_t byte = (uint8_t)(v & 0x7FULL);
        v >>= 7u;
        if (v != 0ULL) {
            byte |= 0x80u;
        }
        dst[idx++] = byte;
    } while (v != 0ULL);

    *out_written = idx;
    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_leb128_decode(const uint8_t *src,
                                         size_t src_len,
                                         uint64_t *out_value,
                                         size_t *out_consumed) {
    if (src == NULL || out_value == NULL || out_consumed == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (src_len == 0u) {
        return KIRA_AV1_ERR_TRUNCATED;
    }

    uint64_t value = 0ULL;
    size_t max_bytes = src_len < KIRA_AV1_LEB128_MAX_BYTES ? src_len : KIRA_AV1_LEB128_MAX_BYTES;

    for (size_t i = 0u; i < max_bytes; i++) {
        uint8_t byte = src[i];
        uint64_t payload = (uint64_t)(byte & 0x7Fu);

        /* Detect bit-shift overflow beyond 32-bit AV1 spec ceiling */
        unsigned int shift = (unsigned int)(i * 7u);
        if (shift >= 32u) {
            if (payload != 0ULL) {
                return KIRA_AV1_ERR_OVERFLOW;
            }
        } else {
            uint64_t shifted = payload << shift;
            if ((shifted >> shift) != payload) {
                return KIRA_AV1_ERR_OVERFLOW;
            }
            value |= shifted;
            if (value > KIRA_AV1_LEB128_MAX_VALUE) {
                return KIRA_AV1_ERR_OVERFLOW;
            }
        }

        if ((byte & 0x80u) == 0u) {
            *out_value = value;
            *out_consumed = i + 1u;
            return KIRA_AV1_OK;
        }
    }

    /* If we inspected 8 bytes and the 8th byte still has the continuation bit set,
     * the LEB128 exceeds the 8-byte AV1 specification limit. */
    if (src_len >= KIRA_AV1_LEB128_MAX_BYTES) {
        return KIRA_AV1_ERR_OVERFLOW;
    }
    return KIRA_AV1_ERR_TRUNCATED;
}

/* =========================================================================
 * Bitstream Reader & Writer
 * ========================================================================= */

void kira_av1_br_init(kira_av1_bitreader_t *br, const uint8_t *data, size_t size_bytes) {
    if (br == NULL) {
        return;
    }
    br->data = data;
    br->size_bytes = size_bytes;
    br->bit_pos = 0u;
}

size_t kira_av1_br_bits_left(const kira_av1_bitreader_t *br) {
    if (br == NULL || br->data == NULL) {
        return 0u;
    }
    size_t total_bits = br->size_bytes * 8u;
    if (br->bit_pos >= total_bits) {
        return 0u;
    }
    return total_bits - br->bit_pos;
}

kira_av1_status_t kira_av1_br_read_bit(kira_av1_bitreader_t *br, uint8_t *out_bit) {
    if (br == NULL || out_bit == NULL || br->data == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (kira_av1_br_bits_left(br) < 1u) {
        return KIRA_AV1_ERR_TRUNCATED;
    }
    size_t byte_idx = br->bit_pos >> 3u;
    unsigned int bit_in_byte = 7u - (unsigned int)(br->bit_pos & 7u);
    *out_bit = (uint8_t)((br->data[byte_idx] >> bit_in_byte) & 1u);
    br->bit_pos++;
    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_br_read_bits(kira_av1_bitreader_t *br,
                                        unsigned int nbits,
                                        uint32_t *out_val) {
    if (br == NULL || out_val == NULL || br->data == NULL || nbits > 32u) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (nbits == 0u) {
        *out_val = 0u;
        return KIRA_AV1_OK;
    }
    if (kira_av1_br_bits_left(br) < (size_t)nbits) {
        return KIRA_AV1_ERR_TRUNCATED;
    }

    uint32_t acc = 0u;
    for (unsigned int i = 0u; i < nbits; i++) {
        uint8_t bit = 0u;
        kira_av1_status_t st = kira_av1_br_read_bit(br, &bit);
        if (st != KIRA_AV1_OK) {
            return st;
        }
        acc = (acc << 1u) | (uint32_t)bit;
    }
    *out_val = acc;
    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_br_read_uvlc(kira_av1_bitreader_t *br, uint32_t *out_val) {
    if (br == NULL || out_val == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }

    unsigned int leading_zeros = 0u;
    for (;;) {
        uint8_t done = 0u;
        kira_av1_status_t st = kira_av1_br_read_bit(br, &done);
        if (st != KIRA_AV1_OK) {
            return st;
        }
        if (done != 0u) {
            break;
        }
        leading_zeros++;
        if (leading_zeros > 32u) {
            return KIRA_AV1_ERR_OVERFLOW;
        }
    }

    if (leading_zeros >= 32u) {
        *out_val = 0xFFFFFFFFu;
        return KIRA_AV1_OK;
    }

    uint32_t val = 0u;
    kira_av1_status_t st = kira_av1_br_read_bits(br, leading_zeros, &val);
    if (st != KIRA_AV1_OK) {
        return st;
    }
    *out_val = val + ((1u << leading_zeros) - 1u);
    return KIRA_AV1_OK;
}

void kira_av1_bw_init(kira_av1_bitwriter_t *bw, uint8_t *data, size_t cap_bytes) {
    if (bw == NULL) {
        return;
    }
    bw->data = data;
    bw->cap_bytes = cap_bytes;
    bw->bit_pos = 0u;
    if (data != NULL && cap_bytes > 0u) {
        memset(data, 0, cap_bytes);
    }
}

size_t kira_av1_bw_bytes_written(const kira_av1_bitwriter_t *bw) {
    if (bw == NULL) {
        return 0u;
    }
    return (bw->bit_pos + 7u) >> 3u;
}

kira_av1_status_t kira_av1_bw_write_bit(kira_av1_bitwriter_t *bw, uint8_t bit) {
    if (bw == NULL || bw->data == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    size_t byte_idx = bw->bit_pos >> 3u;
    if (byte_idx >= bw->cap_bytes) {
        return KIRA_AV1_ERR_BUFFER_TOO_SMALL;
    }
    unsigned int bit_in_byte = 7u - (unsigned int)(bw->bit_pos & 7u);
    if ((bit & 1u) != 0u) {
        bw->data[byte_idx] |= (uint8_t)(1u << bit_in_byte);
    } else {
        bw->data[byte_idx] &= (uint8_t)~(1u << bit_in_byte);
    }
    bw->bit_pos++;
    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_bw_write_bits(kira_av1_bitwriter_t *bw,
                                         unsigned int nbits,
                                         uint32_t val) {
    if (bw == NULL || bw->data == NULL || nbits > 32u) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    for (unsigned int i = 0u; i < nbits; i++) {
        unsigned int shift = nbits - 1u - i;
        uint8_t bit = (uint8_t)((val >> shift) & 1u);
        kira_av1_status_t st = kira_av1_bw_write_bit(bw, bit);
        if (st != KIRA_AV1_OK) {
            return st;
        }
    }
    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_bw_write_trailing_bits(kira_av1_bitwriter_t *bw) {
    if (bw == NULL || bw->data == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    /* AV1 Spec Section 5.3.4: trailing_one_bit = 1, then zero pad to byte boundary */
    kira_av1_status_t st = kira_av1_bw_write_bit(bw, 1u);
    if (st != KIRA_AV1_OK) {
        return st;
    }
    while ((bw->bit_pos & 7u) != 0u) {
        st = kira_av1_bw_write_bit(bw, 0u);
        if (st != KIRA_AV1_OK) {
            return st;
        }
    }
    return KIRA_AV1_OK;
}

/* =========================================================================
 * OBU Header Parser, Unit Walker & Builder (AV1 Spec Section 5.3)
 * ========================================================================= */

kira_av1_status_t kira_av1_obu_parse_header(const uint8_t *buf,
                                            size_t len,
                                            kira_av1_obu_header_t *out_hdr) {
    if (buf == NULL || out_hdr == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (len < 1u) {
        return KIRA_AV1_ERR_TRUNCATED;
    }

    memset(out_hdr, 0, sizeof(*out_hdr));

    uint8_t b0 = buf[0];
    out_hdr->obu_forbidden_bit  = (uint8_t)((b0 >> 7u) & 1u);
    out_hdr->obu_type           = (kira_av1_obu_type_t)((b0 >> 3u) & 0x0Fu);
    out_hdr->obu_extension_flag = ((b0 >> 2u) & 1u) != 0u;
    out_hdr->obu_has_size_field = ((b0 >> 1u) & 1u) != 0u;
    out_hdr->obu_reserved_1bit  = (uint8_t)(b0 & 1u);

    if (out_hdr->obu_forbidden_bit != 0u) {
        return KIRA_AV1_ERR_FORBIDDEN_BIT;
    }

    size_t pos = 1u;

    if (out_hdr->obu_extension_flag) {
        if (len < 2u) {
            return KIRA_AV1_ERR_TRUNCATED;
        }
        uint8_t ext = buf[pos++];
        out_hdr->temporal_id              = (uint8_t)((ext >> 5u) & 0x07u);
        out_hdr->spatial_id               = (uint8_t)((ext >> 3u) & 0x03u);
        out_hdr->extension_reserved_3bits = (uint8_t)(ext & 0x07u);
    }

    if (out_hdr->obu_has_size_field) {
        uint64_t obu_size = 0ULL;
        size_t consumed = 0u;
        kira_av1_status_t st = kira_av1_leb128_decode(buf + pos, len - pos, &obu_size, &consumed);
        if (st != KIRA_AV1_OK) {
            return st;
        }
        pos += consumed;
        out_hdr->header_size  = pos;
        out_hdr->payload_size = obu_size;
    } else {
        out_hdr->header_size  = pos;
        out_hdr->payload_size = (uint64_t)(len - pos);
    }

    if (out_hdr->payload_size > (uint64_t)(len - out_hdr->header_size)) {
        return KIRA_AV1_ERR_TRUNCATED;
    }

    out_hdr->total_size = out_hdr->header_size + (size_t)out_hdr->payload_size;
    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_obu_parse_unit(const uint8_t *buf,
                                          size_t len,
                                          kira_av1_obu_unit_t *out_unit) {
    if (buf == NULL || out_unit == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    memset(out_unit, 0, sizeof(*out_unit));

    kira_av1_status_t st = kira_av1_obu_parse_header(buf, len, &out_unit->header);
    if (st != KIRA_AV1_OK) {
        return st;
    }

    out_unit->payload     = buf + out_unit->header.header_size;
    out_unit->payload_len = (size_t)out_unit->header.payload_size;
    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_obu_build(const kira_av1_obu_header_t *hdr,
                                     const uint8_t *payload,
                                     size_t payload_len,
                                     uint8_t *dst,
                                     size_t dst_cap,
                                     size_t *out_written) {
    if (hdr == NULL || dst == NULL || out_written == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (payload_len > 0u && payload == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (hdr->obu_forbidden_bit != 0u) {
        return KIRA_AV1_ERR_FORBIDDEN_BIT;
    }
    if ((uint64_t)payload_len > KIRA_AV1_LEB128_MAX_VALUE) {
        return KIRA_AV1_ERR_OVERFLOW;
    }

    size_t pos = 0u;
    size_t min_hdr = 1u + (hdr->obu_extension_flag ? 1u : 0u);
    size_t leb_len = hdr->obu_has_size_field ? kira_av1_leb128_size((uint64_t)payload_len) : 0u;
    if (hdr->obu_has_size_field && leb_len == 0u) {
        return KIRA_AV1_ERR_OVERFLOW;
    }
    if (dst_cap < min_hdr + leb_len + payload_len) {
        return KIRA_AV1_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t b0 = (uint8_t)((((uint8_t)hdr->obu_type & 0x0Fu) << 3u) |
                           (hdr->obu_extension_flag ? 0x04u : 0x00u) |
                           (hdr->obu_has_size_field ? 0x02u : 0x00u) |
                           (hdr->obu_reserved_1bit & 0x01u));
    dst[pos++] = b0;

    if (hdr->obu_extension_flag) {
        uint8_t ext = (uint8_t)(((hdr->temporal_id & 0x07u) << 5u) |
                                ((hdr->spatial_id & 0x03u) << 3u) |
                                (hdr->extension_reserved_3bits & 0x07u));
        dst[pos++] = ext;
    }

    if (hdr->obu_has_size_field) {
        size_t written = 0u;
        kira_av1_status_t st = kira_av1_leb128_encode((uint64_t)payload_len,
                                                      dst + pos,
                                                      dst_cap - pos,
                                                      &written);
        if (st != KIRA_AV1_OK) {
            return st;
        }
        pos += written;
    }

    if (payload_len > 0u) {
        memcpy(dst + pos, payload, payload_len);
        pos += payload_len;
    }

    *out_written = pos;
    return KIRA_AV1_OK;
}

/* =========================================================================
 * Sequence Header OBU Parser & Synthetic Builder (AV1 Spec Section 5.5)
 * ========================================================================= */

kira_av1_status_t kira_av1_seq_header_init_defaults(kira_av1_seq_header_t *seq,
                                                    uint32_t width,
                                                    uint32_t height,
                                                    uint8_t bit_depth,
                                                    kira_av1_profile_t profile) {
    if (seq == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (width == 0u || width > KIRA_AV1_MAX_FRAME_DIM ||
        height == 0u || height > KIRA_AV1_MAX_FRAME_DIM) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if ((int)profile < KIRA_AV1_PROFILE_MAIN || (int)profile > KIRA_AV1_PROFILE_PROFESSIONAL) {
        return KIRA_AV1_ERR_INVALID_PROFILE;
    }
    if (bit_depth != 8u && bit_depth != 10u && bit_depth != 12u) {
        return KIRA_AV1_ERR_INVALID_BIT_DEPTH;
    }
    if (bit_depth == 12u && profile != KIRA_AV1_PROFILE_PROFESSIONAL) {
        return KIRA_AV1_ERR_INVALID_BIT_DEPTH;
    }

    memset(seq, 0, sizeof(*seq));

    seq->seq_profile = profile;
    seq->still_picture = false;
    seq->reduced_still_picture_header = false;
    seq->operating_points_cnt_minus_1 = 0u;
    seq->seq_level_idx[0] = (width >= 3840u || height >= 2160u) ? 12u : 8u; /* 5.0 or 4.0 */
    seq->seq_tier[0] = 0u;

    unsigned int w_bits = kira_av1_min_bits_for_u32(width - 1u);
    unsigned int h_bits = kira_av1_min_bits_for_u32(height - 1u);
    seq->frame_width_bits_minus_1  = (uint8_t)(w_bits - 1u);
    seq->frame_height_bits_minus_1 = (uint8_t)(h_bits - 1u);
    seq->max_frame_width           = width;
    seq->max_frame_height          = height;

    seq->use_128x128_superblock    = true;
    seq->enable_filter_intra       = true;
    seq->enable_intra_edge_filter  = true;
    seq->enable_interintra_compound = true;
    seq->enable_masked_compound    = true;
    seq->enable_warped_motion      = true;
    seq->enable_dual_filter        = true;
    seq->enable_order_hint         = true;
    seq->enable_jnt_comp           = true;
    seq->enable_ref_frame_mvs      = true;
    seq->seq_force_screen_content_tools = 2u; /* SELECT_SCREEN_CONTENT_TOOLS */
    seq->seq_force_integer_mv      = 2u;      /* SELECT_INTEGER_MV */
    seq->order_hint_bits           = 7u;
    seq->enable_superres           = false;
    seq->enable_cdef               = true;
    seq->enable_restoration        = true;

    seq->bit_depth                 = bit_depth;
    seq->mono_chrome               = false;
    seq->num_planes                = 3u;
    seq->color_description_present_flag = true;
    if (bit_depth >= 10u) {
        seq->color_primaries          = KIRA_AV1_CP_BT_2020;
        seq->transfer_characteristics = KIRA_AV1_TC_SMPTE_2084;
        seq->matrix_coefficients      = KIRA_AV1_MC_BT_2020_NCL;
    } else {
        seq->color_primaries          = KIRA_AV1_CP_BT_709;
        seq->transfer_characteristics = KIRA_AV1_TC_BT_709;
        seq->matrix_coefficients      = KIRA_AV1_MC_BT_709;
    }
    seq->color_range = false;

    if (profile == KIRA_AV1_PROFILE_MAIN) {
        seq->subsampling_x = 1u;
        seq->subsampling_y = 1u;
    } else if (profile == KIRA_AV1_PROFILE_HIGH) {
        seq->subsampling_x = 0u;
        seq->subsampling_y = 0u;
    } else {
        /* Profile 2 (Professional): 4:2:2 for 8/10-bit; 4:2:0/4:2:2/4:4:4 for 12-bit */
        seq->subsampling_x = 1u;
        seq->subsampling_y = 0u;
    }
    seq->chroma_sample_position = 0u;
    seq->separate_uv_delta_q = false;
    seq->film_grain_params_present = false;

    return KIRA_AV1_OK;
}

#define KIRA_AV1_READ_BIT(br, dst_u8) \
    do { \
        kira_av1_status_t _st = kira_av1_br_read_bit((br), (dst_u8)); \
        if (_st != KIRA_AV1_OK) return _st; \
    } while (0)

#define KIRA_AV1_READ_BITS(br, n, dst_u32) \
    do { \
        kira_av1_status_t _st = kira_av1_br_read_bits((br), (n), (dst_u32)); \
        if (_st != KIRA_AV1_OK) return _st; \
    } while (0)

#define KIRA_AV1_WRITE_BIT(bw, val) \
    do { \
        kira_av1_status_t _st = kira_av1_bw_write_bit((bw), (uint8_t)((val) ? 1u : 0u)); \
        if (_st != KIRA_AV1_OK) return _st; \
    } while (0)

#define KIRA_AV1_WRITE_BITS(bw, n, val) \
    do { \
        kira_av1_status_t _st = kira_av1_bw_write_bits((bw), (n), (uint32_t)(val)); \
        if (_st != KIRA_AV1_OK) return _st; \
    } while (0)

kira_av1_status_t kira_av1_seq_header_parse(const uint8_t *payload,
                                            size_t payload_len,
                                            kira_av1_seq_header_t *out_seq) {
    if (payload == NULL || out_seq == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (payload_len == 0u) {
        return KIRA_AV1_ERR_TRUNCATED;
    }

    memset(out_seq, 0, sizeof(*out_seq));

    kira_av1_bitreader_t br;
    kira_av1_br_init(&br, payload, payload_len);

    uint32_t tmp = 0u;
    uint8_t bit = 0u;

    /* seq_profile (3 bits) */
    KIRA_AV1_READ_BITS(&br, 3u, &tmp);
    if (tmp > (uint32_t)KIRA_AV1_PROFILE_PROFESSIONAL) {
        return KIRA_AV1_ERR_INVALID_PROFILE;
    }
    out_seq->seq_profile = (kira_av1_profile_t)tmp;

    /* still_picture (1 bit), reduced_still_picture_header (1 bit) */
    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->still_picture = (bit != 0u);
    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->reduced_still_picture_header = (bit != 0u);

    if (out_seq->reduced_still_picture_header && !out_seq->still_picture) {
        return KIRA_AV1_ERR_INVALID_HEADER;
    }

    if (out_seq->reduced_still_picture_header) {
        out_seq->timing_info_present_flag = false;
        out_seq->decoder_model_info_present_flag = false;
        out_seq->initial_display_delay_present_flag = false;
        out_seq->operating_points_cnt_minus_1 = 0u;
        out_seq->operating_point_idc[0] = 0u;
        KIRA_AV1_READ_BITS(&br, 5u, &tmp);
        out_seq->seq_level_idx[0] = (uint8_t)tmp;
        out_seq->seq_tier[0] = 0u;
    } else {
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->timing_info_present_flag = (bit != 0u);

        if (out_seq->timing_info_present_flag) {
            KIRA_AV1_READ_BITS(&br, 32u, &out_seq->num_units_in_display_tick);
            KIRA_AV1_READ_BITS(&br, 32u, &out_seq->time_scale);
            KIRA_AV1_READ_BIT(&br, &bit);
            out_seq->equal_picture_interval = (bit != 0u);
            if (out_seq->equal_picture_interval) {
                kira_av1_status_t st = kira_av1_br_read_uvlc(&br, &out_seq->num_ticks_per_picture_minus_1);
                if (st != KIRA_AV1_OK) {
                    return st;
                }
            }

            KIRA_AV1_READ_BIT(&br, &bit);
            out_seq->decoder_model_info_present_flag = (bit != 0u);
            if (out_seq->decoder_model_info_present_flag) {
                KIRA_AV1_READ_BITS(&br, 5u, &tmp);
                out_seq->buffer_delay_length_minus_1 = (uint8_t)tmp;
                KIRA_AV1_READ_BITS(&br, 32u, &out_seq->num_units_in_decoding_tick);
                KIRA_AV1_READ_BITS(&br, 5u, &tmp);
                out_seq->buffer_removal_time_length_minus_1 = (uint8_t)tmp;
                KIRA_AV1_READ_BITS(&br, 5u, &tmp);
                out_seq->frame_presentation_time_length_minus_1 = (uint8_t)tmp;
            }
        }

        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->initial_display_delay_present_flag = (bit != 0u);

        KIRA_AV1_READ_BITS(&br, 5u, &tmp);
        out_seq->operating_points_cnt_minus_1 = (uint8_t)tmp;

        for (unsigned int i = 0u; i <= out_seq->operating_points_cnt_minus_1; i++) {
            KIRA_AV1_READ_BITS(&br, 12u, &tmp);
            out_seq->operating_point_idc[i] = (uint16_t)tmp;
            KIRA_AV1_READ_BITS(&br, 5u, &tmp);
            out_seq->seq_level_idx[i] = (uint8_t)tmp;

            if (out_seq->seq_level_idx[i] > 7u) {
                KIRA_AV1_READ_BIT(&br, &bit);
                out_seq->seq_tier[i] = bit;
            } else {
                out_seq->seq_tier[i] = 0u;
            }

            if (out_seq->decoder_model_info_present_flag) {
                KIRA_AV1_READ_BIT(&br, &bit);
                if (bit != 0u) {
                    unsigned int n = (unsigned int)out_seq->buffer_delay_length_minus_1 + 1u;
                    KIRA_AV1_READ_BITS(&br, n, &tmp); /* decoder_buffer_delay */
                    KIRA_AV1_READ_BITS(&br, n, &tmp); /* encoder_buffer_delay */
                    KIRA_AV1_READ_BIT(&br, &bit);     /* low_delay_mode_flag */
                }
            }

            if (out_seq->initial_display_delay_present_flag) {
                KIRA_AV1_READ_BIT(&br, &bit);
                if (bit != 0u) {
                    KIRA_AV1_READ_BITS(&br, 4u, &tmp); /* initial_display_delay_minus_1 */
                }
            }
        }
    }

    /* Frame dimensions */
    KIRA_AV1_READ_BITS(&br, 4u, &tmp);
    out_seq->frame_width_bits_minus_1 = (uint8_t)tmp;
    KIRA_AV1_READ_BITS(&br, 4u, &tmp);
    out_seq->frame_height_bits_minus_1 = (uint8_t)tmp;

    KIRA_AV1_READ_BITS(&br, (unsigned int)out_seq->frame_width_bits_minus_1 + 1u, &tmp);
    out_seq->max_frame_width = tmp + 1u;
    KIRA_AV1_READ_BITS(&br, (unsigned int)out_seq->frame_height_bits_minus_1 + 1u, &tmp);
    out_seq->max_frame_height = tmp + 1u;

    /* Frame ID numbers */
    if (out_seq->reduced_still_picture_header) {
        out_seq->frame_id_numbers_present_flag = false;
    } else {
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->frame_id_numbers_present_flag = (bit != 0u);
    }

    if (out_seq->frame_id_numbers_present_flag) {
        KIRA_AV1_READ_BITS(&br, 4u, &tmp);
        out_seq->delta_frame_id_length_minus_2 = (uint8_t)tmp;
        KIRA_AV1_READ_BITS(&br, 3u, &tmp);
        out_seq->additional_frame_id_length_minus_1 = (uint8_t)tmp;
    }

    /* Coding tools */
    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->use_128x128_superblock = (bit != 0u);
    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->enable_filter_intra = (bit != 0u);
    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->enable_intra_edge_filter = (bit != 0u);

    if (out_seq->reduced_still_picture_header) {
        out_seq->enable_interintra_compound = false;
        out_seq->enable_masked_compound = false;
        out_seq->enable_warped_motion = false;
        out_seq->enable_dual_filter = false;
        out_seq->enable_order_hint = false;
        out_seq->enable_jnt_comp = false;
        out_seq->enable_ref_frame_mvs = false;
        out_seq->seq_force_screen_content_tools = 2u;
        out_seq->seq_force_integer_mv = 2u;
        out_seq->order_hint_bits = 0u;
    } else {
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->enable_interintra_compound = (bit != 0u);
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->enable_masked_compound = (bit != 0u);
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->enable_warped_motion = (bit != 0u);
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->enable_dual_filter = (bit != 0u);
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->enable_order_hint = (bit != 0u);

        if (out_seq->enable_order_hint) {
            KIRA_AV1_READ_BIT(&br, &bit);
            out_seq->enable_jnt_comp = (bit != 0u);
            KIRA_AV1_READ_BIT(&br, &bit);
            out_seq->enable_ref_frame_mvs = (bit != 0u);
        }

        KIRA_AV1_READ_BIT(&br, &bit);
        if (bit != 0u) {
            out_seq->seq_force_screen_content_tools = 2u;
        } else {
            KIRA_AV1_READ_BIT(&br, &bit);
            out_seq->seq_force_screen_content_tools = bit;
        }

        if (out_seq->seq_force_screen_content_tools > 0u) {
            KIRA_AV1_READ_BIT(&br, &bit);
            if (bit != 0u) {
                out_seq->seq_force_integer_mv = 2u;
            } else {
                KIRA_AV1_READ_BIT(&br, &bit);
                out_seq->seq_force_integer_mv = bit;
            }
        } else {
            out_seq->seq_force_integer_mv = 2u;
        }

        if (out_seq->enable_order_hint) {
            KIRA_AV1_READ_BITS(&br, 3u, &tmp);
            out_seq->order_hint_bits = (uint8_t)(tmp + 1u);
        } else {
            out_seq->order_hint_bits = 0u;
        }
    }

    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->enable_superres = (bit != 0u);
    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->enable_cdef = (bit != 0u);
    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->enable_restoration = (bit != 0u);

    /* color_config() — AV1 Spec Section 5.5.2 */
    KIRA_AV1_READ_BIT(&br, &bit);
    bool high_bitdepth = (bit != 0u);

    if (out_seq->seq_profile == KIRA_AV1_PROFILE_PROFESSIONAL && high_bitdepth) {
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->bit_depth = (bit != 0u) ? 12u : 10u;
    } else {
        out_seq->bit_depth = high_bitdepth ? 10u : 8u;
    }

    if (out_seq->seq_profile == KIRA_AV1_PROFILE_HIGH) {
        out_seq->mono_chrome = false;
    } else {
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->mono_chrome = (bit != 0u);
    }
    out_seq->num_planes = out_seq->mono_chrome ? 1u : 3u;

    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->color_description_present_flag = (bit != 0u);
    if (out_seq->color_description_present_flag) {
        KIRA_AV1_READ_BITS(&br, 8u, &tmp);
        out_seq->color_primaries = (uint8_t)tmp;
        KIRA_AV1_READ_BITS(&br, 8u, &tmp);
        out_seq->transfer_characteristics = (uint8_t)tmp;
        KIRA_AV1_READ_BITS(&br, 8u, &tmp);
        out_seq->matrix_coefficients = (uint8_t)tmp;
    } else {
        out_seq->color_primaries = KIRA_AV1_CP_UNSPECIFIED;
        out_seq->transfer_characteristics = KIRA_AV1_TC_UNSPECIFIED;
        out_seq->matrix_coefficients = KIRA_AV1_MC_UNSPECIFIED;
    }

    if (out_seq->mono_chrome) {
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->color_range = (bit != 0u);
        out_seq->subsampling_x = 1u;
        out_seq->subsampling_y = 1u;
        out_seq->chroma_sample_position = 0u;
        out_seq->separate_uv_delta_q = false;
    } else if (out_seq->color_primaries == KIRA_AV1_CP_BT_709 &&
               out_seq->transfer_characteristics == KIRA_AV1_TC_SRGB &&
               out_seq->matrix_coefficients == KIRA_AV1_MC_IDENTITY) {
        out_seq->color_range = true;
        out_seq->subsampling_x = 0u;
        out_seq->subsampling_y = 0u;
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->separate_uv_delta_q = (bit != 0u);
    } else {
        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->color_range = (bit != 0u);

        if (out_seq->seq_profile == KIRA_AV1_PROFILE_MAIN) {
            out_seq->subsampling_x = 1u;
            out_seq->subsampling_y = 1u;
        } else if (out_seq->seq_profile == KIRA_AV1_PROFILE_HIGH) {
            out_seq->subsampling_x = 0u;
            out_seq->subsampling_y = 0u;
        } else {
            if (out_seq->bit_depth == 12u) {
                KIRA_AV1_READ_BIT(&br, &bit);
                out_seq->subsampling_x = bit;
                if (out_seq->subsampling_x != 0u) {
                    KIRA_AV1_READ_BIT(&br, &bit);
                    out_seq->subsampling_y = bit;
                } else {
                    out_seq->subsampling_y = 0u;
                }
            } else {
                out_seq->subsampling_x = 1u;
                out_seq->subsampling_y = 0u;
            }
        }

        if (out_seq->subsampling_x != 0u && out_seq->subsampling_y != 0u) {
            KIRA_AV1_READ_BITS(&br, 2u, &tmp);
            out_seq->chroma_sample_position = (uint8_t)tmp;
        } else {
            out_seq->chroma_sample_position = 0u;
        }

        KIRA_AV1_READ_BIT(&br, &bit);
        out_seq->separate_uv_delta_q = (bit != 0u);
    }

    /* film_grain_params_present (1 bit) */
    KIRA_AV1_READ_BIT(&br, &bit);
    out_seq->film_grain_params_present = (bit != 0u);

    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_seq_header_parse_obu(const uint8_t *obu_buf,
                                                size_t obu_len,
                                                kira_av1_obu_header_t *out_hdr,
                                                kira_av1_seq_header_t *out_seq) {
    if (obu_buf == NULL || out_seq == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }

    kira_av1_obu_unit_t unit;
    kira_av1_status_t st = kira_av1_obu_parse_unit(obu_buf, obu_len, &unit);
    if (st != KIRA_AV1_OK) {
        return st;
    }
    if (unit.header.obu_type != KIRA_AV1_OBU_SEQUENCE_HEADER) {
        return KIRA_AV1_ERR_NOT_SEQ_HEADER;
    }
    if (out_hdr != NULL) {
        *out_hdr = unit.header;
    }

    return kira_av1_seq_header_parse(unit.payload, unit.payload_len, out_seq);
}

kira_av1_status_t kira_av1_seq_header_build_payload(const kira_av1_seq_header_t *seq,
                                                    uint8_t *dst,
                                                    size_t dst_cap,
                                                    size_t *out_written) {
    if (seq == NULL || dst == NULL || out_written == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if ((int)seq->seq_profile < KIRA_AV1_PROFILE_MAIN ||
        (int)seq->seq_profile > KIRA_AV1_PROFILE_PROFESSIONAL) {
        return KIRA_AV1_ERR_INVALID_PROFILE;
    }
    if (seq->reduced_still_picture_header && !seq->still_picture) {
        return KIRA_AV1_ERR_INVALID_HEADER;
    }
    if (seq->max_frame_width == 0u || seq->max_frame_width > KIRA_AV1_MAX_FRAME_DIM ||
        seq->max_frame_height == 0u || seq->max_frame_height > KIRA_AV1_MAX_FRAME_DIM) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }
    if (seq->bit_depth != 8u && seq->bit_depth != 10u && seq->bit_depth != 12u) {
        return KIRA_AV1_ERR_INVALID_BIT_DEPTH;
    }
    if (seq->bit_depth == 12u && seq->seq_profile != KIRA_AV1_PROFILE_PROFESSIONAL) {
        return KIRA_AV1_ERR_INVALID_BIT_DEPTH;
    }
    if (seq->operating_points_cnt_minus_1 >= KIRA_AV1_MAX_OPERATING_POINTS) {
        return KIRA_AV1_ERR_INVALID_HEADER;
    }

    /* Validate frame_width_bits_minus_1 / frame_height_bits_minus_1 can hold max dims */
    unsigned int req_w_bits = kira_av1_min_bits_for_u32(seq->max_frame_width - 1u);
    unsigned int req_h_bits = kira_av1_min_bits_for_u32(seq->max_frame_height - 1u);
    unsigned int w_bits = (unsigned int)seq->frame_width_bits_minus_1 + 1u;
    unsigned int h_bits = (unsigned int)seq->frame_height_bits_minus_1 + 1u;
    if (w_bits < req_w_bits) {
        w_bits = req_w_bits;
    }
    if (h_bits < req_h_bits) {
        h_bits = req_h_bits;
    }
    if (w_bits > 16u || h_bits > 16u) {
        return KIRA_AV1_ERR_INVALID_HEADER;
    }

    kira_av1_bitwriter_t bw;
    kira_av1_bw_init(&bw, dst, dst_cap);

    /* seq_profile (3), still_picture (1), reduced_still_picture_header (1) */
    KIRA_AV1_WRITE_BITS(&bw, 3u, (uint32_t)seq->seq_profile);
    KIRA_AV1_WRITE_BIT(&bw, seq->still_picture);
    KIRA_AV1_WRITE_BIT(&bw, seq->reduced_still_picture_header);

    if (seq->reduced_still_picture_header) {
        KIRA_AV1_WRITE_BITS(&bw, 5u, seq->seq_level_idx[0] & 0x1Fu);
    } else {
        /* Emit clean non-timing, non-decoder-model operating points */
        KIRA_AV1_WRITE_BIT(&bw, 0u); /* timing_info_present_flag */
        KIRA_AV1_WRITE_BIT(&bw, 0u); /* initial_display_delay_present_flag */
        KIRA_AV1_WRITE_BITS(&bw, 5u, seq->operating_points_cnt_minus_1 & 0x1Fu);

        for (unsigned int i = 0u; i <= seq->operating_points_cnt_minus_1; i++) {
            KIRA_AV1_WRITE_BITS(&bw, 12u, seq->operating_point_idc[i] & 0x0FFFu);
            uint8_t lvl = seq->seq_level_idx[i] & 0x1Fu;
            KIRA_AV1_WRITE_BITS(&bw, 5u, lvl);
            if (lvl > 7u) {
                KIRA_AV1_WRITE_BIT(&bw, seq->seq_tier[i] & 1u);
            }
        }
    }

    /* Frame dimensions */
    KIRA_AV1_WRITE_BITS(&bw, 4u, w_bits - 1u);
    KIRA_AV1_WRITE_BITS(&bw, 4u, h_bits - 1u);
    KIRA_AV1_WRITE_BITS(&bw, w_bits, seq->max_frame_width - 1u);
    KIRA_AV1_WRITE_BITS(&bw, h_bits, seq->max_frame_height - 1u);

    /* Frame ID numbers */
    if (!seq->reduced_still_picture_header) {
        KIRA_AV1_WRITE_BIT(&bw, seq->frame_id_numbers_present_flag);
        if (seq->frame_id_numbers_present_flag) {
            KIRA_AV1_WRITE_BITS(&bw, 4u, seq->delta_frame_id_length_minus_2 & 0x0Fu);
            KIRA_AV1_WRITE_BITS(&bw, 3u, seq->additional_frame_id_length_minus_1 & 0x07u);
        }
    }

    /* Coding tools */
    KIRA_AV1_WRITE_BIT(&bw, seq->use_128x128_superblock);
    KIRA_AV1_WRITE_BIT(&bw, seq->enable_filter_intra);
    KIRA_AV1_WRITE_BIT(&bw, seq->enable_intra_edge_filter);

    if (!seq->reduced_still_picture_header) {
        KIRA_AV1_WRITE_BIT(&bw, seq->enable_interintra_compound);
        KIRA_AV1_WRITE_BIT(&bw, seq->enable_masked_compound);
        KIRA_AV1_WRITE_BIT(&bw, seq->enable_warped_motion);
        KIRA_AV1_WRITE_BIT(&bw, seq->enable_dual_filter);
        KIRA_AV1_WRITE_BIT(&bw, seq->enable_order_hint);

        if (seq->enable_order_hint) {
            KIRA_AV1_WRITE_BIT(&bw, seq->enable_jnt_comp);
            KIRA_AV1_WRITE_BIT(&bw, seq->enable_ref_frame_mvs);
        }

        if (seq->seq_force_screen_content_tools >= 2u) {
            KIRA_AV1_WRITE_BIT(&bw, 1u); /* seq_choose_screen_content_tools */
        } else {
            KIRA_AV1_WRITE_BIT(&bw, 0u);
            KIRA_AV1_WRITE_BIT(&bw, seq->seq_force_screen_content_tools & 1u);
        }

        if (seq->seq_force_screen_content_tools > 0u) {
            if (seq->seq_force_integer_mv >= 2u) {
                KIRA_AV1_WRITE_BIT(&bw, 1u); /* seq_choose_integer_mv */
            } else {
                KIRA_AV1_WRITE_BIT(&bw, 0u);
                KIRA_AV1_WRITE_BIT(&bw, seq->seq_force_integer_mv & 1u);
            }
        }

        if (seq->enable_order_hint) {
            uint8_t oh_bits = seq->order_hint_bits;
            if (oh_bits < 1u || oh_bits > 8u) {
                oh_bits = 7u;
            }
            KIRA_AV1_WRITE_BITS(&bw, 3u, (uint32_t)(oh_bits - 1u));
        }
    }

    KIRA_AV1_WRITE_BIT(&bw, seq->enable_superres);
    KIRA_AV1_WRITE_BIT(&bw, seq->enable_cdef);
    KIRA_AV1_WRITE_BIT(&bw, seq->enable_restoration);

    /* color_config() */
    bool high_bitdepth = (seq->bit_depth >= 10u);
    KIRA_AV1_WRITE_BIT(&bw, high_bitdepth);
    if (seq->seq_profile == KIRA_AV1_PROFILE_PROFESSIONAL && high_bitdepth) {
        KIRA_AV1_WRITE_BIT(&bw, seq->bit_depth == 12u);
    }

    bool mono = (seq->seq_profile == KIRA_AV1_PROFILE_HIGH) ? false : seq->mono_chrome;
    if (seq->seq_profile != KIRA_AV1_PROFILE_HIGH) {
        KIRA_AV1_WRITE_BIT(&bw, mono);
    }

    KIRA_AV1_WRITE_BIT(&bw, seq->color_description_present_flag);
    uint8_t cp = seq->color_description_present_flag ? seq->color_primaries : KIRA_AV1_CP_UNSPECIFIED;
    uint8_t tc = seq->color_description_present_flag ? seq->transfer_characteristics : KIRA_AV1_TC_UNSPECIFIED;
    uint8_t mc = seq->color_description_present_flag ? seq->matrix_coefficients : KIRA_AV1_MC_UNSPECIFIED;

    if (seq->color_description_present_flag) {
        KIRA_AV1_WRITE_BITS(&bw, 8u, cp);
        KIRA_AV1_WRITE_BITS(&bw, 8u, tc);
        KIRA_AV1_WRITE_BITS(&bw, 8u, mc);
    }

    if (mono) {
        KIRA_AV1_WRITE_BIT(&bw, seq->color_range);
    } else if (cp == KIRA_AV1_CP_BT_709 &&
               tc == KIRA_AV1_TC_SRGB &&
               mc == KIRA_AV1_MC_IDENTITY) {
        KIRA_AV1_WRITE_BIT(&bw, seq->separate_uv_delta_q);
    } else {
        KIRA_AV1_WRITE_BIT(&bw, seq->color_range);

        uint8_t sx = 1u;
        uint8_t sy = 1u;
        if (seq->seq_profile == KIRA_AV1_PROFILE_MAIN) {
            sx = 1u;
            sy = 1u;
        } else if (seq->seq_profile == KIRA_AV1_PROFILE_HIGH) {
            sx = 0u;
            sy = 0u;
        } else {
            if (seq->bit_depth == 12u) {
                sx = seq->subsampling_x ? 1u : 0u;
                KIRA_AV1_WRITE_BIT(&bw, sx);
                if (sx != 0u) {
                    sy = seq->subsampling_y ? 1u : 0u;
                    KIRA_AV1_WRITE_BIT(&bw, sy);
                } else {
                    sy = 0u;
                }
            } else {
                sx = 1u;
                sy = 0u;
            }
        }

        if (sx != 0u && sy != 0u) {
            KIRA_AV1_WRITE_BITS(&bw, 2u, seq->chroma_sample_position & 0x03u);
        }
        KIRA_AV1_WRITE_BIT(&bw, seq->separate_uv_delta_q);
    }

    /* film_grain_params_present (1 bit) */
    KIRA_AV1_WRITE_BIT(&bw, seq->film_grain_params_present);

    /* trailing_bits() */
    kira_av1_status_t st = kira_av1_bw_write_trailing_bits(&bw);
    if (st != KIRA_AV1_OK) {
        return st;
    }

    *out_written = kira_av1_bw_bytes_written(&bw);
    return KIRA_AV1_OK;
}

kira_av1_status_t kira_av1_seq_header_build_obu(const kira_av1_seq_header_t *seq,
                                                bool include_size_field,
                                                uint8_t *dst,
                                                size_t dst_cap,
                                                size_t *out_written) {
    if (seq == NULL || dst == NULL || out_written == NULL) {
        return KIRA_AV1_ERR_INVALID_ARG;
    }

    uint8_t payload[256];
    size_t payload_len = 0u;
    kira_av1_status_t st = kira_av1_seq_header_build_payload(seq, payload, sizeof(payload), &payload_len);
    if (st != KIRA_AV1_OK) {
        return st;
    }

    kira_av1_obu_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.obu_type = KIRA_AV1_OBU_SEQUENCE_HEADER;
    hdr.obu_extension_flag = false;
    hdr.obu_has_size_field = include_size_field;

    return kira_av1_obu_build(&hdr, payload, payload_len, dst, dst_cap, out_written);
}

/* =========================================================================
 * Diagnostics / Name Helpers
 * ========================================================================= */

const char *kira_av1_obu_type_name(kira_av1_obu_type_t type) {
    switch (type) {
        case KIRA_AV1_OBU_SEQUENCE_HEADER:        return "OBU_SEQUENCE_HEADER";
        case KIRA_AV1_OBU_TEMPORAL_DELIMITER:     return "OBU_TEMPORAL_DELIMITER";
        case KIRA_AV1_OBU_FRAME_HEADER:           return "OBU_FRAME_HEADER";
        case KIRA_AV1_OBU_TILE_GROUP:             return "OBU_TILE_GROUP";
        case KIRA_AV1_OBU_METADATA:               return "OBU_METADATA";
        case KIRA_AV1_OBU_FRAME:                  return "OBU_FRAME";
        case KIRA_AV1_OBU_REDUNDANT_FRAME_HEADER: return "OBU_REDUNDANT_FRAME_HEADER";
        case KIRA_AV1_OBU_TILE_LIST:              return "OBU_TILE_LIST";
        case KIRA_AV1_OBU_PADDING:                return "OBU_PADDING";
        default:                                  return "OBU_UNKNOWN";
    }
}

const char *kira_av1_profile_name(kira_av1_profile_t profile) {
    switch (profile) {
        case KIRA_AV1_PROFILE_MAIN:         return "Main";
        case KIRA_AV1_PROFILE_HIGH:         return "High";
        case KIRA_AV1_PROFILE_PROFESSIONAL: return "Professional";
        default:                            return "Unknown";
    }
}

const char *kira_av1_status_name(kira_av1_status_t status) {
    switch (status) {
        case KIRA_AV1_OK:                   return "OK";
        case KIRA_AV1_ERR_INVALID_ARG:      return "ERR_INVALID_ARG";
        case KIRA_AV1_ERR_TRUNCATED:        return "ERR_TRUNCATED";
        case KIRA_AV1_ERR_OVERFLOW:         return "ERR_OVERFLOW";
        case KIRA_AV1_ERR_FORBIDDEN_BIT:    return "ERR_FORBIDDEN_BIT";
        case KIRA_AV1_ERR_INVALID_PROFILE:  return "ERR_INVALID_PROFILE";
        case KIRA_AV1_ERR_INVALID_BIT_DEPTH:return "ERR_INVALID_BIT_DEPTH";
        case KIRA_AV1_ERR_INVALID_HEADER:   return "ERR_INVALID_HEADER";
        case KIRA_AV1_ERR_BUFFER_TOO_SMALL: return "ERR_BUFFER_TOO_SMALL";
        case KIRA_AV1_ERR_NOT_SEQ_HEADER:   return "ERR_NOT_SEQ_HEADER";
        default:                            return "ERR_UNKNOWN";
    }
}
