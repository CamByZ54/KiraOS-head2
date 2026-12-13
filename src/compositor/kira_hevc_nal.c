#include "kira_hevc_nal.h"

#include <limits.h>

const char *kira_hevc_status_str(kira_hevc_status_t status) {
    switch (status) {
        case KIRA_HEVC_OK:                    return "OK";
        case KIRA_HEVC_ERR_INVALID_ARG:       return "INVALID_ARG";
        case KIRA_HEVC_ERR_TRUNCATED:         return "TRUNCATED";
        case KIRA_HEVC_ERR_OVERFLOW:          return "OVERFLOW";
        case KIRA_HEVC_ERR_FORBIDDEN_BIT:     return "FORBIDDEN_ZERO_BIT_SET";
        case KIRA_HEVC_ERR_INVALID_TEMPORAL_ID: return "INVALID_TEMPORAL_ID_PLUS1";
        case KIRA_HEVC_ERR_INVALID_EPB:       return "INVALID_EMULATION_PREVENTION";
        case KIRA_HEVC_ERR_NO_START_CODE:     return "NO_ANNEXB_START_CODE";
        case KIRA_HEVC_ERR_BUFFER_TOO_SMALL:  return "BUFFER_TOO_SMALL";
        default:                              return "UNKNOWN";
    }
}

const char *kira_hevc_nal_type_name(kira_hevc_nal_type_t type) {
    switch (type) {
        case KIRA_HEVC_NAL_TRAIL_N:    return "TRAIL_N";
        case KIRA_HEVC_NAL_TRAIL_R:    return "TRAIL_R";
        case KIRA_HEVC_NAL_TSA_N:      return "TSA_N";
        case KIRA_HEVC_NAL_TSA_R:      return "TSA_R";
        case KIRA_HEVC_NAL_STSA_N:     return "STSA_N";
        case KIRA_HEVC_NAL_STSA_R:     return "STSA_R";
        case KIRA_HEVC_NAL_RADL_N:     return "RADL_N";
        case KIRA_HEVC_NAL_RADL_R:     return "RADL_R";
        case KIRA_HEVC_NAL_RASL_N:     return "RASL_N";
        case KIRA_HEVC_NAL_RASL_R:     return "RASL_R";
        case KIRA_HEVC_NAL_BLA_W_LP:   return "BLA_W_LP";
        case KIRA_HEVC_NAL_BLA_W_RADL: return "BLA_W_RADL";
        case KIRA_HEVC_NAL_BLA_N_LP:   return "BLA_N_LP";
        case KIRA_HEVC_NAL_IDR_W_RADL: return "IDR_W_RADL";
        case KIRA_HEVC_NAL_IDR_N_LP:   return "IDR_N_LP";
        case KIRA_HEVC_NAL_CRA_NUT:    return "CRA_NUT";
        case KIRA_HEVC_NAL_VPS:        return "VPS";
        case KIRA_HEVC_NAL_SPS:        return "SPS";
        case KIRA_HEVC_NAL_PPS:        return "PPS";
        case KIRA_HEVC_NAL_AUD:        return "AUD";
        case KIRA_HEVC_NAL_EOS:        return "EOS";
        case KIRA_HEVC_NAL_EOB:        return "EOB";
        case KIRA_HEVC_NAL_FD:         return "FD";
        case KIRA_HEVC_NAL_PREFIX_SEI: return "PREFIX_SEI";
        case KIRA_HEVC_NAL_SUFFIX_SEI: return "SUFFIX_SEI";
        default:                       return "OTHER";
    }
}

bool kira_hevc_nal_is_vcl(kira_hevc_nal_type_t type) {
    return (unsigned int)type < 32u;
}

bool kira_hevc_nal_is_irap(kira_hevc_nal_type_t type) {
    unsigned int t = (unsigned int)type;
    return t >= (unsigned int)KIRA_HEVC_NAL_BLA_W_LP &&
           t <= (unsigned int)KIRA_HEVC_NAL_CRA_NUT;
}

kira_hevc_status_t kira_hevc_parse_nal_header(const uint8_t *data,
                                              size_t len,
                                              kira_hevc_nal_header_t *out_hdr) {
    if (data == NULL || out_hdr == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (len < KIRA_HEVC_NAL_HEADER_SIZE) {
        return KIRA_HEVC_ERR_TRUNCATED;
    }

    uint8_t b0 = data[0];
    uint8_t b1 = data[1];

    uint8_t forbidden_zero_bit    = (uint8_t)((b0 >> 7) & 0x01u);
    uint8_t nal_unit_type         = (uint8_t)((b0 >> 1) & 0x3Fu);
    uint8_t nuh_layer_id          = (uint8_t)(((b0 & 0x01u) << 5) | ((b1 >> 3) & 0x1Fu));
    uint8_t nuh_temporal_id_plus1 = (uint8_t)(b1 & 0x07u);

    if (forbidden_zero_bit != 0u) {
        return KIRA_HEVC_ERR_FORBIDDEN_BIT;
    }
    if (nuh_temporal_id_plus1 == 0u) {
        return KIRA_HEVC_ERR_INVALID_TEMPORAL_ID;
    }

    out_hdr->forbidden_zero_bit    = forbidden_zero_bit;
    out_hdr->nal_unit_type         = (kira_hevc_nal_type_t)nal_unit_type;
    out_hdr->nuh_layer_id          = nuh_layer_id;
    out_hdr->nuh_temporal_id_plus1 = nuh_temporal_id_plus1;
    return KIRA_HEVC_OK;
}

kira_hevc_status_t kira_hevc_encode_nal_header(const kira_hevc_nal_header_t *hdr,
                                               uint8_t out_bytes[KIRA_HEVC_NAL_HEADER_SIZE]) {
    if (hdr == NULL || out_bytes == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (hdr->forbidden_zero_bit != 0u) {
        return KIRA_HEVC_ERR_FORBIDDEN_BIT;
    }
    if ((unsigned int)hdr->nal_unit_type > 63u || hdr->nuh_layer_id > 63u) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (hdr->nuh_temporal_id_plus1 == 0u || hdr->nuh_temporal_id_plus1 > 7u) {
        return KIRA_HEVC_ERR_INVALID_TEMPORAL_ID;
    }

    uint8_t type = (uint8_t)((unsigned int)hdr->nal_unit_type & 0x3Fu);
    out_bytes[0] = (uint8_t)((type << 1) | ((hdr->nuh_layer_id >> 5) & 0x01u));
    out_bytes[1] = (uint8_t)(((hdr->nuh_layer_id & 0x1Fu) << 3) |
                             (hdr->nuh_temporal_id_plus1 & 0x07u));
    return KIRA_HEVC_OK;
}

/* Locate the next 0x00 0x00 0x01 pattern at or after `from`.
 * Returns true and stores the index of the first 0x00 in *out_idx if found. */
static bool kira_hevc_find_start_code_3(const uint8_t *buf,
                                        size_t len,
                                        size_t from,
                                        size_t *out_idx) {
    if (len < 3u || from > len - 3u) {
        return false;
    }
    for (size_t i = from; i <= len - 3u; ++i) {
        if (buf[i] == 0x00u && buf[i + 1u] == 0x00u && buf[i + 2u] == 0x01u) {
            *out_idx = i;
            return true;
        }
    }
    return false;
}

kira_hevc_status_t kira_hevc_scan_annexb(const uint8_t *buf,
                                         size_t len,
                                         kira_hevc_nal_unit_t *out_nals,
                                         size_t max_nals,
                                         size_t *out_count) {
    if (buf == NULL || out_count == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (out_nals == NULL && max_nals != 0u) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }

    *out_count = 0u;

    size_t sc_idx = 0u;
    if (!kira_hevc_find_start_code_3(buf, len, 0u, &sc_idx)) {
        return KIRA_HEVC_ERR_NO_START_CODE;
    }

    size_t  sc_offset = sc_idx;
    uint8_t sc_len    = 3u;
    if (sc_idx > 0u && buf[sc_idx - 1u] == 0x00u) {
        sc_offset = sc_idx - 1u;
        sc_len    = 4u;
    }

    size_t count = 0u;
    for (;;) {
        size_t nal_start = sc_idx + 3u;
        size_t next_sc_idx = 0u;
        bool   has_next = kira_hevc_find_start_code_3(buf, len, nal_start, &next_sc_idx);

        size_t  nal_end        = len;
        size_t  next_sc_offset = 0u;
        uint8_t next_sc_len    = 3u;

        if (has_next) {
            if (next_sc_idx > nal_start && buf[next_sc_idx - 1u] == 0x00u) {
                nal_end        = next_sc_idx - 1u;
                next_sc_offset = next_sc_idx - 1u;
                next_sc_len    = 4u;
            } else {
                nal_end        = next_sc_idx;
                next_sc_offset = next_sc_idx;
                next_sc_len    = 3u;
            }
        }

        size_t nal_size = nal_end - nal_start;
        kira_hevc_nal_header_t hdr;
        kira_hevc_status_t st = kira_hevc_parse_nal_header(buf + nal_start, nal_size, &hdr);
        if (st != KIRA_HEVC_OK) {
            return st;
        }

        if (out_nals != NULL) {
            if (count >= max_nals) {
                return KIRA_HEVC_ERR_BUFFER_TOO_SMALL;
            }
            out_nals[count].data              = buf + nal_start;
            out_nals[count].size              = nal_size;
            out_nals[count].payload           = buf + nal_start + KIRA_HEVC_NAL_HEADER_SIZE;
            out_nals[count].payload_size      = nal_size - KIRA_HEVC_NAL_HEADER_SIZE;
            out_nals[count].start_code_offset = sc_offset;
            out_nals[count].offset            = nal_start;
            out_nals[count].start_code_len    = sc_len;
            out_nals[count].header            = hdr;
        }

        count++;

        if (!has_next) {
            break;
        }
        sc_idx    = next_sc_idx;
        sc_offset = next_sc_offset;
        sc_len    = next_sc_len;
    }

    *out_count = count;
    return KIRA_HEVC_OK;
}

kira_hevc_status_t kira_hevc_ebsp_to_rbsp(const uint8_t *ebsp,
                                         size_t ebsp_len,
                                         uint8_t *rbsp_out,
                                         size_t rbsp_cap,
                                         size_t *rbsp_len_out) {
    if (rbsp_len_out == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if ((ebsp == NULL && ebsp_len > 0u) || (rbsp_out == NULL && rbsp_cap > 0u)) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }

    size_t zeros   = 0u;
    size_t out_pos = 0u;

    for (size_t i = 0u; i < ebsp_len; ++i) {
        uint8_t b = ebsp[i];

        if (zeros >= 2u && b == 0x03u) {
            /* ITU-T H.265 7.4.1: 0x00 0x00 0x03 may only be followed by 0x00..0x03
             * (or end of NAL unit). Reject 0x00 0x00 0x03 {>= 0x04}. */
            if (i + 1u < ebsp_len && ebsp[i + 1u] > 0x03u) {
                return KIRA_HEVC_ERR_INVALID_EPB;
            }
            zeros = 0u;
            continue;
        }

        if (out_pos >= rbsp_cap) {
            return KIRA_HEVC_ERR_BUFFER_TOO_SMALL;
        }
        rbsp_out[out_pos++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }

    *rbsp_len_out = out_pos;
    return KIRA_HEVC_OK;
}

kira_hevc_status_t kira_hevc_rbsp_to_ebsp(const uint8_t *rbsp,
                                         size_t rbsp_len,
                                         uint8_t *ebsp_out,
                                         size_t ebsp_cap,
                                         size_t *ebsp_len_out) {
    if (ebsp_len_out == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if ((rbsp == NULL && rbsp_len > 0u) || (ebsp_out == NULL && ebsp_cap > 0u)) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (rbsp != NULL && rbsp == ebsp_out) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }

    size_t zeros   = 0u;
    size_t out_pos = 0u;

    for (size_t i = 0u; i < rbsp_len; ++i) {
        uint8_t b = rbsp[i];

        if (zeros >= 2u && b <= 0x03u) {
            if (out_pos >= ebsp_cap) {
                return KIRA_HEVC_ERR_BUFFER_TOO_SMALL;
            }
            ebsp_out[out_pos++] = 0x03u;
            zeros = 0u;
        }

        if (out_pos >= ebsp_cap) {
            return KIRA_HEVC_ERR_BUFFER_TOO_SMALL;
        }
        ebsp_out[out_pos++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }

    if (zeros >= 2u) {
        if (out_pos >= ebsp_cap) {
            return KIRA_HEVC_ERR_BUFFER_TOO_SMALL;
        }
        ebsp_out[out_pos++] = 0x03u;
    }

    *ebsp_len_out = out_pos;
    return KIRA_HEVC_OK;
}

kira_hevc_status_t kira_hevc_bitreader_init(kira_hevc_bitreader_t *br,
                                            const uint8_t *data,
                                            size_t size_bytes) {
    if (br == NULL || (data == NULL && size_bytes > 0u)) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (size_bytes > (SIZE_MAX / 8u)) {
        return KIRA_HEVC_ERR_OVERFLOW;
    }
    br->data       = data;
    br->size_bytes = size_bytes;
    br->size_bits  = size_bytes * 8u;
    br->bit_pos    = 0u;
    return KIRA_HEVC_OK;
}

size_t kira_hevc_bitreader_bits_left(const kira_hevc_bitreader_t *br) {
    if (br == NULL || br->bit_pos >= br->size_bits) {
        return 0u;
    }
    return br->size_bits - br->bit_pos;
}

kira_hevc_status_t kira_hevc_read_bit(kira_hevc_bitreader_t *br, uint8_t *out_bit) {
    if (br == NULL || out_bit == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (br->data == NULL && br->size_bytes > 0u) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (br->bit_pos >= br->size_bits) {
        return KIRA_HEVC_ERR_TRUNCATED;
    }

    size_t   byte_idx = br->bit_pos >> 3;
    unsigned bit_off  = (unsigned)(7u - (br->bit_pos & 7u));
    *out_bit          = (uint8_t)((br->data[byte_idx] >> bit_off) & 0x01u);
    br->bit_pos++;
    return KIRA_HEVC_OK;
}

kira_hevc_status_t kira_hevc_read_bits(kira_hevc_bitreader_t *br,
                                       unsigned int n,
                                       uint32_t *out_val) {
    if (br == NULL || out_val == NULL || n > 32u) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (br->data == NULL && br->size_bytes > 0u) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (n == 0u) {
        *out_val = 0u;
        return KIRA_HEVC_OK;
    }
    if (br->bit_pos > br->size_bits || (size_t)n > (br->size_bits - br->bit_pos)) {
        return KIRA_HEVC_ERR_TRUNCATED;
    }

    uint32_t acc = 0u;
    for (unsigned int i = 0u; i < n; ++i) {
        size_t   byte_idx = br->bit_pos >> 3;
        unsigned bit_off  = (unsigned)(7u - (br->bit_pos & 7u));
        acc = (acc << 1) | (uint32_t)((br->data[byte_idx] >> bit_off) & 0x01u);
        br->bit_pos++;
    }

    *out_val = acc;
    return KIRA_HEVC_OK;
}

kira_hevc_status_t kira_hevc_skip_bits(kira_hevc_bitreader_t *br, size_t n) {
    if (br == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (br->bit_pos > br->size_bits || n > (br->size_bits - br->bit_pos)) {
        return KIRA_HEVC_ERR_TRUNCATED;
    }
    br->bit_pos += n;
    return KIRA_HEVC_OK;
}

static kira_hevc_status_t kira_hevc_read_ue_u64(kira_hevc_bitreader_t *br,
                                                uint64_t max_val,
                                                uint64_t *out_val) {
    if (br == NULL || out_val == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (br->data == NULL && br->size_bytes > 0u) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    if (br->bit_pos >= br->size_bits) {
        return KIRA_HEVC_ERR_TRUNCATED;
    }

    size_t       saved_pos     = br->bit_pos;
    unsigned int leading_zeros = 0u;

    for (;;) {
        uint8_t bit = 0u;
        kira_hevc_status_t st = kira_hevc_read_bit(br, &bit);
        if (st != KIRA_HEVC_OK) {
            br->bit_pos = saved_pos;
            return st;
        }
        if (bit == 1u) {
            break;
        }
        leading_zeros++;
        if (leading_zeros > KIRA_HEVC_UE_MAX_LEADING_ZEROS) {
            br->bit_pos = saved_pos;
            return KIRA_HEVC_ERR_OVERFLOW;
        }
    }

    if (leading_zeros == 0u) {
        *out_val = 0u;
        return KIRA_HEVC_OK;
    }

    if ((size_t)leading_zeros > (br->size_bits - br->bit_pos)) {
        br->bit_pos = saved_pos;
        return KIRA_HEVC_ERR_TRUNCATED;
    }

    uint32_t suffix = 0u;
    kira_hevc_status_t st = kira_hevc_read_bits(br, leading_zeros, &suffix);
    if (st != KIRA_HEVC_OK) {
        br->bit_pos = saved_pos;
        return st;
    }

    uint64_t code_num = ((1ULL << leading_zeros) - 1ULL) + (uint64_t)suffix;
    if (code_num > max_val) {
        br->bit_pos = saved_pos;
        return KIRA_HEVC_ERR_OVERFLOW;
    }

    *out_val = code_num;
    return KIRA_HEVC_OK;
}

kira_hevc_status_t kira_hevc_read_ue(kira_hevc_bitreader_t *br, uint32_t *out_val) {
    if (out_val == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    uint64_t code_num = 0u;
    kira_hevc_status_t st = kira_hevc_read_ue_u64(br, (uint64_t)UINT32_MAX, &code_num);
    if (st != KIRA_HEVC_OK) {
        return st;
    }
    *out_val = (uint32_t)code_num;
    return KIRA_HEVC_OK;
}

kira_hevc_status_t kira_hevc_read_se(kira_hevc_bitreader_t *br, int32_t *out_val) {
    if (br == NULL || out_val == NULL) {
        return KIRA_HEVC_ERR_INVALID_ARG;
    }
    size_t   saved_pos = br->bit_pos;
    uint64_t code_num  = 0u;
    /* Max valid code_num for int32_t is 0x100000000ULL (maps to INT32_MIN). */
    kira_hevc_status_t st = kira_hevc_read_ue_u64(br, 0x100000000ULL, &code_num);
    if (st != KIRA_HEVC_OK) {
        return st;
    }

    if (code_num == 0u) {
        *out_val = 0;
        return KIRA_HEVC_OK;
    }

    if ((code_num & 1ULL) != 0ULL) {
        /* Odd: +((code_num + 1) / 2). Reject code_num == 0xFFFFFFFF (+2^31 > INT32_MAX). */
        uint64_t mag = (code_num + 1ULL) >> 1;
        if (mag > (uint64_t)INT32_MAX) {
            br->bit_pos = saved_pos;
            return KIRA_HEVC_ERR_OVERFLOW;
        }
        *out_val = (int32_t)mag;
    } else {
        /* Even: -(code_num / 2). Handles down to INT32_MIN (-2147483648). */
        uint64_t mag = code_num >> 1;
        if (mag == 0x80000000ULL) {
            *out_val = INT32_MIN;
        } else {
            *out_val = -(int32_t)mag;
        }
    }

    return KIRA_HEVC_OK;
}
