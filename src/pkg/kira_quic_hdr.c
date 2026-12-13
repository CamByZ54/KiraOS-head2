#include "kira_quic_hdr.h"

#include <string.h>

/* =========================================================================
 * Internal Big-Endian Helpers
 * ========================================================================= */

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8)  & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

/* =========================================================================
 * RFC 9000 Section 16: Variable-Length Integer (varint) Codec
 * ========================================================================= */

size_t kira_quic_varint_encoded_len(uint64_t value) {
    if (value <= KIRA_QUIC_VARINT_MAX_1B) {
        return 1U;
    }
    if (value <= KIRA_QUIC_VARINT_MAX_2B) {
        return 2U;
    }
    if (value <= KIRA_QUIC_VARINT_MAX_4B) {
        return 4U;
    }
    if (value <= KIRA_QUIC_VARINT_MAX) {
        return 8U;
    }
    return 0U;
}

kira_quic_status_t kira_quic_varint_encode(uint64_t value,
                                           uint8_t *out_buf,
                                           size_t out_cap,
                                           size_t *out_written) {
    if (out_buf == NULL) {
        return KIRA_QUIC_ERR_NULL_ARG;
    }

    size_t len = kira_quic_varint_encoded_len(value);
    if (len == 0U) {
        return KIRA_QUIC_ERR_VARINT_RANGE;
    }
    if (out_cap < len) {
        return KIRA_QUIC_ERR_BUFFER_TOO_SMALL;
    }

    switch (len) {
        case 1U:
            out_buf[0] = (uint8_t)(value & 0x3FU);
            break;
        case 2U:
            out_buf[0] = (uint8_t)(0x40U | ((value >> 8) & 0x3FU));
            out_buf[1] = (uint8_t)(value & 0xFFU);
            break;
        case 4U:
            out_buf[0] = (uint8_t)(0x80U | ((value >> 24) & 0x3FU));
            out_buf[1] = (uint8_t)((value >> 16) & 0xFFU);
            out_buf[2] = (uint8_t)((value >> 8)  & 0xFFU);
            out_buf[3] = (uint8_t)(value & 0xFFU);
            break;
        case 8U:
            out_buf[0] = (uint8_t)(0xC0U | ((value >> 56) & 0x3FU));
            out_buf[1] = (uint8_t)((value >> 48) & 0xFFU);
            out_buf[2] = (uint8_t)((value >> 40) & 0xFFU);
            out_buf[3] = (uint8_t)((value >> 32) & 0xFFU);
            out_buf[4] = (uint8_t)((value >> 24) & 0xFFU);
            out_buf[5] = (uint8_t)((value >> 16) & 0xFFU);
            out_buf[6] = (uint8_t)((value >> 8)  & 0xFFU);
            out_buf[7] = (uint8_t)(value & 0xFFU);
            break;
        default:
            return KIRA_QUIC_ERR_VARINT_RANGE;
    }

    if (out_written != NULL) {
        *out_written = len;
    }
    return KIRA_QUIC_OK;
}

kira_quic_status_t kira_quic_varint_decode(const uint8_t *in_buf,
                                           size_t in_len,
                                           uint64_t *out_value,
                                           size_t *out_consumed) {
    if (in_buf == NULL || out_value == NULL) {
        return KIRA_QUIC_ERR_NULL_ARG;
    }
    if (in_len == 0U) {
        return KIRA_QUIC_ERR_TRUNCATED;
    }

    uint8_t prefix = (uint8_t)(in_buf[0] >> 6);
    size_t len = (size_t)1U << prefix; /* 1, 2, 4, or 8 */
    if (in_len < len) {
        return KIRA_QUIC_ERR_TRUNCATED;
    }

    uint64_t val = (uint64_t)(in_buf[0] & 0x3FU);
    for (size_t i = 1U; i < len; ++i) {
        val = (val << 8) | (uint64_t)in_buf[i];
    }

    *out_value = val;
    if (out_consumed != NULL) {
        *out_consumed = len;
    }
    return KIRA_QUIC_OK;
}

/* =========================================================================
 * RFC 9000 Section 17.2: QUIC v1 Long Header Builder & Parser
 * ========================================================================= */

kira_quic_status_t kira_quic_long_hdr_build(const kira_quic_long_hdr_t *hdr,
                                            uint8_t *out_buf,
                                            size_t out_cap,
                                            size_t *out_written) {
    if (hdr == NULL || out_buf == NULL) {
        return KIRA_QUIC_ERR_NULL_ARG;
    }
    if (hdr->version != KIRA_QUIC_VERSION_1) {
        return KIRA_QUIC_ERR_UNSUPPORTED_VERSION;
    }
    if (hdr->pkt_type != KIRA_QUIC_PKT_INITIAL &&
        hdr->pkt_type != KIRA_QUIC_PKT_0RTT &&
        hdr->pkt_type != KIRA_QUIC_PKT_HANDSHAKE &&
        hdr->pkt_type != KIRA_QUIC_PKT_RETRY) {
        return KIRA_QUIC_ERR_INVALID_PKT_TYPE;
    }
    if (hdr->dcid_len > KIRA_QUIC_MAX_CID_LEN ||
        hdr->scid_len > KIRA_QUIC_MAX_CID_LEN) {
        return KIRA_QUIC_ERR_CID_TOO_LONG;
    }
    if ((hdr->type_specific_bits & ~KIRA_QUIC_LONG_SPECIFIC_MASK) != 0U) {
        return KIRA_QUIC_ERR_INVALID_ARG;
    }
    if (hdr->token_len > 0U && hdr->token == NULL) {
        return KIRA_QUIC_ERR_NULL_ARG;
    }

    /* Common fixed Long Header prefix: 1 (first) + 4 (version) + 1 (dcid_len) +
       dcid_len + 1 (scid_len) + scid_len */
    size_t base_len = 7U + (size_t)hdr->dcid_len + (size_t)hdr->scid_len;
    size_t extra_len = 0U;

    if (hdr->pkt_type == KIRA_QUIC_PKT_INITIAL) {
        size_t tok_vi = kira_quic_varint_encoded_len(hdr->token_len);
        size_t pay_vi = kira_quic_varint_encoded_len(hdr->payload_length);
        if (tok_vi == 0U || pay_vi == 0U) {
            return KIRA_QUIC_ERR_VARINT_RANGE;
        }
        if (hdr->token_len > (uint64_t)(SIZE_MAX - base_len - tok_vi - pay_vi)) {
            return KIRA_QUIC_ERR_BUFFER_TOO_SMALL;
        }
        extra_len = tok_vi + (size_t)hdr->token_len + pay_vi;
    } else if (hdr->pkt_type == KIRA_QUIC_PKT_0RTT ||
               hdr->pkt_type == KIRA_QUIC_PKT_HANDSHAKE) {
        size_t pay_vi = kira_quic_varint_encoded_len(hdr->payload_length);
        if (pay_vi == 0U) {
            return KIRA_QUIC_ERR_VARINT_RANGE;
        }
        extra_len = pay_vi;
    } else {
        /* KIRA_QUIC_PKT_RETRY: Retry Token + 16-byte Retry Integrity Tag */
        if (hdr->token_len > (uint64_t)(SIZE_MAX - base_len - KIRA_QUIC_RETRY_TAG_LEN)) {
            return KIRA_QUIC_ERR_BUFFER_TOO_SMALL;
        }
        extra_len = (size_t)hdr->token_len + KIRA_QUIC_RETRY_TAG_LEN;
    }

    size_t total_len = base_len + extra_len;
    if (out_cap < total_len) {
        return KIRA_QUIC_ERR_BUFFER_TOO_SMALL;
    }

    size_t pos = 0U;
    out_buf[pos++] = (uint8_t)(KIRA_QUIC_HDR_FORM_LONG |
                               KIRA_QUIC_HDR_FIXED_BIT |
                               (((uint8_t)hdr->pkt_type << KIRA_QUIC_LONG_TYPE_SHIFT) & KIRA_QUIC_LONG_TYPE_MASK) |
                               (hdr->type_specific_bits & KIRA_QUIC_LONG_SPECIFIC_MASK));

    write_be32(out_buf + pos, hdr->version);
    pos += 4U;

    out_buf[pos++] = hdr->dcid_len;
    if (hdr->dcid_len > 0U) {
        memcpy(out_buf + pos, hdr->dcid, hdr->dcid_len);
        pos += hdr->dcid_len;
    }

    out_buf[pos++] = hdr->scid_len;
    if (hdr->scid_len > 0U) {
        memcpy(out_buf + pos, hdr->scid, hdr->scid_len);
        pos += hdr->scid_len;
    }

    if (hdr->pkt_type == KIRA_QUIC_PKT_INITIAL) {
        size_t w = 0U;
        kira_quic_status_t st = kira_quic_varint_encode(hdr->token_len, out_buf + pos, out_cap - pos, &w);
        if (st != KIRA_QUIC_OK) {
            return st;
        }
        pos += w;
        if (hdr->token_len > 0U) {
            memcpy(out_buf + pos, hdr->token, (size_t)hdr->token_len);
            pos += (size_t)hdr->token_len;
        }
        st = kira_quic_varint_encode(hdr->payload_length, out_buf + pos, out_cap - pos, &w);
        if (st != KIRA_QUIC_OK) {
            return st;
        }
        pos += w;
    } else if (hdr->pkt_type == KIRA_QUIC_PKT_0RTT ||
               hdr->pkt_type == KIRA_QUIC_PKT_HANDSHAKE) {
        size_t w = 0U;
        kira_quic_status_t st = kira_quic_varint_encode(hdr->payload_length, out_buf + pos, out_cap - pos, &w);
        if (st != KIRA_QUIC_OK) {
            return st;
        }
        pos += w;
    } else {
        /* RETRY */
        if (hdr->token_len > 0U) {
            memcpy(out_buf + pos, hdr->token, (size_t)hdr->token_len);
            pos += (size_t)hdr->token_len;
        }
        memcpy(out_buf + pos, hdr->retry_integrity_tag, KIRA_QUIC_RETRY_TAG_LEN);
        pos += KIRA_QUIC_RETRY_TAG_LEN;
    }

    if (out_written != NULL) {
        *out_written = pos;
    }
    return KIRA_QUIC_OK;
}

kira_quic_status_t kira_quic_long_hdr_parse(const uint8_t *in_buf,
                                            size_t in_len,
                                            kira_quic_long_hdr_t *out_hdr,
                                            size_t *out_consumed) {
    if (in_buf == NULL || out_hdr == NULL) {
        return KIRA_QUIC_ERR_NULL_ARG;
    }
    /* Minimum bytes before CID payloads: 1 (first) + 4 (version) + 1 (dcid_len) + 1 (scid_len) */
    if (in_len < 7U) {
        return KIRA_QUIC_ERR_TRUNCATED;
    }

    uint8_t first = in_buf[0];
    if ((first & KIRA_QUIC_HDR_FORM_LONG) == 0U) {
        return KIRA_QUIC_ERR_INVALID_HEADER_FORM;
    }
    if ((first & KIRA_QUIC_HDR_FIXED_BIT) == 0U) {
        return KIRA_QUIC_ERR_INVALID_FIXED_BIT;
    }

    uint32_t version = read_be32(in_buf + 1U);
    if (version != KIRA_QUIC_VERSION_1) {
        return KIRA_QUIC_ERR_UNSUPPORTED_VERSION;
    }

    kira_quic_long_hdr_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.pkt_type = (kira_quic_pkt_type_t)((first & KIRA_QUIC_LONG_TYPE_MASK) >> KIRA_QUIC_LONG_TYPE_SHIFT);
    parsed.type_specific_bits = (uint8_t)(first & KIRA_QUIC_LONG_SPECIFIC_MASK);
    parsed.version = version;

    size_t pos = 5U;

    uint8_t dcid_len = in_buf[pos++];
    if (dcid_len > KIRA_QUIC_MAX_CID_LEN) {
        return KIRA_QUIC_ERR_CID_TOO_LONG;
    }
    if (in_len - pos < (size_t)dcid_len + 1U) {
        return KIRA_QUIC_ERR_TRUNCATED;
    }
    parsed.dcid_len = dcid_len;
    if (dcid_len > 0U) {
        memcpy(parsed.dcid, in_buf + pos, dcid_len);
        pos += dcid_len;
    }

    uint8_t scid_len = in_buf[pos++];
    if (scid_len > KIRA_QUIC_MAX_CID_LEN) {
        return KIRA_QUIC_ERR_CID_TOO_LONG;
    }
    if (in_len - pos < (size_t)scid_len) {
        return KIRA_QUIC_ERR_TRUNCATED;
    }
    parsed.scid_len = scid_len;
    if (scid_len > 0U) {
        memcpy(parsed.scid, in_buf + pos, scid_len);
        pos += scid_len;
    }

    if (parsed.pkt_type == KIRA_QUIC_PKT_INITIAL) {
        uint64_t tok_len = 0U;
        size_t consumed = 0U;
        kira_quic_status_t st = kira_quic_varint_decode(in_buf + pos, in_len - pos, &tok_len, &consumed);
        if (st != KIRA_QUIC_OK) {
            return st;
        }
        pos += consumed;

        if (tok_len > (uint64_t)(in_len - pos)) {
            return KIRA_QUIC_ERR_TRUNCATED;
        }
        parsed.token_len = tok_len;
        parsed.token = (tok_len > 0U) ? (in_buf + pos) : NULL;
        pos += (size_t)tok_len;

        uint64_t pay_len = 0U;
        st = kira_quic_varint_decode(in_buf + pos, in_len - pos, &pay_len, &consumed);
        if (st != KIRA_QUIC_OK) {
            return st;
        }
        parsed.payload_length = pay_len;
        pos += consumed;
    } else if (parsed.pkt_type == KIRA_QUIC_PKT_0RTT ||
               parsed.pkt_type == KIRA_QUIC_PKT_HANDSHAKE) {
        uint64_t pay_len = 0U;
        size_t consumed = 0U;
        kira_quic_status_t st = kira_quic_varint_decode(in_buf + pos, in_len - pos, &pay_len, &consumed);
        if (st != KIRA_QUIC_OK) {
            return st;
        }
        parsed.payload_length = pay_len;
        pos += consumed;
    } else {
        /* KIRA_QUIC_PKT_RETRY: Retry Token + 16-byte Retry Integrity Tag */
        size_t remaining = in_len - pos;
        if (remaining < KIRA_QUIC_RETRY_TAG_LEN) {
            return KIRA_QUIC_ERR_TRUNCATED;
        }
        size_t tok_len = remaining - KIRA_QUIC_RETRY_TAG_LEN;
        parsed.token_len = (uint64_t)tok_len;
        parsed.token = (tok_len > 0U) ? (in_buf + pos) : NULL;
        pos += tok_len;
        memcpy(parsed.retry_integrity_tag, in_buf + pos, KIRA_QUIC_RETRY_TAG_LEN);
        pos += KIRA_QUIC_RETRY_TAG_LEN;
    }

    *out_hdr = parsed;
    if (out_consumed != NULL) {
        *out_consumed = pos;
    }
    return KIRA_QUIC_OK;
}

/* =========================================================================
 * RFC 9000 Section 17.3: QUIC v1 Short Header (1-RTT) Builder & Parser
 * ========================================================================= */

kira_quic_status_t kira_quic_short_hdr_build(const kira_quic_short_hdr_t *hdr,
                                             uint8_t *out_buf,
                                             size_t out_cap,
                                             size_t *out_written) {
    if (hdr == NULL || out_buf == NULL) {
        return KIRA_QUIC_ERR_NULL_ARG;
    }
    if (hdr->dcid_len > KIRA_QUIC_MAX_CID_LEN) {
        return KIRA_QUIC_ERR_CID_TOO_LONG;
    }
    if (hdr->reserved_bits > 3U || hdr->pn_len_bits > 3U) {
        return KIRA_QUIC_ERR_INVALID_ARG;
    }

    size_t total_len = 1U + (size_t)hdr->dcid_len;
    if (out_cap < total_len) {
        return KIRA_QUIC_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t first = KIRA_QUIC_HDR_FIXED_BIT;
    if (hdr->spin_bit) {
        first |= KIRA_QUIC_SHORT_SPIN_BIT;
    }
    first |= (uint8_t)((hdr->reserved_bits << KIRA_QUIC_SHORT_RESERVED_SHIFT) & KIRA_QUIC_SHORT_RESERVED_MASK);
    if (hdr->key_phase) {
        first |= KIRA_QUIC_SHORT_KEY_PHASE_BIT;
    }
    first |= (uint8_t)(hdr->pn_len_bits & KIRA_QUIC_SHORT_PN_LEN_MASK);

    out_buf[0] = first;
    if (hdr->dcid_len > 0U) {
        memcpy(out_buf + 1U, hdr->dcid, hdr->dcid_len);
    }

    if (out_written != NULL) {
        *out_written = total_len;
    }
    return KIRA_QUIC_OK;
}

kira_quic_status_t kira_quic_short_hdr_parse(const uint8_t *in_buf,
                                             size_t in_len,
                                             uint8_t dcid_len,
                                             kira_quic_short_hdr_t *out_hdr,
                                             size_t *out_consumed) {
    if (in_buf == NULL || out_hdr == NULL) {
        return KIRA_QUIC_ERR_NULL_ARG;
    }
    if (dcid_len > KIRA_QUIC_MAX_CID_LEN) {
        return KIRA_QUIC_ERR_CID_TOO_LONG;
    }

    size_t needed = 1U + (size_t)dcid_len;
    if (in_len < needed) {
        return KIRA_QUIC_ERR_TRUNCATED;
    }

    uint8_t first = in_buf[0];
    if ((first & KIRA_QUIC_HDR_FORM_LONG) != 0U) {
        return KIRA_QUIC_ERR_INVALID_HEADER_FORM;
    }
    if ((first & KIRA_QUIC_HDR_FIXED_BIT) == 0U) {
        return KIRA_QUIC_ERR_INVALID_FIXED_BIT;
    }

    kira_quic_short_hdr_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.spin_bit = (first & KIRA_QUIC_SHORT_SPIN_BIT) != 0U;
    parsed.reserved_bits = (uint8_t)((first & KIRA_QUIC_SHORT_RESERVED_MASK) >> KIRA_QUIC_SHORT_RESERVED_SHIFT);
    parsed.key_phase = (first & KIRA_QUIC_SHORT_KEY_PHASE_BIT) != 0U;
    parsed.pn_len_bits = (uint8_t)(first & KIRA_QUIC_SHORT_PN_LEN_MASK);
    parsed.dcid_len = dcid_len;
    if (dcid_len > 0U) {
        memcpy(parsed.dcid, in_buf + 1U, dcid_len);
    }

    *out_hdr = parsed;
    if (out_consumed != NULL) {
        *out_consumed = needed;
    }
    return KIRA_QUIC_OK;
}

bool kira_quic_is_long_header(uint8_t first_byte) {
    return (first_byte & KIRA_QUIC_HDR_FORM_LONG) != 0U;
}

/* =========================================================================
 * RFC 9000 Section 12.4 & 19: Frame Type Classifier
 * ========================================================================= */

kira_quic_frame_class_t kira_quic_frame_classify(uint64_t raw_type) {
    if (raw_type == 0x00ULL) {
        return KIRA_QUIC_FRAME_PADDING;
    }
    if (raw_type == 0x01ULL) {
        return KIRA_QUIC_FRAME_PING;
    }
    if (raw_type == 0x02ULL || raw_type == 0x03ULL) {
        return KIRA_QUIC_FRAME_ACK;
    }
    if (raw_type == 0x04ULL) {
        return KIRA_QUIC_FRAME_RESET_STREAM;
    }
    if (raw_type == 0x05ULL) {
        return KIRA_QUIC_FRAME_STOP_SENDING;
    }
    if (raw_type == 0x06ULL) {
        return KIRA_QUIC_FRAME_CRYPTO;
    }
    if (raw_type == 0x07ULL) {
        return KIRA_QUIC_FRAME_NEW_TOKEN;
    }
    if (raw_type >= 0x08ULL && raw_type <= 0x0FULL) {
        return KIRA_QUIC_FRAME_STREAM;
    }
    if (raw_type == 0x10ULL) {
        return KIRA_QUIC_FRAME_MAX_DATA;
    }
    if (raw_type == 0x11ULL) {
        return KIRA_QUIC_FRAME_MAX_STREAM_DATA;
    }
    if (raw_type == 0x12ULL || raw_type == 0x13ULL) {
        return KIRA_QUIC_FRAME_MAX_STREAMS;
    }
    if (raw_type == 0x14ULL) {
        return KIRA_QUIC_FRAME_DATA_BLOCKED;
    }
    if (raw_type == 0x15ULL) {
        return KIRA_QUIC_FRAME_STREAM_DATA_BLOCKED;
    }
    if (raw_type == 0x16ULL || raw_type == 0x17ULL) {
        return KIRA_QUIC_FRAME_STREAMS_BLOCKED;
    }
    if (raw_type == 0x18ULL) {
        return KIRA_QUIC_FRAME_NEW_CONNECTION_ID;
    }
    if (raw_type == 0x19ULL) {
        return KIRA_QUIC_FRAME_RETIRE_CONNECTION_ID;
    }
    if (raw_type == 0x1AULL) {
        return KIRA_QUIC_FRAME_PATH_CHALLENGE;
    }
    if (raw_type == 0x1BULL) {
        return KIRA_QUIC_FRAME_PATH_RESPONSE;
    }
    if (raw_type == 0x1CULL || raw_type == 0x1DULL) {
        return KIRA_QUIC_FRAME_CONNECTION_CLOSE;
    }
    if (raw_type == 0x1EULL) {
        return KIRA_QUIC_FRAME_HANDSHAKE_DONE;
    }
    return KIRA_QUIC_FRAME_UNKNOWN;
}

kira_quic_status_t kira_quic_frame_decode_type(const uint8_t *in_buf,
                                               size_t in_len,
                                               kira_quic_frame_info_t *out_info,
                                               size_t *out_consumed) {
    if (in_buf == NULL || out_info == NULL) {
        return KIRA_QUIC_ERR_NULL_ARG;
    }

    uint64_t raw_type = 0U;
    size_t consumed = 0U;
    kira_quic_status_t st = kira_quic_varint_decode(in_buf, in_len, &raw_type, &consumed);
    if (st != KIRA_QUIC_OK) {
        return st;
    }

    kira_quic_frame_info_t info;
    memset(&info, 0, sizeof(info));
    info.raw_type = raw_type;
    info.frame_class = kira_quic_frame_classify(raw_type);

    if (info.frame_class == KIRA_QUIC_FRAME_STREAM) {
        info.stream_flags = (uint8_t)(raw_type & 0x07ULL);
    } else if (info.frame_class == KIRA_QUIC_FRAME_ACK) {
        info.ack_has_ecn = (raw_type == 0x03ULL);
    } else if (info.frame_class == KIRA_QUIC_FRAME_CONNECTION_CLOSE) {
        info.close_is_app = (raw_type == 0x1DULL);
    }

    *out_info = info;
    if (out_consumed != NULL) {
        *out_consumed = consumed;
    }
    return KIRA_QUIC_OK;
}

bool kira_quic_frame_allowed_in_pkt(kira_quic_frame_class_t frame_class,
                                    kira_quic_pkt_type_t pkt_type) {
    if (pkt_type == KIRA_QUIC_PKT_RETRY) {
        return false; /* Retry packets carry no frames */
    }

    switch (frame_class) {
        case KIRA_QUIC_FRAME_PADDING:
        case KIRA_QUIC_FRAME_PING:
        case KIRA_QUIC_FRAME_CONNECTION_CLOSE:
            /*
             * Coarse class check: Transport CONNECTION_CLOSE (0x1C) is allowed
             * in Initial, 0-RTT, Handshake, and 1-RTT. Application
             * CONNECTION_CLOSE (0x1D) is restricted to 1-RTT only per RFC 9000
             * Section 12.5 and MUST be validated via
             * kira_quic_frame_info_allowed_in_pkt() or
             * kira_quic_raw_frame_allowed_in_pkt().
             */
            return pkt_type == KIRA_QUIC_PKT_INITIAL ||
                   pkt_type == KIRA_QUIC_PKT_0RTT ||
                   pkt_type == KIRA_QUIC_PKT_HANDSHAKE ||
                   pkt_type == KIRA_QUIC_PKT_1RTT;

        case KIRA_QUIC_FRAME_ACK:
        case KIRA_QUIC_FRAME_CRYPTO:
            /* Allowed in Initial, Handshake, 1-RTT (NOT 0-RTT) */
            return pkt_type == KIRA_QUIC_PKT_INITIAL ||
                   pkt_type == KIRA_QUIC_PKT_HANDSHAKE ||
                   pkt_type == KIRA_QUIC_PKT_1RTT;

        case KIRA_QUIC_FRAME_RESET_STREAM:
        case KIRA_QUIC_FRAME_STOP_SENDING:
        case KIRA_QUIC_FRAME_STREAM:
        case KIRA_QUIC_FRAME_MAX_DATA:
        case KIRA_QUIC_FRAME_MAX_STREAM_DATA:
        case KIRA_QUIC_FRAME_MAX_STREAMS:
        case KIRA_QUIC_FRAME_DATA_BLOCKED:
        case KIRA_QUIC_FRAME_STREAM_DATA_BLOCKED:
        case KIRA_QUIC_FRAME_STREAMS_BLOCKED:
        case KIRA_QUIC_FRAME_NEW_CONNECTION_ID:
        case KIRA_QUIC_FRAME_RETIRE_CONNECTION_ID:
        case KIRA_QUIC_FRAME_PATH_CHALLENGE:
            /* Allowed in 0-RTT and 1-RTT */
            return pkt_type == KIRA_QUIC_PKT_0RTT ||
                   pkt_type == KIRA_QUIC_PKT_1RTT;

        case KIRA_QUIC_FRAME_NEW_TOKEN:
        case KIRA_QUIC_FRAME_PATH_RESPONSE:
        case KIRA_QUIC_FRAME_HANDSHAKE_DONE:
            /* Allowed in 1-RTT only */
            return pkt_type == KIRA_QUIC_PKT_1RTT;

        case KIRA_QUIC_FRAME_UNKNOWN:
        default:
            return false;
    }
}

bool kira_quic_frame_info_allowed_in_pkt(const kira_quic_frame_info_t *info,
                                         kira_quic_pkt_type_t pkt_type) {
    if (info == NULL || pkt_type == KIRA_QUIC_PKT_RETRY) {
        return false;
    }

    /*
     * RFC-W13 / RFC 9000 Section 12.5: Application CONNECTION_CLOSE (0x1D)
     * MUST only be allowed in 1-RTT (short header) packets — reject in
     * Initial, 0-RTT, and Handshake packets. Transport CONNECTION_CLOSE (0x1C)
     * remains allowed in Initial, 0-RTT, Handshake, and 1-RTT.
     */
    if (info->frame_class == KIRA_QUIC_FRAME_CONNECTION_CLOSE) {
        if (info->close_is_app || info->raw_type == 0x1DULL) {
            return pkt_type == KIRA_QUIC_PKT_1RTT;
        }
        return pkt_type == KIRA_QUIC_PKT_INITIAL ||
               pkt_type == KIRA_QUIC_PKT_0RTT ||
               pkt_type == KIRA_QUIC_PKT_HANDSHAKE ||
               pkt_type == KIRA_QUIC_PKT_1RTT;
    }

    return kira_quic_frame_allowed_in_pkt(info->frame_class, pkt_type);
}

bool kira_quic_raw_frame_allowed_in_pkt(uint64_t raw_type,
                                        kira_quic_pkt_type_t pkt_type) {
    if (pkt_type == KIRA_QUIC_PKT_RETRY) {
        return false;
    }

    /* RFC-W13 / RFC 9000 Section 12.5: 0x1D allowed ONLY in 1-RTT packets */
    if (raw_type == 0x1DULL) {
        return pkt_type == KIRA_QUIC_PKT_1RTT;
    }

    return kira_quic_frame_allowed_in_pkt(kira_quic_frame_classify(raw_type), pkt_type);
}

const char *kira_quic_frame_class_name(kira_quic_frame_class_t frame_class) {
    switch (frame_class) {
        case KIRA_QUIC_FRAME_PADDING:              return "PADDING";
        case KIRA_QUIC_FRAME_PING:                 return "PING";
        case KIRA_QUIC_FRAME_ACK:                  return "ACK";
        case KIRA_QUIC_FRAME_RESET_STREAM:         return "RESET_STREAM";
        case KIRA_QUIC_FRAME_STOP_SENDING:         return "STOP_SENDING";
        case KIRA_QUIC_FRAME_CRYPTO:               return "CRYPTO";
        case KIRA_QUIC_FRAME_NEW_TOKEN:            return "NEW_TOKEN";
        case KIRA_QUIC_FRAME_STREAM:               return "STREAM";
        case KIRA_QUIC_FRAME_MAX_DATA:             return "MAX_DATA";
        case KIRA_QUIC_FRAME_MAX_STREAM_DATA:      return "MAX_STREAM_DATA";
        case KIRA_QUIC_FRAME_MAX_STREAMS:          return "MAX_STREAMS";
        case KIRA_QUIC_FRAME_DATA_BLOCKED:         return "DATA_BLOCKED";
        case KIRA_QUIC_FRAME_STREAM_DATA_BLOCKED:  return "STREAM_DATA_BLOCKED";
        case KIRA_QUIC_FRAME_STREAMS_BLOCKED:      return "STREAMS_BLOCKED";
        case KIRA_QUIC_FRAME_NEW_CONNECTION_ID:    return "NEW_CONNECTION_ID";
        case KIRA_QUIC_FRAME_RETIRE_CONNECTION_ID: return "RETIRE_CONNECTION_ID";
        case KIRA_QUIC_FRAME_PATH_CHALLENGE:       return "PATH_CHALLENGE";
        case KIRA_QUIC_FRAME_PATH_RESPONSE:        return "PATH_RESPONSE";
        case KIRA_QUIC_FRAME_CONNECTION_CLOSE:     return "CONNECTION_CLOSE";
        case KIRA_QUIC_FRAME_HANDSHAKE_DONE:       return "HANDSHAKE_DONE";
        case KIRA_QUIC_FRAME_UNKNOWN:
        default:                                   return "UNKNOWN";
    }
}

const char *kira_quic_pkt_type_name(kira_quic_pkt_type_t pkt_type) {
    switch (pkt_type) {
        case KIRA_QUIC_PKT_INITIAL:   return "INITIAL";
        case KIRA_QUIC_PKT_0RTT:      return "0-RTT";
        case KIRA_QUIC_PKT_HANDSHAKE: return "HANDSHAKE";
        case KIRA_QUIC_PKT_RETRY:     return "RETRY";
        case KIRA_QUIC_PKT_1RTT:      return "1-RTT";
        default:                      return "UNKNOWN";
    }
}

const char *kira_quic_status_str(kira_quic_status_t status) {
    switch (status) {
        case KIRA_QUIC_OK:                       return "OK";
        case KIRA_QUIC_ERR_NULL_ARG:             return "NULL_ARG";
        case KIRA_QUIC_ERR_BUFFER_TOO_SMALL:     return "BUFFER_TOO_SMALL";
        case KIRA_QUIC_ERR_TRUNCATED:            return "TRUNCATED";
        case KIRA_QUIC_ERR_VARINT_RANGE:         return "VARINT_RANGE";
        case KIRA_QUIC_ERR_INVALID_HEADER_FORM:  return "INVALID_HEADER_FORM";
        case KIRA_QUIC_ERR_INVALID_FIXED_BIT:    return "INVALID_FIXED_BIT";
        case KIRA_QUIC_ERR_UNSUPPORTED_VERSION:  return "UNSUPPORTED_VERSION";
        case KIRA_QUIC_ERR_INVALID_PKT_TYPE:     return "INVALID_PKT_TYPE";
        case KIRA_QUIC_ERR_CID_TOO_LONG:         return "CID_TOO_LONG";
        case KIRA_QUIC_ERR_INVALID_ARG:          return "INVALID_ARG";
        default:                                 return "UNKNOWN_ERROR";
    }
}
