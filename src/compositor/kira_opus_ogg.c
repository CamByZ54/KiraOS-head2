#include "kira_opus_ogg.h"

#include <string.h>

/* =========================================================================
 * Internal Little-Endian Helpers
 * ========================================================================= */

static uint16_t kira_ogg_read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kira_ogg_read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t kira_ogg_read_u64_le(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static void kira_ogg_write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void kira_ogg_write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void kira_ogg_write_u64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static char kira_ogg_ascii_upper(char c) {
    if (c >= 'a' && c <= 'z') {
        return (char)(c - ('a' - 'A'));
    }
    return c;
}

/* =========================================================================
 * Error Strings
 * ========================================================================= */

const char *kira_ogg_strerror(kira_ogg_status_t status) {
    switch (status) {
        case KIRA_OGG_OK:                   return "OK";
        case KIRA_OGG_ERR_INVALID_ARG:      return "invalid argument";
        case KIRA_OGG_ERR_BUFFER_TOO_SMALL: return "output buffer too small";
        case KIRA_OGG_ERR_BAD_MAGIC:        return "bad magic signature";
        case KIRA_OGG_ERR_BAD_VERSION:      return "unsupported version";
        case KIRA_OGG_ERR_BAD_CRC:          return "CRC32 checksum mismatch";
        case KIRA_OGG_ERR_TRUNCATED:        return "truncated input";
        case KIRA_OGG_ERR_BAD_HEADER:       return "malformed header";
        case KIRA_OGG_ERR_TOO_LARGE:        return "payload exceeds page limits";
        case KIRA_OGG_ERR_NOT_FOUND:        return "item not found";
        default:                            return "unknown error";
    }
}

/* =========================================================================
 * RFC 3533 Ogg CRC32 (poly 0x04C11DB7, MSB-first, init 0, final XOR 0)
 * ========================================================================= */

static uint32_t kira_ogg_crc_table[256];
static bool kira_ogg_crc_table_ready = false;

static void kira_ogg_crc_init_table(void) {
    if (kira_ogg_crc_table_ready) {
        return;
    }
    for (uint32_t i = 0; i < 256u; i++) {
        uint32_t r = i << 24;
        for (int bit = 0; bit < 8; bit++) {
            if ((r & 0x80000000u) != 0u) {
                r = (r << 1) ^ KIRA_OGG_CRC32_POLY;
            } else {
                r <<= 1;
            }
        }
        kira_ogg_crc_table[i] = r;
    }
    kira_ogg_crc_table_ready = true;
}

uint32_t kira_ogg_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    if (data == NULL || len == 0u) {
        return crc;
    }
    kira_ogg_crc_init_table();
    for (size_t i = 0; i < len; i++) {
        uint32_t idx = ((crc >> 24) ^ (uint32_t)data[i]) & 0xFFu;
        crc = (crc << 8) ^ kira_ogg_crc_table[idx];
    }
    return crc;
}

uint32_t kira_ogg_crc32(const uint8_t *data, size_t len) {
    return kira_ogg_crc32_update(0u, data, len);
}

/* =========================================================================
 * RFC 3533 Ogg Page Builder & Parser
 * ========================================================================= */

kira_ogg_status_t kira_ogg_lace_packet(size_t packet_len,
                                       uint8_t *seg_table,
                                       size_t seg_cap,
                                       uint8_t *out_seg_count) {
    if (seg_table == NULL || out_seg_count == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }

    size_t full_segs = packet_len / 255u;
    size_t rem = packet_len % 255u;
    size_t needed = full_segs + 1u;

    if (needed > KIRA_OGG_MAX_SEGMENTS) {
        return KIRA_OGG_ERR_TOO_LARGE;
    }
    if (needed > seg_cap) {
        return KIRA_OGG_ERR_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < full_segs; i++) {
        seg_table[i] = 255u;
    }
    seg_table[full_segs] = (uint8_t)rem;
    *out_seg_count = (uint8_t)needed;
    return KIRA_OGG_OK;
}

kira_ogg_status_t kira_ogg_page_build_raw(uint8_t header_type,
                                          int64_t granule_position,
                                          uint32_t serial_number,
                                          uint32_t page_sequence,
                                          const uint8_t *segment_table,
                                          uint8_t segment_count,
                                          const uint8_t *payload,
                                          size_t payload_len,
                                          uint8_t *out_buf,
                                          size_t out_cap,
                                          size_t *out_written) {
    if (out_buf == NULL || out_written == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }
    if ((header_type & (uint8_t)(~KIRA_OGG_FLAG_VALID_MASK)) != 0u) {
        return KIRA_OGG_ERR_BAD_HEADER;
    }
    if (segment_count > 0u && segment_table == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }
    if (payload_len > 0u && payload == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }

    size_t table_sum = 0u;
    for (size_t i = 0; i < (size_t)segment_count; i++) {
        table_sum += segment_table[i];
    }
    if (table_sum != payload_len) {
        return KIRA_OGG_ERR_BAD_HEADER;
    }

    size_t total_size = KIRA_OGG_PAGE_HEADER_SIZE + (size_t)segment_count + payload_len;
    if (out_cap < total_size) {
        return KIRA_OGG_ERR_BUFFER_TOO_SMALL;
    }

    /* Capture pattern "OggS" */
    out_buf[0] = 'O';
    out_buf[1] = 'g';
    out_buf[2] = 'g';
    out_buf[3] = 'S';
    /* Version 0 */
    out_buf[4] = 0u;
    /* Header type flags */
    out_buf[5] = header_type;
    /* Granule position (little-endian int64) */
    kira_ogg_write_u64_le(out_buf + 6, (uint64_t)granule_position);
    /* Bitstream serial number */
    kira_ogg_write_u32_le(out_buf + 14, serial_number);
    /* Page sequence number */
    kira_ogg_write_u32_le(out_buf + 18, page_sequence);
    /* Zero CRC field prior to calculation */
    out_buf[22] = 0u;
    out_buf[23] = 0u;
    out_buf[24] = 0u;
    out_buf[25] = 0u;
    /* Page segments */
    out_buf[26] = segment_count;

    if (segment_count > 0u) {
        memcpy(out_buf + KIRA_OGG_PAGE_HEADER_SIZE, segment_table, segment_count);
    }
    if (payload_len > 0u) {
        memcpy(out_buf + KIRA_OGG_PAGE_HEADER_SIZE + segment_count, payload, payload_len);
    }

    uint32_t crc = kira_ogg_crc32(out_buf, total_size);
    kira_ogg_write_u32_le(out_buf + 22, crc);

    *out_written = total_size;
    return KIRA_OGG_OK;
}

kira_ogg_status_t kira_ogg_page_build(uint8_t header_type,
                                      int64_t granule_position,
                                      uint32_t serial_number,
                                      uint32_t page_sequence,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      uint8_t *out_buf,
                                      size_t out_cap,
                                      size_t *out_written) {
    uint8_t seg_table[KIRA_OGG_MAX_SEGMENTS];
    uint8_t seg_count = 0u;

    if (payload_len == 0u && payload == NULL) {
        /* Allow 0-segment empty page if payload is NULL and len == 0 */
        seg_count = 0u;
    } else {
        kira_ogg_status_t st = kira_ogg_lace_packet(payload_len, seg_table, sizeof(seg_table), &seg_count);
        if (st != KIRA_OGG_OK) {
            return st;
        }
    }

    return kira_ogg_page_build_raw(header_type,
                                   granule_position,
                                   serial_number,
                                   page_sequence,
                                   seg_table,
                                   seg_count,
                                   payload,
                                   payload_len,
                                   out_buf,
                                   out_cap,
                                   out_written);
}

kira_ogg_status_t kira_ogg_page_parse(const uint8_t *buf,
                                      size_t buf_len,
                                      kira_ogg_page_t *out_page,
                                      size_t *out_consumed) {
    if (buf == NULL || out_page == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }
    if (buf_len < KIRA_OGG_PAGE_HEADER_SIZE) {
        return KIRA_OGG_ERR_TRUNCATED;
    }
    if (buf[0] != 'O' || buf[1] != 'g' || buf[2] != 'g' || buf[3] != 'S') {
        return KIRA_OGG_ERR_BAD_MAGIC;
    }
    if (buf[4] != 0u) {
        return KIRA_OGG_ERR_BAD_VERSION;
    }

    uint8_t header_type = buf[5];
    if ((header_type & (uint8_t)(~KIRA_OGG_FLAG_VALID_MASK)) != 0u) {
        return KIRA_OGG_ERR_BAD_HEADER;
    }

    uint8_t seg_count = buf[26];
    size_t header_total = KIRA_OGG_PAGE_HEADER_SIZE + (size_t)seg_count;
    if (buf_len < header_total) {
        return KIRA_OGG_ERR_TRUNCATED;
    }

    size_t payload_len = 0u;
    for (size_t i = 0; i < (size_t)seg_count; i++) {
        payload_len += buf[KIRA_OGG_PAGE_HEADER_SIZE + i];
    }

    size_t page_size = header_total + payload_len;
    if (buf_len < page_size) {
        return KIRA_OGG_ERR_TRUNCATED;
    }

    uint32_t stored_crc = kira_ogg_read_u32_le(buf + 22);

    /* Compute CRC32 with bytes 22..25 zeroed without mutating caller's buffer */
    static const uint8_t zero4[4] = { 0u, 0u, 0u, 0u };
    uint32_t calc_crc = 0u;
    calc_crc = kira_ogg_crc32_update(calc_crc, buf, 22u);
    calc_crc = kira_ogg_crc32_update(calc_crc, zero4, 4u);
    calc_crc = kira_ogg_crc32_update(calc_crc, buf + 26u, page_size - 26u);

    if (calc_crc != stored_crc) {
        return KIRA_OGG_ERR_BAD_CRC;
    }

    memset(out_page, 0, sizeof(*out_page));
    out_page->version          = buf[4];
    out_page->header_type      = header_type;
    out_page->granule_position = (int64_t)kira_ogg_read_u64_le(buf + 6);
    out_page->serial_number    = kira_ogg_read_u32_le(buf + 14);
    out_page->page_sequence    = kira_ogg_read_u32_le(buf + 18);
    out_page->crc_checksum     = stored_crc;
    out_page->segment_count    = seg_count;
    if (seg_count > 0u) {
        memcpy(out_page->segment_table, buf + KIRA_OGG_PAGE_HEADER_SIZE, seg_count);
    }
    out_page->payload     = (payload_len > 0u) ? (buf + header_total) : NULL;
    out_page->payload_len = payload_len;
    out_page->page_size   = page_size;

    if (out_consumed != NULL) {
        *out_consumed = page_size;
    }
    return KIRA_OGG_OK;
}

kira_ogg_status_t kira_ogg_page_find_sync(const uint8_t *buf,
                                          size_t buf_len,
                                          size_t *out_offset) {
    if (buf == NULL || out_offset == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }
    if (buf_len < 4u) {
        return KIRA_OGG_ERR_NOT_FOUND;
    }
    for (size_t i = 0; i <= buf_len - 4u; i++) {
        if (buf[i] == 'O' && buf[i + 1] == 'g' && buf[i + 2] == 'g' && buf[i + 3] == 'S') {
            *out_offset = i;
            return KIRA_OGG_OK;
        }
    }
    return KIRA_OGG_ERR_NOT_FOUND;
}

size_t kira_ogg_page_packet_count(const kira_ogg_page_t *page) {
    if (page == NULL || page->segment_count == 0u) {
        return 0u;
    }
    size_t count = 0u;
    bool in_packet = false;
    for (size_t i = 0; i < (size_t)page->segment_count; i++) {
        in_packet = true;
        if (page->segment_table[i] < 255u) {
            count++;
            in_packet = false;
        }
    }
    if (in_packet) {
        count++;
    }
    return count;
}

kira_ogg_status_t kira_ogg_page_get_packet(const kira_ogg_page_t *page,
                                           size_t packet_idx,
                                           const uint8_t **out_data,
                                           size_t *out_len,
                                           bool *out_continues_next) {
    if (page == NULL || out_data == NULL || out_len == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }

    size_t cur_pkt = 0u;
    size_t offset = 0u;
    size_t seg_idx = 0u;

    while (seg_idx < (size_t)page->segment_count) {
        size_t pkt_start = offset;
        size_t pkt_len = 0u;
        bool continues = true;

        while (seg_idx < (size_t)page->segment_count) {
            uint8_t lace = page->segment_table[seg_idx++];
            pkt_len += lace;
            offset += lace;
            if (lace < 255u) {
                continues = false;
                break;
            }
        }

        if (cur_pkt == packet_idx) {
            *out_data = (pkt_len > 0u && page->payload != NULL) ? (page->payload + pkt_start) : NULL;
            *out_len = pkt_len;
            if (out_continues_next != NULL) {
                *out_continues_next = continues;
            }
            return KIRA_OGG_OK;
        }
        cur_pkt++;
    }

    return KIRA_OGG_ERR_NOT_FOUND;
}

/* =========================================================================
 * RFC 7845 OpusHead Parser & Builder
 * ========================================================================= */

kira_ogg_status_t kira_ogg_opus_head_parse(const uint8_t *data,
                                           size_t len,
                                           kira_ogg_opus_head_t *out_head) {
    if (data == NULL || out_head == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }
    if (len < KIRA_OGG_OPUS_HEAD_MIN_SIZE) {
        return KIRA_OGG_ERR_TRUNCATED;
    }
    if (memcmp(data, "OpusHead", 8u) != 0) {
        return KIRA_OGG_ERR_BAD_MAGIC;
    }

    uint8_t version = data[8];
    if (version != KIRA_OGG_OPUS_HEAD_VERSION) {
        return KIRA_OGG_ERR_BAD_VERSION;
    }

    uint8_t channels = data[9];
    if (channels == 0u) {
        return KIRA_OGG_ERR_BAD_HEADER;
    }

    uint16_t pre_skip = kira_ogg_read_u16_le(data + 10);
    uint32_t input_sr = kira_ogg_read_u32_le(data + 12);
    int16_t gain_q78  = (int16_t)kira_ogg_read_u16_le(data + 16);
    uint8_t map_fam   = data[18];

    memset(out_head, 0, sizeof(*out_head));
    out_head->version           = version;
    out_head->channel_count     = channels;
    out_head->pre_skip          = pre_skip;
    out_head->input_sample_rate = input_sr;
    out_head->output_gain_q78   = gain_q78;
    out_head->mapping_family    = map_fam;

    if (map_fam == 0u) {
        if (channels > 2u) {
            return KIRA_OGG_ERR_BAD_HEADER;
        }
        out_head->stream_count  = 1u;
        out_head->coupled_count = (channels == 2u) ? 1u : 0u;
        out_head->channel_mapping[0] = 0u;
        if (channels == 2u) {
            out_head->channel_mapping[1] = 1u;
        }
        return KIRA_OGG_OK;
    }

    /* mapping_family != 0 requires channel mapping table: 2 + channel_count bytes */
    size_t needed = KIRA_OGG_OPUS_HEAD_MIN_SIZE + 2u + (size_t)channels;
    if (len < needed) {
        return KIRA_OGG_ERR_TRUNCATED;
    }

    uint8_t stream_count  = data[19];
    uint8_t coupled_count = data[20];
    if (stream_count == 0u || coupled_count > stream_count ||
        ((uint32_t)stream_count + (uint32_t)coupled_count) > 255u) {
        return KIRA_OGG_ERR_BAD_HEADER;
    }

    uint32_t max_index = (uint32_t)stream_count + (uint32_t)coupled_count;
    for (size_t i = 0; i < (size_t)channels; i++) {
        uint8_t idx = data[21u + i];
        if (idx != 255u && (uint32_t)idx >= max_index) {
            return KIRA_OGG_ERR_BAD_HEADER;
        }
        out_head->channel_mapping[i] = idx;
    }

    out_head->stream_count  = stream_count;
    out_head->coupled_count = coupled_count;
    return KIRA_OGG_OK;
}

kira_ogg_status_t kira_ogg_opus_head_build(const kira_ogg_opus_head_t *head,
                                           uint8_t *out_buf,
                                           size_t out_cap,
                                           size_t *out_written) {
    if (head == NULL || out_buf == NULL || out_written == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }
    if (head->version != KIRA_OGG_OPUS_HEAD_VERSION) {
        return KIRA_OGG_ERR_BAD_VERSION;
    }
    if (head->channel_count == 0u) {
        return KIRA_OGG_ERR_BAD_HEADER;
    }
    if (head->mapping_family == 0u && head->channel_count > 2u) {
        return KIRA_OGG_ERR_BAD_HEADER;
    }

    size_t total = KIRA_OGG_OPUS_HEAD_MIN_SIZE;
    if (head->mapping_family != 0u) {
        if (head->stream_count == 0u || head->coupled_count > head->stream_count ||
            ((uint32_t)head->stream_count + (uint32_t)head->coupled_count) > 255u) {
            return KIRA_OGG_ERR_BAD_HEADER;
        }
        uint32_t max_index = (uint32_t)head->stream_count + (uint32_t)head->coupled_count;
        for (size_t i = 0; i < (size_t)head->channel_count; i++) {
            uint8_t idx = head->channel_mapping[i];
            if (idx != 255u && (uint32_t)idx >= max_index) {
                return KIRA_OGG_ERR_BAD_HEADER;
            }
        }
        total += 2u + (size_t)head->channel_count;
    }

    if (out_cap < total) {
        return KIRA_OGG_ERR_BUFFER_TOO_SMALL;
    }

    memcpy(out_buf, "OpusHead", 8u);
    out_buf[8] = head->version;
    out_buf[9] = head->channel_count;
    kira_ogg_write_u16_le(out_buf + 10, head->pre_skip);
    kira_ogg_write_u32_le(out_buf + 12, head->input_sample_rate);
    kira_ogg_write_u16_le(out_buf + 16, (uint16_t)head->output_gain_q78);
    out_buf[18] = head->mapping_family;

    if (head->mapping_family != 0u) {
        out_buf[19] = head->stream_count;
        out_buf[20] = head->coupled_count;
        memcpy(out_buf + 21, head->channel_mapping, head->channel_count);
    }

    *out_written = total;
    return KIRA_OGG_OK;
}

double kira_ogg_opus_gain_db(int16_t output_gain_q78) {
    return (double)output_gain_q78 / 256.0;
}

/* =========================================================================
 * RFC 7845 OpusTags Parser & Builder
 * ========================================================================= */

kira_ogg_status_t kira_ogg_opus_tags_parse(const uint8_t *data,
                                           size_t len,
                                           kira_ogg_opus_tags_t *out_tags) {
    if (data == NULL || out_tags == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }
    /* Minimum: 8 ("OpusTags") + 4 (vendor_len) + 4 (comment_count) = 16 bytes */
    if (len < 16u) {
        return KIRA_OGG_ERR_TRUNCATED;
    }
    if (memcmp(data, "OpusTags", 8u) != 0) {
        return KIRA_OGG_ERR_BAD_MAGIC;
    }

    size_t pos = 8u;
    uint32_t vendor_len = kira_ogg_read_u32_le(data + pos);
    pos += 4u;

    if ((size_t)vendor_len > len - pos) {
        return KIRA_OGG_ERR_TRUNCATED;
    }
    const char *vendor_ptr = (const char *)(data + pos);
    pos += (size_t)vendor_len;

    if (len - pos < 4u) {
        return KIRA_OGG_ERR_TRUNCATED;
    }
    uint32_t comment_count = kira_ogg_read_u32_le(data + pos);
    pos += 4u;

    memset(out_tags, 0, sizeof(*out_tags));
    out_tags->vendor              = vendor_ptr;
    out_tags->vendor_len          = vendor_len;
    out_tags->total_comment_count = comment_count;
    out_tags->parsed_comment_count = 0u;

    for (uint32_t i = 0; i < comment_count; i++) {
        if (len - pos < 4u) {
            return KIRA_OGG_ERR_TRUNCATED;
        }
        uint32_t clen = kira_ogg_read_u32_le(data + pos);
        pos += 4u;
        if ((size_t)clen > len - pos) {
            return KIRA_OGG_ERR_TRUNCATED;
        }

        const char *cstr = (const char *)(data + pos);
        pos += (size_t)clen;

        if (out_tags->parsed_comment_count < KIRA_OGG_MAX_COMMENTS) {
            kira_ogg_opus_comment_t *entry = &out_tags->comments[out_tags->parsed_comment_count++];
            entry->raw     = cstr;
            entry->raw_len = clen;

            const char *eq = (const char *)memchr(cstr, '=', clen);
            if (eq != NULL) {
                entry->key       = cstr;
                entry->key_len   = (size_t)(eq - cstr);
                entry->value     = eq + 1;
                entry->value_len = clen - entry->key_len - 1u;
            } else {
                entry->key       = NULL;
                entry->key_len   = 0u;
                entry->value     = NULL;
                entry->value_len = 0u;
            }
        }
    }

    return KIRA_OGG_OK;
}

kira_ogg_status_t kira_ogg_opus_tags_find(const kira_ogg_opus_tags_t *tags,
                                          const char *key,
                                          const char **out_value,
                                          size_t *out_value_len) {
    if (tags == NULL || key == NULL || out_value == NULL || out_value_len == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }

    size_t key_len = strlen(key);
    for (uint32_t i = 0; i < tags->parsed_comment_count; i++) {
        const kira_ogg_opus_comment_t *c = &tags->comments[i];
        if (c->key == NULL || c->key_len != key_len) {
            continue;
        }
        bool match = true;
        for (size_t j = 0; j < key_len; j++) {
            if (kira_ogg_ascii_upper(c->key[j]) != kira_ogg_ascii_upper(key[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            *out_value     = c->value;
            *out_value_len = c->value_len;
            return KIRA_OGG_OK;
        }
    }

    return KIRA_OGG_ERR_NOT_FOUND;
}

kira_ogg_status_t kira_ogg_opus_tags_build(const char *vendor,
                                           const char *const *comments,
                                           uint32_t comment_count,
                                           uint8_t *out_buf,
                                           size_t out_cap,
                                           size_t *out_written) {
    if (vendor == NULL || out_buf == NULL || out_written == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }
    if (comment_count > 0u && comments == NULL) {
        return KIRA_OGG_ERR_INVALID_ARG;
    }

    size_t vendor_len = strlen(vendor);
    if (vendor_len > 0xFFFFFFFFu) {
        return KIRA_OGG_ERR_TOO_LARGE;
    }

    size_t total = 8u + 4u + vendor_len + 4u;
    for (uint32_t i = 0; i < comment_count; i++) {
        if (comments[i] == NULL) {
            return KIRA_OGG_ERR_INVALID_ARG;
        }
        size_t clen = strlen(comments[i]);
        if (clen > 0xFFFFFFFFu || clen > (SIZE_MAX - total - 4u)) {
            return KIRA_OGG_ERR_TOO_LARGE;
        }
        total += 4u + clen;
    }

    if (out_cap < total) {
        return KIRA_OGG_ERR_BUFFER_TOO_SMALL;
    }

    size_t pos = 0u;
    memcpy(out_buf + pos, "OpusTags", 8u);
    pos += 8u;

    kira_ogg_write_u32_le(out_buf + pos, (uint32_t)vendor_len);
    pos += 4u;
    if (vendor_len > 0u) {
        memcpy(out_buf + pos, vendor, vendor_len);
        pos += vendor_len;
    }

    kira_ogg_write_u32_le(out_buf + pos, comment_count);
    pos += 4u;

    for (uint32_t i = 0; i < comment_count; i++) {
        size_t clen = strlen(comments[i]);
        kira_ogg_write_u32_le(out_buf + pos, (uint32_t)clen);
        pos += 4u;
        if (clen > 0u) {
            memcpy(out_buf + pos, comments[i], clen);
            pos += clen;
        }
    }

    *out_written = pos;
    return KIRA_OGG_OK;
}
